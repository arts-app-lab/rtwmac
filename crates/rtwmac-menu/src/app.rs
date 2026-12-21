//! Event loop, status item and menu rendering (macOS).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2_app_kit::NSPanel;
use rtwmac_menu::client::{self, Client, ClientErr, Connect};
use rtwmac_menu::model::{self, Action, Ctx, Daemon, Entry, IconState, ScanView};
use rtwmac_menu::status::Scan;
use rtwmac_menu::{icon, qr};
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
use tray_icon::menu::{CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::dialogs;

const POLL: Duration = Duration::from_secs(2);
const ANIMATE: Duration = Duration::from_millis(450);
/// Opening the menu rescans when results are older than this.
const RESCAN_ON_OPEN: Duration = Duration::from_secs(30);

#[derive(Debug)]
enum UserEvent {
    Status(Daemon),
    Scan(Result<serde_json::Value, ClientErr>),
    Menu(MenuEvent),
    Tray(TrayIconEvent),
    /// The daemon has no passphrase for this network: prompt, then connect again.
    NeedPsk { ssid: String, hint: Option<String> },
    /// An action finished. `hotspot` carries (ssid, psk) from `ap_start`.
    Done { what: String, result: Result<(), String>, hotspot: Option<(String, String)> },
    /// Passphrase for the QR panel (from `ap_info`, if the daemon supports it).
    QrCreds(Option<(String, String)>),
}

/// Live muda item, parallel to a model [`Entry`].
enum Handle {
    Item(MenuItem),
    Check(CheckMenuItem),
    Sep(PredefinedMenuItem),
    Sub(Submenu, Vec<Handle>),
}

impl Handle {
    fn as_item(&self) -> &dyn IsMenuItem {
        match self {
            Handle::Item(i) => i,
            Handle::Check(i) => i,
            Handle::Sep(i) => i,
            Handle::Sub(s, _) => s,
        }
    }
}

fn make(entries: &[Entry]) -> Vec<Handle> {
    entries
        .iter()
        .map(|e| match e {
            Entry::Info(t) => Handle::Item(MenuItem::new(t, false, None)),
            Entry::Sep => Handle::Sep(PredefinedMenuItem::separator()),
            Entry::Item { action, text, enabled } => Handle::Item(MenuItem::with_id(action.id(), text, *enabled, None)),
            Entry::Check { action, text, enabled, checked } => {
                Handle::Check(CheckMenuItem::with_id(action.id(), text, *enabled, *checked, None))
            }
            Entry::Sub { key, text, enabled, items } => {
                let sub = Submenu::with_id(format!("sub:{key}"), text, *enabled);
                let kids = make(items);
                for k in &kids {
                    let _ = sub.append(k.as_item());
                }
                Handle::Sub(sub, kids)
            }
        })
        .collect()
}

/// Same shape: push only what changed into the live items.
fn update(old: &[Entry], new: &[Entry], handles: &[Handle]) {
    for ((o, n), h) in old.iter().zip(new).zip(handles) {
        if o == n {
            continue;
        }
        match (n, h) {
            (Entry::Info(t), Handle::Item(i)) => i.set_text(t),
            (Entry::Item { text, enabled, .. }, Handle::Item(i)) => {
                i.set_text(text);
                i.set_enabled(*enabled);
            }
            (Entry::Check { text, enabled, checked, .. }, Handle::Check(i)) => {
                i.set_text(text);
                i.set_enabled(*enabled);
                i.set_checked(*checked);
            }
            (Entry::Sub { text, enabled, items, .. }, Handle::Sub(s, kids)) => {
                s.set_text(text);
                s.set_enabled(*enabled);
                if let Entry::Sub { items: old_items, .. } = o {
                    update(old_items, items, kids);
                }
            }
            _ => {}
        }
    }
}

/// muda flips a check item when it is clicked; put the model's state back.
fn sync_checks(entries: &[Entry], handles: &[Handle]) {
    for (e, h) in entries.iter().zip(handles) {
        match (e, h) {
            (Entry::Check { checked, .. }, Handle::Check(i)) => i.set_checked(*checked),
            (Entry::Sub { items, .. }, Handle::Sub(_, kids)) => sync_checks(items, kids),
            _ => {}
        }
    }
}

struct App {
    proxy: EventLoopProxy<UserEvent>,
    client: Client,
    poke: mpsc::Sender<()>,
    tray: Option<TrayIcon>,
    menu: Menu,
    handles: Vec<Handle>,
    model: Vec<Entry>,
    actions: HashMap<String, Action>,
    daemon: Daemon,
    scan: ScanView,
    last_scan: Option<Instant>,
    busy: Option<String>,
    /// (ssid, psk) of the hotspot, from our own `ap_start` (the status has no passphrase).
    hotspot: Option<(String, String)>,
    icon_shown: Option<(IconState, u8)>,
    frame: u8,
    next_frame: Instant,
    qr_panel: Option<Retained<NSPanel>>,
}

impl App {
    fn ctx(&self) -> Ctx {
        Ctx { daemon: self.daemon.clone(), scan: self.scan.clone(), busy: self.busy.clone() }
    }

    fn refresh(&mut self) {
        let ctx = self.ctx();
        let new = model::build(&ctx);
        if model::shape(&new) == model::shape(&self.model) && !self.handles.is_empty() {
            update(&self.model, &new, &self.handles);
        } else {
            while self.menu.remove_at(0).is_some() {}
            self.handles = make(&new);
            for h in &self.handles {
                let _ = self.menu.append(h.as_item());
            }
        }
        self.actions = model::actions(&new).into_iter().collect();
        self.model = new;
        if let Some(t) = &self.tray {
            let _ = t.set_tooltip(Some(model::tooltip(&ctx)));
        }
        self.refresh_icon();
    }

    fn icon_state(&self) -> IconState {
        model::icon_state(&self.daemon)
    }

    fn refresh_icon(&mut self) {
        let st = self.icon_state();
        let frame = if st == IconState::Connecting { self.frame } else { 0 };
        if self.icon_shown == Some((st, frame)) {
            return;
        }
        if let (Some(t), Ok(i)) = (&self.tray, Icon::from_rgba_with_scale(icon::render(st, frame), icon::SIZE, icon::SIZE, icon::SCALE)) {
            let _ = t.set_icon_templated(Some(i));
        }
        self.icon_shown = Some((st, frame));
    }

    fn start_scan(&mut self) {
        if self.scan.scanning {
            return;
        }
        self.scan.scanning = true;
        self.scan.error = None;
        self.last_scan = Some(Instant::now());
        let (c, p) = (self.client.clone(), self.proxy.clone());
        std::thread::spawn(move || {
            let _ = p.send_event(UserEvent::Scan(c.scan()));
        });
        self.refresh();
    }

    fn maybe_auto_scan(&mut self) {
        let since = self.last_scan.map(|t| t.elapsed().as_secs());
        if model::auto_scan_due(&self.daemon, &self.scan, since) {
            self.start_scan();
        }
    }

    /// Run `f` off the main thread; the result comes back as `Done`.
    fn spawn(&mut self, busy: impl Into<String>, what: &str, f: impl FnOnce(&Client) -> Result<Option<(String, String)>, ClientErr> + Send + 'static) {
        self.busy = Some(busy.into());
        self.refresh();
        let (c, p, what) = (self.client.clone(), self.proxy.clone(), what.to_string());
        std::thread::spawn(move || {
            let r = f(&c);
            let (result, hotspot) = match r {
                Ok(h) => (Ok(()), h),
                Err(e) => (Err(e.to_string()), None),
            };
            let _ = p.send_event(UserEvent::Done { what, result, hotspot });
        });
    }

    fn connect(&mut self, ssid: String, open: bool, psk: Option<String>) {
        let p = self.proxy.clone();
        let s2 = ssid.clone();
        self.spawn(format!("Joining \u{201c}{ssid}\u{201d}\u{2026}"), &format!("Join \u{201c}{ssid}\u{201d}"), move |c| {
            match c.connect(&s2, psk.as_deref(), open)? {
                Connect::Started => Ok(None),
                Connect::NeedPsk => {
                    let _ = p.send_event(UserEvent::NeedPsk { ssid: s2, hint: None });
                    // the prompt takes over; Done just clears the busy line
                    Ok(None)
                }
            }
        });
    }

    fn on_action(&mut self, a: Action, mtm: MainThreadMarker) {
        match a {
            Action::Connect { ssid, open } => self.connect(ssid, open, None),
            Action::Scan => self.start_scan(),
            Action::Disconnect => self.spawn("Disconnecting\u{2026}", "Disconnect", |c| c.disconnect().map(|_| None)),
            Action::HotspotStart => self.spawn("Starting the hotspot\u{2026}", "Start hotspot", |c| c.ap_start().map(Some)),
            Action::HotspotStop => {
                self.hotspot = None;
                self.spawn("Stopping the hotspot\u{2026}", "Stop hotspot", |c| c.ap_stop().map(|_| None))
            }
            Action::ShowQr => {
                let running = self.daemon.status().and_then(|s| s.ap.as_ref()).map(|a| a.ssid.clone());
                match (&self.hotspot, running) {
                    (Some((ssid, psk)), Some(r)) if *ssid == r => {
                        let (ssid, psk) = (ssid.clone(), psk.clone());
                        self.show_qr(mtm, &ssid, &psk);
                    }
                    _ => {
                        let (c, p) = (self.client.clone(), self.proxy.clone());
                        std::thread::spawn(move || {
                            let _ = p.send_event(UserEvent::QrCreds(c.ap_info()));
                        });
                    }
                }
            }
            Action::Priority(w) => {
                let label = if w == "above-wifi" { "Above Wi-Fi" } else { "Below Wi-Fi" };
                self.spawn(format!("Moving rtwmac {}\u{2026}", label.to_lowercase()), &format!("Priority: {label}"), move |c| {
                    c.priority(w).map(|_| None)
                })
            }
            Action::Forget(ssid) => {
                let s2 = ssid.clone();
                self.spawn(format!("Forgetting \u{201c}{ssid}\u{201d}\u{2026}"), &format!("Forget \u{201c}{ssid}\u{201d}"), move |c| {
                    c.forget(&s2).map(|_| None)
                })
            }
            Action::OpenLog => {
                let log = self.daemon.status().and_then(|s| s.log.clone()).unwrap_or_else(|| client::DEFAULT_LOG.into());
                let _ = std::process::Command::new("/usr/bin/open").args(["-a", "Console", &log]).spawn();
            }
            Action::Quit => std::process::exit(0),
        }
    }

    fn show_qr(&mut self, mtm: MainThreadMarker, ssid: &str, psk: &str) {
        match qr::wifi_png(ssid, psk, 520) {
            Ok(png) => self.qr_panel = dialogs::show_qr(mtm, self.qr_panel.take(), ssid, psk, &png),
            Err(e) => dialogs::error(mtm, "Could not make the QR code", &e),
        }
    }

    fn handle(&mut self, ev: UserEvent, mtm: MainThreadMarker) {
        match ev {
            UserEvent::Status(d) => {
                let was_ap = self.daemon.status().is_some_and(|s| s.mode == "ap");
                self.daemon = d;
                let is_ap = self.daemon.status().is_some_and(|s| s.mode == "ap");
                if was_ap != is_ap {
                    // radio changed hands: old results are stale
                    self.scan = ScanView::default();
                    self.last_scan = None;
                }
                if was_ap && !is_ap {
                    self.hotspot = None;
                }
                self.refresh();
                self.maybe_auto_scan();
            }
            UserEvent::Scan(r) => {
                self.scan.scanning = false;
                self.scan.done = true;
                match r {
                    Ok(v) => {
                        let s = Scan::parse(&v);
                        self.scan.cached_age_s = s.cached.then_some(s.age_s);
                        self.scan.networks = model::networks(&s);
                        self.scan.error = None;
                    }
                    Err(e) => self.scan.error = Some(e.to_string()),
                }
                self.refresh();
            }
            UserEvent::Menu(e) => {
                sync_checks(&self.model, &self.handles);
                if let Some(a) = self.actions.get(e.id.as_ref()).cloned() {
                    self.on_action(a, mtm);
                }
            }
            UserEvent::Tray(TrayIconEvent::Click { .. }) => {
                if self.last_scan.is_none_or(|t| t.elapsed() >= RESCAN_ON_OPEN) && self.daemon.status().is_some_and(|s| s.mode != "ap" && s.dongle) {
                    self.start_scan();
                }
            }
            UserEvent::Tray(_) => {}
            UserEvent::NeedPsk { ssid, hint } => {
                let open = false;
                let mut hint = hint;
                while let Some(psk) = dialogs::ask_passphrase(mtm, &ssid, hint.as_deref()) {
                    if client::valid_psk(&psk) {
                        self.connect(ssid.clone(), open, Some(psk));
                        break;
                    }
                    hint = Some("A WPA passphrase is 8 to 63 characters (or 64 hex digits). Try again.".into());
                }
            }
            UserEvent::Done { what, result, hotspot } => {
                self.busy = None;
                if let Some(h) = hotspot {
                    self.hotspot = Some(h);
                }
                let _ = self.poke.send(());
                self.refresh();
                if let Err(e) = result {
                    dialogs::error(mtm, &format!("{what} failed"), &e);
                }
            }
            UserEvent::QrCreds(Some((ssid, psk))) => {
                self.hotspot = Some((ssid.clone(), psk.clone()));
                self.show_qr(mtm, &ssid, &psk);
            }
            UserEvent::QrCreds(None) => dialogs::error(
                mtm,
                "Hotspot passphrase unavailable",
                "The daemon only hands out the hotspot passphrase when the hotspot is started. \
                 Turn the hotspot off and on from this menu to show its QR code \
                 (or run: rtwmac ap start --qr).",
            ),
        }
    }
}

/// Status every 2 s; a message on `poke` polls at once (after an action).
fn poll_thread(client: Client, proxy: EventLoopProxy<UserEvent>, poke: mpsc::Receiver<()>) {
    std::thread::Builder::new()
        .name("status-poll".into())
        .spawn(move || {
            loop {
                let d = Daemon::from_result(client.status());
                if proxy.send_event(UserEvent::Status(d)).is_err() {
                    return;
                }
                match poke.recv_timeout(POLL) {
                    Ok(()) => {
                        // let the daemon act on the request before we look
                        std::thread::sleep(Duration::from_millis(300));
                        while poke.try_recv().is_ok() {}
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        })
        .expect("spawn poll thread");
}

/// One instance per user: a second copy (login item + manual start) just exits.
fn single_instance() -> Option<std::fs::File> {
    let dir = std::env::var_os("TMPDIR").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("rtwmac-menu.lock")).ok()?;
    f.try_lock().ok()?;
    Some(f)
}

pub fn run() {
    let Some(_lock) = single_instance() else {
        eprintln!("rtwmac-menu is already running");
        return;
    };
    let mut el = EventLoopBuilder::<UserEvent>::with_user_event().build();
    el.set_activation_policy(ActivationPolicy::Accessory);
    el.set_dock_visibility(false);
    let proxy = el.create_proxy();

    let p = Mutex::new(proxy.clone());
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
        let _ = p.lock().unwrap().send_event(UserEvent::Menu(e));
    })));
    let p = Mutex::new(proxy.clone());
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
        let _ = p.lock().unwrap().send_event(UserEvent::Tray(e));
    }));

    let client = Client::default();
    let (poke_tx, poke_rx) = mpsc::channel();
    let mut app = App {
        proxy: proxy.clone(),
        client: client.clone(),
        poke: poke_tx,
        tray: None,
        menu: Menu::new(),
        handles: Vec::new(),
        model: Vec::new(),
        actions: HashMap::new(),
        daemon: Daemon::Unknown,
        scan: ScanView::default(),
        last_scan: None,
        busy: None,
        hotspot: None,
        icon_shown: None,
        frame: 0,
        next_frame: Instant::now(),
        qr_panel: None,
    };
    let mut poll = Some((client, proxy, poke_rx));

    el.run(move |event, _, flow| {
        let Some(mtm) = MainThreadMarker::new() else { return };
        match event {
            Event::NewEvents(StartCause::Init) => {
                // tray-icon needs the event loop running on macOS: build it here
                let first = icon::render(IconState::Off, 0);
                let tray = TrayIconBuilder::new()
                    .with_menu(Box::new(app.menu.clone()))
                    .with_icon_templated(Icon::from_rgba_with_scale(first, icon::SIZE, icon::SIZE, icon::SCALE).expect("icon"))
                    .with_tooltip("rtwmac")
                    .build();
                match tray {
                    Ok(t) => app.tray = Some(t),
                    Err(e) => {
                        eprintln!("rtwmac-menu: status item: {e}");
                        std::process::exit(1);
                    }
                }
                app.refresh();
                if let Some((c, p, r)) = poll.take() {
                    poll_thread(c, p, r);
                }
            }
            Event::UserEvent(ev) => app.handle(ev, mtm),
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => {}
            _ => {}
        }
        // animate the icon while connecting
        if app.icon_state() == IconState::Connecting {
            let now = Instant::now();
            if now >= app.next_frame {
                app.frame = (app.frame + 1) % 4;
                app.next_frame = now + ANIMATE;
                app.refresh_icon();
            }
            *flow = ControlFlow::WaitUntil(app.next_frame);
        } else {
            *flow = ControlFlow::Wait;
        }
    });
}
