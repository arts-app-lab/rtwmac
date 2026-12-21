//! rtwmac menu bar app: a status item for the rtwmac daemon (no main window).
//!
//! Threads: the tao event loop owns AppKit (tray icon, menu, dialogs); a poll thread asks
//! the daemon for `status` every 2 s; scans and actions each run on their own short-lived
//! thread. Everything reaches the UI as a [`UserEvent`] through the event-loop proxy, so
//! the main thread never waits on the socket.

#[cfg(target_os = "macos")]
mod app;
#[cfg(target_os = "macos")]
mod dialogs;

#[cfg(target_os = "macos")]
fn main() {
    app::run();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("rtwmac-menu runs on macOS only");
    std::process::exit(1);
}
