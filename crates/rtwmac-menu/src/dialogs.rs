//! Native AppKit bits: passphrase prompt (NSAlert + NSSecureTextField), error alerts and
//! the hotspot QR panel. Main thread only (every function takes a MainThreadMarker).

use objc2::{AnyThread, MainThreadMarker};
use objc2::rc::Retained;
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSAlertStyle, NSApplication, NSBackingStoreType, NSFont, NSImage, NSImageScaling,
    NSImageView, NSPanel, NSSecureTextField, NSTextField, NSView, NSWindowStyleMask,
};
use objc2_foundation::{NSData, NSPoint, NSRect, NSSize, NSString};

fn activate(mtm: MainThreadMarker) {
    // an LSUIElement app is never frontmost on its own: bring dialogs forward
    NSApplication::sharedApplication(mtm).activate();
}

/// Ask for a Wi-Fi passphrase. None when cancelled. `hint` is shown under the title
/// (used to explain why we ask again after a bad entry).
pub fn ask_passphrase(mtm: MainThreadMarker, ssid: &str, hint: Option<&str>) -> Option<String> {
    activate(mtm);
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(&format!("Join \u{201c}{ssid}\u{201d}")));
    let info = hint.map(str::to_string).unwrap_or_else(|| {
        "Enter the Wi-Fi passphrase. rtwmac saves it in the System keychain.".to_string()
    });
    alert.setInformativeText(&NSString::from_str(&info));
    alert.addButtonWithTitle(&NSString::from_str("Join"));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    let field = NSSecureTextField::initWithFrame(mtm.alloc(), NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(260.0, 24.0)));
    field.setPlaceholderString(Some(&NSString::from_str("Passphrase")));
    alert.setAccessoryView(Some(&field));
    alert.layout();
    alert.window().setInitialFirstResponder(Some(&field));
    let r = alert.runModal();
    if r != NSAlertFirstButtonReturn {
        return None;
    }
    Some(field.stringValue().to_string())
}

pub fn error(mtm: MainThreadMarker, title: &str, text: &str) {
    activate(mtm);
    let alert = NSAlert::new(mtm);
    alert.setAlertStyle(NSAlertStyle::Warning);
    alert.setMessageText(&NSString::from_str(title));
    alert.setInformativeText(&NSString::from_str(text));
    alert.addButtonWithTitle(&NSString::from_str("OK"));
    alert.runModal();
}

const QR_PT: f64 = 260.0;

/// Small utility panel with the QR code, SSID and passphrase. The caller keeps the
/// returned panel alive (and reuses it: calling again replaces the content).
pub fn show_qr(mtm: MainThreadMarker, existing: Option<Retained<NSPanel>>, ssid: &str, psk: &str, png: &[u8]) -> Option<Retained<NSPanel>> {
    let data = NSData::with_bytes(png);
    let image = NSImage::initWithData(NSImage::alloc(), &data)?;
    image.setSize(NSSize::new(QR_PT, QR_PT));
    let (w, h) = (QR_PT + 40.0, QR_PT + 100.0);
    let panel = existing.unwrap_or_else(|| {
        let p = NSPanel::initWithContentRect_styleMask_backing_defer(
            mtm.alloc(),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(w, h)),
            NSWindowStyleMask::Titled | NSWindowStyleMask::Closable | NSWindowStyleMask::UtilityWindow,
            NSBackingStoreType::Buffered,
            false,
        );
        // we own the Retained; AppKit must not release it again on close
        unsafe { p.setReleasedWhenClosed(false) };
        p.setHidesOnDeactivate(false);
        p.center();
        p
    });
    panel.setTitle(&NSString::from_str("rtwmac Hotspot"));

    let content = NSView::initWithFrame(mtm.alloc(), NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(w, h)));
    let iv = NSImageView::imageViewWithImage(&image, mtm);
    iv.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
    iv.setFrame(NSRect::new(NSPoint::new(20.0, 80.0), NSSize::new(QR_PT, QR_PT)));
    content.addSubview(&iv);

    let label = |text: &str, y: f64, size: f64, mono: bool| {
        let l = NSTextField::labelWithString(&NSString::from_str(text), mtm);
        l.setSelectable(true);
        let font = if mono {
            NSFont::userFixedPitchFontOfSize(size).unwrap_or_else(|| NSFont::systemFontOfSize(size))
        } else {
            NSFont::systemFontOfSize(size)
        };
        l.setFont(Some(&font));
        l.setFrame(NSRect::new(NSPoint::new(20.0, y), NSSize::new(QR_PT, 22.0)));
        l
    };
    content.addSubview(&label(&format!("Network: {ssid}"), 46.0, 13.0, false));
    content.addSubview(&label(&format!("Passphrase: {psk}"), 20.0, 13.0, true));
    panel.setContentView(Some(&content));
    activate(mtm);
    panel.makeKeyAndOrderFront(None);
    Some(panel)
}
