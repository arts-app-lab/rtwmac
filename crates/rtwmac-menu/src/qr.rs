//! Hotspot QR code as a PNG (shown in the app's panel).

use image::{ImageFormat, Luma};
use qrcode::{EcLevel, QrCode};

/// PNG bytes of the `WIFI:` QR for (ssid, psk), at least `min_px` square, crisp modules.
pub fn wifi_png(ssid: &str, psk: &str, min_px: u32) -> Result<Vec<u8>, String> {
    png(&crate::model::wifi_qr_payload(ssid, psk), min_px)
}

pub fn png(payload: &str, min_px: u32) -> Result<Vec<u8>, String> {
    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M).map_err(|e| e.to_string())?;
    let img = code.render::<Luma<u8>>().quiet_zone(true).min_dimensions(min_px, min_px).build();
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, ImageFormat::Png).map_err(|e| e.to_string())?;
    Ok(out.into_inner())
}
