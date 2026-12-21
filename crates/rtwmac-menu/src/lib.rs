//! rtwmac menu bar app: everything that does not touch AppKit lives here so it can be
//! unit-tested headlessly (socket client, status parsing, menu model, icon pixels, QR PNG).

pub mod client;
pub mod icon;
pub mod model;
pub mod qr;
pub mod status;
