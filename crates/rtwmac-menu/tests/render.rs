//! Icon pixels and the QR PNG.

use rtwmac_menu::icon::{self, SIZE};
use rtwmac_menu::model::IconState;
use rtwmac_menu::qr;

fn ink(px: &[u8]) -> u32 {
    px.chunks(4).map(|p| p[3] as u32).sum()
}

#[test]
fn icons_differ_per_state() {
    let states = [
        IconState::DaemonDown,
        IconState::NoDongle,
        IconState::Off,
        IconState::Connected(1),
        IconState::Connected(2),
        IconState::Connected(3),
        IconState::Hotspot,
    ];
    let imgs: Vec<_> = states.iter().map(|s| icon::render(*s, 0)).collect();
    for (i, a) in imgs.iter().enumerate() {
        assert_eq!(a.len(), (SIZE * SIZE * 4) as usize);
        // template image: black, alpha only
        assert!(a.chunks(4).all(|p| p[..3] == [0, 0, 0]));
        assert!(ink(a) > 0);
        for b in &imgs[i + 1..] {
            assert_ne!(a, b);
        }
    }
    // more bars, more ink
    assert!(ink(&imgs[3]) < ink(&imgs[4]) && ink(&imgs[4]) < ink(&imgs[5]));
    assert!(ink(&imgs[2]) < ink(&imgs[3]));
    // connecting animates
    let frames: Vec<_> = (0..4).map(|f| icon::render(IconState::Connecting, f)).collect();
    assert_ne!(frames[0], frames[1]);
    assert_eq!(frames[3], icon::render(IconState::Connected(3), 0));
    // stays inside the canvas: a clear 1px border
    for img in &imgs {
        for i in 0..SIZE {
            for (x, y) in [(i, 0), (0, i), (i, SIZE - 1), (SIZE - 1, i)] {
                assert!(img[((y * SIZE + x) * 4 + 3) as usize] < 40, "ink at the edge ({x},{y})");
            }
        }
    }
}

#[test]
fn qr_png() {
    let png = qr::wifi_png("rtwmac", "abcDEF234567", 400).unwrap();
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    let img = image::load_from_memory(&png).unwrap().to_luma8();
    assert_eq!(img.width(), img.height());
    assert!(img.width() >= 400);
    // quiet zone: corner pixel is white, and the top-left finder pattern is dark
    assert_eq!(img.get_pixel(0, 0).0[0], 255);
    let module = img.width() / (25 + 8); // version 2 for this payload, 4-module quiet zone
    assert_eq!(img.get_pixel(module * 4 + module / 2, module * 4 + module / 2).0[0], 0);
}

/// `RTWMAC_ICON_DUMP=/tmp/icons.png cargo test -p rtwmac-menu dump_icons` writes a contact
/// sheet of every glyph (black on white, 4x) for eyeballing.
#[test]
fn dump_icons() {
    let Some(out) = std::env::var_os("RTWMAC_ICON_DUMP") else { return };
    let mut states: Vec<(IconState, u8)> = vec![
        (IconState::DaemonDown, 0),
        (IconState::NoDongle, 0),
        (IconState::Off, 0),
        (IconState::Connected(1), 0),
        (IconState::Connected(2), 0),
        (IconState::Connected(3), 0),
        (IconState::Hotspot, 0),
    ];
    states.extend((0..4).map(|f| (IconState::Connecting, f)));
    let z = 4;
    let mut sheet = image::GrayImage::from_pixel(SIZE * z * states.len() as u32, SIZE * z, image::Luma([255]));
    for (i, (s, f)) in states.iter().enumerate() {
        let px = icon::render(*s, *f);
        for y in 0..SIZE * z {
            for x in 0..SIZE * z {
                let a = px[(((y / z) * SIZE + x / z) * 4 + 3) as usize];
                sheet.put_pixel(i as u32 * SIZE * z + x, y, image::Luma([255 - a]));
            }
        }
    }
    sheet.save(out).unwrap();
}
