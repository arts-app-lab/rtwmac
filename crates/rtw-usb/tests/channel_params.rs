//! Channel / center / primary-index selection (no hardware).
use rtw_usb::{channel_params, channel_params_center, Bandwidth};

// RTW_SC_20_UPPER / LOWER / DONT_CARE
const UPPER: u8 = 1;
const LOWER: u8 = 2;

#[test]
fn ht40_2g_follows_the_secondary_offset() {
    // HT40+ (secondary above): primary is the lower half
    assert_eq!(channel_params_center(1, Bandwidth::Bw40, Some(3)).unwrap(), (3, LOWER));
    assert_eq!(channel_params_center(6, Bandwidth::Bw40, Some(8)).unwrap(), (8, LOWER));
    // HT40- (secondary below): primary is the upper half
    assert_eq!(channel_params_center(6, Bandwidth::Bw40, Some(4)).unwrap(), (4, UPPER));
    assert_eq!(channel_params_center(11, Bandwidth::Bw40, Some(9)).unwrap(), (9, UPPER));
    // secondary outside 1-13 / not adjacent
    assert!(channel_params_center(11, Bandwidth::Bw40, Some(13)).is_err());
    assert!(channel_params_center(1, Bandwidth::Bw40, Some(5)).is_err());
    // default rule without a center
    assert_eq!(channel_params_center(6, Bandwidth::Bw40, None).unwrap(), channel_params(6, Bandwidth::Bw40).unwrap());
    // 20 MHz ignores the center
    assert_eq!(channel_params_center(6, Bandwidth::Bw20, Some(6)).unwrap(), (6, 0));
}

#[test]
fn fivegig_center_must_match_the_block() {
    assert_eq!(channel_params_center(157, Bandwidth::Bw80, Some(155)).unwrap(), channel_params(157, Bandwidth::Bw80).unwrap());
    assert_eq!(channel_params_center(36, Bandwidth::Bw40, Some(38)).unwrap(), (38, LOWER));
    assert!(channel_params_center(40, Bandwidth::Bw40, Some(42)).is_err());
}
