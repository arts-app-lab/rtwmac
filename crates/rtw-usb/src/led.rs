// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
//
// Activity LED (rtw8821a_led_set + mac80211's throughput trigger): solid while the
// radio is up, blinking while frames flow, off when powered down.

use crate::hal::Hal;
use crate::regs::*;

/// rtw8821a_led_set: the LED is driven by GPIO8 (REG_GPIO_PIN_CTRL_2 bits 8/16/24).
pub fn set(hal: &Hal, on: bool) {
    let mut gpio8 = hal.read32(REG_GPIO_PIN_CTRL_2);
    if on {
        let ledcfg = hal.read8(REG_LED_CFG + 2) & 0xc0;
        hal.write8(REG_LED_CFG + 2, ledcfg);
        gpio8 &= !((1 << 24) | (1 << 8));
        gpio8 |= 1 << 16;
    } else {
        gpio8 &= !(1 << 24);
        gpio8 |= (1 << 16) | (1 << 8);
    }
    hal.write32(REG_GPIO_PIN_CTRL_2, gpio8);
}

/// Called every ~100 ms by the watchdog with the running frame count.
#[derive(Default)]
pub struct Activity {
    lit: Option<bool>,
    last_frames: u64,
}

/// Frames per 100 ms tick above which the LED blinks (mac80211's tpt trigger starts at
/// a few kbit/s; beacons from neighbouring APs while scanning, up to ~10 per tick, keep it solid).
const BLINK_THRESHOLD: u64 = 15;

impl Activity {
    pub fn tick(&mut self, hal: &Hal, frames: u64) {
        let busy = frames.wrapping_sub(self.last_frames) > BLINK_THRESHOLD;
        self.last_frames = frames;
        let want = if busy { !self.lit.unwrap_or(true) } else { true };
        if self.lit != Some(want) {
            set(hal, want);
            self.lit = Some(want);
        }
    }
}
