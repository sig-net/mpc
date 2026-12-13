#![no_main]

use libfuzzer_sys::fuzz_target;
use mpc_tron_wire::{TronAddress, parse_hex};
use std::str::FromStr;

// Oracle: lossy-UTF8 input must never panic `TronAddress::from_str`
// (base58check) or `parse_hex`; rejections are the expected outcome.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = TronAddress::from_str(&text);
    let _ = parse_hex(&text);
});
