#![no_main]

use libfuzzer_sys::fuzz_target;

// Oracle: arbitrary bytes must never panic `signature::parse`.
// Rejection (non-DER, oversize) is the expected outcome; no
// round-trip is asserted because parsing preserves high-S while
// encoding normalizes to low-S (see `signature.rs`).
fuzz_target!(|data: &[u8]| {
    let _ = mpc_zcash_wire::signature::parse(data);
});
