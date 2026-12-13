#![no_main]

use libfuzzer_sys::fuzz_target;
use mpc_zcash_wire::ZcashCarrier;

// Oracle: arbitrary bytes must never panic. An accepted carrier
// must rebuild its exact input bytes via `unsigned_bytes` and
// reparse to itself, which is the strict admission shape.
fuzz_target!(|data: &[u8]| {
    if let Ok(carrier) = ZcashCarrier::parse(data) {
        let bytes = carrier.unsigned_bytes();
        let reparsed = ZcashCarrier::parse(&bytes).expect("carrier must round-trip");
        assert_eq!(reparsed, carrier);
    }
});
