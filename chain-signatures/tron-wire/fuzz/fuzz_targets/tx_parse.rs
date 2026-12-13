#![no_main]

use libfuzzer_sys::fuzz_target;
use mpc_tron_wire::pb::{Message, RawTransaction, Transaction};

// Oracle: arbitrary bytes must never panic. `RawTransaction::parse`
// already rejects non-canonical encodings, so an accepted value must
// re-encode to exactly the input; both prost decodes must also survive.
fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = RawTransaction::parse(data) {
        assert_eq!(raw.encode_to_vec(), data);
    }
    let _ = Transaction::decode(data);
    let _ = RawTransaction::decode(data);
});
