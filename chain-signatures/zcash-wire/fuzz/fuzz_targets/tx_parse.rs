#![no_main]

use libfuzzer_sys::fuzz_target;
use mpc_zcash_wire::Tx;

// Oracle: arbitrary bytes must never panic. An accepted transaction
// must survive serialize -> parse unchanged. (Byte identity with the
// input is NOT asserted: `Tx::parse` deliberately accepts
// non-minimal CompactSize, which `serialize` canonicalizes away.)
fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = Tx::parse(data) {
        let bytes = tx.serialize();
        let reparsed = Tx::parse(&bytes).expect("serialized tx must reparse");
        assert_eq!(reparsed, tx);
    }
});
