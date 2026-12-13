//! Property tests for the Tron wire codec (see
//! `doc/fuzzing-and-chaos-testing.md` §3.2): generated addresses round-trip
//! through every form the API offers, parsers never panic on arbitrary
//! input, protobuf decode of arbitrary bytes never panics, and
//! `to_unsigned_tron_tx` assembles (only) canonical, re-parsable bytes for
//! generated parameters.

use std::str::FromStr;

use alloy::primitives::Address;
use mpc_primitives::{Calldata, CompactMaybe, TronTriggerSmartContractTxParams};
use mpc_tron_wire::pb::{Contract, Message, RawTransaction, Transaction, TriggerSmartContract};
use mpc_tron_wire::{TRON_ADDRESS_PREFIX, TronAddress, parse_hex, to_unsigned_tron_tx};
use proptest::prelude::*;

/// Values that always fit the builder's `i64` wire fields, so the only
/// remaining validity conditions are the ones the strategy fixes in the
/// map below (prefix byte, positive expiration, consistent calldata).
const I64_MAX_AS_U64: u64 = i64::MAX as u64;

fn valid_calldata() -> impl Strategy<Value = CompactMaybe<Calldata>> {
    (
        any::<bool>(),
        any::<[u8; 4]>(),
        prop::collection::vec(any::<[u8; 32]>(), 0..=3),
    )
        .prop_map(|(is_some, selector, words)| {
            // `no_words` names exactly the stored words, so
            // `Calldata::data` cannot overrun when `is_some`.
            let no_words = words.len() as u16;
            CompactMaybe {
                is_some,
                value: Calldata {
                    selector,
                    no_words,
                    words,
                },
            }
        })
}

fn arbitrary_calldata() -> impl Strategy<Value = CompactMaybe<Calldata>> {
    (
        any::<bool>(),
        any::<[u8; 4]>(),
        any::<u16>(),
        prop::collection::vec(any::<[u8; 32]>(), 0..=3),
    )
        .prop_map(|(is_some, selector, no_words, words)| CompactMaybe {
            is_some,
            value: Calldata {
                selector,
                no_words,
                words,
            },
        })
}

/// Parameters `to_unsigned_tron_tx` must accept: every `u64` field fits the
/// `i64` wire field, `expiration` is positive (the assembly's own
/// `RawTransaction::parse` requires it), the contract address carries the
/// `0x41` prefix, and calldata is internally consistent.
fn valid_params() -> impl Strategy<Value = TronTriggerSmartContractTxParams> {
    (
        any::<[u8; 2]>(),
        any::<[u8; 8]>(),
        0u64..=I64_MAX_AS_U64,
        1u64..=I64_MAX_AS_U64,
        0u64..=I64_MAX_AS_U64,
        0u64..=I64_MAX_AS_U64,
        any::<[u8; 20]>(),
        valid_calldata(),
    )
        .prop_map(
            |(
                ref_block_bytes,
                ref_block_hash,
                timestamp,
                expiration,
                fee_limit,
                call_value,
                contract_evm,
                calldata,
            )| {
                let mut contract_address = [0u8; 21];
                contract_address[0] = TRON_ADDRESS_PREFIX;
                contract_address[1..].copy_from_slice(&contract_evm);
                TronTriggerSmartContractTxParams {
                    ref_block_bytes,
                    ref_block_hash,
                    timestamp,
                    expiration,
                    fee_limit,
                    contract_address,
                    call_value,
                    calldata,
                }
            },
        )
}

/// Fully arbitrary parameters: oversized `u64`s, a contract address with
/// any prefix byte, and calldata whose `no_words` may overrun its words.
/// The builder may `Err` on these; it must never panic.
fn arbitrary_params() -> impl Strategy<Value = TronTriggerSmartContractTxParams> {
    (
        any::<[u8; 2]>(),
        any::<[u8; 8]>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<[u8; 21]>(),
        arbitrary_calldata(),
    )
        .prop_map(
            |(
                ref_block_bytes,
                ref_block_hash,
                timestamp,
                expiration,
                fee_limit,
                call_value,
                contract_address,
                calldata,
            )| {
                TronTriggerSmartContractTxParams {
                    ref_block_bytes,
                    ref_block_hash,
                    timestamp,
                    expiration,
                    fee_limit,
                    contract_address,
                    call_value,
                    calldata,
                }
            },
        )
}

fn owner(evm: [u8; 20]) -> TronAddress {
    TronAddress::from_evm(Address::from(evm))
}

proptest! {
    /// §3.2: a generated 21-byte `0x41`-prefixed address round-trips
    /// through its base58check display form, and both hex forms (bare
    /// 21-byte and `0x`-prefixed) parse back to the same EVM address.
    #[test]
    fn tron_address_roundtrips_through_display_and_hex(evm in any::<[u8; 20]>()) {
        let tron = owner(evm);
        prop_assert_eq!(tron.as_bytes()[0], TRON_ADDRESS_PREFIX);
        prop_assert_eq!(&tron.as_bytes()[1..], &evm);
        prop_assert_eq!(tron.to_evm(), Address::from(evm));
        prop_assert_eq!(Address::from(tron), Address::from(evm));

        let parsed = TronAddress::from_str(&tron.to_string())
            .expect("display form of a generated address must parse");
        prop_assert_eq!(parsed, tron);

        prop_assert_eq!(
            parse_hex(&tron.to_hex()).expect("21-byte hex form must parse"),
            Address::from(evm)
        );
        prop_assert_eq!(
            parse_hex(&format!("0x{}", tron.to_hex())).expect("0x-prefixed hex must parse"),
            Address::from(evm)
        );
        prop_assert_eq!(
            parse_hex(&hex::encode(evm)).expect("plain 20-byte hex must parse"),
            Address::from(evm)
        );
    }

    /// §3.1 applied to the address boundary: arbitrary strings (base58
    /// parse, hex parse, shared hex decoding) return `Ok`/`Err`, never a
    /// panic.
    #[test]
    fn tron_address_parsers_never_panic_on_arbitrary_strings(s in any::<String>()) {
        let _ = TronAddress::from_str(&s);
        let _ = s.parse::<TronAddress>();
        let _ = parse_hex(&s);
        let _ = mpc_tron_wire::encoding::decode_bytes(&s);
    }

    /// `parse_hex` accepts exactly the 20-byte and `0x41`-prefixed
    /// 21-byte forms (its documented match arms); every other decoded
    /// length is `Err`.
    #[test]
    fn parse_hex_of_arbitrary_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let encoded = hex::encode(&bytes);
        let parsed = parse_hex(&encoded);
        match bytes.len() {
            20 => {
                prop_assert_eq!(
                    parsed.expect("20-byte hex must parse"),
                    Address::from_slice(&bytes)
                );
            }
            21 if bytes[0] == TRON_ADDRESS_PREFIX => {
                prop_assert_eq!(
                    parsed.expect("0x41-prefixed 21-byte hex must parse"),
                    Address::from_slice(&bytes[1..])
                );
            }
            _ => prop_assert!(parsed.is_err()),
        }
    }

    /// §3.2/§3.1: arbitrary bytes fed to the protobuf decoders and to the
    /// canonical admission parse never panic. Bare `prost` decode drops
    /// unknown/non-minimal fields, so re-encoding need not reproduce the
    /// input — the true invariant is that the re-encoded form decodes to
    /// the same value. The admission `parse` additionally requires the
    /// canonical encoding, so for its accepted inputs re-encoding *is*
    /// the identity.
    #[test]
    fn pb_decode_of_arbitrary_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(raw) = RawTransaction::parse(&bytes) {
            prop_assert_eq!(raw.encode_to_vec(), bytes.clone());
        }
        if let Ok(decoded) = RawTransaction::decode(bytes.as_slice()) {
            let redecoded = RawTransaction::decode(decoded.encode_to_vec().as_slice())
                .expect("re-encoded RawTransaction must decode");
            prop_assert_eq!(redecoded, decoded);
        }
        if let Ok(decoded) = Transaction::decode(bytes.as_slice()) {
            let redecoded = Transaction::decode(decoded.encode_to_vec().as_slice())
                .expect("re-encoded Transaction must decode");
            prop_assert_eq!(redecoded, decoded);
        }
        if let Ok(decoded) = TriggerSmartContract::decode(bytes.as_slice()) {
            let redecoded = TriggerSmartContract::decode(decoded.encode_to_vec().as_slice())
                .expect("re-encoded TriggerSmartContract must decode");
            prop_assert_eq!(redecoded, decoded);
        }
        if let Ok(decoded) = Contract::decode(bytes.as_slice()) {
            let redecoded = Contract::decode(decoded.encode_to_vec().as_slice())
                .expect("re-encoded Contract must decode");
            prop_assert_eq!(redecoded, decoded);
        }
    }

    /// §3.2: generated valid parameters assemble successfully, the output
    /// is accepted by the canonical admission parse and re-encodes
    /// byte-identically, and the trigger it carries names exactly the
    /// generated owner, contract, value and calldata.
    #[test]
    fn to_unsigned_tron_tx_of_valid_params_roundtrips(
        (params, evm) in (valid_params(), any::<[u8; 20]>())
    ) {
        let owner = owner(evm);
        let bytes = to_unsigned_tron_tx(&params, owner)
            .expect("generated valid params must assemble");

        let raw = RawTransaction::parse(&bytes)
            .expect("assembled bytes must pass the admission parse");
        prop_assert_eq!(raw.encode_to_vec(), bytes);
        prop_assert_eq!(raw.ref_block_bytes, params.ref_block_bytes.to_vec());
        prop_assert_eq!(raw.ref_block_hash, params.ref_block_hash.to_vec());
        prop_assert_eq!(raw.timestamp, params.timestamp as i64);
        prop_assert_eq!(raw.expiration, params.expiration as i64);
        prop_assert_eq!(raw.fee_limit, params.fee_limit as i64);

        let any = raw.contract[0]
            .parameter
            .as_ref()
            .expect("assembled contract carries its parameter");
        prop_assert_eq!(
            any.type_url.as_str(),
            mpc_tron_wire::pb::TRIGGER_SMART_CONTRACT_TYPE_URL
        );
        let trigger = TriggerSmartContract::decode(any.value.as_slice())
            .expect("assembled parameter must decode");
        prop_assert_eq!(trigger.owner_address, owner.as_bytes().to_vec());
        prop_assert_eq!(trigger.contract_address, params.contract_address.to_vec());
        prop_assert_eq!(trigger.call_value, params.call_value as i64);

        let expected_data = if params.calldata.is_some {
            params
                .calldata
                .value
                .data()
                .expect("generated calldata is consistent")
        } else {
            Vec::new()
        };
        prop_assert_eq!(trigger.data, expected_data);
    }

    /// Arbitrary (mostly invalid) parameters: `to_unsigned_tron_tx` may
    /// `Err`, but it must never panic, and anything it returns must pass
    /// the admission parse (the builder re-validates before returning).
    #[test]
    fn to_unsigned_tron_tx_of_arbitrary_params_never_panics(
        (params, evm) in (arbitrary_params(), any::<[u8; 20]>())
    ) {
        if let Ok(bytes) = to_unsigned_tron_tx(&params, owner(evm)) {
            prop_assert!(RawTransaction::parse(&bytes).is_ok());
        }
    }
}
