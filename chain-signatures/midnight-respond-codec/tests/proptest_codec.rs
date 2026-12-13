//! Property tests for the Midnight respond codec (see
//! `doc/fuzzing-and-chaos-testing.md` §3.4): arbitrary schema bytes never panic
//! any entry point, generated valid schemas validate and encode at the widths
//! their field types declare, plain transfers refuse non-empty schemas, a
//! many-field schema's zero-word allocation stays proportional to its input,
//! and mutations of a valid schema/trace never panic.

use alloy::primitives::Bytes;
use mpc_midnight_respond_codec::{TracedReturn, executed_output, validate_output_schema};
use proptest::prelude::*;

/// Width of one supported (`OutputKind`) field's Borsh encoding, mirroring
/// the classification in `src/lib.rs`.
fn field_width(typ: &str) -> usize {
    match typ {
        "bool" => 1,
        "uint256" => 32,
        "address" => 20,
        _ => typ
            .strip_prefix("bytes")
            .and_then(|digits| digits.parse::<usize>().ok())
            .expect("test generator only emits supported types"),
    }
}

fn supported_type() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("bool".to_string()),
        Just("uint256".to_string()),
        Just("address".to_string()),
        (1..=32u8).prop_map(|length| format!("bytes{length}")),
    ]
}

/// Canonical schema for `types`: `f0`, `f1`, ... in order, exactly the
/// `{"name":..,"type":..}` keys in that order with no whitespace (the shape
/// pinned by `tests/fixtures/midnight_respond_vectors.json`), followed by
/// `padding` NUL bytes.
fn canonical_schema(types: &[String], padding: usize) -> Vec<u8> {
    let mut schema = String::from("[");
    for (index, typ) in types.iter().enumerate() {
        if index > 0 {
            schema.push(',');
        }
        schema.push_str(&format!("{{\"name\":\"f{index}\",\"type\":\"{typ}\"}}"));
    }
    schema.push(']');
    let mut bytes = schema.into_bytes();
    bytes.resize(bytes.len() + padding, 0);
    bytes
}

fn arbitrary_trace() -> impl Strategy<Value = TracedReturn> {
    (0u8..3, prop::collection::vec(any::<u8>(), 0..=256)).prop_map(|(kind, returned)| match kind {
        0 => TracedReturn::NotTraced,
        _ => TracedReturn::Returned(Bytes::from(returned)),
    })
}

/// The empty schema in each form `parse_output_schema` accepts.
fn empty_schema() -> impl Strategy<Value = Vec<u8>> {
    (0u8..4).prop_map(|kind| match kind {
        0 => Vec::new(),
        1 => b"[]".to_vec(),
        2 => b"[]\0\0\0".to_vec(),
        _ => vec![0u8; 8],
    })
}

fn apply_mutations(base: &[u8], flips: &[(usize, u8)], truncate_to: Option<usize>) -> Vec<u8> {
    let mut mutated = base.to_vec();
    for &(position, byte) in flips {
        if !mutated.is_empty() {
            let index = position % mutated.len();
            mutated[index] = byte;
        }
    }
    if let Some(length) = truncate_to {
        mutated.truncate(length.min(base.len()));
    }
    mutated
}

/// A valid schema/trace pair with the mixed shape of the oracle corpus.
const BASE_SCHEMA: &[u8] = b"[{\"name\":\"ok\",\"type\":\"bool\"},{\"name\":\"amount\",\"type\":\"uint256\"},{\"name\":\"to\",\"type\":\"address\"},{\"name\":\"tag\",\"type\":\"bytes4\"}]";
const BASE_RETURN: [u8; 128] = [0xab; 128];

proptest! {
    /// (a) Arbitrary schema bytes (bounded) crossed with an arbitrary call
    /// flag and either trace form: every entry point returns `Ok`/`Err`,
    /// never panics.
    #[test]
    fn arbitrary_schema_bytes_never_panic(
        schema in prop::collection::vec(any::<u8>(), 0..2048),
        is_contract_call in any::<bool>(),
        returned in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let _ = validate_output_schema(is_contract_call, &schema);
        let _ = executed_output(is_contract_call, &schema, TracedReturn::NotTraced);
        let _ = executed_output(
            is_contract_call,
            &schema,
            TracedReturn::Returned(Bytes::from(returned)),
        );
    }

    /// (b) Generated valid schemas (each supported field type, unique
    /// identifier names, canonical JSON, optional NUL padding) validate for
    /// a contract call, and all-zero return words encode to exactly the sum
    /// of the field widths -- non-empty iff the schema declares fields.
    #[test]
    fn valid_schemas_validate_and_encode_zero_words(
        types in prop::collection::vec(supported_type(), 0..=8),
        padding in 0..=8usize,
    ) {
        let schema = canonical_schema(&types, padding);
        prop_assert!(validate_output_schema(true, &schema).is_ok());

        let zeros = vec![0u8; 32 * types.len()];
        let output = executed_output(true, &schema, TracedReturn::Returned(Bytes::from(zeros)))
            .expect("all-zero words are canonical for every supported type");
        let expected_width: usize = types.iter().map(|typ| field_width(typ)).sum();
        prop_assert_eq!(output.len(), expected_width);
        prop_assert_eq!(output.is_empty(), types.is_empty());
    }

    /// (b) A plain transfer refuses every non-empty schema, whatever the
    /// trace, and attests an empty output for every empty-schema form.
    #[test]
    fn plain_transfer_refuses_nonempty_schema_accepts_empty(
        types in prop::collection::vec(supported_type(), 1..=8),
        trace in arbitrary_trace(),
    ) {
        let schema = canonical_schema(&types, 0);
        prop_assert!(executed_output(false, &schema, trace).is_err());
        prop_assert!(validate_output_schema(false, &schema).is_err());
    }

    #[test]
    fn plain_transfer_accepts_empty_schema(
        schema in empty_schema(),
        trace in arbitrary_trace(),
    ) {
        let output = executed_output(false, &schema, trace)
            .expect("an empty schema is the plain-transfer case");
        prop_assert!(output.is_empty());
        prop_assert!(validate_output_schema(false, &schema).is_ok());
    }

    /// (c) Allocation bound: `validate_output_schema` allocates one 32-byte
    /// zero word per declared field. Each field costs at least the 27 bytes
    /// of `{"name":"f0","type":"bool"}` in the canonical schema (a 2+-char
    /// name and the shortest supported type; separators only add more), so
    /// the zero-word allocation is at most ~1.2x the schema length -- proportional
    /// to the input, with no blowup. A few hundred valid fields must simply
    /// return (here: `Ok` for a contract call).
    #[test]
    fn many_field_schema_validates_without_blowup(
        types in prop::collection::vec(supported_type(), 1..=300),
    ) {
        let schema = canonical_schema(&types, 0);
        // Every entry is at least 27 bytes, bounding the field count (and
        // hence the zero-word allocation) by the input length.
        prop_assert!(schema.len() >= 27 * types.len() - 1);
        prop_assert!(validate_output_schema(true, &schema).is_ok());
        // The plain-transfer refusal on the same input also returns.
        let _ = validate_output_schema(false, &schema);
    }

    /// (d) Byte flips and truncation of a valid schema (with canonical
    /// all-zero return data, so any still-valid schema still reaches the
    /// encoder) never panic any entry point.
    #[test]
    fn mutated_schema_never_panics(
        flips in prop::collection::vec((0..256usize, any::<u8>()), 0..=8),
        truncate in (any::<bool>(), 0..=BASE_SCHEMA.len()),
        is_contract_call in any::<bool>(),
    ) {
        let truncate_to = truncate.0.then_some(truncate.1);
        let schema = apply_mutations(BASE_SCHEMA, &flips, truncate_to);
        let zeros = Bytes::from(vec![0u8; BASE_RETURN.len()]);
        let _ = validate_output_schema(is_contract_call, &schema);
        let _ = executed_output(is_contract_call, &schema, TracedReturn::NotTraced);
        let _ = executed_output(is_contract_call, &schema, TracedReturn::Returned(zeros));
    }

    /// (d) Byte flips and truncation of a valid trace against the valid
    /// base schema never panic.
    #[test]
    fn mutated_trace_never_panics(
        flips in prop::collection::vec((0..256usize, any::<u8>()), 0..=8),
        truncate in (any::<bool>(), 0..=BASE_RETURN.len()),
        is_contract_call in any::<bool>(),
    ) {
        let truncate_to = truncate.0.then_some(truncate.1);
        let returned = apply_mutations(&BASE_RETURN, &flips, truncate_to);
        let _ = executed_output(
            is_contract_call,
            BASE_SCHEMA,
            TracedReturn::Returned(Bytes::from(returned)),
        );
    }
}
