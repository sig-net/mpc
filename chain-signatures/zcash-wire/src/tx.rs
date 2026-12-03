//! Transparent-only v5 (ZIP-225) transaction codec and the ZIP-244 digests:
//! a general decoder accepting arbitrary script shapes and input counts —
//! the golden vectors need them. Shielded bundles appear only as the empty
//! ZIP-225 tail, never decoded. Values are u64 (ZIP-225) while the amounts
//! in a signature digest are i64 (ZIP-244).

use std::iter::{empty, once};

use anyhow::{Context, ensure};

use crate::branch::ConsensusBranchId;

/// ZIP-225 v5: version 5 with the overwintered bit set
/// (`zcash/src/primitives/transaction.h:54`, `ZIP225_TX_VERSION`).
pub const V5_VERSION: u32 = 0x8000_0005;
/// `ZIP225_VERSION_GROUP_ID` (`zcash/src/primitives/transaction.h:58`).
pub const VERSION_GROUP_ID: u32 = 0x26A7_270A;

/// The `hashType` byte ZIP-244 prefixes the transparent signature digest
/// with: SIGHASH_ALL, the only hash type this crate emits — ZIP-244 also
/// defines NONE, SINGLE, and ANYONECANPAY (zips/zip-0244.rst:521-523).
const SIGHASH_ALL: u8 = 0x01;

/// The empty Sapling and Orchard bundles of a transparent-only v5 tx: zero
/// spends, zero outputs, zero Orchard actions (zips/zip-0225.rst:80-162).
const EMPTY_SHIELDED_TAIL: [u8; 3] = [0, 0, 0];

/// A ZIP-244 txid in the serialized (inner) byte order — the order it
/// appears in outpoints and digests (zips/zip-0244.rst:157-262). Unlike
/// [`AuthDigest`], it stays fixed when a `scriptSig` changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TxId([u8; 32]);

impl TxId {
    pub fn new(bytes: [u8; 32]) -> Self {
        TxId(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The display form: hex of the bytes reversed, as `uint256` renders
    /// transaction hashes (zcash/src/uint256.h).
    pub fn to_display_hex(&self) -> String {
        let mut display = self.0;
        display.reverse();
        hex::encode(display)
    }

    pub fn from_display_hex(s: &str) -> anyhow::Result<Self> {
        let mut bytes = hex::decode(s).context("display txid is not hex")?;
        ensure!(
            bytes.len() == 32,
            "display txid is {} bytes, expected 32",
            bytes.len()
        );
        bytes.reverse();
        Ok(TxId(bytes.try_into().unwrap()))
    }
}

/// The ZIP-244 authorization digest (zips/zip-0244.rst:652-690): moves
/// with every signature while the txid stays fixed. Deliberately not
/// `Hash` — it is a diagnostic, never a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthDigest([u8; 32]);

impl AuthDigest {
    pub fn new(bytes: [u8; 32]) -> Self {
        AuthDigest(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The ZIP-244 `SIGHASH_ALL` signature digest — the value the MPC signs
/// (zips/zip-0244.rst:450-650).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigDigest([u8; 32]);
impl SigDigest {
    pub fn new(bytes: [u8; 32]) -> Self {
        SigDigest(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    pub consensus_branch_id: ConsensusBranchId,
    pub lock_time: u32,
    pub expiry_height: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    pub prevout_txid: TxId,
    pub prevout_n: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

impl Tx {
    /// Parses a transparent-only v5 tx (field order: zips/zip-0225.rst:80-162),
    /// rejecting shielded content, a wrong version, or trailing bytes.
    pub fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        let (version, rest) = take_le_u32(bytes, "version")?;
        let (group_id, rest) = take_le_u32(rest, "version group id")?;
        let (branch, rest) = take_le_u32(rest, "consensus branch id")?;
        let (lock_time, rest) = take_le_u32(rest, "lock time")?;
        let (expiry_height, rest) = take_le_u32(rest, "expiry height")?;
        ensure!(
            version == V5_VERSION && group_id == VERSION_GROUP_ID,
            "expected v5 with the overwintered bit and group id 0x{VERSION_GROUP_ID:08x}, \
             got version 0x{version:08x}, group 0x{group_id:08x}"
        );
        let (inputs, rest) = take_counted(rest, "input", TxIn::parse)?;
        let (outputs, rest) = take_counted(rest, "output", TxOut::parse)?;
        let (tail, rest) = take::<3>(rest, "Sapling and Orchard bundles")?;
        ensure!(
            tail == &EMPTY_SHIELDED_TAIL,
            "expected empty Sapling and Orchard bundles, got {tail:?}"
        );
        ensure!(
            rest.is_empty(),
            "{} trailing bytes after the transparent transaction",
            rest.len()
        );
        Ok(Tx {
            consensus_branch_id: ConsensusBranchId::new(branch),
            lock_time,
            expiry_height,
            inputs,
            outputs,
        })
    }

    /// Canonical ZIP-225 bytes — minimal CompactSize throughout.
    pub fn serialize(&self) -> Vec<u8> {
        self.header_words()
            .into_iter()
            .flat_map(|word| word.to_le_bytes())
            .chain(compact_size(self.inputs.len()))
            .chain(self.inputs.iter().flat_map(TxIn::serialize))
            .chain(compact_size(self.outputs.len()))
            .chain(self.outputs.iter().flat_map(TxOut::serialize))
            .chain(EMPTY_SHIELDED_TAIL)
            .collect()
    }

    /// `H("ZcashTxHash_" ‖ branch LE, header ‖ transparent ‖ sapling ‖
    /// orchard)` (zips/zip-0244.rst:157-262).
    pub fn txid(&self) -> TxId {
        TxId(self.id_digest(self.transparent_digest()))
    }

    /// `H("ZTxAuthHash_" ‖ branch LE, scriptSigs ‖ sapling ‖ orchard)`
    /// (zips/zip-0244.rst:652-690).
    pub fn auth_digest(&self) -> AuthDigest {
        let transparent = match self.inputs.as_slice() {
            // zips/zip-0244.rst:652-690: no transparent inputs hashes the
            // empty input under this personalization, not none of them.
            [] => blake2b(b"ZTxAuthTransHash", empty()),
            _ => blake2b(
                b"ZTxAuthTransHash",
                self.inputs
                    .iter()
                    .flat_map(|input| script_digest_encoding(&input.script_sig)),
            ),
        };
        AuthDigest(blake2b_branch(
            b"ZTxAuthHash_",
            self.consensus_branch_id,
            [
                transparent,
                blake2b(b"ZTxAuthSapliHash", empty()),
                blake2b(b"ZTxAuthOrchaHash", empty()),
            ]
            .into_iter()
            .flatten(),
        ))
    }

    /// `SIGHASH_ALL` over the input at `input_index`. ZIP-244 binds the
    /// amounts and scriptPubKeys of **every** input — the tx carries
    /// neither, so the caller supplies them — while only the indexed
    /// input's `txin_sig_digest` is covered (zips/zip-0244.rst:616-642).
    pub fn sighash_all(
        &self,
        input_index: usize,
        amounts: &[i64],
        script_pubkeys: &[&[u8]],
    ) -> anyhow::Result<SigDigest> {
        ensure!(
            input_index < self.inputs.len(),
            "signing input index {input_index} out of range ({} inputs)",
            self.inputs.len()
        );
        ensure!(
            amounts.len() == self.inputs.len() && script_pubkeys.len() == self.inputs.len(),
            "the ZIP-244 signing context must cover every input: {} inputs, {} amounts, \
             {} script pubkeys",
            self.inputs.len(),
            amounts.len(),
            script_pubkeys.len()
        );

        let input = &self.inputs[input_index];
        let txin_sig = blake2b(
            b"Zcash___TxInHash",
            outpoint(input)
                .into_iter()
                .chain(amounts[input_index].to_le_bytes())
                .chain(script_digest_encoding(script_pubkeys[input_index]))
                .chain(input.sequence.to_le_bytes()),
        );
        let transparent_sig = blake2b(
            b"ZTxIdTranspaHash",
            once(SIGHASH_ALL)
                .chain(self.prevouts_digest())
                .chain(self.amounts_sig_digest(amounts))
                .chain(self.scripts_sig_digest(script_pubkeys))
                .chain(self.sequence_digest())
                .chain(self.outputs_digest())
                .chain(txin_sig),
        );
        Ok(SigDigest(self.id_digest(transparent_sig)))
    }

    /// The txid and signature digest share everything but the transparent
    /// component (zips/zip-0244.rst:157-262, 450-650).
    fn id_digest(&self, transparent: [u8; 32]) -> [u8; 32] {
        blake2b_branch(
            b"ZcashTxHash_",
            self.consensus_branch_id,
            [
                self.header_digest(),
                transparent,
                blake2b(b"ZTxIdSaplingHash", empty()),
                blake2b(b"ZTxIdOrchardHash", empty()),
            ]
            .into_iter()
            .flatten(),
        )
    }

    fn header_words(&self) -> [u32; 5] {
        [
            V5_VERSION,
            VERSION_GROUP_ID,
            self.consensus_branch_id.value(),
            self.lock_time,
            self.expiry_height,
        ]
    }

    fn header_digest(&self) -> [u8; 32] {
        blake2b(
            b"ZTxIdHeadersHash",
            self.header_words()
                .into_iter()
                .flat_map(|word| word.to_le_bytes()),
        )
    }

    fn prevouts_digest(&self) -> [u8; 32] {
        blake2b(b"ZTxIdPrevoutHash", self.inputs.iter().flat_map(outpoint))
    }

    fn sequence_digest(&self) -> [u8; 32] {
        blake2b(
            b"ZTxIdSequencHash",
            self.inputs
                .iter()
                .flat_map(|input| input.sequence.to_le_bytes()),
        )
    }

    fn outputs_digest(&self) -> [u8; 32] {
        blake2b(
            b"ZTxIdOutputsHash",
            self.outputs.iter().flat_map(|output| {
                output
                    .value
                    .to_le_bytes()
                    .into_iter()
                    .chain(script_digest_encoding(&output.script_pubkey))
            }),
        )
    }

    /// zips/zip-0244.rst:157-262: with no transparent inputs **and** no
    /// outputs, the empty input under this personalization.
    fn transparent_digest(&self) -> [u8; 32] {
        match (self.inputs.as_slice(), self.outputs.as_slice()) {
            ([], []) => blake2b(b"ZTxIdTranspaHash", empty()),
            _ => blake2b(
                b"ZTxIdTranspaHash",
                [
                    self.prevouts_digest(),
                    self.sequence_digest(),
                    self.outputs_digest(),
                ]
                .into_iter()
                .flatten(),
            ),
        }
    }

    fn amounts_sig_digest(&self, amounts: &[i64]) -> [u8; 32] {
        blake2b(
            b"ZTxTrAmountsHash",
            amounts.iter().flat_map(|amount| amount.to_le_bytes()),
        )
    }

    fn scripts_sig_digest(&self, script_pubkeys: &[&[u8]]) -> [u8; 32] {
        blake2b(
            b"ZTxTrScriptsHash",
            script_pubkeys
                .iter()
                .flat_map(|script| script_digest_encoding(script)),
        )
    }
}

impl TxIn {
    /// Parses one ZIP-225 transparent input, returning it and the unread rest.
    fn parse(bytes: &[u8]) -> anyhow::Result<(Self, &[u8])> {
        let (prevout_txid, rest) = take::<32>(bytes, "prevout txid")?;
        let (prevout_n, rest) = take_le_u32(rest, "prevout n")?;
        let (script_sig_len, rest) = take_compact_size(rest, "scriptSig length")?;
        let (script_sig, rest) = take_slice(rest, script_sig_len, "scriptSig")?;
        let (sequence, rest) = take_le_u32(rest, "sequence")?;
        Ok((
            TxIn {
                prevout_txid: TxId(*prevout_txid),
                prevout_n,
                script_sig: script_sig.to_vec(),
                sequence,
            },
            rest,
        ))
    }

    fn serialize(&self) -> Vec<u8> {
        self.prevout_txid
            .as_bytes()
            .iter()
            .copied()
            .chain(self.prevout_n.to_le_bytes())
            .chain(compact_size(self.script_sig.len()))
            .chain(self.script_sig.iter().copied())
            .chain(self.sequence.to_le_bytes())
            .collect()
    }
}

impl TxOut {
    /// Parses one ZIP-225 transparent output, returning it and the unread rest.
    fn parse(bytes: &[u8]) -> anyhow::Result<(Self, &[u8])> {
        let (value, rest) = take_le_u64(bytes, "output value")?;
        let (script_pubkey_len, rest) = take_compact_size(rest, "scriptPubKey length")?;
        let (script_pubkey, rest) = take_slice(rest, script_pubkey_len, "scriptPubKey")?;
        Ok((
            TxOut {
                value,
                script_pubkey: script_pubkey.to_vec(),
            },
            rest,
        ))
    }

    fn serialize(&self) -> Vec<u8> {
        self.value
            .to_le_bytes()
            .into_iter()
            .chain(compact_size(self.script_pubkey.len()))
            .chain(self.script_pubkey.iter().copied())
            .collect()
    }
}

/// `txid ‖ vout`, the outpoint encoding ZIP-244 hashes into its digests.
fn outpoint(input: &TxIn) -> [u8; 36] {
    let mut outpoint = [0u8; 36];
    outpoint[..32].copy_from_slice(input.prevout_txid.as_bytes());
    outpoint[32..].copy_from_slice(&input.prevout_n.to_le_bytes());
    outpoint
}

/// `CompactSize(len) ‖ script`, the script encoding ZIP-244 uses in both
/// the id and signature digests.
fn script_digest_encoding(script: &[u8]) -> Vec<u8> {
    compact_size(script.len())
        .into_iter()
        .chain(script.iter().copied())
        .collect()
}

/// The minimal CompactSize encoding, as every canonical Zcash
/// serialization emits it.
fn compact_size(n: usize) -> Vec<u8> {
    match n {
        ..0xfd => vec![n as u8],
        0xfd..=0xffff => once(0xfd).chain((n as u16).to_le_bytes()).collect(),
        0x1_0000..=0xffff_ffff => once(0xfe).chain((n as u32).to_le_bytes()).collect(),
        _ => once(0xff).chain(n.to_le_bytes()).collect(),
    }
}

/// Personalized BLAKE2b-256, the hash of every ZIP-244 component
/// (zips/zip-0244.rst:112-118). An absent component is the empty byte
/// stream under its own personalization — callers pass `empty()`.
fn blake2b(personal: &[u8; 16], bytes: impl IntoIterator<Item = u8>) -> [u8; 32] {
    let bytes = bytes.into_iter().collect::<Vec<u8>>();
    let mut state = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personal)
        .to_state();
    state.update(&bytes);
    state.finalize().as_bytes().try_into().unwrap()
}

/// The txid and signature digest personalizations end in the 4-byte
/// little-endian branch id (zips/zip-0244.rst:112-118): `"ZcashTxHash_"`
/// and `"ZTxAuthHash_"` are 12 bytes so the personalization stays 16.
fn blake2b_branch(
    prefix: &[u8; 12],
    branch_id: ConsensusBranchId,
    bytes: impl IntoIterator<Item = u8>,
) -> [u8; 32] {
    let mut personal = [0u8; 16];
    personal[..12].copy_from_slice(prefix);
    personal[12..].copy_from_slice(&branch_id.value().to_le_bytes());
    blake2b(&personal, bytes)
}

/// Splits the first N bytes off, labeled for the error message.
fn take<'a, const N: usize>(
    bytes: &'a [u8],
    what: &str,
) -> anyhow::Result<(&'a [u8; N], &'a [u8])> {
    bytes.split_first_chunk::<N>().with_context(|| {
        format!(
            "truncated reading {what}: need {N} bytes, have {}",
            bytes.len()
        )
    })
}

fn take_slice<'a>(bytes: &'a [u8], n: usize, what: &str) -> anyhow::Result<(&'a [u8], &'a [u8])> {
    bytes.split_at_checked(n).with_context(|| {
        format!(
            "truncated reading {what}: need {n} bytes, have {}",
            bytes.len()
        )
    })
}

fn take_le_u16<'a>(bytes: &'a [u8], what: &str) -> anyhow::Result<(u16, &'a [u8])> {
    let (raw, rest) = take::<2>(bytes, what)?;
    Ok((u16::from_le_bytes(*raw), rest))
}

fn take_le_u32<'a>(bytes: &'a [u8], what: &str) -> anyhow::Result<(u32, &'a [u8])> {
    let (raw, rest) = take::<4>(bytes, what)?;
    Ok((u32::from_le_bytes(*raw), rest))
}

fn take_le_u64<'a>(bytes: &'a [u8], what: &str) -> anyhow::Result<(u64, &'a [u8])> {
    let (raw, rest) = take::<8>(bytes, what)?;
    Ok((u64::from_le_bytes(*raw), rest))
}

/// Reads one CompactSize length, non-minimal encodings included.
fn take_compact_size<'a>(bytes: &'a [u8], what: &str) -> anyhow::Result<(usize, &'a [u8])> {
    let (&[flag], rest) = take::<1>(bytes, what)?;
    match flag {
        ..=0xfc => Ok((flag as usize, rest)),
        0xfd => {
            let (n, rest) = take_le_u16(rest, what)?;
            Ok((n as usize, rest))
        }
        0xfe => {
            let (n, rest) = take_le_u32(rest, what)?;
            Ok((n as usize, rest))
        }
        0xff => {
            let (n, rest) = take_le_u64(rest, what)?;
            let n = usize::try_from(n).context("compact size overflows usize")?;
            Ok((n, rest))
        }
    }
}

// A plain fn pointer, not a closure: the parsers are static, avoiding
// monomorphization and boxing.
type ParseOne<'a, T> = fn(&'a [u8]) -> anyhow::Result<(T, &'a [u8])>;

/// A CompactSize count followed by that many items; `what` labels the
/// errors.
fn take_counted<'a, T>(
    bytes: &'a [u8],
    what: &str,
    parse_one: ParseOne<'a, T>,
) -> anyhow::Result<(Vec<T>, &'a [u8])> {
    let (count, mut rest) = take_compact_size(bytes, &format!("{what} count"))?;
    let mut items = Vec::new();
    for _ in 0..count {
        let (item, remaining) =
            parse_one(rest).with_context(|| format!("parsing {what} #{}", items.len()))?;
        items.push(item);
        rest = remaining;
    }
    Ok((items, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx() -> Tx {
        Tx {
            consensus_branch_id: ConsensusBranchId::new(0xc2d6_d0b4),
            lock_time: 0,
            expiry_height: 0,
            inputs: vec![TxIn {
                prevout_txid: TxId::new([0x11; 32]),
                prevout_n: 0,
                script_sig: vec![],
                sequence: 0xffff_ffff,
            }],
            outputs: vec![
                TxOut {
                    value: 1_000_000,
                    script_pubkey: vec![0x76, 0xa9, 0x14, 0xab, 0xcd, 0x88, 0xac],
                },
                TxOut {
                    value: 2_000_000,
                    script_pubkey: vec![],
                },
            ],
        }
    }

    #[test]
    fn round_trips_through_bytes() {
        let bytes = tx().serialize();
        let parsed = Tx::parse(&bytes).unwrap();
        assert_eq!(parsed, tx());
        assert_eq!(parsed.serialize(), bytes);
    }

    /// zips/zip-0244.rst:157-262, 652-690: `scriptSig` moves `auth_digest`,
    /// never `txid`.
    #[test]
    fn txid_is_signature_independent_while_auth_digest_is_not() {
        let unsigned = tx();
        let with_script_sig = |script_sig: Vec<u8>| {
            let mut signed = unsigned.clone();
            signed.inputs[0].script_sig = script_sig;
            signed
        };
        let first = with_script_sig(vec![0x30, 0x02, 0x01, 0x01, 0x01, 0x02]);
        let second = with_script_sig(vec![0x30, 0x02, 0x01, 0x03, 0x01, 0x04]);

        assert_eq!(first.txid(), unsigned.txid());
        assert_eq!(second.txid(), unsigned.txid());
        assert_ne!(first.auth_digest(), unsigned.auth_digest());
        assert_ne!(second.auth_digest(), first.auth_digest());
    }

    #[test]
    fn rejects_wrong_version() {
        let mut bytes = tx().serialize();
        bytes[0] = 0x04;
        assert!(Tx::parse(&bytes).is_err());
    }

    #[test]
    fn rejects_wrong_version_group_id() {
        let mut bytes = tx().serialize();
        bytes[4] ^= 0xff;
        assert!(Tx::parse(&bytes).is_err());
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = tx().serialize();
        bytes.push(0);
        assert!(Tx::parse(&bytes).is_err());
    }

    #[test]
    fn rejects_nonempty_shielded_tail() {
        let mut bytes = tx().serialize();
        let last = bytes.len() - 3;
        bytes[last] = 1;
        assert!(Tx::parse(&bytes).is_err());
    }

    /// No proper prefix of a valid tx parses.
    #[test]
    fn rejects_every_truncation() {
        let bytes = tx().serialize();
        for n in 0..bytes.len() {
            assert!(
                Tx::parse(&bytes[..n]).is_err(),
                "prefix of {n} bytes parsed"
            );
        }
    }

    #[test]
    fn sighash_rejects_mismatched_context_and_index() {
        let t = tx();
        assert!(t.sighash_all(0, &[100], &[]).is_err());
        assert!(t.sighash_all(1, &[100], &[&[0x51]]).is_err());
    }

    #[test]
    fn compact_size_round_trips_at_arm_boundaries() {
        for n in [0, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, 0xffff_ffff] {
            let encoded = compact_size(n);
            let (parsed, rest) = take_compact_size(&encoded, "test").unwrap();
            assert_eq!(parsed, n);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn compact_size_nine_byte_arm_per_pointer_width() {
        // 0xff ‖ 0x1_0000_0000 little-endian
        let encoded = [0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        if cfg!(target_pointer_width = "64") {
            let n = 0x1_0000_0000u64 as usize;
            assert_eq!(compact_size(n), encoded);
            let (parsed, rest) = take_compact_size(&encoded, "test").unwrap();
            assert_eq!(parsed, n);
            assert!(rest.is_empty());
        } else {
            let error = take_compact_size(&encoded, "test").unwrap_err();
            assert!(
                format!("{error:#}").contains("overflows usize"),
                "{error:#}"
            );
        }
    }

    #[test]
    fn display_hex_round_trips_reversed() {
        let bytes: [u8; 32] = (0u8..32).collect::<Vec<u8>>().try_into().unwrap();
        let txid = TxId::new(bytes);
        let display = txid.to_display_hex();
        assert_ne!(display, hex::encode(bytes));
        assert_eq!(TxId::from_display_hex(&display).unwrap(), txid);
        assert!(TxId::from_display_hex("00").is_err());
    }
}
