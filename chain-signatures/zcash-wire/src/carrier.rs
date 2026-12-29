//! The Zcash carrier: `unsigned v5 tx ‖ input amount (u64 LE) ‖ input P2PKH
//! script (25 bytes)`. The trailer carries what ZIP-244's `SIGHASH_ALL`
//! binds but the tx serializes nowhere: the amount and scriptPubKey of the
//! input being spent. Parsing here is the strict admission shape and
//! `sign_and_hash` assembles the signed spend; the general decoder in
//! `tx` stays permissive.

use anyhow::{Context, ensure};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

use crate::address::hash160;
use crate::branch::{ConsensusBranchId, is_zip225_epoch};
use crate::tx::{AuthDigest, SigDigest, Tx, TxId, TxIn, TxOut};

/// MAX_MONEY = 21 000 000 × COIN, COIN = 100 000 000
/// (zcash/src/amount.h:32, 17).
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// The ZIP-203 upper bound on `nExpiryHeight` (zcash/src/consensus/consensus.h:38).
pub const MAX_EXPIRY_HEIGHT: u32 = 499_999_999;

/// At most two destinations per request
/// (doc/bidirectional-zcash.md §2); widening it is a versioned
/// protocol change, not a parser tweak.
pub const MAX_OUTPUTS: usize = 2;

/// The trailer: `amount (u64 LE) ‖ script ([u8; 25])`.
const TRAILER_LEN: usize = 33;
const P2PKH_SCRIPT_LEN: usize = 25;

/// A transparent prevout, never the coinbase-reserved null pair
/// (all-zero txid, u32::MAX) of `COutPoint::IsNull` — with one input,
/// that pair is `IsCoinBase` (zcash/src/primitives/transaction.h:256,748),
/// acceptable to consensus only inside a block
/// (`bad-txns-prevout-null`, zcash/src/main.cpp:1812).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutPoint {
    txid: TxId,
    n: u32,
}

impl OutPoint {
    /// The only constructor; rejects the coinbase-reserved null pair.
    pub fn new(txid: TxId, n: u32) -> anyhow::Result<Self> {
        ensure!(
            !(txid == TxId::new([0; 32]) && n == u32::MAX),
            "the null outpoint (zero txid, u32::MAX) marks a coinbase input, \
             which spends no prevout"
        );
        Ok(Self { txid, n })
    }

    pub fn txid(&self) -> TxId {
        self.txid
    }

    pub fn n(&self) -> u32 {
        self.n
    }
}

/// An unsigned single-input transparent v5 transaction plus its signing
/// trailer (doc/bidirectional-zcash.md §2), built by [`ZcashCarrier::parse`]
/// or [`ZcashCarrier::new`], which run the same checks. The trailer script is
/// checked to be P2PKH; who owns it is not checked here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZcashCarrier {
    consensus_branch_id: ConsensusBranchId,
    expiry_height: u32,
    outpoint: OutPoint,
    outputs: Vec<TxOut>,
    input_amount: u64,
    input_script_pubkey: [u8; 25],
}

impl ZcashCarrier {
    /// Parses the `serialized_transaction` bytes and checks them: the tx is a
    /// v5 tx, re-encodes to the same bytes, and passes every check in
    /// [`ZcashCarrier::new`].
    pub fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        let tx_len = bytes
            .len()
            .checked_sub(TRAILER_LEN)
            .context("carrier is shorter than the 33-byte trailer")?;
        let (tx_bytes, trailer) = bytes.split_at(tx_len);
        let tx = Tx::parse(tx_bytes)?;
        ensure!(
            tx.serialize() == tx_bytes,
            "not the canonical encoding: non-minimal CompactSize"
        );

        let input_amount = u64::from_le_bytes(
            trailer[..8]
                .try_into()
                .expect("trailer was split at TRAILER_LEN (33) bytes"),
        );
        let input_script_pubkey: [u8; 25] = trailer[8..]
            .try_into()
            .expect("trailer was split at TRAILER_LEN (33) bytes");
        Self::new(tx, input_amount, input_script_pubkey)
    }

    /// Builds the carrier of an unsigned tx and its trailer, and checks them.
    pub fn new(tx: Tx, input_amount: u64, input_script_pubkey: [u8; 25]) -> anyhow::Result<Self> {
        ensure!(
            tx.inputs.len() == 1,
            "expected exactly one input, got {}",
            tx.inputs.len()
        );
        let input = &tx.inputs[0];
        ensure!(
            input.script_sig.is_empty(),
            "scriptSig is not empty — the carrier must be unsigned"
        );
        ensure!(input.sequence == u32::MAX, "nSequence must be 0xffffffff");
        let outpoint = OutPoint::new(input.prevout_txid, input.prevout_n)?;
        ensure!(tx.lock_time == 0, "nLockTime must be zero");
        ensure!(
            (1..=MAX_EXPIRY_HEIGHT).contains(&tx.expiry_height),
            "nExpiryHeight {} is outside 1..={MAX_EXPIRY_HEIGHT}",
            tx.expiry_height
        );
        // TODO: a known epoch is not necessarily one this deployment accepts
        // (doc/bidirectional-zcash.md §2). Admission must check that against
        // deployment config, switching at a source height every node agrees on.
        ensure!(
            is_zip225_epoch(tx.consensus_branch_id),
            "consensus branch id 0x{:08x} is not a pinned ZIP-225 epoch",
            tx.consensus_branch_id.value()
        );

        ensure!(!tx.outputs.is_empty(), "expected at least one output");
        ensure!(
            tx.outputs.len() <= MAX_OUTPUTS,
            "expected at most {MAX_OUTPUTS} outputs, got {}",
            tx.outputs.len()
        );
        for output in &tx.outputs {
            ensure!(
                is_p2pkh(&output.script_pubkey),
                "output scriptPubKey is not canonical P2PKH"
            );
            ensure!(
                output.value > 0,
                "zero-value output: consensus-valid, deliberately refused"
            );
            ensure!(output.value <= MAX_MONEY, "output value exceeds MAX_MONEY");
        }

        ensure!(
            input_amount <= MAX_MONEY,
            "input amount exceeds MAX_MONEY — ZIP-244 serializes amounts as i64"
        );
        ensure!(
            is_p2pkh(&input_script_pubkey),
            "input scriptPubKey is not canonical P2PKH"
        );

        let output_sum: u64 = tx.outputs.iter().map(|output| output.value).sum();
        ensure!(
            output_sum <= input_amount,
            "outputs sum to {output_sum}, above the input amount {input_amount}"
        );

        // No fee floor here: the ZIP-317 minimum is relay policy, not
        // consensus, and admission checks neither
        // (doc/bidirectional-zcash.md §2).

        Ok(ZcashCarrier {
            consensus_branch_id: tx.consensus_branch_id,
            expiry_height: tx.expiry_height,
            outpoint,
            outputs: tx.outputs,
            input_amount,
            input_script_pubkey,
        })
    }

    /// The unsigned v5 tx, rebuilt from the checked fields. Its encoding is the
    /// carrier's tx bytes, whether it came from [`ZcashCarrier::parse`] or
    /// [`ZcashCarrier::new`].
    fn tx(&self) -> Tx {
        Tx {
            consensus_branch_id: self.consensus_branch_id,
            lock_time: 0,
            expiry_height: self.expiry_height,
            inputs: vec![TxIn {
                prevout_txid: self.outpoint.txid,
                prevout_n: self.outpoint.n,
                script_sig: vec![],
                sequence: u32::MAX,
            }],
            outputs: self.outputs.clone(),
        }
    }

    /// The full carrier bytes — the payload preimage.
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        self.tx()
            .serialize()
            .into_iter()
            .chain(self.input_amount.to_le_bytes())
            .chain(self.input_script_pubkey)
            .collect()
    }

    /// The flat ID of the unsigned tx — available before any signature.
    pub fn txid(&self) -> TxId {
        self.tx().txid()
    }

    /// `SIGHASH_ALL` over the single input, from the trailer's amount and
    /// script.
    pub fn sighash_all(&self) -> SigDigest {
        self.tx()
            .sighash_all(0, &[self.input_amount as i64], &[&self.input_script_pubkey])
            .expect("invariant: one input, full context")
    }

    /// The spent outpoint — the replay identity of this carrier.
    pub fn outpoint(&self) -> OutPoint {
        self.outpoint
    }

    /// Signs the carrier: recovers the public key from `(r, s,
    /// recovery_id)` over the signature digest, requires it to hash to
    /// the trailer's script, and assembles `scriptSig =
    /// push(DER(r, s) ‖ hash-type byte) ‖ push(compressed pubkey)` with
    /// `s` normalized low — high-S pairs accepted, the id pairing with
    /// the `s` handed in.
    pub fn sign_and_hash(
        &self,
        r: &[u8; 32],
        s: &[u8; 32],
        recovery_id: u8,
    ) -> anyhow::Result<SignedTransaction> {
        // one conversion: outside 0..=3 errors here, never masks to a valid id
        let recovery = RecoveryId::try_from(recovery_id)
            .with_context(|| format!("recovery id {recovery_id} is not 0..=3"))?;
        let signature = Signature::from_scalars(*r, *s).context("r or s is not a valid scalar")?;
        // k256's recovery verifies and rejects high-S
        // (k256-0.13.4/src/ecdsa.rs:202-208): normalize first, flipping
        // the y-parity as k256's signer does (:193-194)
        let (signature, recovery) = match signature.normalize_s() {
            Some(low) => (
                low,
                RecoveryId::new(!recovery.is_y_odd(), recovery.is_x_reduced()),
            ),
            None => (signature, recovery),
        };
        let sighash = self.sighash_all();
        let verifying_key =
            VerifyingKey::recover_from_prehash(sighash.as_bytes(), &signature, recovery)
                .context("the recovery id does not fit (r, s) over this digest")?;
        let pubkey = verifying_key.to_encoded_point(true);
        ensure!(
            p2pkh_script(&hash160(pubkey.as_bytes())) == self.input_script_pubkey,
            "the recovered public key does not hash to the carrier's script"
        );

        // SIGHASH_ALL (0x01), the only hash type the carrier supports
        // (zcash/src/script/interpreter.h)
        let mut sig = signature.to_der().as_bytes().to_vec();
        sig.push(0x01);
        // both pushes are at most 75 bytes, so each is a single length
        // byte (zcash/src/script/opcode.h)
        let mut script_sig = Vec::with_capacity(2 + sig.len() + 33);
        script_sig.push(sig.len() as u8);
        script_sig.extend_from_slice(&sig);
        script_sig.push(33);
        script_sig.extend_from_slice(pubkey.as_bytes());

        let mut signed = self.tx();
        signed.inputs[0].script_sig = script_sig;
        Ok(SignedTransaction {
            txid: signed.txid(),
            auth_digest: signed.auth_digest(),
            signed_bytes: signed.serialize(),
        })
    }
}

/// A carrier's signed spend. The three outputs are distinct values: the
/// txid is the flat ID — equal to the unsigned carrier's — while the
/// bytes and `auth_digest` move with the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTransaction {
    pub signed_bytes: Vec<u8>,
    pub txid: TxId,
    pub auth_digest: AuthDigest,
}

/// `OP_DUP OP_HASH160 PUSH20 <hash160> OP_EQUALVERIFY OP_CHECKSIG` — the
/// P2PKH script of every trailer and output.
pub fn p2pkh_script(hash160: &[u8; 20]) -> [u8; 25] {
    let mut script = [0u8; 25];
    script[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
    script[3..23].copy_from_slice(hash160);
    script[23..].copy_from_slice(&[0x88, 0xac]);
    script
}

fn is_p2pkh(script: &[u8]) -> bool {
    script.len() == P2PKH_SCRIPT_LEN && matches!(script, [0x76, 0xa9, 0x14, .., 0x88, 0xac])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::branch::NU7;
    use crate::tx::{TxIn, TxOut};

    fn carrier_tx() -> Tx {
        Tx {
            consensus_branch_id: NU7,
            lock_time: 0,
            expiry_height: 3_000_000,
            inputs: vec![TxIn {
                prevout_txid: TxId::new([0x22; 32]),
                prevout_n: 3,
                script_sig: vec![],
                sequence: u32::MAX,
            }],
            outputs: vec![
                TxOut {
                    value: 1_000_000,
                    script_pubkey: p2pkh_script(&[0x01; 20]).to_vec(),
                },
                TxOut {
                    value: 2_000_000,
                    script_pubkey: p2pkh_script(&[0x02; 20]).to_vec(),
                },
            ],
        }
    }

    fn carrier_bytes(tx: Tx, amount: u64, script: &[u8; 25]) -> Vec<u8> {
        tx.serialize()
            .into_iter()
            .chain(amount.to_le_bytes())
            .chain(script.iter().copied())
            .collect()
    }

    fn valid_bytes() -> Vec<u8> {
        carrier_bytes(carrier_tx(), 10_000_000, &p2pkh_script(&[0x03; 20]))
    }

    #[test]
    fn round_trips_through_bytes() {
        let bytes = valid_bytes();
        let carrier = ZcashCarrier::parse(&bytes).unwrap();
        assert_eq!(carrier.unsigned_bytes(), bytes);
        assert_eq!(carrier.txid(), carrier_tx().txid());
        assert_eq!(
            carrier.outpoint(),
            OutPoint::new(TxId::new([0x22; 32]), 3).unwrap()
        );
        assert_eq!(
            carrier.sighash_all(),
            carrier_tx()
                .sighash_all(0, &[10_000_000], &[&p2pkh_script(&[0x03; 20])])
                .unwrap()
        );

        let constructed =
            ZcashCarrier::new(carrier_tx(), 10_000_000, p2pkh_script(&[0x03; 20])).unwrap();
        assert_eq!(constructed.unsigned_bytes(), bytes);
        assert_eq!(constructed, carrier);
    }

    #[test]
    fn expiry_height_is_bounded_by_zip203() {
        let carrier = |expiry_height| {
            ZcashCarrier::new(
                Tx {
                    expiry_height,
                    ..carrier_tx()
                },
                10_000_000,
                p2pkh_script(&[0x03; 20]),
            )
        };
        for expiry_height in [1, MAX_EXPIRY_HEIGHT] {
            assert!(
                carrier(expiry_height).is_ok(),
                "expiry {expiry_height} must admit"
            );
        }
        for expiry_height in [0, MAX_EXPIRY_HEIGHT + 1] {
            let error = format!("{:#}", carrier(expiry_height).unwrap_err());
            assert!(
                error.contains(&format!(
                    "nExpiryHeight {expiry_height} is outside 1..={MAX_EXPIRY_HEIGHT}"
                )),
                "{error}"
            );
        }
    }

    #[test]
    fn rejects_admission_violations() {
        let script = p2pkh_script(&[0x03; 20]);
        let amount = 10_000_000u64;
        let case = |tx: Tx| carrier_bytes(tx, amount, &script);

        let mut tx = carrier_tx();
        tx.inputs.push(tx.inputs[0].clone());
        let multi_input = case(tx);

        let mut tx = carrier_tx();
        tx.inputs.clear();
        let zero_inputs = case(tx);

        let mut tx = carrier_tx();
        tx.inputs[0].script_sig = vec![0x51];
        let signed_script_sig = case(tx);

        let mut tx = carrier_tx();
        tx.inputs[0].sequence = 0;
        let non_max_sequence = case(tx);

        let mut tx = carrier_tx();
        tx.lock_time = 1;
        let nonzero_lock_time = case(tx);

        let mut tx = carrier_tx();
        tx.consensus_branch_id = crate::branch::ConsensusBranchId::new(0xdead_beef);
        let unknown_branch = case(tx);

        let mut tx = carrier_tx();
        tx.outputs.clear();
        let zero_outputs = case(tx);

        let mut tx = carrier_tx();
        tx.outputs.push(TxOut {
            value: 1,
            script_pubkey: p2pkh_script(&[0x04; 20]).to_vec(),
        });
        let three_outputs = case(tx);

        let mut tx = carrier_tx();
        tx.outputs[0].script_pubkey = vec![0x51];
        let non_p2pkh_output = case(tx);

        let mut tx = carrier_tx();
        tx.outputs[0].value = 0;
        let zero_value_output = case(tx);

        let mut tx = carrier_tx();
        tx.outputs[0].value = MAX_MONEY + 1;
        let oversized_output = case(tx);

        let non_p2pkh_trailer = carrier_bytes(carrier_tx(), amount, &[0x51; 25]);
        let oversized_amount = carrier_bytes(carrier_tx(), MAX_MONEY + 1, &script);

        let mut tx = carrier_tx();
        tx.outputs[0].value = amount;
        tx.outputs[1].value = 1;
        let sum_above_input = case(tx);

        let short_carrier = vec![0u8; TRAILER_LEN - 1];

        let mut tx = carrier_tx();
        tx.inputs[0].prevout_txid = TxId::new([0; 32]);
        tx.inputs[0].prevout_n = u32::MAX;
        let coinbase_shaped = case(tx);

        // each fragment names the guard that must fire — an earlier or
        // broader one would satisfy a bare `is_err`
        for (name, expected, bytes) in [
            (
                "multi-input",
                "expected exactly one input, got 2",
                multi_input,
            ),
            (
                "zero inputs",
                "expected exactly one input, got 0",
                zero_inputs,
            ),
            (
                "signed scriptSig",
                "scriptSig is not empty",
                signed_script_sig,
            ),
            (
                "non-max nSequence",
                "nSequence must be 0xffffffff",
                non_max_sequence,
            ),
            (
                "coinbase-shaped prevout",
                "marks a coinbase input",
                coinbase_shaped,
            ),
            (
                "nonzero nLockTime",
                "nLockTime must be zero",
                nonzero_lock_time,
            ),
            (
                "unknown branch id",
                "is not a pinned ZIP-225 epoch",
                unknown_branch,
            ),
            ("zero outputs", "expected at least one output", zero_outputs),
            (
                "three outputs",
                "expected at most 2 outputs, got 3",
                three_outputs,
            ),
            (
                "non-P2PKH output",
                "output scriptPubKey is not canonical P2PKH",
                non_p2pkh_output,
            ),
            ("zero-value output", "zero-value output", zero_value_output),
            (
                "output above MAX_MONEY",
                "output value exceeds MAX_MONEY",
                oversized_output,
            ),
            (
                "non-P2PKH trailer script",
                "input scriptPubKey is not canonical P2PKH",
                non_p2pkh_trailer,
            ),
            (
                "input amount above MAX_MONEY",
                "input amount exceeds MAX_MONEY",
                oversized_amount,
            ),
            (
                "output sum above input",
                "above the input amount",
                sum_above_input,
            ),
            (
                "shorter than the trailer",
                "shorter than the 33-byte trailer",
                short_carrier,
            ),
        ] {
            let error = ZcashCarrier::parse(&bytes).unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{name}: {error:#}");
        }
    }

    /// `sign_and_hash`'s pre-recovery rejections on the full-chain
    /// render — a masked-down id 4 would sign under the wrong recovery.
    #[test]
    fn sign_and_hash_rejects_invalid_recovery_and_scalars() {
        let carrier = ZcashCarrier::parse(&valid_bytes()).unwrap();
        let r = [0x11; 32];
        let s = [0x22; 32];

        let error = carrier.sign_and_hash(&r, &s, 4).unwrap_err();
        assert!(
            format!("{error:#}").contains("recovery id 4 is not 0..=3"),
            "{error:#}"
        );

        let error = carrier.sign_and_hash(&[0; 32], &s, 0).unwrap_err();
        assert!(
            format!("{error:#}").contains("r or s is not a valid scalar"),
            "{error:#}"
        );
        let error = carrier.sign_and_hash(&r, &[0xff; 32], 0).unwrap_err();
        assert!(
            format!("{error:#}").contains("r or s is not a valid scalar"),
            "{error:#}"
        );
    }

    /// The strict parser and the general decoder diverge exactly on
    /// non-minimal CompactSize: `fd 02 00` decodes as two outputs but is
    /// not the canonical encoding of two.
    #[test]
    fn rejects_what_the_general_decoder_accepts() {
        let bytes = valid_bytes();
        // 20 header + 1 input count + 41 input bytes = the output-count byte
        let at = 20 + 1 + 41;
        let mut nonminimal = bytes[..at].to_vec();
        nonminimal.extend_from_slice(&[0xfd, 0x02, 0x00]);
        nonminimal.extend_from_slice(&bytes[at + 1..]);

        let tx_bytes = &nonminimal[..nonminimal.len() - TRAILER_LEN];
        assert!(Tx::parse(tx_bytes).is_ok());
        assert!(ZcashCarrier::parse(&nonminimal).is_err());
    }
}
