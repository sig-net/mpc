//! The indexer-facing node client: what each verified finalized block did, decoded from
//! its proven bytes.

use anyhow::Context as _;
use sp_core::storage::well_known_keys::{CODE, PENDING_CODE};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use subxt::SubstrateConfig;
use subxt::backend::legacy::rpc_methods::BlockDetails;
use subxt::config::substrate::DigestItem;
use subxt::events::Events;
use subxt::utils::H256;

use super::finalized::{BlockMissing, checked, rejected};
use super::reads::Reads;
use super::statics::{
    AppliedStatus, SendMnTransaction, TimestampSet, applied_status, decode_applied_transaction,
    names_transactions, succeeded,
};
use super::transport::connect_http;
use crate::config::MidnightConfig;
use crate::emissions::{emissions_in, partial_success_emissions_in};
use crate::indexer::BlockHold;
use crate::progress::Progress;
use crate::proofs::finality::verify_child;
use crate::proofs::runtime::{Runtime, RuntimeSpec};
use crate::proofs::state::{storage_key, verify_body};
use crate::proofs::{Header, ProofError, verify_header};
use crate::source::{BlockEmissions, CandidateTransactionEmissions};
use crate::types::{BlockHash, MidnightAddress};
use mpc_chain_integration_core::utils::retry::SharedBackoff;

/// One finalized block as plain data: the number plus the hashes of the block and
/// its parent, detached from any subxt handle so fixtures can mint them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRef {
    pub number: u64,
    pub hash: BlockHash,
    pub parent_hash: BlockHash,
}

pub struct MidnightRpc {
    pub(super) reads: Reads,
    pub(super) progress: Arc<Progress>,
    /// The block read while verifying the head, until the indexer processes it.
    kept: Mutex<Option<(BlockHash, BlockDetails<SubstrateConfig>)>>,
}

impl MidnightRpc {
    /// Builds the client. It sends nothing: the first read reports an unusable node.
    pub(crate) fn new(
        config: &MidnightConfig,
        gate: SharedBackoff,
        parked_ms: Arc<AtomicU64>,
        progress: Arc<Progress>,
    ) -> anyhow::Result<Self> {
        let reads = Reads::new(
            connect_http(config)?,
            config.rpc.request_timeout,
            config.rpc.retry,
            gate,
        );
        Ok(Self {
            reads: reads.with_park_register(parked_ms),
            progress,
            kept: Default::default(),
        })
    }

    /// Raw contract state of `address` at `at_block_hash`, via the
    /// `midnight_contractState` JSON-RPC.
    pub async fn contract_state(
        &self,
        address: &MidnightAddress,
        at_block_hash: &BlockHash,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.reads.contract_state(address, at_block_hash).await
    }

    pub(super) fn kept_block(
        &self,
    ) -> MutexGuard<'_, Option<(BlockHash, BlockDetails<SubstrateConfig>)>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The header and the extrinsics of the verified block `block_ref`, both checked.
    async fn verified_block(&self, block_ref: &BlockRef) -> anyhow::Result<(Header, Vec<Vec<u8>>)> {
        let hash = H256::from(block_ref.hash);
        let number = u32::try_from(block_ref.number).context("midnight block number")?;
        checked(|| async {
            let kept = self
                .kept_block()
                .take_if(|(hash, _)| *hash == block_ref.hash);
            let block = match kept {
                Some((_, block)) => block,
                None => self
                    .reads
                    .block(hash)
                    .await?
                    .ok_or(BlockMissing(block_ref.number))?,
            }
            .block;
            let extrinsics: Vec<_> = block.extrinsics.into_iter().map(|bytes| bytes.0).collect();
            verify_child(&block.header, hash, number, block_ref.parent_hash.into())
                .and_then(|()| verify_body(&block.header, &extrinsics))
                .map_err(|err| rejected(number, err))?;
            Ok((block.header, extrinsics))
        })
        .await
    }

    /// The runtime that produced `block_ref`. `ran` is the one its proven state names.
    async fn runtime(
        &self,
        block_ref: &BlockRef,
        ran: RuntimeSpec,
    ) -> anyhow::Result<Arc<Runtime>> {
        let number = u32::try_from(block_ref.number).context("midnight block number")?;
        if let Some(runtime) = self.progress.runtime(number, &ran) {
            return Ok(runtime);
        }
        // A block runs the code its parent's state holds. A new runtime waits in
        // `:pending_code`, which the block after the one that set it already runs, while
        // `:code` still holds the old one.
        let parent_hash = H256::from(block_ref.parent_hash);
        let parent_number = number.saturating_sub(1);
        let parent = self
            .header_at(parent_hash, parent_number, |header| {
                verify_header(header, parent_hash, parent_number)
            })
            .await?;
        let upgrade_key = storage_key("System", "LastRuntimeUpgrade");
        let [pending, code, upgrade] = self
            .prove_state(&parent, parent_hash, [PENDING_CODE, CODE, &upgrade_key])
            .await?;
        let code = pending.or(code).ok_or_else(|| {
            let error = ProofError::RuntimeUnusable("the state has no code".to_owned());
            rejected(number, error)
        })?;
        let mut runtime = tokio::task::spawn_blocking(move || Runtime::from_code(&code))
            .await
            .context("reading the midnight runtime's metadata was cut short")?
            .map_err(|err| rejected(number, err))?;
        names_transactions(&runtime.metadata)
            .map_err(|err| rejected(number, ProofError::RuntimeUnusable(format!("{err:#}"))))?;
        if runtime.spec != ran {
            // Only a higher version or another name is recorded. After a step back to a lower
            // version the entry stays as the parent has it.
            let before = upgrade
                .map(|upgrade| RuntimeSpec::from_last_upgrade(&upgrade))
                .transpose()
                .map_err(|err| rejected(number, err))?;
            let stepped_back = runtime.spec.name == ran.name
                && runtime.spec.version < ran.version
                && before.as_ref() == Some(&ran);
            if !stepped_back {
                let proven = runtime.spec;
                return Err(rejected(
                    number,
                    ProofError::RuntimeMismatch {
                        number,
                        ran,
                        proven,
                    },
                ));
            }
        }
        tracing::info!(height = number, runtime = %runtime.spec, "midnight: using a proven runtime");
        // Kept under the recorded name, which the next blocks ask for.
        runtime.spec = ran;
        let runtime = Arc::new(runtime);
        self.progress.use_runtime(number, runtime.clone());
        Ok(runtime)
    }

    pub async fn block_emissions(
        &self,
        block_ref: &BlockRef,
        singleton: &MidnightAddress,
        responder: &MidnightAddress,
    ) -> anyhow::Result<Option<BlockEmissions>> {
        let (header, extrinsics) = self.verified_block(block_ref).await?;
        // A transaction that calls either contract carries its address, so a body without
        // both is settled before anything is read to decode it.
        let emissions = if extrinsics
            .iter()
            .any(|bytes| names_either(bytes, singleton, responder))
        {
            self.decode_emissions(block_ref, &header, extrinsics, singleton, responder)
                .await?
        } else {
            None
        };
        let runtime_replaced = header
            .digest
            .logs
            .contains(&DigestItem::RuntimeEnvironmentUpdated);
        self.progress.processed(header.number, runtime_replaced);
        Ok(emissions)
    }

    /// Decodes the verified `extrinsics` with the block's own runtime, and its proven events.
    async fn decode_emissions(
        &self,
        block_ref: &BlockRef,
        header: &Header,
        extrinsics: Vec<Vec<u8>>,
        singleton: &MidnightAddress,
        responder: &MidnightAddress,
    ) -> anyhow::Result<Option<BlockEmissions>> {
        let height = u64::from(header.number);
        let (events_key, upgrade_key) = (
            storage_key("System", "Events"),
            storage_key("System", "LastRuntimeUpgrade"),
        );
        let [events, upgrade] = self
            .prove_state(header, block_ref.hash.into(), [&events_key, &upgrade_key])
            .await?;
        let ran = upgrade
            .ok_or_else(|| ProofError::StateProofInvalid("the block names no runtime".to_owned()))
            .and_then(|upgrade| RuntimeSpec::from_last_upgrade(&upgrade))
            .map_err(|err| rejected(height, err))?;
        // Unset is no events, and so are no bytes to `Events::decode_from`.
        let events = events.unwrap_or_default();
        let runtime = self.runtime(block_ref, ran).await?;

        let extrinsics = subxt::ext::subxt_core::blocks::decode_from::<SubstrateConfig>(
            extrinsics,
            runtime.metadata.clone(),
        )
        .map_err(|err| {
            BlockHold::new(
                "body-undecodable",
                height,
                anyhow::Error::new(err).context("failed to decode a midnight block body"),
            )
        })?;

        let mut candidates = Vec::new();
        for extrinsic in extrinsics.iter() {
            if !names_either(extrinsic.bytes(), singleton, responder) {
                continue;
            }
            let transaction = extrinsic
                .as_extrinsic::<SendMnTransaction>()
                .map_err(|err| {
                    BlockHold::new(
                        "emission-schema-hold",
                        height,
                        anyhow::Error::new(err)
                            .context("send_mn_transaction did not match metadata"),
                    )
                })?;
            match transaction {
                Some(transaction) => candidates.push((extrinsic, transaction.midnight_tx)),
                // Governance can run a transaction inside its own call, which is not
                // supported. Holding would let whoever gets 32 bytes into a block stop the
                // reader.
                None => tracing::warn!(
                    reason = "protocol-address-in-another-call",
                    height,
                    block_hash = %block_ref.hash,
                    extrinsic_index = extrinsic.index(),
                    "midnight extrinsic skipped: it names a protocol contract but is no transaction"
                ),
            }
        }
        if candidates.is_empty() {
            return Ok(None);
        }

        // Block time only feeds indexing telemetry, so a block without one passes.
        let block_time_ms = extrinsics
            .find::<TimestampSet>()
            .next()
            .and_then(Result::ok)
            .map(|found| found.value.now);
        let block_events = Events::<SubstrateConfig>::decode_from(events, runtime.metadata.clone());
        let mut decoded_candidates = Vec::with_capacity(candidates.len());
        for (extrinsic, transaction) in candidates {
            let events = subxt::blocks::ExtrinsicEvents::new(
                extrinsic.hash(),
                extrinsic.index(),
                block_events.clone(),
            );
            let applied = applied_status(&events)
                .map_err(|err| BlockHold::new("emission-schema-hold", height, err))?;
            let Some((ledger_tx_hash, status)) = applied else {
                let succeeded = succeeded(&events)
                    .map_err(|err| BlockHold::new("emission-schema-hold", height, err))?;
                if succeeded {
                    let error = anyhow::anyhow!(
                        "extrinsic {} succeeded without a known Midnight status",
                        extrinsic.index()
                    );
                    return Err(BlockHold::new("emission-schema-hold", height, error).into());
                }
                tracing::warn!(
                    reason = "unsupported-midnight-status",
                    status = "NoTxApplied",
                    height,
                    block_hash = %block_ref.hash,
                    extrinsic_index = extrinsic.index(),
                    "midnight transaction skipped: it has no applied status"
                );
                continue;
            };
            let tx = decode_applied_transaction(&transaction, ledger_tx_hash).map_err(|err| {
                BlockHold::new(
                    "contract-tx-undecodable",
                    height,
                    err.context(format!(
                        "candidate extrinsic {} ledger transaction {ledger_tx_hash}",
                        extrinsic.index()
                    )),
                )
            })?;
            let decode = |contract: &MidnightAddress| {
                let schema_hold = |err: anyhow::Error| {
                    BlockHold::new(
                        "emission-schema-hold",
                        height,
                        err.context(format!(
                            "candidate extrinsic {} transaction {ledger_tx_hash} emissions of contract {contract}",
                            extrinsic.index()
                        )),
                    )
                };
                anyhow::Ok(match status {
                    AppliedStatus::Applied => {
                        emissions_in(&tx, contract.as_bytes()).map_err(schema_hold)?
                    }
                    AppliedStatus::PartialSuccess => {
                        let (calls, skipped) =
                            partial_success_emissions_in(&tx, contract.as_bytes())
                                .map_err(schema_hold)?;
                        for skipped in skipped {
                            tracing::warn!(
                                reason = "partial-success-fallible-skipped",
                                tx_hash = %ledger_tx_hash,
                                height,
                                block_hash = %block_ref.hash,
                                extrinsic_index = extrinsic.index(),
                                contract = %contract,
                                call_index = skipped.call_index,
                                physical_segment = skipped.physical_segment,
                                error = %format_args!("{:#}", skipped.reason),
                                "midnight fallible protocol contract phase skipped in a partial success"
                            );
                        }
                        calls
                    }
                })
            };
            decoded_candidates.push(CandidateTransactionEmissions {
                ledger_tx_hash,
                extrinsic_index: extrinsic.index(),
                partial_success: status == AppliedStatus::PartialSuccess,
                singleton_calls: decode(singleton)?,
                responder_calls: decode(responder)?,
            });
        }

        Ok(Some(BlockEmissions {
            block_time_ms,
            candidates: decoded_candidates,
        }))
    }
}

fn names_either(bytes: &[u8], one: &MidnightAddress, other: &MidnightAddress) -> bool {
    [one, other]
        .iter()
        .any(|address| memchr::memmem::find(bytes, address.as_bytes()).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::support::*;
    use mpc_chain_integration_core::utils::retry::RetryConfig;
    use serde_json::Value;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use crate::emissions::DecodedTransaction;
    use crate::proofs::finality::MAX_PROOF_BYTES;
    use crate::proofs::testing::{Contents, TestChain, TestNode, hex_of};
    use crate::rpc::reads::FinalityAnswer;
    use crate::rpc::statics::TxApplied;
    use crate::types::LedgerTxHash;

    async fn read_fallible_capture(events: Vec<u8>) -> anyhow::Result<Option<BlockEmissions>> {
        read_fallible_transaction(
            events,
            include_bytes!("../../fixtures/fallible-deposit-tx-432.mn"),
            FixtureTimestamp::Set,
        )
        .await
    }

    /// The vault capture's singleton.
    const CAPTURE_SINGLETON: &str =
        "4daa9701226222a9db302dfb6f347f48c947278a4dc93812a79494f4086a0172";
    /// A responder no captured transaction calls.
    const ABSENT_RESPONDER: [u8; 32] = [0xcd; 32];

    async fn read_fallible_transaction(
        events: Vec<u8>,
        transaction: &[u8],
        timestamp: FixtureTimestamp,
    ) -> anyhow::Result<Option<BlockEmissions>> {
        read_fallible_transaction_as(
            events,
            transaction,
            crate::test_utils::hex_32(CAPTURE_SINGLETON),
            ABSENT_RESPONDER,
            timestamp,
        )
        .await
    }

    async fn read_fallible_transaction_as(
        events: Vec<u8>,
        transaction: &[u8],
        singleton: [u8; 32],
        responder: [u8; 32],
        timestamp: FixtureTimestamp,
    ) -> anyhow::Result<Option<BlockEmissions>> {
        let node = TestNode::start(fallible_chain(events, transaction, timestamp)?).await;
        let rpc = rpc_on(&node, attempts(0));
        let head = rpc.finalized_block_ref().await?;
        rpc.block_emissions(
            &head,
            &MidnightAddress::from_bytes(singleton),
            &MidnightAddress::from_bytes(responder),
        )
        .await
    }

    /// A chain whose block 1 has `transaction` in extrinsic 4, with these events.
    fn fallible_chain(
        events: Vec<u8>,
        transaction: &[u8],
        timestamp: FixtureTimestamp,
    ) -> anyhow::Result<TestChain> {
        let mut chain = TestChain::new(&[(1, 1)]);
        chain.push(Contents {
            extrinsics: fallible_block_body(captured_metadata(), transaction, timestamp)?,
            events: Some(events),
            ..Default::default()
        });
        Ok(chain)
    }

    fn captured_fallible_chain() -> TestChain {
        let events = include_bytes!("../../fixtures/fallible-block-432-events.scale");
        let transaction = include_bytes!("../../fixtures/fallible-deposit-tx-432.mn");
        fallible_chain(events.to_vec(), transaction, FixtureTimestamp::Set)
            .expect("the captured block encodes")
    }

    /// A client that trusts `node`'s genesis.
    fn rpc_on(node: &TestNode, retry: RetryConfig) -> MidnightRpc {
        rpc_with(node, retry, SharedBackoff::new(), Default::default())
    }

    fn rpc_with(
        node: &TestNode,
        retry: RetryConfig,
        gate: SharedBackoff,
        parked_ms: Arc<AtomicU64>,
    ) -> MidnightRpc {
        let mut config = http_config(node.address);
        config.rpc.retry = retry;
        // The largest answers here take seconds in a debug build.
        config.rpc.request_timeout = Duration::from_secs(60);
        let progress = Arc::new(Progress::new(node.block(0).hash, None));
        MidnightRpc::new(&config, gate, parked_ms, progress).expect("a client sends nothing")
    }

    #[tokio::test]
    async fn block_reader_extracts_captured_applied_fallible_notification() {
        let events = include_bytes!("../../fixtures/fallible-block-432-events.scale").to_vec();
        let block = read_fallible_capture(events)
            .await
            .expect("read captured fallible transaction")
            .expect("block contains a singleton candidate");
        assert_eq!(block.block_time_ms, Some(FIXTURE_BLOCK_TIME_MS));
        assert_eq!(block.candidates.len(), 1);
        let candidate = &block.candidates[0];
        assert_eq!(candidate.extrinsic_index, 4);
        assert_eq!(
            candidate.ledger_tx_hash,
            LedgerTxHash::from_bytes(crate::test_utils::hex_32(
                "ba41ac43f2cfa97e32357877b85210a7f2105f4930b60515e19aa9ec00bb0f5d"
            ))
        );
        assert_eq!(candidate.singleton_calls.len(), 1);
        assert!(candidate.responder_calls.is_empty());
        let call = &candidate.singleton_calls[0];
        assert_eq!(call.call_index, 1);
        assert_eq!(call.physical_segment, 49592);
        assert_eq!(call.phase, crate::emissions::TranscriptPhase::Fallible);
        assert_eq!(call.emissions.len(), 1);
        assert_eq!(
            call.emissions[0].kind,
            crate::emissions::EmissionKind::SignBidirectional
        );
        assert_eq!(
            call.emissions[0].payload[1..33],
            crate::test_utils::hex_32(
                "ee3385dda706877d30e802a0df57c228310016889104b8fb361c830a58d1e500"
            )
        );
    }

    #[tokio::test]
    async fn block_reader_finds_calls_by_the_responder_address_too() {
        // The decoder keys on the address alone, so the captured call stands in for a
        // responder call when the responder is configured at its address.
        let block = read_fallible_transaction_as(
            include_bytes!("../../fixtures/fallible-block-432-events.scale").to_vec(),
            include_bytes!("../../fixtures/fallible-deposit-tx-432.mn"),
            [0xab; 32],
            crate::test_utils::hex_32(CAPTURE_SINGLETON),
            FixtureTimestamp::Set,
        )
        .await
        .expect("read captured fallible transaction")
        .expect("block contains a responder candidate");
        let [candidate] = block.candidates.as_slice() else {
            panic!("expected one candidate: {:?}", block.candidates);
        };
        assert!(candidate.singleton_calls.is_empty());
        let [call] = candidate.responder_calls.as_slice() else {
            panic!(
                "expected one responder call: {:?}",
                candidate.responder_calls
            );
        };
        assert_eq!((call.call_index, call.physical_segment), (1, 49592));
    }

    #[tokio::test]
    async fn a_traffic_block_without_a_timestamp_inherent_passes_through() {
        let events = include_bytes!("../../fixtures/fallible-block-432-events.scale").to_vec();
        let transaction = include_bytes!("../../fixtures/fallible-deposit-tx-432.mn");
        let block = read_fallible_transaction(events, transaction, FixtureTimestamp::Absent)
            .await
            .expect("block time is telemetry only")
            .expect("the deposit is a candidate");
        assert_eq!(block.block_time_ms, None);
        assert_eq!(block.candidates.len(), 1);
    }

    #[tokio::test]
    async fn a_verified_body_its_runtime_cannot_decode_holds_the_block() {
        // The body is the block's own, so its runtime cannot read it: a hold, not a read
        // to try again.
        let events = include_bytes!("../../fixtures/fallible-block-432-events.scale").to_vec();
        let transaction = include_bytes!("../../fixtures/fallible-deposit-tx-432.mn");
        let err = read_fallible_transaction(events, transaction, FixtureTimestamp::Corrupted)
            .await
            .expect_err("corrupted call data fails the body decode");
        assert!(
            err.downcast_ref::<BlockHold>()
                .is_some_and(|hold| hold.reason == "body-undecodable"),
            "{err:#}"
        );
        assert!(format!("{err:#}").contains("failed to decode a midnight block body"));
        assert!(format!("{err:#}").contains("bytes were left"));
    }

    #[tokio::test]
    async fn block_reader_extracts_fallible_notification_with_zero_noop() {
        use midnight_ledger_v9::structure::ContractAction;
        use midnight_onchain_runtime::{
            context::QueryContext,
            cost_model::INITIAL_COST_MODEL,
            ops::Op,
            result_mode::ResultModeVerify,
            state::{ChargedState, StateValue},
        };
        use midnight_storage::{arena::Sp, storage::Array};

        let bytes = include_bytes!("../../fixtures/fallible-deposit-tx-432.mn");
        let tx: DecodedTransaction =
            midnight_serialize::tagged_deserialize(&mut &bytes[..]).unwrap();
        let (segment, original) = tx.calls().nth(1).unwrap();
        let context = QueryContext::new(
            ChargedState::new(StateValue::Array(Array::new())),
            original.address,
        );
        let mut transcript = original.fallible_transcript.as_deref().unwrap().clone();
        // Unbounded: the capture's declared deletions exceed what ledger 9.1.0.1 prices for
        // its writes, and 9.1.0.1 refuses `noop 0` as not normalized, so neither declared gas
        // bound applies to this fixture any longer.
        let before = context
            .query::<ResultModeVerify>(&Vec::from(&transcript.program), None, &INITIAL_COST_MODEL)
            .unwrap();
        let mut program = Vec::from(&transcript.program);
        program.push(Op::Noop { n: 0 });
        transcript.program = program.into();
        let after = context
            .query::<ResultModeVerify>(&Vec::from(&transcript.program), None, &INITIAL_COST_MODEL)
            .expect("zero noop executes");
        assert_eq!(before.events, after.events);
        assert_eq!(before.context.effects, after.context.effects);

        let DecodedTransaction::Standard(mut tx) = tx else {
            panic!("standard captured transaction");
        };
        let mut intent = (*tx.intents.get(&segment).unwrap()).clone();
        let mut modified = original.clone();
        modified.fallible_transcript = Some(Sp::new(transcript));
        let binding = intent.binding_commitment.clone().into();
        assert_eq!(
            original.public_inputs(binding).unwrap(),
            modified.public_inputs(binding).unwrap(),
            "fallible Noop(0) leaves the existing contract proof inputs unchanged"
        );
        let mut actions = Vec::from(&intent.actions);
        let action = actions
            .iter_mut()
            .find(|action| matches!(action, ContractAction::Call(call) if call.address == original.address))
            .unwrap();
        *action = ContractAction::Call(Sp::new(modified));
        intent.actions = actions.into();
        tx.intents = tx.intents.insert(segment, intent);
        let tx = DecodedTransaction::Standard(tx);
        let mut bytes = Vec::new();
        midnight_serialize::tagged_serialize(&tx, &mut bytes).unwrap();
        let hash = tx.transaction_hash().0.0;
        let mut applied = captured_applied_status_record();
        assert_eq!(&applied[..7], &[0, 4, 0, 0, 0, 5, 2]);
        applied[7..39].copy_from_slice(&hash);

        // This reader fixture does not reseal the outer intent or pay changed fees.
        // Its matching status is synthetic; the assertions above establish the
        // contract-proof inputs and VM behavior, not acceptance by a live node.
        let block = read_fallible_transaction(
            encode_status_records(&[applied]),
            &bytes,
            FixtureTimestamp::Set,
        )
        .await
        .expect("a harmless noop must not hold block processing")
        .unwrap();
        assert_eq!(block.candidates.len(), 1);
        assert_eq!(
            block.candidates[0].ledger_tx_hash,
            LedgerTxHash::from_bytes(hash)
        );
        let calls = &block.candidates[0].singleton_calls;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].call_index, 1);
        assert_eq!(calls[0].physical_segment, segment);
        assert_eq!(calls[0].phase, crate::emissions::TranscriptPhase::Fallible);
        assert_eq!(calls[0].emissions.len(), 1);
        assert_eq!(
            calls[0].emissions[0].kind,
            crate::emissions::EmissionKind::SignBidirectional
        );
        assert_eq!(
            calls[0].emissions[0].payload[1..33],
            crate::test_utils::hex_32(
                "ee3385dda706877d30e802a0df57c228310016889104b8fb361c830a58d1e500"
            )
        );
    }

    #[tokio::test]
    async fn block_reader_extracts_fallible_notification_with_checkpoints() {
        use midnight_ledger_v9::structure::ContractAction;
        use midnight_onchain_runtime::ops::Op;
        use midnight_storage::arena::Sp;

        let bytes = include_bytes!("../../fixtures/fallible-deposit-tx-432.mn");
        let tx: DecodedTransaction =
            midnight_serialize::tagged_deserialize(&mut &bytes[..]).unwrap();
        let (segment, mut call) = tx.calls().nth(1).unwrap();
        let singleton = call.address.0.0;
        let expected = emissions_in(&tx, &singleton).unwrap();
        let mut transcript = call.fallible_transcript.as_deref().unwrap().clone();
        let original = Vec::from(&transcript.program);
        assert!(matches!(
            original.as_slice(),
            [Op::Push { storage: false, .. }, Op::Log]
        ));
        transcript.program = vec![
            Op::Ckpt,
            original[0].clone(),
            Op::Ckpt,
            Op::Noop { n: 0 },
            Op::Ckpt,
            original[1].clone(),
            Op::Ckpt,
        ]
        .into();
        call.fallible_transcript = Some(Sp::new(transcript));
        let DecodedTransaction::Standard(mut tx) = tx else {
            panic!("standard captured transaction");
        };
        let mut intent = (*tx.intents.get(&segment).unwrap()).clone();
        let mut actions = Vec::from(&intent.actions);
        let action = actions
            .iter_mut()
            .find(|action| matches!(action, ContractAction::Call(call) if call.address.0 .0 == singleton))
            .unwrap();
        *action = ContractAction::Call(Sp::new(call));
        intent.actions = actions.into();
        tx.intents = tx.intents.insert(segment, intent);
        let tx = DecodedTransaction::Standard(tx);
        let mut bytes = Vec::new();
        midnight_serialize::tagged_serialize(&tx, &mut bytes).unwrap();
        let hash = tx.transaction_hash().0.0;
        let mut applied = captured_applied_status_record();
        applied[7..39].copy_from_slice(&hash);

        // Modified program and matching status are synthetic. This exercises the
        // production reader, not proof validity, gas admission or node acceptance.
        let block = read_fallible_transaction(
            encode_status_records(&[applied]),
            &bytes,
            FixtureTimestamp::Set,
        )
        .await
        .expect("checkpoints must not hide the captured event")
        .unwrap();
        assert_eq!(block.candidates.len(), 1);
        assert_eq!(
            block.candidates[0].ledger_tx_hash,
            LedgerTxHash::from_bytes(hash)
        );
        assert_eq!(block.candidates[0].singleton_calls, expected);
    }

    /// The captured fallible deposit with its singleton call's fallible transcript edited,
    /// re-encoded with matching `TxApplied` and `TxPartialSuccess` status records.
    fn edited_fallible_deposit(
        edit: impl FnOnce(
            &mut midnight_onchain_runtime::transcript::Transcript<midnight_storage::DefaultDB>,
        ),
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use midnight_ledger_v9::structure::ContractAction;
        use midnight_storage::arena::Sp;

        let bytes = include_bytes!("../../fixtures/fallible-deposit-tx-432.mn");
        let tx: DecodedTransaction =
            midnight_serialize::tagged_deserialize(&mut &bytes[..]).unwrap();
        let (segment, mut call) = tx.calls().nth(1).unwrap();
        let singleton = call.address.0.0;
        let mut transcript = call.fallible_transcript.as_deref().unwrap().clone();
        edit(&mut transcript);
        call.fallible_transcript = Some(Sp::new(transcript));
        let DecodedTransaction::Standard(mut tx) = tx else {
            panic!("standard captured transaction");
        };
        let mut intent = (*tx.intents.get(&segment).unwrap()).clone();
        let mut actions = Vec::from(&intent.actions);
        let action = actions
            .iter_mut()
            .find(|action| matches!(action, ContractAction::Call(call) if call.address.0 .0 == singleton))
            .unwrap();
        *action = ContractAction::Call(Sp::new(call));
        intent.actions = actions.into();
        tx.intents = tx.intents.insert(segment, intent);
        let tx = DecodedTransaction::Standard(tx);
        let mut bytes = Vec::new();
        midnight_serialize::tagged_serialize(&tx, &mut bytes).unwrap();
        let mut applied = captured_applied_status_record();
        applied[7..39].copy_from_slice(&tx.transaction_hash().0.0);
        let mut partial = applied.clone();
        partial[6] = 7; // TxPartialSuccess in the captured metadata.
        (bytes, applied, partial)
    }

    #[tokio::test]
    async fn block_reader_skips_a_fallible_effects_mismatch_only_in_a_partial_success() {
        let (bytes, applied, partial) = edited_fallible_deposit(|transcript| {
            transcript.effects.unshielded_mints =
                midnight_storage::storage::HashMap::new().insert(Default::default(), 1);
        });

        // Synthetic effects and statuses: this exercises the reader's status policy, not
        // node acceptance of such a transaction.
        let recorder = crate::test_utils::EventRecorder::default();
        // Keep a second scoped dispatch registered so callsites first reached by a
        // parallel test register against the live dispatches, not that thread's default.
        let _registration_guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        let subscriber = tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::registry(),
            recorder.clone(),
        );
        let subscriber_guard = tracing::subscriber::set_default(subscriber);
        let block = read_fallible_transaction(
            encode_status_records(&[partial]),
            &bytes,
            FixtureTimestamp::Set,
        )
        .await
        .expect("a fallible effects mismatch in a partial success does not hold")
        .unwrap();
        drop(subscriber_guard);
        assert_eq!(block.candidates.len(), 1);
        assert!(block.candidates[0].singleton_calls.is_empty());
        let skipped = recorder
            .snapshot()
            .into_iter()
            .filter(|fields| {
                fields.get("reason").map(String::as_str)
                    == Some("\"partial-success-fallible-skipped\"")
            })
            .collect::<Vec<_>>();
        let [skipped] = skipped.as_slice() else {
            panic!("expected one skipped-phase warning, got {skipped:?}");
        };
        assert_eq!(skipped.get("call_index").map(String::as_str), Some("1"));
        assert!(skipped["error"].contains("declared effects differ"));

        let err = read_fallible_transaction(
            encode_status_records(&[applied]),
            &bytes,
            FixtureTimestamp::Set,
        )
        .await
        .expect_err("the same phase of a fully applied transaction holds");
        let hold = err.downcast_ref::<BlockHold>().expect("typed block hold");
        assert_eq!(hold.reason, "emission-schema-hold");
    }

    #[tokio::test]
    async fn block_reader_holds_any_other_undecodable_fallible_phase_in_a_partial_success() {
        let (bytes, applied, partial) = edited_fallible_deposit(|transcript| {
            let mut program = Vec::from(&transcript.program);
            program.push(midnight_onchain_runtime::ops::Op::Pop);
            transcript.program = program.into();
        });

        for status in [partial, applied] {
            let err = read_fallible_transaction(
                encode_status_records(&[status]),
                &bytes,
                FixtureTimestamp::Set,
            )
            .await
            .expect_err("an unsupported fallible program holds");
            let hold = err.downcast_ref::<BlockHold>().expect("typed block hold");
            assert_eq!(hold.reason, "emission-schema-hold");
        }
    }

    #[tokio::test]
    async fn block_reader_reads_partial_success_and_skips_other_extrinsics_statuses() {
        let applied = captured_applied_status_record();
        assert_eq!(&applied[..7], &[0, 4, 0, 0, 0, 5, 2]);
        let fully_applied =
            read_fallible_capture(encode_status_records(std::slice::from_ref(&applied)))
                .await
                .unwrap()
                .unwrap();
        let mut partial = applied.clone();
        partial[6] = 7; // TxPartialSuccess in the captured metadata.
        let mut other_extrinsic = applied;
        other_extrinsic[1..5].copy_from_slice(&0u32.to_le_bytes());
        for records in [
            vec![partial.clone()],
            vec![other_extrinsic.clone(), partial],
        ] {
            let block = read_fallible_capture(encode_status_records(&records))
                .await
                .expect("a partial success is read")
                .expect("candidate is present in the block body");
            // The capture's only singleton phase is a fallible notification, which a
            // partial success keeps.
            let mut expected = fully_applied.candidates.clone();
            assert!(!expected[0].partial_success);
            expected[0].partial_success = true;
            assert_eq!(block.candidates, expected);
        }
        // Without a status only a failed transaction is skipped.
        let success = captured_success_record();
        let err = read_fallible_capture(encode_status_records(&[success]))
            .await
            .expect_err("a success has a status");
        let hold = err.downcast_ref::<BlockHold>().expect("a hold");
        assert_eq!(hold.reason, "emission-schema-hold", "{err:#}");
        let block = read_fallible_capture(encode_status_records(&[other_extrinsic]))
            .await
            .expect("an unapplied candidate is skipped")
            .expect("candidate is present in the block body");
        assert!(block.candidates.is_empty());
    }

    #[tokio::test]
    async fn block_reader_holds_when_applied_hash_does_not_match_transaction() {
        let mut applied = captured_applied_status_record();
        assert_eq!(&applied[..7], &[0, 4, 0, 0, 0, 5, 2]);
        applied[7] ^= 1; // First byte of TxAppliedDetails.tx_hash.
        let err = read_fallible_capture(encode_status_records(&[applied]))
            .await
            .expect_err("a different transaction's status must hold the block");
        let hold = err.downcast_ref::<BlockHold>().expect("typed block hold");
        assert_eq!(hold.height, 1);
        assert_eq!(hold.reason, "contract-tx-undecodable");
        assert!(format!("{:#}", hold.cause).contains("hash does not match"));
    }

    fn capture_output_dir(value: &str) -> anyhow::Result<PathBuf> {
        anyhow::ensure!(
            !value.is_empty(),
            "MIDNIGHT_CAPTURE_OUT_DIR must not be empty"
        );
        Ok(PathBuf::from(value))
    }

    fn write_new_capture(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?
            .write_all(bytes)
    }

    fn fresh_capture_test_dir() -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "mpc-chain-midnight-capture-path-test-{}",
            std::process::id()
        ));
        for suffix in 0..1024 {
            let candidate = base.with_extension(suffix.to_string());
            match std::fs::create_dir(&candidate) {
                Ok(()) => return candidate,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create capture path test directory: {err}"),
            }
        }
        panic!("could not allocate a capture path test directory");
    }

    #[test]
    fn capture_path_rejects_an_empty_output_directory() {
        let err = capture_output_dir("").expect_err("an empty output path must be rejected");

        assert!(
            err.to_string().contains("must not be empty"),
            "unexpected empty-path error: {err:#}"
        );
    }

    #[test]
    fn capture_path_refuses_an_existing_target_without_changing_it() {
        let output_dir = fresh_capture_test_dir();
        let target = output_dir.join("tx-42-7.mn");
        let original = b"existing capture that must survive";
        std::fs::write(&target, original).expect("seed existing capture");

        let err = write_new_capture(&target, b"replacement")
            .expect_err("an existing capture target must be refused");

        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(&target).expect("read preserved capture"),
            original
        );
        std::fs::remove_file(&target).expect("remove capture path test file");
        std::fs::remove_dir(&output_dir).expect("remove capture path test directory");
    }

    #[tokio::test]
    #[ignore = "capture tool: MIDNIGHT_NODE_URL, MIDNIGHT_CAPTURE_BLOCK, MIDNIGHT_CAPTURE_SINGLETON, MIDNIGHT_CAPTURE_OUT_DIR"]
    async fn capture_block_fixtures() {
        let node_url = std::env::var("MIDNIGHT_NODE_URL")
            .expect("MIDNIGHT_NODE_URL must name the capture node HTTP endpoint")
            .parse()
            .expect("MIDNIGHT_NODE_URL must be a URL");
        let height = std::env::var("MIDNIGHT_CAPTURE_BLOCK")
            .expect("MIDNIGHT_CAPTURE_BLOCK must name one capture height")
            .parse::<u64>()
            .expect("MIDNIGHT_CAPTURE_BLOCK must be a u64");
        let singleton_hex = std::env::var("MIDNIGHT_CAPTURE_SINGLETON")
            .expect("MIDNIGHT_CAPTURE_SINGLETON must be 32 bytes of hex")
            .trim_start_matches("0x")
            .to_ascii_lowercase();
        let singleton: [u8; 32] = hex::decode(&singleton_hex)
            .expect("MIDNIGHT_CAPTURE_SINGLETON must be hex")
            .try_into()
            .expect("MIDNIGHT_CAPTURE_SINGLETON must be exactly 32 bytes");
        let output_dir = capture_output_dir(
            &std::env::var("MIDNIGHT_CAPTURE_OUT_DIR")
                .expect("MIDNIGHT_CAPTURE_OUT_DIR must name the fixture output directory"),
        )
        .expect("MIDNIGHT_CAPTURE_OUT_DIR must name a non-empty fixture output directory");
        std::fs::create_dir_all(&output_dir).expect("create capture output directory");

        let config = crate::config::MidnightConfig {
            node_url,
            // Unread: the capture takes the node's word for the block.
            trusted_block_hash: BlockHash::from_bytes([0; 32]),
            central_address: MidnightAddress::from_bytes(singleton),
            // Unread: the capture reads only the singleton's calls.
            responder_address: MidnightAddress::from_bytes([0; 32]),
            publisher: Default::default(),
            rpc: Default::default(),
            indexer: Default::default(),
        };
        let client = subxt::client::OnlineClient::<SubstrateConfig>::from_rpc_client(
            connect_http(&config).expect("build the capture client"),
        )
        .await
        .expect("connect to capture node");
        let legacy = subxt::backend::legacy::LegacyRpcMethods::<SubstrateConfig>::new(
            connect_http(&config).expect("build the capture client"),
        );
        let block_hash = legacy
            .chain_get_block_hash(Some(height.into()))
            .await
            .expect("resolve capture block")
            .expect("the capture block exists");
        let block = client
            .blocks()
            .at(block_hash)
            .await
            .expect("read capture block");
        let extrinsics = block.extrinsics().await.expect("read capture block body");

        let mut captured = 0usize;
        for found in extrinsics.find::<SendMnTransaction>() {
            let found = found.expect("decode send_mn_transaction from live metadata");
            if !found
                .value
                .midnight_tx
                .windows(singleton.len())
                .any(|window| window == singleton)
            {
                continue;
            }

            let extrinsic_index = found.details.index();
            let path = output_dir.join(format!("tx-{height}-{extrinsic_index}.mn"));
            let events = found.details.events().await.expect("read extrinsic events");
            let applied = events
                .find_first::<TxApplied>()
                .expect("decode TxApplied from live metadata");
            let TxApplied(details) =
                applied.expect("capture candidate must have a supported TxApplied status");
            let status = "TxApplied";
            let status_hash = details.tx_hash;
            let contract_calls = events
                .find::<CaptureContractCall>()
                .map(|call| {
                    let CaptureContractCall(details) =
                        call.expect("decode ContractCall from live metadata");
                    assert_eq!(
                        details.tx_hash, status_hash,
                        "ContractCall and status must name the same ledger transaction"
                    );
                    format!("0x{}", hex::encode(details.contract_address))
                })
                .collect::<Vec<_>>();
            write_new_capture(&path, &found.value.midnight_tx)
                .expect("create new transaction fixture without replacing an existing capture");

            println!(
                "capture block={height} hash={} extrinsic_index={extrinsic_index} \
                 status={status} tx_hash=0x{} contract_calls={contract_calls:?} file={}",
                BlockHash::from(block_hash),
                hex::encode(status_hash),
                path.display()
            );
            captured += 1;
        }
        assert!(
            captured > 0,
            "capture block contains no singleton candidate"
        );

        if let Ok(caller_hex) = std::env::var("MIDNIGHT_CAPTURE_CALLER") {
            let caller_hex = caller_hex.trim_start_matches("0x").to_ascii_lowercase();
            let caller: [u8; 32] = hex::decode(&caller_hex)
                .expect("MIDNIGHT_CAPTURE_CALLER must be hex")
                .try_into()
                .expect("MIDNIGHT_CAPTURE_CALLER must be exactly 32 bytes");
            let progress = Arc::new(Progress::new(config.trusted_block_hash, None));
            let rpc = MidnightRpc::new(&config, SharedBackoff::new(), Default::default(), progress)
                .expect("build the capture client");
            let caller_state = rpc
                .contract_state(&MidnightAddress::from_bytes(caller), &block_hash.into())
                .await
                .expect("read caller state at capture block")
                .expect("caller contract must exist at capture block");
            let caller_path = output_dir.join(format!("caller-post-state-{height}.mn"));

            write_new_capture(&caller_path, &caller_state)
                .expect("create new caller state fixture without replacing an existing capture");

            println!(
                "capture block={height} caller_state={}",
                caller_path.display()
            );
        }
    }

    const HEAD: &str = "chain_getFinalizedHead";
    const HEADER: &str = "chain_getHeader";
    const BLOCK: &str = "chain_getBlock";
    const FINALITY: &str = "grandpa_proveFinality";
    const STATE: &str = "state_getReadProof";

    /// Four authorities, and `blocks` empty blocks after genesis.
    fn empty_chain(blocks: usize) -> TestChain {
        let mut chain = TestChain::new(&[(1, 1), (2, 1), (3, 1), (4, 1)]);
        chain.push_empty(blocks);
        chain
    }

    async fn emissions(rpc: &MidnightRpc, block: &BlockRef) -> anyhow::Result<bool> {
        let found = rpc.block_emissions(block, &addr(0xab), &addr(0xcd)).await?;
        Ok(found.is_some())
    }

    /// An empty block costs its read, and a new head one finality proof. The trusted
    /// block costs two reads once, and a standing head nothing more.
    #[tokio::test]
    async fn an_empty_block_costs_one_proof_and_one_read() {
        let node = TestNode::start(empty_chain(1)).await;
        let rpc = rpc_on(&node, attempts(0));
        let head = rpc.finalized_block_ref().await.unwrap();
        assert_eq!(head, node.block(1));
        assert!(!emissions(&rpc, &head).await.unwrap());
        assert_eq!(node.take_calls(), [HEADER, STATE, HEAD, FINALITY, BLOCK]);

        assert_eq!(rpc.finalized_block_ref().await.unwrap(), head);
        assert_eq!(node.take_calls(), [HEAD]);

        node.update(|chain| chain.push_empty(3));
        assert_eq!(rpc.finalized_block_ref().await.unwrap(), node.block(4));
        assert_eq!(node.take_calls(), [HEAD, FINALITY, BLOCK]);
        for number in 2..=4 {
            let block = rpc.block_ref_at(number).await.unwrap();
            assert_eq!(block, node.block(number as usize));
            assert!(!emissions(&rpc, &block).await.unwrap());
        }
        assert_eq!(node.take_calls(), [BLOCK; 2], "block 2 came with the proof");
    }

    /// A block with a protocol call costs one proof of its state, and a runtime not seen
    /// before one header and one proof of its code.
    #[tokio::test]
    async fn a_candidate_block_costs_one_state_proof_more() {
        let mut chain = captured_fallible_chain();
        let traffic = chain.tip().clone();
        chain.push(Contents {
            extrinsics: traffic.extrinsics.clone(),
            events: traffic.state.get(&storage_key("System", "Events")).cloned(),
            ..Default::default()
        });
        let node = TestNode::start(chain).await;
        let rpc = rpc_on(&node, attempts(0));
        rpc.finalized_block_ref().await.unwrap();
        node.take_calls();
        // Block 1 came with the finality proof.
        for (number, calls) in [
            (1, [STATE, HEADER, STATE].as_slice()),
            (2, [BLOCK, STATE].as_slice()),
        ] {
            let block = rpc.block_ref_at(number).await.unwrap();
            assert!(!fallible_emissions(&rpc, &block).await.unwrap().is_empty());
            assert_eq!(node.take_calls(), calls, "block {number}");
        }
    }

    /// A block read again, as a retry makes, is fetched again and checked again.
    #[tokio::test]
    async fn the_kept_head_block_serves_that_head_once() {
        let node = TestNode::start(empty_chain(1)).await;
        let rpc = rpc_on(&node, attempts(0));
        let head = rpc.finalized_block_ref().await.unwrap();
        node.take_calls();
        emissions(&rpc, &head).await.unwrap();
        assert_eq!(node.take_calls(), [""; 0]);
        emissions(&rpc, &head).await.unwrap();
        assert_eq!(node.take_calls(), [BLOCK]);
    }

    /// A head whose block cannot be read is verified by its header after one try, whatever
    /// the retry budget; its block is fetched when it is processed.
    #[tokio::test]
    async fn a_head_whose_block_read_fails_is_read_by_its_header() {
        for missing in [false, true] {
            let node = TestNode::start(empty_chain(1)).await;
            if missing {
                node.lie(BLOCK, |_, _, _| Value::Null);
            } else {
                node.refuse(BLOCK, &[500]);
            }
            let rpc = rpc_on(&node, attempts(3));
            let head = rpc.finalized_block_ref().await.unwrap();
            assert_eq!(head, node.block(1));
            let expected = [HEADER, STATE, HEAD, FINALITY, BLOCK, HEADER];
            assert_eq!(node.take_calls(), expected);

            let processed = emissions(&rpc, &head).await;
            match processed {
                Ok(_) => assert_eq!(node.take_calls(), [BLOCK]),
                Err(error) => {
                    assert!(missing && error.is::<BlockMissing>(), "{error:#}");
                    assert_eq!(node.take_calls(), [BLOCK; 2]);
                }
            }
        }
    }

    /// Each read is reattempted alone when the gate's window ends: a 403 neither repeats
    /// the reads before it nor reaches the header fallback nor spends a retry.
    #[tokio::test]
    async fn a_throttled_read_reattempts_alone_and_charges_its_window() {
        for throttled in [HEADER, STATE, HEAD, FINALITY, BLOCK] {
            let node = TestNode::start(empty_chain(1)).await;
            node.refuse(throttled, &[403]);
            let gate = SharedBackoff::with_cooldowns(
                Duration::from_millis(100),
                Duration::from_millis(200),
            );
            let parked_ms = Arc::new(AtomicU64::new(0));
            let rpc = rpc_with(&node, attempts(0), gate, parked_ms.clone());

            let head = tokio::time::timeout(Duration::from_secs(5), rpc.finalized_block_ref())
                .await
                .expect("the gate-paced reattempt stays bounded")
                .expect("the throttled read reattempts until it succeeds");

            assert_eq!(head, node.block(1));
            let expected: Vec<_> = [HEADER, STATE, HEAD, FINALITY, BLOCK]
                .into_iter()
                .flat_map(|method| vec![method; if method == throttled { 2 } else { 1 }])
                .collect();
            assert_eq!(node.take_calls(), expected);
            let parked = parked_ms.load(Ordering::SeqCst);
            assert!(parked >= 50, "{throttled} charged {parked} ms");
        }
    }

    async fn fallible_emissions(
        rpc: &MidnightRpc,
        block: &BlockRef,
    ) -> anyhow::Result<Vec<CandidateTransactionEmissions>> {
        let singleton = MidnightAddress::from_bytes(crate::test_utils::hex_32(CAPTURE_SINGLETON));
        let responder = MidnightAddress::from_bytes(ABSENT_RESPONDER);
        let found = rpc.block_emissions(block, &singleton, &responder).await?;
        Ok(found.expect("the block holds a candidate").candidates)
    }

    /// A finality proof over the size limit, and one the client does not even take in, are
    /// too large and not malformed or a failed read.
    #[tokio::test]
    async fn a_proof_over_a_limit_of_this_side_is_too_large() {
        let node = TestNode::start(empty_chain(1)).await;
        let rpc = rpc_on(&node, attempts(0));
        for bytes in [MAX_PROOF_BYTES + 1, 17 * 1024 * 1024] {
            let proof = hex_of(&vec![0; bytes]);
            node.lie(FINALITY, move |_, _, _| Value::String(proof.clone()));
            let answer = rpc.reads.finality_proof(1).await.unwrap();
            assert!(matches!(answer, FinalityAnswer::TooLarge), "{bytes} bytes");
        }
    }

    /// Ordinary failures before and after a 403 share one retry ladder, and the 403 takes
    /// no rung of it.
    #[tokio::test]
    async fn a_throttle_neither_spends_nor_resets_the_retry_budget() {
        for statuses in [[403, 500, 500, 500], [500, 403, 500, 500]] {
            let node = TestNode::start(captured_fallible_chain()).await;
            let rpc = rpc_on(&node, attempts(2));
            let head = rpc.finalized_block_ref().await.unwrap();
            node.take_calls();
            node.refuse(STATE, &statuses);

            let error =
                tokio::time::timeout(Duration::from_secs(10), fallible_emissions(&rpc, &head))
                    .await
                    .expect("the exhausted ladder stays bounded")
                    .expect_err("the standing 500s exhaust the ladder");

            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("exhausted after 3 attempts"),
                "{rendered}"
            );
            assert!(rendered.contains("midnight state proof"), "{rendered}");
            assert!(error.downcast_ref::<BlockHold>().is_none(), "{rendered}");
            assert_eq!(node.take_calls(), [STATE; 4], "{statuses:?}");
        }
    }
}
