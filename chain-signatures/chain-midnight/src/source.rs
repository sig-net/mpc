//! The node reads the indexer consumes: the [`ChainSource`] seam and its subxt implementation.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use crate::config::MidnightConfig;
use crate::emissions::ContractCallEmissions;
use crate::reader::Node;
use crate::rpc::reader::{BlockRef, MidnightRpc};
use crate::state::decode_contract_state;
use crate::types::{BlockHash, LedgerTxHash, MidnightAddress};
use mpc_chain_integration_core::utils::retry::SharedBackoff;

use async_trait::async_trait;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockProofSeed {
    pub reported_genesis_hash: [u8; 32],
    pub reported_block_number: u64,
    pub reported_block_hash: [u8; 32],
    pub singleton_address: [u8; 32],
    pub responder_address: [u8; 32],
    pub scale_header: Vec<u8>,
    pub scale_body: Vec<Vec<u8>>,
    pub scale_system_events: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CandidateTransactionEmissions {
    /// The ledger transaction whose execution emitted the calls.
    pub ledger_tx_hash: LedgerTxHash,
    pub extrinsic_index: u32,
    /// `TxPartialSuccess`: any fallible phase of either contract's calls may have
    /// rolled back.
    pub partial_success: bool,
    /// Calls to the singleton, where clients notify their requests.
    pub singleton_calls: Vec<ContractCallEmissions>,
    /// Calls to the responder, where responses are posted.
    pub responder_calls: Vec<ContractCallEmissions>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockEmissions {
    /// The block's timestamp inherent (`Timestamp::set`), unix ms, if it decodes.
    pub block_time_ms: Option<u64>,
    pub proof_seed: BlockProofSeed,
    pub candidates: Vec<CandidateTransactionEmissions>,
}

/// What a contract-state read found.
pub(crate) enum ContractState {
    Tree(Node),
    /// Not present at that block.
    Absent,
    /// The node served bytes that did not deserialize.
    Undecodable(anyhow::Error),
}

/// The node reads `run()` consumes, as a test seam.
#[async_trait]
pub(crate) trait ChainSource: Send + Sync {
    async fn finalized_head(&self) -> anyhow::Result<BlockRef>;
    async fn block_at(&self, number: u64) -> anyhow::Result<BlockRef>;
    async fn block_emissions(
        &self,
        block: &BlockRef,
        singleton: &MidnightAddress,
        responder: &MidnightAddress,
    ) -> anyhow::Result<Option<BlockEmissions>>;
    /// The decoded state tree of `address` at `at_hash`.
    async fn contract_state_tree(
        &self,
        address: &MidnightAddress,
        at_hash: &BlockHash,
    ) -> anyhow::Result<ContractState>;
}

pub(crate) struct LiveSource {
    rpc: MidnightRpc,
}

impl LiveSource {
    pub(crate) async fn connect(
        config: &MidnightConfig,
        gate: SharedBackoff,
        parked_ms: Arc<AtomicU64>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            rpc: MidnightRpc::connect(config, gate, parked_ms).await?,
        })
    }
}

#[async_trait]
impl ChainSource for LiveSource {
    async fn finalized_head(&self) -> anyhow::Result<BlockRef> {
        self.rpc.finalized_block_ref().await
    }

    async fn block_at(&self, number: u64) -> anyhow::Result<BlockRef> {
        self.rpc.block_ref_at(number).await
    }

    async fn block_emissions(
        &self,
        block: &BlockRef,
        singleton: &MidnightAddress,
        responder: &MidnightAddress,
    ) -> anyhow::Result<Option<BlockEmissions>> {
        self.rpc.block_emissions(block, singleton, responder).await
    }

    async fn contract_state_tree(
        &self,
        address: &MidnightAddress,
        at_hash: &BlockHash,
    ) -> anyhow::Result<ContractState> {
        match self.rpc.contract_state(address, at_hash).await? {
            None => Ok(ContractState::Absent),
            Some(state) => Ok(match decode_contract_state(&state) {
                Ok(tree) => ContractState::Tree(tree),
                Err(err) => ContractState::Undecodable(err),
            }),
        }
    }
}
