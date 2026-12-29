//! Response domain types returned by [`crate::client::TronHttp`].
//!
//! Receipt fields mirror java-tron's `TransactionInfo`/`ResourceReceipt`
//! JSON (protocol/core/Tron.proto@4e8389f).

use alloy::primitives::{B256, Bytes, Log, LogData};

use anyhow::{Context, bail};
use mpc_chain_integration_core::ExtractionFailure;
use mpc_evm_common::{TraceOutput, build_serialized_output, is_contract_call};
use mpc_primitives::{BidirectionalTx, ChainConfig as _, ExecutionOutcome};
use mpc_tron_wire::pb::RawTransaction;

pub use mpc_tron_wire::NowBlock;

/// Outcome of `broadcasttransaction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastOutcome {
    /// Accepted into the mempool
    Accepted,
    /// `DUP_TRANSACTION_ERROR`: a transaction with this txID is already
    /// known to the node — success for a relayer that rebroadcasts.
    AlreadyKnown,
    /// Terminal rejection, retrying identical bytes cannot succeed.
    Rejected { code: String, message: String },
}

/// Receipt from the solidity router; presence means executed and final.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TronReceipt {
    pub id: B256,
    pub block_number: u64,
    pub block_timestamp: u64,
    /// Total fee in sun.
    pub fee: u64,
    /// Top-level `result` — `TransactionInfo.code` (SUCESS|FAILED); proto3
    /// omits the zero `SUCESS`, so java-tron prints it only on failure.
    pub result: Option<String>,
    /// `receipt.result` — `ResourceReceipt`'s contractResult, printed on
    /// every executed receipt.
    pub receipt_result: Option<String>,
    /// `contractResult` — the top call's return data; internal calls
    /// never append (TRE-pinned; core/Tron.proto:467). Absent on plain
    /// transfer-style triggers.
    pub contract_result: Vec<Vec<u8>>,
    /// Revert reason, hex-decoded when present.
    pub res_message: Option<String>,
    pub logs: Vec<TronLog>,
}

/// What a solidified receipt attests about execution: classification
/// only, no policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TronExecutionResult {
    Succeeded,
    Failed,
}

impl TronReceipt {
    /// Verdict strings are two enums (Tron.proto@4e8389f): top-level `result`
    /// (`TransactionInfo.code`) and `receipt.result` (`contractResult`).
    /// Every non-success member attests failure; `DEFAULT` (proto3 zero)
    /// and unknown strings attest nothing — error, keep polling.
    pub fn execution_result(&self) -> anyhow::Result<TronExecutionResult> {
        let result = self
            .result
            .as_deref()
            .or(self.receipt_result.as_deref())
            .context("receipt carries no execution result field")?;
        match result {
            // `SUCESS` is code's spelling, `SUCCESS` is contractResult's.
            "SUCESS" | "SUCCESS" => Ok(TronExecutionResult::Succeeded),
            "FAILED"
            | "REVERT"
            | "BAD_JUMP_DESTINATION"
            | "OUT_OF_MEMORY"
            | "PRECOMPILED_CONTRACT"
            | "STACK_TOO_SMALL"
            | "STACK_TOO_LARGE"
            | "ILLEGAL_OPERATION"
            | "STACK_OVERFLOW"
            | "OUT_OF_ENERGY"
            | "OUT_OF_TIME"
            | "JVM_STACK_OVER_FLOW"
            | "UNKNOWN"
            | "TRANSFER_FAILED"
            | "INVALID_CODE" => Ok(TronExecutionResult::Failed),
            "DEFAULT" => bail!("unset execution result"),
            other => bail!("unclassifiable execution result {other:?}"),
        }
    }

    /// The attested outcome from the request's own schemas:
    /// `contractResult[0]` is the top call's return data — the bytes
    /// EVM's `callTracer` top frame yields (bidirectional-tron §5). The consumer
    /// parks a [`ExtractionFailure::Terminal`] as
    /// [`ExecutionOutcome::ExtractionFailed`].
    pub fn execution_outcome(
        &self,
        tx: &BidirectionalTx,
    ) -> Result<ExecutionOutcome, ExtractionFailure> {
        match self
            .execution_result()
            .map_err(ExtractionFailure::Retryable)?
        {
            TronExecutionResult::Failed => Ok(ExecutionOutcome::Failed),
            TronExecutionResult::Succeeded => self
                .extract_output(tx)
                .map(|output| ExecutionOutcome::Success { output }),
        }
    }

    fn extract_output(&self, tx: &BidirectionalTx) -> Result<Vec<u8>, ExtractionFailure> {
        RawTransaction::parse(&tx.serialized_transaction)
            .and_then(|raw| raw.calldata())
            .and_then(|calldata| {
                let trace = match self.contract_result.first() {
                    Some(data) => TraceOutput::Output(Bytes::from(data.clone())),
                    None => TraceOutput::NoReturnData,
                };
                build_serialized_output(
                    is_contract_call(&calldata),
                    &tx.output_deserialization_schema,
                    trace,
                    tx.source_chain.respond_encoding(),
                    &tx.respond_serialization_schema,
                )
            })
            .map_err(ExtractionFailure::Terminal)
    }
}

/// Receipt logs, EVM-shaped
pub type TronLog = Log<LogData>;

/// One solidified block's absence-scan surface.
#[derive(Debug, Clone)]
pub struct SolidifiedBlock {
    pub number: u64,
    pub timestamp: i64,
    /// The reference slice derived from the block ID (bytes 8..16).
    pub ref_slice: [u8; 8],
    pub txids: Vec<[u8; 32]>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{schema_carrying_tx, watcher_tx};

    fn receipt(result: Option<&str>, receipt_result: Option<&str>) -> TronReceipt {
        TronReceipt {
            id: B256::ZERO,
            block_number: 1,
            block_timestamp: 1,
            fee: 0,
            result: result.map(str::to_string),
            receipt_result: receipt_result.map(str::to_string),
            contract_result: Vec::new(),
            res_message: None,
            logs: vec![],
        }
    }

    fn receipt_returning(data: Vec<Vec<u8>>) -> TronReceipt {
        let mut r = receipt(Some("SUCCESS"), None);
        r.contract_result = data;
        r
    }

    /// Every member of both vendor enums (Tron.proto@4e8389f), in both
    /// carrier fields, gets a deliberate verdict.
    #[test]
    fn execution_result_classifies_every_vendor_member() {
        let cases = [
            ("SUCESS", TronExecutionResult::Succeeded),
            ("SUCCESS", TronExecutionResult::Succeeded),
            ("FAILED", TronExecutionResult::Failed),
            ("REVERT", TronExecutionResult::Failed),
            ("BAD_JUMP_DESTINATION", TronExecutionResult::Failed),
            ("OUT_OF_MEMORY", TronExecutionResult::Failed),
            ("PRECOMPILED_CONTRACT", TronExecutionResult::Failed),
            ("STACK_TOO_SMALL", TronExecutionResult::Failed),
            ("STACK_TOO_LARGE", TronExecutionResult::Failed),
            ("ILLEGAL_OPERATION", TronExecutionResult::Failed),
            ("STACK_OVERFLOW", TronExecutionResult::Failed),
            ("OUT_OF_ENERGY", TronExecutionResult::Failed),
            ("OUT_OF_TIME", TronExecutionResult::Failed),
            ("JVM_STACK_OVER_FLOW", TronExecutionResult::Failed),
            ("UNKNOWN", TronExecutionResult::Failed),
            ("TRANSFER_FAILED", TronExecutionResult::Failed),
            ("INVALID_CODE", TronExecutionResult::Failed),
        ];
        for (value, expected) in cases {
            for (carrier, receipt) in [
                ("result", receipt(Some(value), None)),
                ("receipt.result", receipt(None, Some(value))),
            ] {
                assert_eq!(
                    receipt.execution_result().unwrap(),
                    expected,
                    "{carrier}={value}"
                );
            }
        }
    }

    #[test]
    fn unset_or_unknown_result_is_an_error() {
        // contractResult's proto3 zero value attests nothing.
        assert!(receipt(None, Some("DEFAULT")).execution_result().is_err());
        let err = receipt(None, Some("WEIRD")).execution_result().unwrap_err();
        assert!(format!("{err:#}").contains("unclassifiable"), "{err:#}");
        let err = receipt(None, None).execution_result().unwrap_err();
        assert!(
            format!("{err:#}").contains("no execution result"),
            "{err:#}"
        );
    }

    /// The policy mapping every consumer of a receipt agrees on.
    #[test]
    fn execution_outcome_maps_schema_policy() {
        let failed = receipt(Some("REVERT"), None);
        assert!(matches!(
            failed.execution_outcome(&watcher_tx(1).2).unwrap(),
            ExecutionOutcome::Failed
        ));
        let succeeded = receipt(Some("SUCCESS"), None);
        assert!(matches!(
            succeeded.execution_outcome(&watcher_tx(1).2).unwrap(),
            ExecutionOutcome::Success { output } if output == [0, 0]
        ));

        // contractResult[0] decoded and re-serialized: the version bytes, then Borsh `false`.
        let returning = receipt_returning(vec![vec![0u8; 32]]);
        assert!(matches!(
            returning
                .execution_outcome(&schema_carrying_tx(1).2)
                .unwrap(),
            ExecutionOutcome::Success { output } if output == [0, 0, 0]
        ));
        // Deterministic against immutable data: Terminal, not Retryable.
        let undecodable = receipt_returning(vec![vec![0u8; 2]]);
        let err = undecodable
            .execution_outcome(&schema_carrying_tx(1).2)
            .unwrap_err();
        assert!(matches!(err, ExtractionFailure::Terminal(_)));
        let err = receipt(None, None)
            .execution_outcome(&watcher_tx(1).2)
            .unwrap_err();
        assert!(matches!(err, ExtractionFailure::Retryable(_)));
    }

    /// Only failure prints both (top-level FAILED, nested member) — never
    /// disagreeing; the synthetic clash still pins which carrier wins.
    #[test]
    fn top_level_result_outranks_receipt_result() {
        let both = receipt(Some("REVERT"), Some("SUCCESS"));
        assert_eq!(
            both.execution_result().unwrap(),
            TronExecutionResult::Failed
        );
    }
}
