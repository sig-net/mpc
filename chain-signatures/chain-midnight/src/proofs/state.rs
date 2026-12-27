//! What a verified header commits to: its extrinsics, and entries of its state through a
//! read proof.

use anyhow::{Context as _, anyhow};
use sp_core::Blake2Hasher;
use sp_trie::{LayoutV1, MemoryDB, StorageProof, TrieConfiguration as _};
use subxt::utils::H256;

use super::{Header, ProofError};

/// Midnight hashes state and extrinsics with trie layout 1. Only the extrinsics of blocks
/// from runtimes with `system_version` 1, which its networks left before they had a protocol
/// contract, use layout 0; those bodies are refused.
type Layout = LayoutV1<Blake2Hasher>;

/// Extrinsics in one block. Midnight's hold a handful; the root of millions of made-up
/// ones would take a gigabyte.
const MAX_EXTRINSICS: usize = 65_536;

/// Nodes in one read proof. A proof of the few keys read here has tens of nodes.
const MAX_PROOF_NODES: usize = 1024;

/// A `System` or `Grandpa` storage value's key.
pub(crate) fn storage_key(pallet: &str, entry: &str) -> Vec<u8> {
    use sp_crypto_hashing::twox_128;
    [twox_128(pallet.as_bytes()), twox_128(entry.as_bytes())].concat()
}

/// Checks that `extrinsics`, each with its length prefix, are the whole body of `header`.
pub(crate) fn verify_body(header: &Header, extrinsics: &[Vec<u8>]) -> Result<(), ProofError> {
    let mismatch = |detail| ProofError::BodyMismatch {
        number: header.number,
        detail,
    };
    if extrinsics.len() > MAX_EXTRINSICS {
        return Err(mismatch(format!("it has {} extrinsics", extrinsics.len())));
    }
    let served = H256(Layout::ordered_trie_root(extrinsics).0);
    if served != header.extrinsics_root {
        return Err(mismatch(format!(
            "the header has the extrinsics root {:?}, the {} served extrinsics have {served:?}",
            header.extrinsics_root,
            extrinsics.len()
        )));
    }
    Ok(())
}

/// `sp-trie`'s error, which implements [`std::error::Error`] only with the crate's `std`
/// feature.
#[derive(Debug, thiserror::Error)]
#[error("{0:?}")]
struct TrieReadError(Box<sp_trie::TrieError<Layout>>);

/// Reads entries of the state under a verified state root from the trie nodes of a
/// `state_getReadProof` answer.
pub(crate) struct StateProof {
    nodes: MemoryDB<Blake2Hasher>,
    root: sp_core::H256,
}

impl StateProof {
    pub(crate) fn new(state_root: H256, nodes: Vec<Vec<u8>>) -> Result<Self, ProofError> {
        if nodes.len() > MAX_PROOF_NODES {
            return Err(ProofError::StateProofInvalid(anyhow!(
                "{} nodes",
                nodes.len()
            )));
        }
        Ok(Self {
            nodes: StorageProof::new(nodes).into_memory_db(),
            root: state_root.0.into(),
        })
    }

    /// The value at `key`, or `None` when the proof shows there is none.
    pub(crate) fn read(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ProofError> {
        sp_trie::read_trie_value::<Layout, _>(&self.nodes, &self.root, key, None, None)
            .map_err(TrieReadError)
            .with_context(|| format!("key {}", hex::encode(key)))
            .map_err(ProofError::StateProofInvalid)
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{state_nodes, unhex};
    use super::*;
    use crate::proofs::{header_hash, verify_header};
    use std::collections::BTreeMap;

    fn preview_block() -> (Header, serde_json::Value) {
        let block: serde_json::Value =
            serde_json::from_str(include_str!("../../fixtures/preview-block-648658.json")).unwrap();
        let header = serde_json::from_value(block["header"].clone()).unwrap();
        (header, block)
    }

    fn list(value: &serde_json::Value) -> Vec<Vec<u8>> {
        value.as_array().unwrap().iter().map(unhex).collect()
    }

    #[test]
    fn a_preview_header_commits_to_its_body_and_its_events() {
        let (header, block) = preview_block();
        let hash = header_hash(&header);
        assert_eq!(serde_json::json!(hash), block["finalizedHead"]);
        verify_header(&header, hash, 648_658).unwrap();

        let extrinsics = list(&block["extrinsics"]);
        verify_body(&header, &extrinsics).unwrap();
        let mut altered = extrinsics.clone();
        altered[0][5] ^= 1;
        let mut reordered = extrinsics.clone();
        reordered.reverse();
        let shorter = extrinsics[1..].to_vec();
        for wrong in [altered, reordered, shorter, vec![]] {
            let error = verify_body(&header, &wrong).unwrap_err();
            assert_eq!(error.reason(), "body-mismatch");
        }
        // Both roots, so one log line tells an old trie layout from a wrong body.
        let empty = H256(Layout::ordered_trie_root([[0u8; 0]; 0]).0);
        assert_eq!(
            verify_body(&header, &[]).unwrap_err().to_string(),
            format!(
                "the body of block 648658 does not match its header: the header has the \
                 extrinsics root {:?}, the 0 served extrinsics have {empty:?}",
                header.extrinsics_root
            )
        );

        let state = StateProof::new(header.state_root, list(&block["stateProof"])).unwrap();
        let events = state.read(&storage_key("System", "Events")).unwrap();
        assert_eq!(events, Some(unhex(&block["systemEvents"])));
    }

    #[test]
    fn a_body_of_too_many_extrinsics_is_refused_unhashed() {
        let (mut header, _) = preview_block();
        let body = |count| vec![Vec::new(); count];
        header.extrinsics_root = Layout::ordered_trie_root(body(MAX_EXTRINSICS)).0.into();
        verify_body(&header, &body(MAX_EXTRINSICS)).unwrap();
        let crowded = body(MAX_EXTRINSICS + 1);
        header.extrinsics_root = Layout::ordered_trie_root(&crowded).0.into();
        assert!(verify_body(&header, &crowded).is_err());
    }

    #[test]
    fn a_header_is_checked_against_its_hash_and_number() {
        let (header, _) = preview_block();
        let hash = header_hash(&header);
        let mut altered = header.clone();
        altered.state_root = H256::zero();
        for (header, number) in [(&altered, 648_658), (&header, 648_657)] {
            let error = verify_header(header, hash, number).unwrap_err();
            assert_eq!(error.reason(), "header-mismatch");
        }
    }

    #[test]
    fn a_state_proof_shows_values_and_their_absence_and_nothing_else() {
        // The long value is stored in its own node, as events and code are.
        let entries: BTreeMap<_, _> = [
            (b"alpha".to_vec(), vec![1; 4]),
            (b"alphabet".to_vec(), vec![2; 400]),
            (b"beta".to_vec(), vec![3; 40]),
        ]
        .into();
        let (root, nodes) = state_nodes(&entries);
        let state = StateProof::new(root, nodes.clone()).unwrap();
        for (key, value) in &entries {
            assert_eq!(state.read(key).unwrap().as_ref(), Some(value));
        }
        assert_eq!(state.read(b"alp").unwrap(), None);
        assert_eq!(state.read(b"gamma").unwrap(), None);

        let fails = |root, nodes, key: &[u8]| {
            let error = StateProof::new(root, nodes)
                .and_then(|state| state.read(key))
                .unwrap_err();
            assert_eq!(error.reason(), "state-proof-invalid");
            anyhow::Error::from(error)
        };
        let unread = |error: anyhow::Error| {
            assert!(error.chain().any(|cause| cause.is::<TrieReadError>()));
            assert!(format!("{error:#}").contains(": key "), "{error:#}");
        };
        let long = nodes.iter().position(|node| node.len() == 400).unwrap();
        let mut trimmed = nodes.clone();
        trimmed.remove(long);
        unread(fails(root, trimmed, b"alphabet"));
        let mut altered = nodes.clone();
        altered[long][0] ^= 1;
        unread(fails(root, altered, b"alphabet"));
        unread(fails(root, vec![], b"alpha"));
        unread(fails(H256::repeat_byte(1), nodes.clone(), b"alpha"));

        let mut crowded = nodes;
        crowded.resize(MAX_PROOF_NODES, vec![0]);
        let state = StateProof::new(root, crowded.clone()).unwrap();
        assert_eq!(state.read(b"alpha").unwrap(), Some(vec![1; 4]));
        crowded.push(vec![0]);
        let error = fails(root, crowded, b"alpha");
        assert!(format!("{error:#}").ends_with(": 1025 nodes"), "{error:#}");
    }

    #[test]
    fn storage_keys_match_the_ones_preview_was_read_at() {
        for (entry, key) in [
            (
                "Authorities",
                "5f9cc45b7a00c5899361e1c6099678dc5e0621c4869aa60c02be9adcc98a0d1d",
            ),
            (
                "CurrentSetId",
                "5f9cc45b7a00c5899361e1c6099678dc8a2d09463effcc78a22d75b9cb87dffc",
            ),
        ] {
            assert_eq!(hex::encode(storage_key("Grandpa", entry)), key);
        }
    }
}
