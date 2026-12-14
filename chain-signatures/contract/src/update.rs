use std::collections::HashSet;
use std::hash::Hash;

use crate::config::ProtocolConfig;
use crate::primitives::StorageKey;

use borsh::{self, BorshDeserialize, BorshSerialize};
use near_sdk::serde::{Deserialize, Serialize};
use near_sdk::store::IterableMap;
use near_sdk::{AccountId, Gas, NearToken, Promise, env};

#[derive(
    Copy,
    Clone,
    Default,
    Debug,
    BorshDeserialize,
    BorshSerialize,
    Serialize,
    Deserialize,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
)]
pub struct UpdateId(pub(crate) u64);

impl UpdateId {
    pub fn generate(&mut self) -> Self {
        let id = self.0;
        self.0 += 1;
        Self(id)
    }
}

impl From<u64> for UpdateId {
    fn from(id: u64) -> Self {
        Self(id)
    }
}

#[derive(Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub enum Update {
    Config(Box<ProtocolConfig>),
    Contract(Vec<u8>),
}

#[derive(BorshDeserialize, BorshSerialize, Clone, Debug, Default)]
pub struct ProposeUpdateArgs {
    pub code: Option<Vec<u8>>,
    pub config: Option<ProtocolConfig>,
}

#[derive(Debug, BorshSerialize, BorshDeserialize)]
struct UpdateEntry {
    updates: Vec<Update>,
    votes: HashSet<AccountId>,
    bytes_used: u128,
}

#[derive(Debug, BorshSerialize, BorshDeserialize)]
pub struct ProposedUpdates {
    entries: IterableMap<UpdateId, UpdateEntry>,
    id: UpdateId,
}

impl Default for ProposedUpdates {
    fn default() -> Self {
        Self {
            entries: IterableMap::new(StorageKey::ProposedUpdatesEntries),
            id: UpdateId::default(),
        }
    }
}

impl ProposedUpdates {
    pub fn required_deposit(code: &Option<Vec<u8>>, config: &Option<ProtocolConfig>) -> NearToken {
        required_deposit(bytes_used(code, config))
    }

    /// Propose an update given the new contract code and/or config.
    ///
    /// Returns Some(UpdateId) if the update was successfully proposed, otherwise None.
    pub fn propose(
        &mut self,
        code: Option<Vec<u8>>,
        config: Option<ProtocolConfig>,
    ) -> Option<UpdateId> {
        let bytes_used = bytes_used(&code, &config);
        let updates = match (code, config) {
            (Some(contract), Some(config)) => {
                vec![Update::Contract(contract), Update::Config(Box::new(config))]
            }
            (Some(contract), None) => vec![Update::Contract(contract)],
            (None, Some(config)) => vec![Update::Config(Box::new(config))],
            (None, None) => return None,
        };

        let id = self.id.generate();
        self.entries.insert(
            id,
            UpdateEntry {
                updates,
                votes: HashSet::new(),
                bytes_used,
            },
        );

        Some(id)
    }

    /// Vote for the update with the given id.
    ///
    /// Returns Some(votes) if the given [`UpdateId`] exists, otherwise None.
    pub fn vote(&mut self, id: &UpdateId, voter: AccountId) -> Option<&HashSet<AccountId>> {
        let entry = self.entries.get_mut(id)?;
        entry.votes.insert(voter);
        Some(&entry.votes)
    }

    fn remove(&mut self, id: &UpdateId) -> Option<UpdateEntry> {
        self.entries.remove(id)
    }

    pub fn do_update(&mut self, id: &UpdateId, gas: Gas) -> Option<Promise> {
        let entry = self.remove(id)?;

        let mut promise = Promise::new(env::current_account_id());
        for update in entry.updates {
            match update {
                Update::Config(config) => {
                    promise = promise.function_call(
                        "update_config",
                        serde_json::to_vec(&(&*config,)).unwrap(),
                        NearToken::from_near(0),
                        gas,
                    );
                }
                Update::Contract(code) => {
                    // deploy contract then do a `migrate` call to migrate state.
                    promise = promise.deploy_contract(code).function_call(
                        "migrate",
                        Vec::new(),
                        NearToken::from_near(0),
                        gas,
                    );
                }
            }
        }
        Some(promise)
    }
}

fn bytes_used(code: &Option<Vec<u8>>, config: &Option<ProtocolConfig>) -> u128 {
    let mut bytes_used = std::mem::size_of::<UpdateEntry>() as u128;

    // Assume a high max of 128 participant votes per update entry.
    bytes_used += 128 * std::mem::size_of::<AccountId>() as u128;

    if let Some(config) = config {
        let bytes = serde_json::to_vec(&config).unwrap();
        bytes_used += bytes.len() as u128;
    }
    if let Some(code) = code {
        bytes_used += code.len() as u128;
    }
    bytes_used
}

fn required_deposit(bytes_used: u128) -> NearToken {
    env::storage_byte_cost().saturating_mul(bytes_used)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Update` is Borsh-persisted in contract storage, so its wire format
    /// must not change when a variant payload is boxed (or otherwise
    /// refactored). Golden bytes: variant ordinal, then payload.
    #[test]
    fn update_wire_format_is_stable() {
        let config = ProtocolConfig {
            min_mine_triple_pairs: 1,
            min_mine_presignatures: 2,
            max_mine_generations: 3,
        };
        let mut config_bytes = Vec::new();
        BorshSerialize::serialize(&Update::Config(Box::new(config)), &mut config_bytes).unwrap();
        assert_eq!(
            config_bytes,
            vec![0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0],
            "Config variant ordinal 0 + three u32 LE fields"
        );
        let roundtripped = Update::try_from_slice(&config_bytes).unwrap();
        assert!(matches!(
            roundtripped,
            Update::Config(config) if *config == ProtocolConfig {
                min_mine_triple_pairs: 1,
                min_mine_presignatures: 2,
                max_mine_generations: 3,
            }
        ));

        let mut contract_bytes = Vec::new();
        BorshSerialize::serialize(&Update::Contract(vec![9, 8, 7]), &mut contract_bytes).unwrap();
        assert_eq!(
            contract_bytes,
            vec![1, 3, 0, 0, 0, 9, 8, 7],
            "Contract variant ordinal 1 + vec length + bytes"
        );

        // The serde (JSON-RPC) representation is likewise transparent
        // through the box: externally tagged, payload unchanged.
        let config_json = serde_json::to_string(&Update::Config(Box::new(ProtocolConfig {
            min_mine_triple_pairs: 1,
            min_mine_presignatures: 2,
            max_mine_generations: 3,
        })))
        .unwrap();
        // `ProtocolConfig`'s custom `Serialize` impl also emits the legacy
        // nested `protocol` shape; assert the head of the JSON plus a
        // roundtrip instead of pinning the whole legacy object here.
        assert!(
            config_json.starts_with(
                r#"{"Config":{"min_mine_triple_pairs":1,"min_mine_presignatures":2,"max_mine_generations":3"#
            ),
            "{config_json}"
        );
        let contract_json = serde_json::to_string(&Update::Contract(vec![9, 8, 7])).unwrap();
        assert_eq!(contract_json, r#"{"Contract":[9,8,7]}"#);
        let from_json: Update = serde_json::from_str(&config_json).unwrap();
        assert!(matches!(
            from_json,
            Update::Config(config) if config.min_mine_triple_pairs == 1
                && config.min_mine_presignatures == 2
                && config.max_mine_generations == 3
        ));
    }
}
