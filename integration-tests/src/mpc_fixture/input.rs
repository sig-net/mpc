use cait_sith::protocol::Participant;
use mpc_node::protocol::presignature::Presignature;
use mpc_node::protocol::state::NodeKeyInfo;
use mpc_node::storage::triple_storage::TriplePair;
use std::collections::BTreeMap;

#[derive(serde::Deserialize, serde::Serialize)]
pub struct FixtureInput {
    /// Output of test_basic_generate_keys
    pub keys: BTreeMap<Participant, NodeKeyInfo>,
    /// Output of test_basic_generate_triples
    pub triples: BTreeMap<Participant, BTreeMap<Participant, Vec<TriplePair>>>,
    /// Output of test_basic_generate_presignature
    pub presignatures: BTreeMap<Participant, BTreeMap<Participant, Vec<Presignature>>>,
}

impl FixtureInput {
    pub fn load(num_nodes: u32, threshold: usize) -> Self {
        let data =
            mpc_stack::cluster::spawner::pregenerated_keys_fixture(num_nodes as usize, threshold)
                .unwrap_or_else(|| {
                    panic!("No fixture available for num_nodes={num_nodes}, threshold={threshold}")
                });

        serde_json::from_str(data).expect("parsing failed")
    }
}
