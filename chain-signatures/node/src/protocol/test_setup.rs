use crate::config::Config;
use crate::mesh::MeshState;
use crate::protocol::request::{SignatureSpawner, SignatureSpawnerTask};
use crate::protocol::{MessageChannel, MpcSignProtocol};
use crate::rpc::{ContractStateWatcher, RpcChannel};
use crate::storage::keystore::Keystore;
use crate::storage::{Initializing, PresignatureStorage, TripleStorage};
use crate::types::SignCommand;
use crate::util::cadence::Cadence;
use near_sdk::AccountId;
use tokio::sync::{mpsc, watch};

pub struct TestProtocolStorage {
    pub keystore: Keystore,
    pub triple_storage: TripleStorage<Initializing>,
    pub presignature_storage: PresignatureStorage<Initializing>,
}

pub struct TestProtocolChannels {
    pub sign_rx: mpsc::Receiver<SignCommand>,
    pub msg_channel: MessageChannel,
    pub rpc_channel: RpcChannel,
    pub config: watch::Receiver<Config>,
    pub mesh_state: watch::Receiver<MeshState>,
}

impl MpcSignProtocol {
    pub async fn new_test(
        my_account_id: AccountId,
        storage: TestProtocolStorage,
        channels: TestProtocolChannels,
        contract: ContractStateWatcher,
    ) -> Self {
        let generating = channels.msg_channel.subscribe_generation().await;
        let resharing = channels.msg_channel.subscribe_resharing().await;
        let ready = channels.msg_channel.subscribe_ready().await;
        // Nothing in tests observes sync-status reports, so the receiving end is
        // dropped immediately.
        let (sync_report_tx, _sync_report_rx) = mpsc::channel(1);
        let spawner = SignatureSpawner::builder()
            .node_account_id(my_account_id.clone())
            .contract(contract.clone())
            .presignatures(storage.presignature_storage.clone())
            .mesh_state(channels.mesh_state.clone())
            .msg(channels.msg_channel.clone())
            .rpc(channels.rpc_channel.clone())
            .sync_report_tx(sync_report_tx)
            .cadence(Cadence::test())
            .build();
        let sign_task =
            SignatureSpawnerTask::run(spawner, channels.sign_rx, channels.config.clone());
        Self {
            my_account_id,
            keystore: storage.keystore,
            triple_storage: storage.triple_storage,
            presignature_storage: storage.presignature_storage,
            sign_task,
            msg_channel: channels.msg_channel,
            generating,
            resharing,
            ready,
            config: channels.config,
            mesh_state: channels.mesh_state,
        }
    }
}
