//! Fetching policy snapshots, for proxies and workers.

use limen_proto::v1::policy_sync_client::PolicySyncClient;
use limen_proto::v1::{GetPolicySnapshotRequest, Signed};
use limen_tunnel::connect::TracedChannel;

/// The largest snapshot accepted. gRPC's default of 4 MiB is about 10,000
/// resources with a few labels each, too close to the design target (5,000,
/// design §11) for documents that say more.
const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;

/// Ask for the current snapshot, saying which policy documents are held so
/// that the control plane sends them only if they changed.
pub async fn snapshot(
    channel: TracedChannel,
    held_documents_sha256: Vec<u8>,
) -> Result<Signed, tonic::Status> {
    PolicySyncClient::new(channel)
        .max_decoding_message_size(MAX_SNAPSHOT)
        .get_policy_snapshot(GetPolicySnapshotRequest {
            held_documents_sha256,
        })
        .await
        .map(tonic::Response::into_inner)
}
