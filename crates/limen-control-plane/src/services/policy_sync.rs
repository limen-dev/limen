//! Signed policy snapshots for proxies and workers (ADR-0008, ADR-0011).

use limen_proto::v1::policy_sync_server::PolicySync;
use limen_proto::v1::{
    GetPolicySnapshotRequest, GetServerVersionRequest, GetServerVersionResponse, Signed,
};
use time::OffsetDateTime;
use tonic::{Request, Response, Status};

use crate::caller;
use crate::db;
use crate::state::{AppState, internal};

#[derive(Debug, Clone)]
pub struct PolicySyncService(pub AppState);

#[tonic::async_trait]
impl PolicySync for PolicySyncService {
    async fn get_policy_snapshot(
        &self,
        request: Request<GetPolicySnapshotRequest>,
    ) -> Result<Response<Signed>, Status> {
        // Proxies directly, workers through a proxy. Users don't get the full policy.
        caller::resolve_checked(&request, &self.0)
            .await?
            .component()?;
        let key = self
            .0
            .snapshot_signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| Status::unavailable("snapshot signer not ready"))?;
        let held = request.into_inner().held_documents_sha256;
        let (loaded, documents) = self
            .0
            .policy
            .current_documents()
            .map_err(|e| internal("reading the policy", e))?;
        // Locks, kills, and grants come from the database on every request, so
        // they reach every proxy and worker within one refresh (10 s).
        let restrictions = db::restrictions(&self.0.db)
            .await
            .map_err(|e| internal("reading locks, revocations, and grants", e))?;
        let signed = limen_session::snapshot::sign_for(
            &key,
            loaded.version,
            &documents,
            &restrictions,
            OffsetDateTime::now_utc(),
            &held,
        )
        .map_err(|e| internal("signing policy snapshot", e))?;
        Ok(Response::new(signed))
    }
    async fn get_server_version(
        &self,
        request: Request<GetServerVersionRequest>,
    ) -> Result<Response<GetServerVersionResponse>, Status> {
        // Components only (proxies directly, workers through a proxy). Not rate limited
        // like the unauthenticated calls: a waiting fleet polls this.
        caller::resolve(&request, &self.0.cas)?.component()?;
        Ok(Response::new(GetServerVersionResponse {
            version: limen_core::VERSION.to_owned(),
        }))
    }
}
