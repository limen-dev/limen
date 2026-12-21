//! The `ConnectionTests` API (ADR-0059): workers take tests and report what
//! came of them. Thin: the rules are in [`crate::connection_tests`].

use limen_ca::verify::ComponentIdentity;
use limen_core::identity::ComponentKind;
use limen_proto::v1::connection_tests_server::ConnectionTests;
use limen_proto::v1::{
    ClaimConnectionTestsRequest, ClaimConnectionTestsResponse, ConnectionTest,
    ConnectionTestOutcome, ReportConnectionTestRequest, ReportConnectionTestResponse,
};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::caller;
use crate::connection_tests;
use crate::state::{AppState, internal};

#[derive(Debug, Clone)]
pub struct ConnectionTestsService(pub AppState);

async fn worker(
    request: &Request<impl Sized>,
    state: &AppState,
) -> Result<ComponentIdentity, Status> {
    let caller = caller::resolve_checked(request, state).await?;
    let c = caller.component()?;
    if c.kind != ComponentKind::Worker {
        return Err(Status::permission_denied("only workers use this"));
    }
    Ok(c.clone())
}

#[tonic::async_trait]
impl ConnectionTests for ConnectionTestsService {
    async fn claim(
        &self,
        request: Request<ClaimConnectionTestsRequest>,
    ) -> Result<Response<ClaimConnectionTestsResponse>, Status> {
        let worker = worker(&request, &self.0).await?;
        let tests = connection_tests::claim(&self.0, &worker.id, &worker.labels)
            .await
            .map_err(|e| internal("claiming connection tests", e))?
            .into_iter()
            .map(|t| ConnectionTest {
                id: t.id.to_string(),
                resource: t.resource,
                policy_version: t.policy_version,
            })
            .collect();
        Ok(Response::new(ClaimConnectionTestsResponse { tests }))
    }

    async fn report(
        &self,
        request: Request<ReportConnectionTestRequest>,
    ) -> Result<Response<ReportConnectionTestResponse>, Status> {
        let worker = worker(&request, &self.0).await?;
        let r = request.into_inner();
        let id = Uuid::parse_str(&r.id)
            .map_err(|_| Status::invalid_argument("bad connection test id"))?;
        let outcome = ConnectionTestOutcome::try_from(r.outcome)
            .unwrap_or(ConnectionTestOutcome::Unspecified);
        // The same answer whether or not it was this worker's test, so a
        // worker learns nothing about others'.
        connection_tests::report(&self.0.db, &worker.id, id, outcome)
            .await
            .map_err(|e| internal("recording a connection test", e))?;
        Ok(Response::new(ReportConnectionTestResponse {}))
    }
}
