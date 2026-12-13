include!("../../frontend/rust/backend/http/remote_modules.rs");

mod sftp;
use crate::business::remote::RemoteSession;
use axum::extract::ws::WebSocket;
use std::sync::Arc;

impl router::RemoteProtocol for AppState {
    fn routes(api: axum::Router<Arc<AppState>>) -> axum::Router<Arc<AppState>> {
        use axum::routing::{get, post};
        api.route(
            "/sessions/{id}/entries/",
            get(sftp::entries)
                .post(sftp::entries)
                .patch(sftp::entries)
                .delete(sftp::entries),
        )
        .route("/sessions/{id}/transfers/", post(sftp::create))
        .route(
            "/sessions/{id}/transfers/{tid}/",
            get(sftp::transfer).delete(sftp::transfer),
        )
        .route(
            "/sessions/{id}/transfers/{tid}/content/",
            get(sftp::content).patch(sftp::content),
        )
        .route(
            "/sessions/{id}/transfers/{tid}/complete/",
            post(sftp::complete),
        )
    }

    fn prepare(session: Arc<RemoteSession>, state: Arc<AppState>, credential: Option<String>) {
        tokio::spawn(crate::ssh::prepare(session, state, credential));
    }

    async fn stream(socket: WebSocket, session: Arc<RemoteSession>, _: Arc<AppState>) {
        crate::ssh::stream(socket, session).await;
    }
}
