use super::remote::RemoteSession;
use crate::json::ApiError;
use std::sync::Arc;

#[derive(Default)]
pub struct ProtocolState {
    /// 同一连接内的文件传输集合。
    pub transfers: crate::sftp::Transfers,
    /// SSH 握手后保活所有跳板。
    pub ssh: tokio::sync::Mutex<Vec<russh::client::Handle<crate::ssh::HostHandler>>>,
    /// 同一 SSH 连接上的 SFTP 子系统。
    pub sftp: tokio::sync::Mutex<Option<Arc<russh_sftp::client::SftpSession>>>,
}

impl ProtocolState {
    pub(crate) fn sftp_available(&self) -> bool {
        self.sftp
            .try_lock()
            .is_ok_and(|transfer| transfer.is_some())
    }
}

impl RemoteSession {
    // A queued request must not start remote I/O after session closure.
    pub(crate) async fn lock_live<Guard>(
        &self,
        lock: impl std::future::Future<Output = Guard>,
    ) -> Result<Guard, ApiError> {
        let guard = self.while_open(lock).await?;
        (!*self.cancel.borrow()).then_some(guard).ok_or_else(crate::sftp::session_closed)
    }

    pub(crate) async fn lock_live_transfer(
        &self,
        id: &str,
    ) -> Result<tokio::sync::OwnedMutexGuard<crate::sftp::Transfer>, ApiError> {
        let slot = self
            .lock_live(self.protocol.transfers.0.lock()).await?
            .get(id)
            .cloned()
            .ok_or_else(|| ApiError::not_found("transfer not found"))?;
        self.lock_live(slot.lock_owned()).await
    }
}

#[cfg(test)]
mod tests {
    use crate::business::remote::{tests::create, RemoteHub};

    #[tokio::test]
    async fn busy_transfer_does_not_block_other_transfers_or_session_cancellation() {
        let session = create(&RemoteHub::default(), "independent-transfers", 1).unwrap();
        for id in ["busy", "other"] {
            let transfer = crate::sftp::Transfer::new(id.into(), "upload", id.into(), 0);
            session.protocol.transfers.register(transfer).await;
        }
        let _busy = session.lock_live_transfer("busy").await.unwrap();
        let waiting = session.lock_live_transfer("busy");
        tokio::pin!(waiting);
        assert!(futures_util::poll!(&mut waiting).is_pending());
        let other = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            session.lock_live_transfer("other"),
        )
        .await
        .expect("busy transfer blocked unrelated transfer")
        .unwrap();
        assert_eq!(other.id, "other");
        session.close();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
                .await
                .expect("queued transfer ignored close")
                .err()
                .unwrap()
                .status,
            409
        );
    }

    #[tokio::test]
    async fn queued_transfer_returns_on_close_while_lock_remains_held() {
        let session = create(&RemoteHub::default(), "queued-transfer", 1).unwrap();
        let held = session.protocol.transfers.0.lock().await;
        let waiting = session.lock_live(session.protocol.transfers.0.lock());
        tokio::pin!(waiting);
        assert!(futures_util::poll!(&mut waiting).is_pending());
        session.close();
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), waiting)
            .await
            .expect("closed session still waits for transfer lock");
        assert_eq!(result.err().unwrap().status, 409);
        drop(held);
        assert_eq!(session.lock_live(session.protocol.transfers.0.lock()).await.err().unwrap().status, 409);
    }
}
