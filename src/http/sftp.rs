//! SSH 内嵌文件 API，所有请求再次检查父会话归属、CSRF 与文件方向权限。
use super::{
    remote::{authorize, created, find, reply},
    AppState,
};
use crate::{business::remote::RemoteSession, json::ApiError, sftp::{self, session_closed, BLOCK_SIZE}};
use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, State, Request},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::sync::Arc;
use futures_util::{StreamExt, stream};

#[cfg(test)]
#[path = "sftp_stream_tests.rs"]
mod streaming_tests;

fn file_scope(upload: bool) -> &'static str {
    if upload { "files.write" } else { "files.read" }
}

// 传输资源先校验归属，再依据服务端保存的方向检查权限；不能把 HTTP
// 写操作一律当成上传，也不能强迫上传者拥有下载权限。
async fn session_context(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    write: bool,
    scope: Option<&str>,
) -> Result<(Arc<RemoteSession>, Arc<russh_sftp::client::SftpSession>), ApiError> {
    let (s, _) = find(state, headers, "ssh", id, write, scope)?;
    let ftp = s.lock_live(s.protocol.sftp.lock()).await?.clone().ok_or_else(|| {
        ApiError::state_conflict("SFTP is not available on this connection")
    })?;
    Ok((s, ftp))
}

// 按名称读取业务标识，兼容原固定 SSH 前缀及拆仓后额外的 capability 参数。
#[derive(serde::Deserialize)]
pub struct SessionPath {
    id: String,
}
#[derive(serde::Deserialize)]
pub struct TransferPath {
    id: String,
    tid: String,
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use crate::access::{AccessPolicy, LocalPrincipal, SystemClock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn nested_sftp_routes_reach_authentication_with_extra_capability_parameter() {
        let config = serde_json::from_value(json!({
            "product_id":"test", "public_origin":"https://localhost", "bind":"127.0.0.1:0",
            "certificate":"unused", "private_key":"unused", "access_key_file":"unused"
        }))
        .unwrap();
        let access = Arc::new(
            crate::access::AccessAuthority::new(
                AccessPolicy::new(
                    "test",
                    vec![LocalPrincipal {
                        principal_id: "test".into(),
                        scopes: vec!["session.connect".into()],
                    }],
                ),
                "0123456789abcdef",
                Arc::new(SystemClock),
            )
            .unwrap(),
        );
        let state = Arc::new(AppState {
            config,
            access,
            business: Arc::new(crate::business::BusinessHub::new()),
            limiter: crate::access::LoginLimiter::new(10.0, 10.0),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, crate::http::router(state))
                .await
                .unwrap();
        });
        for (method, path) in [
            ("GET", "entries/"),
            ("POST", "transfers/"),
            ("GET", "transfers/transfer/"),
            ("PATCH", "transfers/transfer/content/"),
            ("POST", "transfers/transfer/complete/"),
        ] {
            let mut connection = tokio::net::TcpStream::connect(address).await.unwrap();
            let request = format!("{method} /test/webclient/ssh/api/v2/sessions/session/{path} HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nX-Request-ID: route-arguments\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
            connection.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            connection.read_to_end(&mut response).await.unwrap();
            assert!(
                String::from_utf8_lossy(&response).starts_with("HTTP/1.1 401"),
                "{method} {path}: {}",
                String::from_utf8_lossy(&response)
            );
        }
        server.abort();
    }
}

#[derive(serde::Deserialize)]
pub struct EntryQuery {
    #[serde(default)]
    path: String,
    #[serde(default)]
    cursor: Option<String>,
}
pub async fn entries(
    State(state): State<Arc<AppState>>,
    Path(SessionPath { id }): Path<SessionPath>,
    Query(query): Query<EntryQuery>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let write = method != Method::GET;
        let (s, ftp) = session_context(&state, &headers, &id, write, Some(file_scope(write))).await?;
        if !write {
            let cursor = query
                .cursor
                .as_deref()
                .unwrap_or("0")
                .parse::<usize>()
                .map_err(|_| ApiError::invalid_request("invalid cursor"))?;
            return sftp::list(&s, &ftp, &s.target.root, &query.path, cursor).await;
        }
        let v = crate::json::parse_json_strict(&body)?;
        let p = v["path"].as_str().unwrap_or("");
        match method {
            Method::POST => sftp::mkdir(&ftp, &s.target.root, p).await?,
            Method::PATCH => {
                let from = v["from"].as_str().unwrap_or("");
                let to = v["to"].as_str().unwrap_or("");
                if v.get("expected_version").is_some() {
                    return Err(sftp::unsupported("conditional rename is not supported"));
                }
                sftp::rename(&s, &ftp, &s.target.root, from, to).await?;
            }
            Method::DELETE => {
                let recursive = v["recursive"].as_bool().unwrap_or(false);
                sftp::remove(&s, &ftp, &s.target.root, p, recursive).await?;
            }
            _ => return Err(ApiError::new(405, "invalid_request", "method not allowed")),
        }
        Ok(json!({"ok":true}))
    }
    .await;
    reply(result, &headers)
}
pub async fn create(
    State(state): State<Arc<AppState>>,
    Path(SessionPath { id }): Path<SessionPath>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let v = crate::json::parse_json_strict(&body)?;
        let scope = file_scope(v["direction"] == "upload");
        // 创建下载资源也是写操作，仍需精确 Origin/CSRF。
        let (s, ftp) = session_context(&state, &headers, &id, true, Some(scope)).await?;
        let creation = s.lock_live(s.protocol.transfers.1.clone().lock_owned()).await?;
        {
            let mut transfers = s.lock_live(s.protocol.transfers.0.lock()).await?;
            transfers.retain(|_, slot| {
                slot.try_lock()
                    .map_or(true, |t| t.state == "active" || t.temporary.is_some())
            });
            if transfers.len() >= 8 {
                return Err(ApiError::capacity_exceeded("at most eight active transfers"));
            }
        }

        // Keep ownership of remote OPEN even if the HTTP caller disconnects.
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _creation = creation;
            if reply_tx.is_closed() || *s.cancel.borrow() {
                let _ = reply_tx.send(Err(session_closed()));
                return;
            }
            let mut uncertain = None;
            match sftp::create_tracked(&ftp, &s.target.root, &v, &mut uncertain).await {
                Ok(transfer) => register_created_transfer(&s, &ftp, transfer, reply_tx).await,
                Err(err) => {
                    if let Some(transfer) = uncertain {
                        s.protocol.transfers.register(transfer).await;
                    }
                    let _ = reply_tx.send(Err(err));
                }
            }
        });
        reply_rx
            .await
            .map_err(|err| ApiError::internal("SFTP transfer creation task", err))?
    }
    .await;
    created(result, &headers)
}
async fn register_created_transfer(
    session: &RemoteSession,
    ftp: &russh_sftp::client::SftpSession,
    transfer: sftp::Transfer,
    reply: tokio::sync::oneshot::Sender<Result<serde_json::Value, ApiError>>,
) {
    let info = transfer.info();
    let slot = session.protocol.transfers.register(transfer).await;
    if *session.cancel.borrow() {
        // Session cleanup waits for the creation gate, then drains this registry.
        let _ = reply.send(Err(session_closed()));
    } else if reply.send(Ok(info)).is_err() {
        let mut transfer = slot.lock().await;
        match sftp::cancel(ftp, &mut transfer).await {
            Ok(()) => {
                session.protocol.transfers.0.lock().await.remove(&transfer.id);
            }
            Err(err) => tracing::warn!(code = %err.code, "abandoned SFTP transfer cleanup failed"),
        }
    }
}

pub async fn transfer(
    State(state): State<Arc<AppState>>,
    Path(TransferPath { id, tid }): Path<TransferPath>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let result = async {
        let write = method == Method::DELETE;
        let (s, ftp) = session_context(&state, &headers, &id, write, None).await?;
        let mut t = s.lock_live_transfer(&tid).await?;
        authorize(&state, &headers, write)?.require_scope(file_scope(t.direction == "upload"))?;
        if write {
            sftp::cancel(&ftp, &mut t).await?;
        }
        Ok(t.info())
    }
    .await;
    reply(result, &headers)
}
pub async fn content(
    State(state): State<Arc<AppState>>,
    Path(path): Path<TransferPath>,
    method: Method,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let result = async {
        let write = method == Method::PATCH;
        if write && headers.get("upload-stream").is_some_and(|v| v == "1") {
            return upload_stream(&state, &headers, &path, request.into_body()).await;
        }
        if !write && !headers.contains_key(header::RANGE) {
            return download_stream(state, headers.clone(), path).await;
        }
        let (s, ftp) = session_context(&state, &headers, &path.id, write, Some(file_scope(write))).await?;
        let body = axum::body::to_bytes(request.into_body(), BLOCK_SIZE)
            .await
            .map_err(|_| ApiError::invalid_request("content exceeds one MiB"))?;
        let mut t = s.lock_live_transfer(&path.tid).await?;
        if write {
            let offset = upload_offset(&headers)?;
            sftp::upload(&mut t, offset, &body).await?;
            return Ok(upload_reply(t.offset));
        }
        let range = headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("bytes="))
            .and_then(|v| v.split_once('-'))
            .ok_or_else(|| ApiError::invalid_request("bounded byte Range required"))?;
        let parse = |value: &str| value.parse::<u64>()
            .map_err(|_| ApiError::new(416, "invalid_request", "invalid range"));
        let (start, end) = (parse(range.0)?, parse(range.1)?);
        if end < start || end - start >= BLOCK_SIZE as u64 || end >= t.total {
            return Err(ApiError::new(
                416,
                "invalid_request",
                "range exceeds file or one MiB",
            ));
        }
        let bytes = sftp::download(&ftp, &mut t, start, (end - start + 1) as usize).await?;
        Ok((
            StatusCode::PARTIAL_CONTENT,
            [
                ("content-type", "application/octet-stream".into()),
                ("content-range", format!("bytes {start}-{end}/{}", t.total)),
                ("cache-control", "no-store".into()),
            ],
            bytes,
        )
            .into_response())
    }
    .await;
    result.unwrap_or_else(|error| reply(Err(error), &headers))
}

fn upload_offset(headers: &HeaderMap) -> Result<u64, ApiError> {
    headers
        .get("upload-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| ApiError::invalid_request("Upload-Offset required"))
}

async fn upload_stream(
    state: &AppState,
    headers: &HeaderMap,
    path: &TransferPath,
    body: Body,
) -> Result<Response, ApiError> {
    let (session, _) = session_context(state, headers, &path.id, true, Some("files.write")).await?;
    let mut offset = upload_offset(headers)?;
    let mut write_block = async |bytes: &[u8]| {
        let (active, _) = session_context(state, headers, &path.id, true, Some("files.write")).await?;
        let mut transfer = active.lock_live_transfer(&path.tid).await?;
        active.while_open(sftp::upload(&mut transfer, offset, bytes)).await??;
        offset += bytes.len() as u64;
        Ok::<_, ApiError>(())
    };
    let mut input = body.into_data_stream();
    let mut pending = Vec::with_capacity(BLOCK_SIZE);
    loop {
        let next = session
            .while_open(tokio::time::timeout(std::time::Duration::from_secs(30), input.next()))
            .await?
            .map_err(|_| ApiError::new(408, "upstream_error", "upload body stalled"))?;
        let Some(bytes) = next else { break };
        let bytes =
            bytes.map_err(|_| ApiError::invalid_request("upload body interrupted"))?;
        let mut rest = bytes.as_ref();
        while !rest.is_empty() {
            let count = rest.len().min(BLOCK_SIZE - pending.len());
            pending.extend_from_slice(&rest[..count]);
            rest = &rest[count..];
            if pending.len() == BLOCK_SIZE {
                write_block(&pending).await?;
                pending.clear();
            }
        }
    }
    if !pending.is_empty() {
        write_block(&pending).await?;
    }
    let transfer = session.lock_live_transfer(&path.tid).await?;
    if transfer.direction != "upload" || offset != transfer.total || transfer.offset != offset {
        return Err(ApiError::state_conflict("incomplete streamed upload"));
    }
    Ok(upload_reply(offset))
}

fn upload_reply(offset: u64) -> Response {
    (StatusCode::NO_CONTENT, [("upload-offset", offset.to_string())]).into_response()
}

async fn download_stream(
    state: Arc<AppState>,
    headers: HeaderMap,
    path: TransferPath,
) -> Result<Response, ApiError> {
    let (session, _) = session_context(&state, &headers, &path.id, false, Some("files.read")).await?;
    let total = {
        let transfer = session.lock_live_transfer(&path.tid).await?;
        if transfer.direction != "download" || transfer.state != "active" {
            return Err(ApiError::state_conflict("download unavailable"));
        }
        transfer.total
    };
    // Fetch the first block before committing the response, preserving the initial
    // source-version/authentication error status. Subsequent blocks remain streaming.
    let read_block = async move |offset: u64| {
        let (active, ftp) = session_context(&state, &headers, &path.id, false, Some("files.read")).await?;
        let mut transfer = active.lock_live_transfer(&path.tid).await?;
        let length = (total - offset).min(BLOCK_SIZE as u64) as usize;
        active.while_open(sftp::download(&ftp, &mut transfer, offset, length)).await?
    };
    let first = read_block(0).await?;
    let chunks = stream::try_unfold(
        (read_block, 0, Some(first)),
        move |(read, offset, pending)| async move {
            if offset == total {
                return Ok(None);
            }
            let bytes = match pending {
                Some(first) => first,
                None => read(offset).await
                    .map_err(|_| std::io::Error::other("SFTP streamed download failed"))?,
            };
            let next = offset + bytes.len() as u64;
            Ok::<_, std::io::Error>(Some((Bytes::from(bytes), (read, next, None))))
        },
    );
    Ok((
        [
            ("content-type", "application/octet-stream".to_string()),
            ("content-length", total.to_string()),
            ("cache-control", "no-store".to_string()),
        ],
        Body::from_stream(chunks),
    )
        .into_response())
}

pub async fn complete(
    State(state): State<Arc<AppState>>,
    Path(TransferPath { id, tid }): Path<TransferPath>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = async {
        let (s, ftp) = session_context(&state, &headers, &id, true, None).await?;
        let mut t = s.lock_live_transfer(&tid).await?;
        authorize(&state, &headers, true)?.require_scope(file_scope(t.direction == "upload"))?;
        let value = crate::json::parse_json_strict(&body)?;
        s.while_open(sftp::complete(&ftp, &mut t, &value)).await??;
        Ok(t.info())
    }
    .await;
    reply(result, &headers)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::access::{AccessAuthority, AccessMode, AccessPolicy, LocalPrincipal, SystemClock};

    // 显式启动隔离的 OpenSSH SFTP 子进程，不依赖部署服务或 SSH 凭据。
    #[tokio::test]
    #[ignore = "requires SSH_TEST_SFTP_SERVER pointing to OpenSSH sftp-server"]
    async fn real_sftp_transfer_permissions_follow_direction() {
        let executable = std::env::var("SSH_TEST_SFTP_SERVER").unwrap();
        for scope in ["files.write", "files.read"] {
            let root =
                std::env::temp_dir().join(format!("ssh-sftp-review-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("source"), b"abc").unwrap();
            let mut child = tokio::process::Command::new(&executable)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let (client, bridge) = tokio::io::duplex(65536);
            let (mut reader, mut writer) = tokio::io::split(bridge);
            let mut stdin = child.stdin.take().unwrap();
            let mut stdout = child.stdout.take().unwrap();
            let to_server =
                tokio::spawn(async move { tokio::io::copy(&mut reader, &mut stdin).await });
            let from_server =
                tokio::spawn(async move { tokio::io::copy(&mut stdout, &mut writer).await });
            let ftp = Arc::new(russh_sftp::client::SftpSession::new(client).await.unwrap());
            let config: crate::config::Config = serde_json::from_value(json!({
                "product_id":"test", "public_origin":"https://localhost", "bind":"127.0.0.1:0",
                "certificate":"", "private_key":"", "access_key_file":""
            }))
            .unwrap();
            let access = Arc::new(
                AccessAuthority::new(
                    AccessPolicy::new(
                        "test",
                        vec![LocalPrincipal {
                            principal_id: "limited".into(),
                            scopes: vec!["session.connect".into(), scope.into()],
                        }],
                    ),
                    "0123456789abcdef0123456789abcdef",
                    Arc::new(SystemClock),
                )
                .unwrap(),
            );
            let (ticket, csrf) = access.begin_preauth(AccessMode::Bearer).unwrap();
            let login = access
                .login(
                    &ticket,
                    &csrf,
                    "0123456789abcdef0123456789abcdef",
                    AccessMode::Bearer,
                )
                .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                "authorization",
                format!("Bearer {}", login.access_token.unwrap())
                    .parse()
                    .unwrap(),
            );
            headers.insert("origin", "https://localhost".parse().unwrap());
            headers.insert("x-csrf-token", login.info.csrf_token.parse().unwrap());
            headers.insert("x-request-id", "direction-test".parse().unwrap());
            let state = Arc::new(AppState {
                config,
                access,
                limiter: crate::access::LoginLimiter::new(100.0, 100.0),
                business: Arc::new(crate::business::BusinessHub::new()),
            });
            let owner = authorize(&state, &headers, false).unwrap();
            let session = state
                .business
                .remote
                .create(
                    owner,
                    crate::connections::ConnectionTarget {
                        domain: String::new(),
                        certificate_sha256: String::new(),
                        id: "test".into(),
                        label: "test".into(),
                        protocol: "ssh".into(),
                        host: "127.0.0.1".into(),
                        port: 22,
                        username: String::new(),
                        host_key: String::new(),
                        root: root.to_str().unwrap().into(),
                        jump_chain: vec![],
                    },
                    vec![],
                    "test".into(),
                    "test".into(),
                    1,
                )
                .unwrap();
            *session.protocol.sftp.lock().await = Some(ftp.clone());
            let id = session.id.to_string();
            let direction = if scope == "files.write" {
                "upload"
            } else {
                "download"
            };
            let path = if direction == "upload" {
                "destination"
            } else {
                "source"
            };
            let body = json!({"direction":direction,"path":path,"size":"3","conflict":"fail"});
            let response = create(
                State(state.clone()),
                Path(SessionPath { id: id.clone() }),
                headers.clone(),
                Bytes::from(body.to_string()),
            )
            .await;
            assert_eq!(response.status(), StatusCode::CREATED, "{scope}");
            let value: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 65536)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let tid = value["data"]["transfer_id"].as_str().unwrap().to_string();
            let resource = (id.clone(), tid.clone());
            assert_eq!(
                transfer(
                    State(state.clone()),
                    Path(TransferPath {
                        id: resource.0.clone(),
                        tid: resource.1.clone()
                    }),
                    Method::GET,
                    headers.clone()
                )
                .await
                .status(),
                StatusCode::OK
            );
            let mut content_headers = headers.clone();
            content_headers.insert("upload-offset", "0".parse().unwrap());
            content_headers.insert("range", "bytes=0-2".parse().unwrap());
            let method = if direction == "upload" {
                Method::PATCH
            } else {
                Method::GET
            };
            let response = content(
                State(state.clone()),
                Path(TransferPath {
                    id: resource.0.clone(),
                    tid: resource.1.clone(),
                }),
                method,
                content_headers,
                Request::new(Body::from(Bytes::from_static(b"abc"))),
            )
            .await;
            assert_eq!(
                response.status(),
                if direction == "upload" {
                    StatusCode::NO_CONTENT
                } else {
                    StatusCode::PARTIAL_CONTENT
                }
            );
            assert_eq!(
                complete(
                    State(state.clone()),
                    Path(TransferPath {
                        id: resource.0,
                        tid: resource.1
                    }),
                    headers.clone(),
                    Bytes::from_static(b"{\"size\":\"3\"}")
                )
                .await
                .status(),
                StatusCode::OK
            );
            if direction == "upload" {
                assert_eq!(std::fs::read(root.join("destination")).unwrap(), b"abc");
            }
            let cancelled_path = if direction == "upload" {
                "cancelled"
            } else {
                "source"
            };
            let pending = sftp::create(
                &ftp,
                root.to_str().unwrap(),
                &json!({"direction":direction,"path":cancelled_path,"size":"3","conflict":"fail"}),
            )
            .await
            .unwrap();
            let tid = pending.id.clone();
            session
                .protocol
                .transfers
                .0
                .lock()
                .await
                .insert(tid.clone(), Arc::new(tokio::sync::Mutex::new(pending)));
            assert_eq!(
                transfer(
                    State(state.clone()),
                    Path(TransferPath {
                        id: id.clone(),
                        tid
                    }),
                    Method::DELETE,
                    headers.clone()
                )
                .await
                .status(),
                StatusCode::OK
            );
            // 错误方向的操作不能借完成、查询或取消绕过权限。
            let opposite = if direction == "upload" {
                "download"
            } else {
                "upload"
            };
            let pending = sftp::create(&ftp, root.to_str().unwrap(), &json!({"direction":opposite,"path":if opposite == "upload" {"forbidden"} else {"source"},"size":"3","conflict":"fail"})).await.unwrap();
            let tid = pending.id.clone();
            session
                .protocol
                .transfers
                .0
                .lock()
                .await
                .insert(tid.clone(), Arc::new(tokio::sync::Mutex::new(pending)));
            for method in [Method::GET, Method::DELETE] {
                assert_eq!(
                    transfer(
                        State(state.clone()),
                        Path(TransferPath {
                            id: id.clone(),
                            tid: tid.clone()
                        }),
                        method,
                        headers.clone()
                    )
                    .await
                    .status(),
                    StatusCode::FORBIDDEN
                );
            }
            assert_eq!(
                complete(
                    State(state.clone()),
                    Path(TransferPath { id, tid }),
                    headers,
                    Bytes::from_static(b"{\"size\":\"3\"}")
                )
                .await
                .status(),
                StatusCode::FORBIDDEN
            );
            for slot in session.protocol.transfers.0.lock().await.values() {
                let mut pending = slot.lock().await;
                sftp::cancel(&ftp, &mut pending).await.unwrap();
            }
            ftp.close().await.unwrap();
            to_server.abort();
            from_server.abort();
            child.kill().await.unwrap();
            child.wait().await.unwrap();
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn abandoned_creation_cleans_registered_remote_temporary() {
    use crate::access::{AccessContext, AccessMode, LocalPrincipal};
    use russh_sftp::{
        protocol::{File, Name, Status, StatusCode},
        server::Handler,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Server(Arc<AtomicBool>);
    impl Handler for Server {
        type Error = StatusCode;
        fn unimplemented(&self) -> StatusCode {
            StatusCode::OpUnsupported
        }
        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, StatusCode> {
            Ok(Name {
                id,
                files: vec![File::dummy(path)],
            })
        }
        async fn remove(&mut self, id: u32, path: String) -> Result<Status, StatusCode> {
            assert_eq!(path, "/.remote-upload-test");
            self.0.store(true, Ordering::SeqCst);
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::new(),
                language_tag: String::new(),
            })
        }
    }
    let removed = Arc::new(AtomicBool::new(false));
    let (client, peer) = tokio::io::duplex(65536);
    let peer = tokio::spawn(russh_sftp::server::run(peer, Server(removed.clone())));
    let ftp = russh_sftp::client::SftpSession::new(client).await.unwrap();
    let now = std::time::SystemTime::now();
    let owner = AccessContext {
        session_id: 1,
        principal: LocalPrincipal {
            principal_id: "test".into(),
            scopes: vec![],
        },
        mode: AccessMode::Cookie,
        csrf: String::new(),
        expires_at: now,
        absolute_expires_at: now,
        created_at: now,
    };
    let target = serde_json::from_value(json!({"id":"test","label":"Test","protocol":"ssh",
        "host":"127.0.0.1","port":22}))
    .unwrap();
    let session = crate::business::remote::RemoteHub::default()
        .create(owner, target, vec![], "request".into(), "body".into(), 1)
        .unwrap();
    let transfer = || {
        let mut upload = sftp::Transfer::new("id".into(), "upload", "/destination".into(), 0);
        upload.temporary = Some("/.remote-upload-test".into());
        upload
    };
    let (reply, receiver) = tokio::sync::oneshot::channel();
    drop(receiver);
    register_created_transfer(&session, &ftp, transfer(), reply).await;
    assert!(removed.load(Ordering::SeqCst));
    assert!(session.protocol.transfers.0.lock().await.is_empty());
    removed.store(false, Ordering::SeqCst);
    let busy = Arc::new(tokio::sync::Mutex::new(transfer()));
    let mut held = busy.lock().await;
    held.temporary = None;
    let ready = Arc::new(tokio::sync::Mutex::new(transfer()));
    let cleanup = sftp::cleanup_transfers(&ftp, [busy.clone(), ready].into_iter());
    tokio::pin!(cleanup);
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            assert!(futures_util::poll!(&mut cleanup).is_pending());
            if removed.load(Ordering::SeqCst) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("busy transfer prevented cleanup of another slot");
    drop(held);
    cleanup.await;
    peer.abort();
}
