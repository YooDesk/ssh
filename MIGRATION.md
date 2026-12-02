
## 2026-11-12 Android and account devices

Migrated upstream `c0975f27b05dc33dd303742cea519f390552fb4c` from the read-only `E:/YooDesk` checkout.
Synchronized account/node-control protocol snapshots; native implementation is unchanged.

2026-11-25 SFTP throughput fix: continuous HTTP upload/download with bounded 1 MiB processing; preserve read-ahead across contiguous blocks and overlap metadata checks with reads. Keep source version, ownership, permission, offset, cancellation, staging and commit checks; never replay uncertain writes. 72 unit tests passed (2 environment-dependent tests ignored), including real SFTP-protocol streaming/version/cancellation regressions. Browser package built; current API descriptions and shared transport synchronized. No release.

2026-11-26：为Gateway U38真实SFTP验收重建ssh/assets/viewers/ssh.js及LEGAL，恢复当前源码已有累计字节不超过声明大小的检查；缓存旧资产缺此检查。沿用原viewerAdapters、只打包SSH入口至实际assets/viewers，未改ABI/SSH逻辑。当前Rust库locked构建，实际Connector/WebService/隔离Paramiko SSH+SFTP/Chromium连续两轮race99.985秒完成上传、逐字节下载、删除，目录0文件；详见../gateway/.ci-tmp/batch119/source-final.json。


## 2026-12-02: Desk business selection and outer carrier approval

Shared SDK now receives the current pathname separately from productID. The lane wrapper opts out of legacy inner initial mixed probing; existing authoritative outer selection owns fresh TURN/WSS approval. No wire format, grant, quota, timeout or legacy resume default changed. Actual bounded recovery tests and unsupported whole-group rotation are recorded in PROGRESS.

## 2026-12-02: WSS-first switchable carriers

Synchronized the canonical shared transport SDK, matching existing flow/resume/upload contract fixtures and additive switch protocol assets. Desk uses the switchable default; other business viewer defaults remain unchanged. The repository frontend suite and SDK build passed.

Reuses YCR1 ACK/replay/deduplication and yamux; no replacement reliability algorithm. The optional carrier-lanes.switch.v1 requires base and resume capabilities. Historical v1 protocol assets remain unchanged. New schemas/vectors and the switch-specific RPC wrapper are separate files. See protocol/carrier-lanes-switch-v1.md for authorization, bounded lifecycle and API details. Current validation and environment limits are recorded in PROGRESS.md.
