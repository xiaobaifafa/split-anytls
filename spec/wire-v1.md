# Split-AnyTLS v2 Wire Specification

版本：`v2` (`0x02`)，不兼容 v1；服务端向后兼容未携带可选 `AuthPadLen`/`TargetPeer` 标志的旧版 v2 客户端（滚动升级顺序：先升服务端、再升客户端）。
架构：双活对等上下行分离（Dual-Active Split Uplink/Downlink）+ 首包变长认证 + 对称首窗分片整形 + 无痕回落

## 1. 传输前提
- 支持 `REALITY`（推荐，外层借用真实 TLS 1.3 站点握手与透明回落）与标准 `TLS 1.2/1.3`（客户端 uTLS 模拟 Chrome/Safari/Firefox 等指纹，服务端 TLS 模式默认 `http/1.1` ALPN 并支持按 `tls_alpn` 配置）。
- 节点组由同城异商（不同 ASN/C 段）的对等节点 `Peer A (0x01)` 与 `Peer B (0x02)` 组成，节点间通过 WireGuard（MTU=1380）互联并执行 32B 密钥 HMAC 握手鉴权。
- 调度支持 `random_alternate`、`sticky_daily`、`random`、`fixed_a_up_b_down`、`fixed_b_up_a_down`；UDP 默认按 `Host:Port` 强粘性锚定（固定模式下遵循固定上下行方向）。

## 2. 首包鉴权头 (`AuthHeader`, 80 Bytes + 可选随机 AuthPadding)
- `0..15` (16B): `UserHash` = `SHA256(UserPSK)[:16]`
- `16..23` (8B): `Timestamp` (Big-Endian Unix 秒，允许误差 `60s`)
- `24..39` (16B): `Nonce` (`120s` 按用户隔离滑动防重放表)
- `40..55` (16B): `SessionID` (跨 A/B 全局逻辑会话标识)
- `56` (1B): `Role` (`0x01`=UP, `0x02`=DOWN, `0x03`=DUPLEX)
- `57` (1B): `Version` (`0x02`)
- `58..59` (2B): `Flags`（全部 16 位均受 `AuthTag` MAC 保护）
  - Bit `0`: `FlagEnablePadding`
  - Bit `1`: `FlagRequestPadSync`
  - Bits `2..3`: `TargetPeer`（`0`=未绑定/旧版兼容，`1`=PeerA，`2`=PeerB，`3`=非法拒绝）。新版客户端强制写入目标节点 ID，服务端通过 `DecodeAndVerifyAuthForPeer` / `PeekAuthOrFallbackForPeer` 拒绝跨节点重放；开启 `strict_peer_binding`（`DecodeAndVerifyAuthForPeerStrict` / `PeekAuthOrFallbackForPeerStrict`）后可拒绝未绑定旧版客户端。
  - Bits `4..15`: `AuthPadLen`（`0..1024` 字节）。客户端将 `80B AuthHeader` 与 `AuthPadLen` 字节密码学随机填充合并为**单次 Write** 发出，消除每条连接首条 TLS Application Data Record 恒为固定 80B 的统计指纹；服务端鉴权成功后立即读取并丢弃恰好 `AuthPadLen` 字节再进入帧循环。
- `60..63` (4B): `LastAckSeq` (换链/切网零丢包续传序号)
- `64..79` (16B): `AuthTag` = `HMAC-SHA256(sessionKey, Header[0:64])[:16]`，截断 16 字节。`sessionKey = HKDF-SHA256(IKM=UserPSK, salt=SessionID, info="split-anytls/protocol-v2/session-key", L=32)`。

回落与预认证保护规则：
- HTTP 方法前缀（`GET `、`POST`、`HEAD`、`PUT `、`DELE`、`OPTI`、`PATC`、`CONN`、`TRAC`、`PRI `）识别后立即通过 `PrefixConn` 回落。
- 非 HTTP 前导在偏移 `56..59`（`Role`/`Version`/`Flags`）到齐后，如出现非法角色、版本、保留目标节点或超限 `AuthPadLen` 则立即回落；合法前导最多等待 `DefaultAuthHeaderTimeout`（`2s`）拼齐 80B。
- 回落转发（`spliceFallback`）受全局并发上限（`512`）与单源 IP 并发上限（默认 `16`）、空闲超时（`30s`）、连接总时长上限（`5m`）及半关闭排空超时（`15s`，到期强制打断读写）约束，防止单源慢连接耗尽槽位或截断正常慢响应。
- 预认证并发受 `PreAuthGuard`（全局上限 + 单源 IP 上限默认 `16`）保护，鉴权完成即释放预认证槽位；REALITY 握手与透明回落经客户端侧及伪装目标侧双端 `ActivityConn` 实施空闲超时（`15s`）与强制关闭定时器（`3m`），并在服务端 `ctx` 取消时立即关闭双端连接；合法客户端握手完成后立即解除预认证钩子并清除超时。

## 3. 数据帧头 (`FrameHeader`, 14 Bytes)
- `0` (1B): `Cmd` (`0x01` OPEN_STREAM, `0x02` DATA, `0x03` FIN, `0x04` RST, `0x05` WINDOW_UPDATE, `0x06` ACK_SEQ, `0x07` PADDING_SYNC, `0x08` DRAIN_CONN)
- `1` (1B): `TargetPeer` (`0x00`=本机, `0x01`=PeerA, `0x02`=PeerB)
- `2..5` (4B): `StreamID`
- `6..9` (4B): `Seq` (下行单调序号，RFC 1982 比较)
- `10..11` (2B): `PayloadLen` (`0..32768`)
- `12..13` (2B): `PadLen` (`0..4096`，发送端清零、接收端丢弃)

## 4. 对称首窗分片与内网封装 (`PeerMesh`, 32 Bytes Prefix)
- 上行 TCP `CmdData` 在 `Shaper.WriteShaped` 窗口内按 `[MinSplit, MaxSplit]`（启用分片时 `MinSplit >= 64`）随机分片并填充 `[MinPad, MaxPad]`；下行 TCP `CmdData` 在写入 `DownlinkRingBuffer` 分配 `Seq` **之前**先原子预留窗口预算再执行 `SplitPayloadLimited` 并通过 `AppendBatch` 全量原子入环，每次下行换链按未确认重放帧数校准新窗口预算；UDP 数据报上下行均保持整包不拆分。
- 非本机落地帧剥离外部 Padding 后经 `PeerMesh` 透传：`[ SessionID(16B) | UserHash(16B) | FrameHeader(14B) | Payload ]`。

## 5. 运行时不变量
- 下行物理连接达随机字节/时长阈值后主动关闭并用 `LastAckSeq` 重建续传；跨快慢链延迟到达的旧序 `ack_rollback` 安全忽略（不回退水位、不误杀健康会话），超前或非法 ACK 仍立即终止会话。
- 空闲无活跃流会话默认 `90s` 回收；存在活跃流且挂载下行的会话采用 `2h` 活跃空闲上限，并由跨节点转发的 `CmdPaddingSync` 双向刷新活性。
- 单节点离线自动切 `RoleDuplex` 兜底，恢复后自动回切双活（含固定上下行模式）。
- 单流上行初始信用窗 512KB，消费满 128KB 归还，队列硬上限 1MB；记账归口为“谁落地、谁记账”。
