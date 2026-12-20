# Split-AnyTLS v2 Wire Specification

版本：`v2` (`0x02`)，不兼容 v1；客户端与服务端必须同步升级。80 字节 AuthHeader 布局不变，但认证标签算法已变更。
架构：双活对等上下行分离（Dual-Active Split Uplink/Downlink）+ 动态首窗流量整形 + 无痕回落

## 1. 传输前提
- 外层为标准 TLS 1.2/1.3（客户端 uTLS 模拟 Chrome，服务端兼容 TLS 1.2+ 与 `http/1.1` ALPN）。
- 节点组由同城异商（不同 ASN/C 段）的对等节点 `Peer A (0x01)` 与 `Peer B (0x02)` 组成，节点间通过 WireGuard（MTU=1380）互联。
- TCP 按主域名粘性哈希，UDP 按 `Host:Port` 强粘性锚定；不同目标间交替反转 A/B 角色平衡宏观上下行比例。

## 2. 首包鉴权头 (`AuthHeader`, 80 Bytes)
- `0..15` (16B): `UserHash` = `SHA256(UserPSK)[:16]`
- `16..23` (8B): `Timestamp` (Big-Endian Unix 秒，允许误差 `60s`)
- `24..39` (16B): `Nonce` (`120s` 滑动防重放表)
- `40..55` (16B): `SessionID` (跨 A/B 全局逻辑会话标识)
- `56` (1B): `Role` (`0x01`=UP, `0x02`=DOWN, `0x03`=DUPLEX)
- `57` (1B): `Version` (`0x02`)
- `58..59` (2B): `Flags`
- `60..63` (4B): `LastAckSeq` (换链/切网零丢包续传序号)
- `64..79` (16B): `AuthTag` = `HMAC-SHA256(sessionKey, Header[0:64])[:16]`，截断 16 字节。`sessionKey = HKDF-SHA256(IKM=UserPSK, salt=SessionID, info="split-anytls/protocol-v2/session-key", L=32)`。完整 `Header[0:64]`（Version、UserHash、Timestamp、Nonce、SessionID、Role、Flags、LastAckSeq）均受 MAC 保护。

回落规则：HTTP 方法前缀识别后立即通过 `PrefixConn` 回落。非 HTTP 前导在 Role（偏移 56）与 Version（偏移 57）到齐后，如字段不符合合法 v2 取值则立即回落；合法 v2 前导最多等待 250ms 拼齐 80B AuthHeader。首字节等待超时与拼包窗口分离。任意鉴权失败通过 `PrefixConn` 无损转发至真实 Web 后端（`unix://` 或 `tcp://`）。短于 58B 且既非 HTTP 又未形成非法固定字段的前导，受 250ms 总拼包超时约束。

## 3. 数据帧头 (`FrameHeader`, 14 Bytes)
- `0` (1B): `Cmd` (`0x01` OPEN_STREAM, `0x02` DATA, `0x03` FIN, `0x04` RST, `0x05` WINDOW_UPDATE, `0x06` ACK_SEQ, `0x07` PADDING_SYNC, `0x08` DRAIN_CONN)
- `1` (1B): `TargetPeer` (`0x00`=本机, `0x01`=PeerA, `0x02`=PeerB)
- `2..5` (4B): `StreamID`
- `6..9` (4B): `Seq` (下行单调序号，RFC 1982 比较)
- `10..11` (2B): `PayloadLen` (`0..32768`)
- `12..13` (2B): `PadLen` (`0..4096`，发送端清零、接收端丢弃)

## 4. 内网封装 (`PeerMesh`, 32 Bytes Prefix)
非本机落地帧剥离外部 Padding 后透传：`[ SessionID(16B) | UserHash(16B) | FrameHeader(14B) | Payload ]`。

## 5. 不变量
- 下行物理连接达阈值（默认 16MB 或 3 分钟）主动关闭并用 `LastAckSeq` 重建续传。
- 单节点离线自动切 `RoleDuplex` 兜底，恢复后自动回切双活。
- 单流上行初始信用窗 512KB，消费满 128KB 归还，队列硬上限 1MB。
- 记账归口：谁落地、谁记账（仅落地端累加双向字节）。