# CRIPC 第一期架构与协议设计文档

## 1. 部署拓扑与域名

- **品牌门户与 API 域名**：`https://cripc.kuma2.cn/`
  - 托管在 38 机（`38.55.159.106`），宝塔站点 `cripc.kuma2.cn`。
  - 走宝塔原生 `extension/cripc.kuma2.cn/*.conf` 注入 `location` 规则，**绝不**在 `vhost/nginx/` 根目录另放含 `listen` 的独立 `.conf`（规避 KWAF 接管改写导致的 `duplicate listen`）。
- **进程隔离**：
  - `cripc-server.service`：Python 3 `ThreadingHTTPServer` 监听 `127.0.0.1:18092`，运行用户 `www`，**只读访问数据目录，不持有 Ed25519 私钥**，与 `kwaf-update-api.service`（`18091`）彻底分离。
  - `cripc-pipeline.timer` + `cripc-pipeline.service`（`oneshot`，root 运行，带 `flock` 互斥）：
    - 每 **2 分钟**触发一次：读取 38 本地 `kwafd` 事件日志与 103 推送过来的 `cocode-official` 候选，做增量合并、TTL 到期清理、生成哈希链增量与重签 `manifest` / `delta_head`。
    - 外部公开源拉取受 4 小时间隔门控（Spamhaus DROP 额外受 24h 拉取间隔硬门控，本地缓存原始文本）。
- **存储目录**：
  - `/www/server/cripc/keys/ed25519_private.pem`（0600，仅 root）
  - `/www/server/cripc/data/`（状态 JSON、增量日志 `deltas.jsonl`、上游缓存 `upstream_cache/`）
  - `/www/wwwroot/cripc.kuma2.cn/feed/v1/`（流水线原子写入的签名静态快照，由 Nginx 直接发文件，不经 Python）
  - `/www/wwwroot/cripc.kuma2.cn/`（门户 HTML/CSS/JS/Logo）
  - 103 机本地采集脚本 `/www/server/cripc-sensor/push_official.py`（cron 每 2 分钟把脱敏后的 `cocode-official` 候选通过 HTTPS POST 推到 38 的内部接收端点，使用共享 Bearer Token 鉴权，Token 仅存两台机器的 root 0600 文件中）。

## 2. 五个数据分类

固定分类键：`webattack`、`c2`、`scanner`、`drop-cidr`、`tor-exit`。

- 单 IP 条目统一字段（所有分类一致，`drop-cidr` 的 `value` 为 CIDR 字符串）：

```json
{
  "value": "203.0.113.45",
  "score": 88,
  "sources": ["ipsum", "blocklist-apache"],
  "evidence": "blocklist-apache + ipsum(4 lists)",
  "first_seen": 1798800000,
  "last_seen": 1798803600,
  "expires_at": 1799408400
}
```

- `c2.json`：C2 情报（预留 `CRIPC_FEODO_AUTH_KEY` 认证拉取；上游公开静态表过期时自动置空并在状态页标注原因，绝不拿过期数据冒充新鲜 C2）。
- `drop-cidr.json`：Spamhaus DROP CIDR。
- `tor-exit.json`：Tor 官方出口（全部只打标签，不进默认拦截池）。

## 3. 评分、入库门槛与 TTL

### 独立维护主体计票
聚合列表与单源列表之间**不重复计票**（例如 IPsum 本身是多个列表的集合，若直接和每个原始列表重复叠加会高估；本设计中每个上游喂入条目只按它的“观测投票权重”累加一次，同一 IP 来自多个独立维护方时累加）：

- **Spamhaus DROP**（网段）：固定 `score = 95`（整段犯罪基础设施）。
- **分类归因隔离原则**：`webattack` 只收 **Web 归因源**（`blocklist-apache`、`sw-threats`、`cocode-official`）产生的 IP。`IPsum` 是多类型黑名单（含大量 SSH 爆破）的汇总，因此**不单独创建 `webattack` 条目**，只作为多源交叉计票加成，避免纯 SSH 爆破者被误标为 Web 攻击者硬拦。
- **IPsum 交叉计票加成**：按出现在独立黑名单的数量 `n >= 3` 时给已归因的 `webattack` 加分 `min(12, (n-2)*3)`（n=3 → +3，n=4 → +6，n≥6 → +12）。
- **ShadowWhisperer Threats**：`webattack` 基础 `62`；**ShadowWhisperer Scanners**：`scanner` 基础 `48`。
- **blocklist-apache**：`webattack` 基础 `64`；**blocklist-ssh**：`scanner` 基础 `50`；**CINS Army**：`scanner` 基础 `48`。
- **多独立 Web 源交叉加成**：同一 IP 出现在 ≥2 个不同 `webattack` 来源（`blocklist-apache` / `sw-threats` / `cocode-official`）时额外 **+22** 分；`scanner` 多源交叉额外 **+10** 分（总分上限 98）。因此两个独立 Web 源命中即可达到 `64 + 22 = 86`（进入 ≥85 默认拦截池），而单源 `64` 只进观察/标签层（≥60 入库）。
- **`cocode-official`（自有节点实战拦截）**：
  - 仅统计 `action == "403"` 且 `mode == "block"` 的高置信 CRS 规则族：`9301xx-9309xx`（LFI/路径穿越）、`931xxx`（RFI）、`932xxx`（RCE/命令注入）、`933xxx`（PHP/代码注入）、`934xxx`（Node/表达式注入）、`941xxx`（XSS 实战载荷，排除明显静态误报单点）、`942xxx`（SQLi）、`944xxx`（Java 攻击），以及 `honeypot` 蜜饵命中（蜜饵无正常用户访问，纯度高）。
  - 明确排除 `920350`（纯 IP 访问 Host 头，噪音大）、`920420`（Content-Type 合规）、`949110`（评分阻断汇总占位 ID，需回溯 `rule_ids` 里具体攻击规则）等低特异性规则。
  - 计分：单机高置信拦截给 `score = 68`（只入观察/标签层，避免单台服务器误报污染全网默认拦截）；同一 IP 在 **38 与 103 两台独立机器都被拦截复现** 给 `score = 88`（跨服务器交叉验证，进默认拦截池）；蜜饵命中给 `76`，跨机蜜饵给 `90`。
  - 若 `cocode-official` 同时命中外部 `webattack` 源，沿用交叉加成。

### 白名单硬过滤（流水线 + 客户端双层）
以下地址**永不进入公开拦截库**（Tor 除外，Tor 本身就在 `tor-exit` 标签层）：
- 私网、回环、链路本地、多播、保留段（RFC1918、RFC5737 文档测试段 `192.0.2.0/24` `198.51.100.0/24` `203.0.113.0/24`、CGNAT `100.64.0.0/10` 等——注意测试段在文档示例可用，但真实入库必须用 `ipaddress.ip_address(x).is_global` 过滤，确保公网可路由单播地址）。
- Cloudflare 官方回源网段（实时拉取 `https://www.cloudflare.com/ips-v4/` 与 `ips-v6/`，并内置静态兜底列表）。
- 公共 DNS（`1.1.1.1`、`8.8.8.8`、`9.9.9.9` 等）及主流云厂商健康检查/共享 NAT 常见段、KWAF 本地白名单。

### TTL 与老化
- `webattack`：默认 TTL **168h（7 天）**，持续被上报/观测则续期 `last_seen` 与 `expires_at`。
- `scanner`：默认 TTL **72h**。
- `drop-cidr`：跟随 Spamhaus 上游存活状态（上游移除且超过 7 天宽限后清理）。
- `tor-exit`：跟随 Tor 官方列表（上游移除即下次刷新移除）。

## 4. 静态快照与签名格式（`https://cripc.kuma2.cn/feed/v1/`）

| 文件 | 说明 |
|---|---|
| `manifest.json` | 全局清单（UTF-8 原始字节） |
| `manifest.sig` | Ed25519 对 `manifest.json` 原始字节的签名，Base64 编码（末尾带 `\n` 与否均可，客户端先 `TrimSpace` 再解码） |
| `<cat>.json` | 分类文件（`version`, `category`, `seq`, `updated_at`, `count`, `entries`） |
| `delta_head.json` | 当前哈希链头 `{seq, hash, min_seq, updated_at}` |
| `delta_head.sig` | Ed25519 对 `delta_head.json` 原始字节的签名（Base64） |

`manifest.json` 示例字段：
```json
{
  "format": "cripc-feed-v1",
  "version": 1,
  "seq": 128,
  "updated_at": "2027-01-01T11:30:00Z",
  "delta_head_hash": "ab12...",
  "pubkey_id": "<ed25519公钥SHA256前16字节hex>",
  "files": {
    "webattack": {"sha256": "...", "count": 1234, "bytes": 456789},
    "c2": {}, "scanner": {}, "drop-cidr": {}, "tor-exit": {}
  }
}
```

## 5. 无信任哈希链增量协议（保护在线只读服务）

设计目标：公网 API 进程以 `www` 用户运行、拿不到私钥，但客户端仍能密码学验证每一条增量。

1. 流水线在 `deltas.jsonl` 中顺序追加记录，每行文本格式固定为：
   `<hash_hex>\t<prev_hash_hex>\t<compact_json_payload>`
   其中 `hash_hex = SHA256(prev_hash_hex + "\n" + compact_json_payload_bytes)`，`compact_json_payload` 为 `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)` 结果。创世 `prev_hash` 为 64 个 `'0'`。
2. 每次流水线写入后，对 `{seq, hash, min_seq, updated_at}` 序列化为紧凑 JSON（`sort_keys=True`）写入 `delta_head.json` 并用私钥签出 `delta_head.sig` 原子替换；`manifest.json` 同时记录同一时刻的 `seq` 与 `delta_head_hash` 并签名。
3. 客户端 `kwafd` 每 `sync_interval_sec`（默认 90 秒，最小 60）执行：
   - GET 静态 `/feed/v1/delta_head.json` + `.sig`，先用内置 Ed25519 公钥验签（不验签通过绝不使用其中任何字段）。
   - 若 `head.seq == local_seq`：本轮结束（零后端 API 压力）。
   - 若 `local_seq == 0` 或 `local_seq < head.min_seq`：执行全量快照引导（下载 `manifest.json`+验签 → 下载各分类 JSON → 核对每个文件 `sha256` → 建立匹配器，置 `local_seq = manifest.seq`、`local_hash = manifest.delta_head_hash`）。
   - 否则 GET 动态 `/api/delta?since=<local_seq>`（返回 `{"ok": true, "records": [{"seq": N, "hash": "...", "payload": "<原始 compact_json 字符串>"}], "min_seq": ...}`）：
     - 检查 `seq` 严格从 `local_seq + 1` 连续递增到 `head.seq`；
     - 逐条用 `SHA256(prev_hash + "\n" + payload)` 重算哈希并比对 `hash`（**直接对原始字符串做字节哈希，跨 Python/Go 零序列化差异**），链尾哈希必须等于已验签的 `head.hash`；
     - 全部通过后解析 `payload` 更新内存不可变快照（原子替换指针）并落盘缓存。任何一步失败都丢弃本次增量，下轮或立即回退全量快照。

## 6. 动态 API 与限速（公平使用，全部免费）

Nginx 通过 `extension/cripc.kuma2.cn/cripc_api.conf` 将 `/api/` 反代到 `http://127.0.0.1:18092`（保留 `X-Real-IP` / `X-Forwarded-For` / `Host`），`/feed/` 由 Nginx 直接指向 `/www/wwwroot/cripc.kuma2.cn/feed/` 并发静态文件。

- `GET /api/stats`：返回各分类条数、总分分布（默认拦截池 ≥85 数量）、最近更新时间、下次公开源刷新倒计时、各上游源拉取健康状态（含 `stale` 说明）。
- `GET /api/lookup?ip=1.2.3.4`：支持 IPv4/IPv6 单 IP（CIDR 支持后续扩展）；返回该 IP 命中的所有分类条目（精确匹配 + 所属 CIDR 匹配）、最高风险分、分类标签、是否在 Tor、归属地与 ASN（若服务端有 Geo 信息）、证据摘要、`portal_url`。找不到返回 `{"found": false, "ip": ...}`（HTTP 200）。按客户端真实 IP 限速（如 60 次/分钟，超频返回 429 + `Retry-After`）。
- `GET /api/delta?since=N`：
  - 若 `User-Agent` 以 `KWAF-CRIPC/` 开头（KWAF 原生同步器）：每客户端 IP **15 次/分钟**窗口配额（常规同步 90 秒一次仅 1 次请求，预留充足配额供追平窗口时分页突发；含 409/429 请求计数）。
  - 其他公共调用方：同一客户端 IP 最小间隔 **300 秒（5 分钟）**，超频返回 HTTP `429` 与 JSON `{"ok": false, "error": "rate_limited", "retry_after": 秒数, "hint": "..."}`，响应头带 `Retry-After`。全部永久免费，无收费 Key。
  - 若 `since` 落后超过 `min_seq` 或 `since > latest_seq`：返回 HTTP `409` 与 `{"ok": false, "reset": true, "reason": "seq_out_of_window"}`，提示客户端拉全量快照。

## 7. KWAF 数据面与面板契约

- 配置段 `config.json` 的 `"cripc"` 字段（`CRIPCConfig`）：
  - `enabled`（默认 `false`）、`profile`（`balanced` 默认 / `strict` / `observe`）、`categories`（默认 `["webattack","c2","drop-cidr","scanner"]` 勾选，`tor-exit` 默认不勾但用户可勾）、`feed_url`（默认 `https://cripc.kuma2.cn`）、`sync_interval_sec`（默认 `90`）。
- `kwafd` 匹配器：精确 IP 用哈希集合、CIDR 转为 `[lo, hi]` 数值区间排序切片做二分查找（IPv4 与 IPv6 分表），整体为不可变对象用 `atomic.Pointer` 热替换，转发热路径无锁读取。
- 判定位置：`proxy.go` `ServeHTTP` 中，`site.Mode` 非 `off`、`isWhitelisted` 为 false 之后；此外每次查 CRIPC 前先调 `isVerifiedSearchSpider(ip, ua)`（带缓存的双向 DNS 验证蜘蛛直接豁免 CRIPC 且不产生 DNS 放大开销——仅 UA 疑似蜘蛛才查）。
- 命中行为：
  - 被拦截时写入 `events`（`Category: "cripc"`, `RuleMsg: "CRIPC 风险 IP 命中: <cat>(score)"`）与 CRIPC 自身内存环形缓冲（最近 200 条，供面板「最近命中」展示），返回 `cfg.WebBlockStatus`（默认 403）阻断页。
  - 打标签/观察命中时记入 CRIPC 环形缓冲（避免与现有日志刷屏耦合，也可选写 `Category: "cripc", Action: "log"` 事件——第一期仅写阻断事件到主日志，标签命中写 CRIPC 缓冲供面板查看，防止日志量膨胀）。
  - `scanner` 命中且站点处于 `block` 模式时：均衡档将本次请求的 CC 计数按 2 倍计（即 CC 阈值等效收紧一半，最低不小于原阈值的一半——直接实现为 `scannerCCFactor` 传入 CC limiter 权重），严格档按 3 倍计；不直接 403。
- 一键加白：面板点击命中记录的「加白」→ 插件调 UDS `POST /api/cripc/whitelist` → 服务端把 IP 追加到 `cfg.Whitelist` 并通过 `applyNewConfigWithRollout` 原子保存热生效（与现有全局白名单共用同一套豁免链路）。
- UDS 接口：
  - `GET /api/cripc/status`
  - `POST /api/cripc/config`（部分字段合并更新）
  - `POST /api/cripc/sync`（立即触发一次同步）
  - `GET /api/cripc/lookup?ip=...`（查本机内存匹配器）
  - `POST /api/cripc/whitelist`（body `{"ip":"..."}` 加入全局白名单）
