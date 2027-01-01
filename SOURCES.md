# CRIPC 上游数据源与许可证合规说明（SOURCES.md）

CRIPC 坚持「能合法再分发、持续更新、来源可追溯」的选源标准。每条情报在 JSON 中都带有 `sources` 字段标明出处。以下状态基于第一期实测核对结果。

## 一、第一期正式纳入的公开源

| 上游名称 | 拉取地址 | 用途与分类映射 | 更新策略 | 许可证 / 使用条款 | 署名要求 |
|---|---|---|---|---|---|
| **IPsum** (stamparm) | `https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt` | 多源独立黑名单交叉计票，按出现列表数计分，入 `webattack` | 每 4 小时 | **Unlicense（公有领域）**，允许自由再分发 | 仓库与页面注明 IPsum (github.com/stamparm/ipsum) |
| **blocklist.de - Apache** | `https://lists.blocklist.de/lists/apache.txt` | Web 服务器攻击源，入 `webattack` | 每 4 小时 | 官方声明 free for use（免费使用） | 署名 blocklist.de 并附链接 |
| **blocklist.de - SSH** | `https://lists.blocklist.de/lists/ssh.txt` | SSH 暴力破解源，入 `scanner`（均衡档默认不硬拦） | 每 4 小时 | 官方声明 free for use | 署名 blocklist.de 并附链接 |
| **ShadowWhisperer Threats** | `https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Threats` | 持续观测的攻击 IP，入 `webattack` 参与独立源投票 | 每 4 小时 | **Unlicense（公有领域）** | 注明 ShadowWhisperer/IPs |
| **ShadowWhisperer Scanners** | `https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Scanners` | 扫描器 IP，入 `scanner` | 每 4 小时 | **Unlicense（公有领域）** | 注明 ShadowWhisperer/IPs |
| **Spamhaus DROP** | `https://www.spamhaus.org/drop/drop.txt` | 犯罪组织劫持/控制网段 CIDR，入 `drop-cidr` | **严格每 24 小时最多向上游拉取 1 次**（本地缓存复用） | 免费用于防火墙，需署名，限制拉取频率 | 明确标注 "(c) Spamhaus Project SLU" 与官方 URL |
| **Tor Project 官方出口列表** | `https://check.torproject.org/torbulkexitlist` | Tor 出口节点，入 `tor-exit`（所有档位默认只打标签） | 每 4 小时 | Tor 官方公开数据 | 注明 Tor Project (check.torproject.org) |
| **CINS Army List** | `https://cinsscore.com/list/ci-badguys.txt` | 备选/交叉验证源（入 `scanner`），官方允许自由用于防火墙 | 每 4 小时 | "use in any way you see fit" for firewalls | 署名 CINS Army / ci-badguys |

> 注：`cocode-official` 为 CRIPC 自有官方节点（酷码工作室自有服务器）真实攻击拦截情报，版权归酷码工作室，按 CC BY 4.0 发布。

## 二、已评估但第一期不纳入或暂缓的源（附原因）

| 数据源 | 不纳入 / 暂缓原因 | 后续计划 |
|---|---|---|
| **GreenSnow** | 官方明确声明 "reproduction or republication strictly prohibited"（严禁转载复制） | 永久不纳入 |
| **SANS DShield** | 站点数据为 CC BY-NC-SA（非商业 + 禁直接再分发条款限制） | 不纳入主库再分发 |
| **Data-Shield / 部分 GPL 列表** | GPL-3.0 强传染性，混入再分发会迫使整个衍生数据库采用 GPL | 不纳入（保持数据许可清晰） |
| **FireHOL 聚合列表** | 由其他维护者的列表拼合而成，各上游保留各自条款，直接转包再分发权属不清 | 不直接拉 FireHOL，改为直接对接干净上游 |
| **MyIP.ms / BotScout** | 明确版权声明保留且未授予再分发权 | 不纳入 |
| **Binary Defense Banlist** | "public use only"，禁止商业转售或用于付费产品条款边界不清 | 不纳入（避免后续托管边界争议） |
| **abuse.ch Feodo 公开静态 TXT** | 实测 `ipblocklist.txt` 头部显示最后更新停留在 `2026-03-04`（已停滞约 10 个月），作为 C2 主源严重过期 | 流水线内置**过期源自动拒绝机制**：上游自报时间或 HTTP Last-Modified 超 72h 自动跳过并标记 `stale`。已预留 `CRIPC_FEODO_AUTH_KEY` 环境变量支持官方认证新鲜接口 |
| **Proofpoint ET Compromised** | 列表可下载且每日更新，但 ET Open 规则集许可证边界与纯 IP 列表再分发条款未明确单独授予 CC BY 兼容权利 | 第一期暂不混入以保持 CC BY 4.0 数据纯度，持续跟踪官方条款 |

## 三、数据许可证结构

- CRIPC **自有情报**（`cocode-official` 信号）与 CRIPC **评分/编译/投票计算结果**：**CC BY 4.0**（署名 `Cocode Risk IP Center (https://cripc.kuma2.cn/)`）。
- 上游原始 IP/CIDR 事实数据：遵循各上游自身许可证；使用者在重新打包分发含上游原始条目的快照时，需保留对相应上游的署名（CC BY 4.0 与 Unlicense 均允许与上游署名并存）。
- **社区联防上报数据（第二期，source key `community` / `community-scanner` / `community-xss`）**：来自站长自愿开启 Opt-in 上报并经 ≥3 个独立 ASN 交叉复现投票编译产生的情报，版权归酷码工作室，按 **CC BY 4.0** 发布；仅包含 IP、脱敏攻击类别/规则族与时间戳。

## 四、IP 归属与地理数据署名（第三期档案页与 ASN 投票）

- **DB-IP**（`https://db-ip.com/`，数据库文件 `dbip-asn-lite.mmdb` 与本地已有的 `dbip-city-lite.mmdb`）：遵循 **CC BY 4.0**（Creative Commons Attribution 4.0 International）许可。
- 使用位置：档案页 `/ip/<addr>` 的国家/城市/ASN/机房归属展示、社区上报节点源 IP 的 ASN 归类（用于跨 ASN 投票，不把上报者 IP 明文持久化）。
- 使用方式：服务器本地离线读取 MMDB，不向上游 API 发送 IP 查询请求；门户页脚、档案页页脚与 `SOURCES.md` 均已展示 `DB-IP` 链接署名。
