<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/CRIPC-logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="brand/CRIPC-logo.png">
    <img alt="CRIPC - Cocode Risk IP Center" src="brand/CRIPC-logo.png" width="567" height="120">
  </picture>

  <p><strong>Cocode Risk IP Center · 酷码工作室旗下开源风险 IP 信誉情报中心</strong></p>
  <p>全明文 · 可审计 · 分级防误伤 · 永久 100% 免费 · KWAF 首发内置</p>
</div>

---

## 品牌 Logo 规范

本仓库品牌资产位于 [`brand/`](brand/) 目录，两张图均为 **567×120** 原尺寸透明底 PNG，使用时应保持原始宽高比：

| 文件 | 适用背景 | 预览说明 |
|---|---|---|
| [`brand/CRIPC-logo.png`](brand/CRIPC-logo.png) | 浅色 / 白色背景 | `CRI` 深藏青、`PC` 亮蓝，副标题橙色，右侧为「酷码工作室 · 旗下品牌」 |
| [`brand/CRIPC-logo-dark.png`](brand/CRIPC-logo-dark.png) | 深色 / 暗色背景 | `CRI` 近白、`PC` 亮蓝，副标题与右侧归属文字提亮 |

上方 `README` 头部已使用 `<picture>` 根据访问者的 GitHub 浅色/深色主题自动切换这两张 Logo。

---

## CRIPC 是什么

CRIPC（Cocode Risk IP Center）是由 [酷码工作室（Cocode）](https://waf.kuma2.cn/) 发起的**独立开源风险 IP 情报项目**，是酷码工作室旗下品牌。它不是一个简单的黑名单搬运工，而是一套「**合规公开源精选 + 自有传感器实战拦截 + 信誉评分与 TTL 老化 + Ed25519 全链签名分发**」的威胁情报基础设施。

四条不可动摇的基本原则：

1. **永久 100% 免费**：数据下载、信誉查询 API、增量同步通道全部永久免费，不设付费套餐、不售卖数据、不发行收费 Key。
2. **数据与代码开放**：聚合、打分、分发与消费端代码 **Apache-2.0** 开源；CRIPC 自有情报与编译数据集采用 **CC BY 4.0**（上游原始数据遵循其各自许可证，见 [`SOURCES.md`](SOURCES.md)）。任何人、任何防火墙（包括其他 WAF）都可以接入。
3. **体验代差而非收费墙**：公开全量快照每 4 小时刷新一次（人人可下）；分钟级增量联防通道对 KWAF 原生客户端开放 60～90 秒级同步节奏，公共调用方免费使用但最低间隔 5 分钟——靠更新节奏与原生集成拉开体验差，而不是靠收费。
4. **防误伤高于库规模**：分级分类处置（C2 / DROP / 高分 Web 攻击默认拦，扫描爆破类默认只打标签与限流加权，Tor 出口只打标签），白名单（用户 ACL 白名单、双向 DNS 验证蜘蛛、CDN 回源段、私网保留段）绝对优先。

## 第一期快速接入

### 1. 在 KWAF 中使用（原生分钟级联防）
升级 KWAF 至 `v27.2.0` 及以上，进入宝塔面板 → **KWAF → 封禁与白名单 → 风险 IP 库（CRIPC）**，打开开关即可（默认档位「均衡」）。支持均衡 / 严格 / 仅观察三档、按分类订阅、命中明细查看与一键加白。

### 2. 下载签名全量快照（任意系统/防火墙通用）
快照入口（静态文件由 Nginx 直接提供，支持高并发）：

- `https://cripc.kuma2.cn/feed/v1/manifest.json`
- `https://cripc.kuma2.cn/feed/v1/manifest.sig`（Ed25519 签名，针对 `manifest.json` 原始字节）
- 分类文件：`webattack.json`、`c2.json`、`scanner.json`、`drop-cidr.json`、`tor-exit.json`

```bash
# 快速拉取 Web 攻击高分库并用 curl 查看条数与更新时间
curl -fsSL https://cripc.kuma2.cn/feed/v1/manifest.json | python3 -m json.tool | head -30
curl -fsSL https://cripc.kuma2.cn/feed/v1/webattack.json -o webattack.json
```

### 3. IP 信誉查询与增量接口

```bash
# 查询单个 IP 在 CRIPC 中的评分、分类、来源与证据
curl -fsSL "https://cripc.kuma2.cn/api/lookup?ip=1.2.3.4"

# 实时统计各分类条数与更新时间
curl -fsSL "https://cripc.kuma2.cn/api/stats"

# 增量同步（需携带本地已同步的 seq 与 hash；KWAF 客户端自动处理验签与回退全量）
curl -fsSL "https://cripc.kuma2.cn/api/delta?since=0"
```


## 官方信任根（Ed25519 公钥）与离线验签

CRIPC 快照与增量链头使用 Ed25519 签名，私钥离线保管于官方签名机、不部署在公网 Web/API 进程上。任何人都可以独立验证下载到的情报是否真实出自官方且未被篡改：

- **官方 Ed25519 公钥（Raw 32 字节 Hex）**：`3dcb3800459e733e2164a9fce352d74722e630957239e8a9a20a53beba59f8cc`
- **公钥指纹（SHA-256 前 32 位 Hex）**：`74454cb87d2493dd84fcd8f640c1e220`
- **公开源码仓库**：<https://github.com/cocode-kumastudio/CRIPC>

使用仓库自带纯标准库脚本一键校验链头签名、快照签名与五个分类文件的 SHA-256：

```bash
git clone https://github.com/cocode-kumastudio/CRIPC.git
cd CRIPC
python3 deploy/verify_feed.py --pubkey-hex 3dcb3800459e733e2164a9fce352d74722e630957239e8a9a20a53beba59f8cc
```

> 接入提示：门户与 API 域名启用了 Cloudflare 浏览器完整性防护，直接使用默认 `Python-urllib/x.y` User-Agent 的脚本可能被边缘节点返回 403（error code 1010）。第三方客户端请携带清晰的 User-Agent（如 `MyFirewall-CRIPC/1.0`），KWAF 原生客户端使用 `KWAF-CRIPC/<版本>` 并享有分钟级增量通道。

## 分类与默认处置（KWAF 均衡档）

| 分类文件 | 内容 | 均衡档（默认） | 严格档 | 仅观察档 |
|---|---|---|---|---|
| `c2` | 僵尸网络 C2（跟上游生命周期） | 拦截 403（按站点模式） | 拦截 403 | 仅记录标签 |
| `drop-cidr` | Spamhaus DROP 整段劫持网段 | 拦截 403（按站点模式） | 拦截 403 | 仅记录标签 |
| `webattack` | SQLi/RCE/LFI/webshell/XSS 与交叉验证 Web 攻击源 | `score >= 85` 拦截；`60~84` 仅打标签 | `score >= 60` 拦截 | 仅记录标签 |
| `scanner` | 端口扫描、SSH/服务爆破 IP | 打标签 + CC 阈值收紧加权 | 打标签 + 更高限流加权 | 仅记录标签 |
| `tor-exit` | Tor 官方出口节点 | 只打标签不拦截 | 只打标签不拦截 | 只打标签不拦截 |

无论哪一档，**站点自身处于 `observe` 观察模式时绝不硬拦截**，与用户既有 KWAF 行为保持一致。

## 许可证

- 代码：[Apache License 2.0](LICENSE)
- CRIPC 编译数据集与自有情报：[CC BY 4.0](DATA_LICENSE.md)；上游各源许可证与署名见 [SOURCES.md](SOURCES.md)。

## 文档导航

- 十期总体规划：[ROADMAP.md](ROADMAP.md)
- 架构与协议设计（第一期实现细节）：[docs/DESIGN.md](docs/DESIGN.md)
- 数据源与许可证合规清单：[SOURCES.md](SOURCES.md)
