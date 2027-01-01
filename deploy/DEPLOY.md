# CRIPC 第一期部署说明

## 组件拓扑

| 组件 | 运行位置 | 权限 | 说明 |
|---|---|---|---|
| `pipeline/aggregate.py` | 官方主节点 `38.55.159.106` | root oneshot（timer 每 2 分钟） | 拉取上游源 + 合并 `data/inbox/*.json` 与本地官方节点信号，输出 Ed25519 签名快照与哈希链增量 |
| `server/cripc_server.py` | 主节点 `127.0.0.1:18092` | `www` 用户常驻服务 | 只读 API（查询、统计、增量、社区上报占位）与 `inbox` 接收；**不持有 Ed25519 私钥** |
| 门户静态站 | `/www/wwwroot/cripc.kuma2.cn/` | nginx 静态直发 | `https://cripc.kuma2.cn/`，`/feed/` 直接静态发送，`/api/` 反代到 `18092` |
| `pipeline/push_official_client.py` | 卫星官方节点（如 `103.117.121.56`） | root oneshot（timer 每 2 分钟） | 本地提取脱敏高危规则命中 IP，带 Bearer Token 推送到主节点 `inbox` |

## 信任与密钥隔离

- Ed25519 私钥仅存在主节点 `/www/server/cripc/keys/ed25519_private.pem`（`0600 root`），离线备份。
- 公网常驻服务以 `www` 运行，`ProtectSystem=strict`，仅 `data/inbox` 可写；即使 Web 服务被攻破也无法伪造签名快照。
- 验证工具：`python3 deploy/verify_feed.py --pubkey-hex <32字节hex公钥>`，纯标准库即可验证签名、五分类 sha256 与链头。

## Nginx 接入

将 `deploy/cripc_api.conf` 放入宝塔站点扩展目录：
`/www/server/panel/vhost/nginx/extension/cripc.kuma2.cn/cripc_api.conf`
该目录在 KWAF 接管/卸载改写 vhost 时均保留 include，因此 API 与 `/feed/` 不受面板操作影响。
