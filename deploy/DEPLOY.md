# CRIPC 部署说明（第一～三期）

## 组件拓扑

| 组件 | 运行位置 | 权限 | 说明 |
|---|---|---|---|
| `pipeline/aggregate.py` | 官方主节点 `38.55.159.106` | root oneshot（timer 每 2 分钟 + `.path` 即时触发） | 拉取上游源 + 合并 `inbox`、社区投票与申诉隔离名单，输出 Ed25519 签名快照与哈希链增量，并维护信誉历史账本 |
| `server/cripc_server.py` | 主节点 `127.0.0.1:18092` | `www` 用户常驻服务 | 查询/统计/增量 API + 社区上报聚合 + 申诉提交核验 + `/ip/<addr>` 档案页直出；**不持有 Ed25519 私钥** |
| `deploy/cripc-pipeline.path` | systemd `.path` 单元 | root | 监听 `data/community/appeals_trigger` 变化，申诉批准秒级拉起 `cripc-pipeline.service` 发布 `del` 增量 |
| 门户静态站 | `/www/wwwroot/cripc.kuma2.cn/` | nginx 静态直发 | `https://cripc.kuma2.cn/`，`/feed/` 静态发送，`/api/` 与 `/ip/` 反代到 `18092` |
| `pipeline/push_official_client.py` | 卫星官方节点（如 `103.117.121.56`） | root oneshot（timer 每 2 分钟） | 本地提取脱敏高危规则命中 IP，带 Bearer Token 推送到主节点 `inbox` |

## 信任与密钥隔离

- Ed25519 私钥仅存在主节点 `/www/server/cripc/keys/ed25519_private.pem`（`0600 root`），离线备份。
- 公网常驻服务以 `www` 运行，`ProtectSystem=strict`，仅 `data/inbox`、`data/community`、`data/appeals` 三个目录可写；即使 Web 服务被攻破也无法伪造签名快照。
- 部署第二三期时，root 需预先创建可写目录并授权：
  `mkdir -p /www/server/cripc/data/{community,appeals} && chown -R www:www /www/server/cripc/data/{inbox,community,appeals}`
- 启用秒级申诉增量触发：`cp deploy/cripc-pipeline.path /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now cripc-pipeline.path`。
- 人工复核 CLI（root 执行）：`python3 deploy/appeal_admin.py list --status pending_manual`、`approve <ID>`、`reject <ID>`（内部使用 `flock` 与在线进程互斥，安全并发）。
- **跨用户文件属主红线**：`appeals/`、`community/` 目录属主为 `www`，服务进程也是 `www`。代码内 `_atomic_write_owned` 会在 `os.replace` 前自动 `chown` 回目录属主（`0640`，锁文件 `0660`），因此 root CLI 不会破坏 `www` 读权限；若用外部临时脚本直接改 `appeals.json`，也必须保证最终文件属主为 `www`，禁止留下 `root:root 0640`（会导致 `www` 读取失败回退空表并覆盖丢记录）。
- 增量账本与字段约定：`deltas.jsonl` 每行格式为 `hash\tprev_hash\tpayload_json`（payload 内 `op` 为 `"upsert"` 或 `"del"`）；签名清单 `manifest.json` 的哈希字段名为 `delta_head_hash`（`kwafd` `/api/cripc/status` 对应字段为 `head_hash`）。
- **清理官方源测试命中**：卫星 `push_official_client.py` 每 2 分钟从本机 `events.jsonl` 尾部 32MB 重算并全量覆盖 `inbox/<id>.json`。若只删主节点 `inbox` 中的记录，2 分钟内会被卫星重新推回；须先清理卫星本地对应的测试事件日志行（原地 `seek/truncate` 重写同一 inode，不可 `os.replace`，否则 `kwafd` 已打开的日志 fd 会继续写旧 inode），再删 `inbox` 并触发流水线出池。手动压测结束后不要密集叠加 `systemctl start --no-block`，应与 2 分钟 timer 错峰，验收同步一致性以 `status.seq == lookup.seq == manifest.seq` 且哈希相等为准。
- 验证工具：`python3 deploy/verify_feed.py --pubkey-hex <32字节hex公钥>`，纯标准库即可验证签名、五分类 sha256 与链头。

## Nginx 接入

将 `deploy/cripc_api.conf` 放入宝塔站点扩展目录：
`/www/server/panel/vhost/nginx/extension/cripc.kuma2.cn/cripc_api.conf`
该目录在 KWAF 接管/卸载改写 vhost 时均保留 include，因此 API 与 `/feed/` 不受面板操作影响。
