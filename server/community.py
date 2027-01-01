"""CRIPC 第二期：Opt-in 社区匿名联防上报、队列化聚合、跨 ASN 投票与撤销。

隐私边界（强制）：
- 每条上报只读取三个字段：ip、sig（攻击类别或 CRS 规则 ID）、ts（Unix 时间戳）。
- 请求中夹带的域名、URI、User-Agent、Cookie、POST 正文等其它键一律直接忽略，绝不写盘或入日志。
- 节点原始 node_id 与 IP 归属查询者 IP 均不明文持久化：节点身份存 HMAC(pepper, node_id)，
  secret 只存 SHA-256 摘要，节点来源 IP 仅存带盐散列前缀。
"""
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import threading
import time

import cocode_official as co

try:
    from aggregate import atomic_write_bytes
except ImportError:  # 从 server 目录独立导入时
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pipeline"))
    from aggregate import atomic_write_bytes

UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
SECRET_RE = re.compile(r"^[0-9a-f]{64}$")
CRS_SIG_RE = re.compile(r"^(?:crs:)?(\d{6,7})$")

WINDOW_SEC = 24 * 3600               # 投票窗口 24h
IP_COOLDOWN_SEC = 24 * 3600          # 同一节点对同一 IP 24h 只计一次
REPORT_TS_MAX_AGE = 6 * 3600         # 事件时间戳不得早于当前 6 小时
REPORT_TS_FUTURE_SKEW = 600          # 允许未来 10 分钟时钟偏差
NODE_HOURLY_LIMIT = 500              # 单节点每小时最多计入 500 条
NODE_BURST_WINDOW = 600              # 10 分钟突发熔断窗口
NODE_BURST_LIMIT = 220               # 10 分钟内 >220 条触发节点熔断
TARGET_VEL_WINDOW = 600              # 单目标 IP 被大量节点短时间集中上报的防爆熔断
TARGET_VEL_HOLD_COUNT = 500          # 10 分钟内上报节点指纹数超过 500 则临时挂起自动晋升
TARGET_VEL_HOLD_SEC = 3600           # 挂起时长 1h
GLOBAL_BURST_WINDOW = 10
GLOBAL_BURST_LIMIT = 15000           # 全局 10 秒超 15000 条触发全局熔断
MAX_ITEMS_PER_REQ = 200

SIG_KIND_MAP = {
    "sqli": ("webattack", "SQL 注入"),
    "rce": ("webattack", "命令注入/RCE"),
    "lfi": ("webattack", "路径穿越/LFI"),
    "rfi": ("webattack", "远程文件包含/RFI"),
    "codei": ("webattack", "代码注入"),
    "xss": ("web_xss", "XSS 载荷"),
    "honeypot": ("webattack", "蜜饵陷阱"),
    "scanner": ("scanner", "端口/服务扫描"),
}

STRONG_LABELS = [
    (930100, 930999, "路径穿越/LFI"),
    (931100, 931199, "远程文件包含/RFI"),
    (932000, 932999, "命令注入/RCE"),
    (933000, 933999, "代码注入"),
    (934000, 934999, "代码/表达式注入"),
    (942000, 942999, "SQL 注入"),
    (944000, 944999, "Java 攻击"),
]


def classify_sig(raw_sig):
    """返回 (kind, fam_label) 或 (None, None)。仅放行高特异性规则族。"""
    s = str(raw_sig or "").strip().lower()
    if s in SIG_KIND_MAP:
        return SIG_KIND_MAP[s]
    m = CRS_SIG_RE.match(s)
    if m:
        rid = int(m.group(1))
        for lo, hi, label in STRONG_LABELS:
            if lo <= rid <= hi:
                return "webattack", label
        if 941100 <= rid <= 941999:
            return "web_xss", "XSS 载荷"
    return None, None


def _is_quarantined(ip_str, q_set, q_nets):
    if ip_str in q_set:
        return True
    if q_nets:
        try:
            addr = ipaddress.ip_address(ip_str)
            for n in q_nets:
                if n.version == addr.version and addr in n:
                    return True
        except ValueError:
            pass
    return False


def compute_community_feed(state, now_ts, quarantined_set=None, quarantined_nets=None):
    """纯函数：由投票状态计算可发布的社区条目（至少 3 个不同 ASN 才晋升）。

    返回 {"webattack": {ip: entry}, "scanner": {ip: entry}, "meta": {ip: {...}}, "stats": {...}}
    """
    now_ts = int(now_ts)
    q_set = set(quarantined_set or [])
    q_nets = list(quarantined_nets or [])
    cutoff = now_ts - WINDOW_SEC
    held_ips = {ip for ip, until in (state.get("held_ips") or {}).items() if int(until) > now_ts}

    groups = {}  # (ip, kind) -> {"asns": set, "fps": set, "fams": {}, "first": ts, "last": ts}
    for v in state.get("votes") or []:
        try:
            fp, asn_key, ip_s, kind, fam_label, first_ts, last_ts = v[:7]
            first_ts = int(first_ts)
            last_ts = int(last_ts)
        except Exception:
            continue
        if last_ts < cutoff or first_ts > now_ts + 3600:
            continue
        gk = (ip_s, kind)
        g = groups.get(gk)
        if g is None:
            g = {"asns": set(), "fps": set(), "fams": {}, "first": first_ts, "last": last_ts}
            groups[gk] = g
        g["asns"].add(str(asn_key))
        g["fps"].add(str(fp))
        g["fams"][fam_label] = g["fams"].get(fam_label, 0) + 1
        if first_ts < g["first"]:
            g["first"] = first_ts
        if last_ts > g["last"]:
            g["last"] = last_ts

    out_web = {}
    out_scan = {}
    meta = {}
    candidate_ips = set()
    promoted_ips = set()

    for (ip_s, kind), g in sorted(groups.items()):
        asn_count = len(g["asns"])
        fam_items = sorted(g["fams"].items(), key=lambda kv: (-kv[1], kv[0]))[:4]
        fam_text = "、".join(x[0] for x in fam_items) or "高危攻击"
        meta.setdefault(ip_s, {"asn_count": 0, "families": [], "last_ts": 0, "first_ts": now_ts})
        mm = meta[ip_s]
        mm["asn_count"] = max(mm["asn_count"], asn_count)
        for f, _ in fam_items:
            if f not in mm["families"]:
                mm["families"].append(f)
        mm["first_ts"] = min(mm["first_ts"], g["first"])
        mm["last_ts"] = max(mm["last_ts"], g["last"])
        mm["held"] = ip_s in held_ips

        if asn_count < 3 or len(g["fps"]) < 3:
            continue
        if _is_quarantined(ip_s, q_set, q_nets):
            continue
        candidate_ips.add(ip_s)
        last_ts = g["last"]

        if kind == "webattack":
            if ip_s in held_ips:
                continue  # 异常集中爆发挂起中，防止针对单一目标的刷票攻击
            score = min(95, 80 + 3 * asn_count)
            out_web[ip_s] = {
                "value": ip_s, "score": score, "sources": ["community"],
                "evidence": ("社区联防 %d 个独立 ASN 节点 24h 内交叉复现高危攻击；脱敏规则族：%s") % (asn_count, fam_text),
                "first_seen": int(g["first"]), "last_seen": int(last_ts), "expires_at": int(last_ts + WINDOW_SEC),
            }
            promoted_ips.add(ip_s)
        elif kind == "scanner":
            score = min(70, 40 + 5 * asn_count)
            if ip_s not in out_web and ip_s not in out_scan:
                out_scan[ip_s] = {
                    "value": ip_s, "score": score, "sources": ["community-scanner"],
                    "evidence": ("社区联防 %d 个独立 ASN 报告扫描/爆破行为；类别：%s") % (asn_count, fam_text),
                    "first_seen": int(g["first"]), "last_seen": int(last_ts), "expires_at": int(last_ts + WINDOW_SEC),
                }
        elif kind == "web_xss":
            # XSS 易受共享出口误伤：需 >=5 ASN，且仅归入 scanner 收紧频率，绝不单独硬拦
            if asn_count < 5:
                continue
            score = min(75, 40 + 5 * asn_count)
            if ip_s not in out_web and ip_s not in out_scan:
                out_scan[ip_s] = {
                    "value": ip_s, "score": score, "sources": ["community-xss"],
                    "evidence": ("社区联防 %d 个独立 ASN 报告 XSS 攻击来源（按扫描源收紧频率，不直接硬拦）；脱敏规则族：%s") % (asn_count, fam_text),
                    "first_seen": int(g["first"]), "last_seen": int(last_ts), "expires_at": int(last_ts + WINDOW_SEC),
                }

    return {
        "updated_at": now_ts,
        "webattack": out_web,
        "scanner": out_scan,
        "meta": meta,
        "stats": {
            "distinct_voting_ips_24h": len(meta),
            "promoted_webattack": len(out_web),
            "promoted_scanner_or_xss": len(out_scan),
            "held_ips_count": len(held_ips),
        },
    }


class CommunityService(object):
    def __init__(self, community_dir, pepper=None, asn_lookup=None, now_fn=None, excluded_nets=None):
        self.dir = community_dir
        os.makedirs(self.dir, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self.pepper_path = os.path.join(self.dir, "pepper")
        self.state_path = os.path.join(self.dir, "state.json")
        self.journal_path = os.path.join(self.dir, "journal.jsonl")
        self.feed_path = os.path.join(self.dir, "community_feed.json")

        self._provided_pepper = pepper
        self.asn_lookup = asn_lookup
        self.now_fn = now_fn or time.time
        if excluded_nets is not None:
            self.excluded_nets = excluded_nets
        else:
            self.excluded_nets = co.build_excluded_nets() + [
                ipaddress.ip_network(x + "/32") for x in co.PUBLIC_DNS_IPS
            ]
        self.lock = threading.RLock()
        self.q = queue.Queue(maxsize=50000)
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        self._last_journal_flush = 0.0
        self.ip_reg_hour = {}  # hmac(cip) -> (hour_win_start, new_nodes_created)

        self._init_pepper()
        self.state = self._empty_state()
        self._cool = {}           # fp -> {ip: last_ts}（内存 O(1) 冷却索引）
        self._vote_index = {}     # (fp, ip, kind) -> vote 列表引用，O(1) 合并
        self._pending_keys = set()  # {(fp, ip)} 队列未落盘去重
        self._dirty = False
        self._last_prune_ts = 0
        self._load_state_and_journal()
        self._rebuild_indexes()
        self._prune_locked(int(self.now_fn()), force=True)
        self._persist_locked()
        self._dirty = False

    def _rebuild_indexes(self):
        self._cool = {}
        self._vote_index = {}
        for v in self.state.get("votes") or []:
            fp, ip_s, kind, ts = v[0], v[2], v[3], int(v[6])
            d = self._cool.setdefault(fp, {})
            if ts > d.get(ip_s, 0):
                d[ip_s] = ts
            self._vote_index[(fp, ip_s, kind)] = v

    def _empty_state(self):
        return {
            "version": 1,
            "nodes": {},       # fp -> {sh, hws, hc, bws, bc, last_seen, last_ip_h, revoked_at?}
            "votes": [],       # [fp, asn_key, ip, kind, fam_label, first_ts, last_ts]
            "held_ips": {},    # ip -> hold_until_ts
            "target_vel": {},  # ip -> [window_start, [fp1, fp2, ...]]
            "gwin": [0, 0],
            "stats": {"accepted_total": 0, "dedup_total": 0, "rejected_total": 0, "circuit_open_total": 0, "revoked_total": 0},
        }

    def _init_pepper(self):
        if self._provided_pepper:
            self.pepper = self._provided_pepper if isinstance(self._provided_pepper, bytes) else bytes.fromhex(self._provided_pepper)
            return
        try:
            with open(self.pepper_path, "r", encoding="utf-8") as f:
                hx = f.read().strip()
            if len(hx) == 64:
                self.pepper = bytes.fromhex(hx)
                return
        except OSError:
            pass
        hx = secrets.token_hex(32)
        with open(self.pepper_path, "w", encoding="utf-8") as f:
            f.write(hx + "\n")
        try:
            os.chmod(self.pepper_path, 0o600)
        except OSError:
            pass
        self.pepper = bytes.fromhex(hx)

    def _fp(self, node_id):
        return hmac.new(self.pepper, ("node:" + node_id).encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def _sh(self, node_secret):
        return hashlib.sha256(self.pepper + b"|secret|" + node_secret.encode("ascii")).hexdigest()

    def _cip_h(self, cip):
        return hmac.new(self.pepper, ("cip:" + str(cip)).encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    def _load_state_and_journal(self):
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                st = json.load(f)
            if isinstance(st, dict) and st.get("version") == 1:
                base = self._empty_state()
                base.update(st)
                self.state = base
        except Exception:
            pass
        # 重放 WAL（上次异常退出未来得及截断的部分）
        self._target_vel_sets = {}
        try:
            with open(self.journal_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            for ln in lines:
                try:
                    item = json.loads(ln)
                    if item.get("op") == "revoke":
                        self._apply_revoke_mem(item["fp"])
                    else:
                        self._apply_vote_op(item)
                except Exception:
                    continue
        except OSError:
            pass


    def _persist_locked(self):
        state_bytes = json.dumps(self.state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        atomic_write_bytes(self.state_path, state_bytes, 0o640)
        feed = compute_community_feed(self.state, int(self.now_fn()))
        atomic_write_bytes(self.feed_path, json.dumps(feed, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 0o644)
        try:
            if os.path.exists(self.journal_path):
                with open(self.journal_path, "w", encoding="utf-8") as f:
                    pass
                os.chmod(self.journal_path, 0o640)
        except OSError:
            pass

    def _journal_append_locked(self, obj):
        with open(self.journal_path, "a", encoding="utf-8") as jf:
            jf.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
            jf.flush()

    def _apply_vote_op(self, item):
        now_ts = int(self.now_fn())
        fp, asn_key, ip_s, kind, fam_label, ts = item["fp"], item["asn"], item["ip"], item["kind"], item["fam"], int(item["ts"])
        votes = self.state["votes"]
        found = self._vote_index.get((fp, ip_s, kind))
        if found is not None:
            found[4] = fam_label
            found[5] = min(int(found[5]), ts)
            found[6] = max(int(found[6]), ts)
            found[1] = asn_key
        else:
            v = [fp, asn_key, ip_s, kind, fam_label, ts, ts]
            votes.append(v)
            self._vote_index[(fp, ip_s, kind)] = v
        d = self._cool.setdefault(fp, {})
        if ts > d.get(ip_s, 0):
            d[ip_s] = ts
        self._dirty = True
        if len(votes) > 600000:
            self._prune_locked(now_ts, force=True)

    def _apply_revoke_mem(self, fp):
        before = len(self.state["votes"])
        self.state["votes"] = [v for v in self.state["votes"] if v[0] != fp]
        self._cool.pop(fp, None)
        for k in [k for k in self._vote_index if k[0] == fp]:
            self._vote_index.pop(k, None)
        removed = before - len(self.state["votes"])
        if removed:
            self._dirty = True
        return removed

    def _prune_locked(self, now_ts, force=False):
        if not force and now_ts - self._last_prune_ts < 60:
            return
        self._last_prune_ts = now_ts
        cutoff = now_ts - WINDOW_SEC
        old_len = len(self.state["votes"])
        self.state["votes"] = [v for v in self.state["votes"] if int(v[6]) >= cutoff]
        if len(self.state["votes"]) != old_len:
            self._rebuild_indexes()
            self._dirty = True
        # held_ips / target_vel 过期清理
        self.state["held_ips"] = {k: v for k, v in self.state["held_ips"].items() if int(v) > now_ts}
        self.state["target_vel"] = {k: v for k, v in (self.state.get("target_vel") or {}).items() if now_ts - int(v[0]) <= NODE_BURST_WINDOW}
        # 非活跃节点 7 天清理（无投票且未在活动窗口内）
        active_fps = set(v[0] for v in self.state["votes"])
        nodes = self.state["nodes"]
        drop = []
        for fp, n in nodes.items():
            if fp not in active_fps and now_ts - int(n.get("last_seen") or 0) > 7 * 86400:
                drop.append(fp)
        for fp in drop:
            del nodes[fp]
        if drop:
            self._dirty = True

    def _target_vel_add(self, ip_s, fp, now_ts):
        tv = self.state.setdefault("target_vel", {})
        ent = tv.get(ip_s)
        if ent is None or now_ts - int(ent[0]) > TARGET_VEL_WINDOW:
            ent = [now_ts, []]
            tv[ip_s] = ent
        fps_list = ent[1]
        # 超过挂起阈值后停止追加，避免超大刷屏列表导致 O(N^2) 成员判断
        if len(fps_list) > TARGET_VEL_HOLD_COUNT:
            self.state["held_ips"][ip_s] = now_ts + TARGET_VEL_HOLD_SEC
            return
        if fp not in fps_list:
            fps_list.append(fp)
        if len(fps_list) > TARGET_VEL_HOLD_COUNT:
            self.state["held_ips"][ip_s] = now_ts + TARGET_VEL_HOLD_SEC

    def _resolve_asn_key(self, cip):
        if self.asn_lookup:
            try:
                a = self.asn_lookup(cip)
            except Exception:
                a = None
            if a and a.get("asn"):
                return "AS%d" % int(a["asn"]), int(a["asn"])
        # 离线兜底：/24（IPv4）或 /48（IPv6）网段桶作为独立来源代理，避免退化成单一桶
        try:
            addr = ipaddress.ip_address(str(cip))
            plen = 24 if addr.version == 4 else 48
            net = ipaddress.ip_network("%s/%d" % (addr, plen), strict=False)
            return "NET:" + str(net), None
        except ValueError:
            return "UNK", None

    def _check_ip_item(self, raw_ip, cip):
        try:
            ip = ipaddress.ip_address(str(raw_ip or "").strip())
        except ValueError:
            return None
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        ip_s = str(ip)
        if not co.ip_is_safe(ip_s, self.excluded_nets):
            return None
        # 禁止上报自己（防止误上报探针/健康检查源 IP）
        if ip_s == str(cip).strip():
            return None
        return ip_s

    def handle_report(self, body_bytes, cip, now_ts=None):
        now_ts = int(now_ts or self.now_fn())
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return 400, {"ok": False, "error": "invalid JSON"}
        if not isinstance(payload, dict):
            return 400, {"ok": False, "error": "JSON must be an object"}
        node_id = str(payload.get("node_id") or "").strip().lower()
        secret = str(payload.get("node_secret") or "").strip().lower()
        items_in = payload.get("reports")
        if not UUID4_RE.match(node_id):
            return 400, {"ok": False, "error": "invalid node_id (expect UUID v4)"}
        if not SECRET_RE.match(secret):
            return 400, {"ok": False, "error": "invalid node_secret (expect 64 hex chars)"}
        if not isinstance(items_in, list) or not (1 <= len(items_in) <= MAX_ITEMS_PER_REQ):
            return 400, {"ok": False, "error": "reports must be a non-empty list with <= %d items" % MAX_ITEMS_PER_REQ}

        fp = self._fp(node_id)
        sh = self._sh(secret)
        asn_key, _ = self._resolve_asn_key(cip)

        with self.lock:
            # 全局熔断
            gws, gc = self.state["gwin"]
            if now_ts - gws >= GLOBAL_BURST_WINDOW:
                gws, gc = now_ts, 0
            if gc + len(items_in) > GLOBAL_BURST_LIMIT:
                self.state["gwin"] = [gws, gc + 1]
                self.state["stats"]["circuit_open_total"] += 1
                return 503, {"ok": False, "error": "global_circuit_open", "retry_after": 5}

            nodes = self.state["nodes"]
            node = nodes.get(fp)
            ciph = self._cip_h(cip)
            if node is not None:
                if not hmac.compare_digest(node.get("sh") or "", sh):
                    return 403, {"ok": False, "error": "node_secret_mismatch"}
            else:
                # 限制单个来源 IP 每小时新注册节点数（<=10），防同 IP 批量开假节点
                reg = self.ip_reg_hour.get(ciph)
                if reg is None or now_ts - reg[0] >= 3600:
                    reg = [now_ts, 0]
                if reg[1] >= 10:
                    return 429, {"ok": False, "error": "too_many_node_registrations", "retry_after": int(reg[0] + 3600 - now_ts)}
                reg[1] += 1
                self.ip_reg_hour[ciph] = reg
                node = {"sh": sh, "hws": now_ts, "hc": 0, "bws": now_ts, "bc": 0, "last_seen": now_ts, "last_ip_h": ciph}
                nodes[fp] = node

            node["last_seen"] = now_ts
            if now_ts - int(node["hws"]) >= 3600:
                node["hws"] = now_ts
                node["hc"] = 0
            if now_ts - int(node["bws"]) >= NODE_BURST_WINDOW:
                node["bws"] = now_ts
                node["bc"] = 0

            if int(node["bc"]) + len(items_in) > NODE_BURST_LIMIT:
                node["bc"] += 1
                self.state["stats"]["circuit_open_total"] += 1
                self.state["gwin"] = [gws, gc + len(items_in)]
                self._dirty = True
                self.flush()
                retry = max(1, int(node["bws"] + NODE_BURST_WINDOW - now_ts))
                return 429, {
                    "ok": False, "error": "node_circuit_open", "retry_after": retry,
                    "circuit": "node_burst", "limit_10m": NODE_BURST_LIMIT,
                    "hint": "节点 10 分钟上报量触发异常爆发熔断，请冷却后再试",
                }

            node["bc"] += len(items_in)
            self.state["gwin"] = [gws, gc + len(items_in)]

            accepted = []
            dedup = 0
            skipped = 0
            rejected_item = 0
            for raw in items_in:
                if not isinstance(raw, dict):
                    rejected_item += 1
                    continue
                # 只提取三项字段：ip / sig / ts，其它任何字段直接忽略
                ip_s = self._check_ip_item(raw.get("ip"), cip)
                kind, fam_label = classify_sig(raw.get("sig"))
                try:
                    ts = int(raw.get("ts"))
                except (TypeError, ValueError):
                    ts = 0
                if ip_s is None or kind is None or ts < now_ts - REPORT_TS_MAX_AGE or ts > now_ts + REPORT_TS_FUTURE_SKEW:
                    rejected_item += 1
                    continue

                # 24h 单 IP 冷却（O(1) 索引）：同一节点 24h 内对同一 IP 只计一次
                last_v = (self._cool.get(fp) or {}).get(ip_s, 0)
                if last_v and now_ts - last_v < IP_COOLDOWN_SEC:
                    dedup += 1
                    continue
                if (fp, ip_s) in self._pending_keys:
                    dedup += 1
                    continue

                if int(node["hc"]) >= NODE_HOURLY_LIMIT:
                    skipped += 1
                    continue

                op = {"fp": fp, "asn": asn_key, "ip": ip_s, "kind": kind, "fam": fam_label, "ts": ts}
                try:
                    self.q.put_nowait(op)
                    self._pending_keys.add((fp, ip_s))
                    self._journal_append_locked(op)
                except queue.Full:
                    self._pending_keys.discard((fp, ip_s))
                    skipped += 1
                    continue
                node["hc"] += 1
                accepted.append(op)

            self.state["stats"]["accepted_total"] += len(accepted)
            self.state["stats"]["dedup_total"] += dedup
            self.state["stats"]["rejected_total"] += rejected_item
            for op in accepted:
                self._target_vel_add(op["ip"], fp, now_ts)
            if accepted:
                self._dirty = True
            self._wake.set()
            # 保证重启/崩溃窗口极短；内存队列聚合器在后台 0.5s 内合并落盘
            return 202, {
                "ok": True,
                "accepted": len(accepted),
                "dedup_24h": dedup,
                "quota_dropped": skipped,
                "rejected_invalid": rejected_item,
                "node_quota_used_hour": int(node["hc"]),
                "node_quota_limit": NODE_HOURLY_LIMIT,
                "note": "已接收进入聚合队列；仅当 >=3 个不同 ASN 在 24h 内报告同类攻击才晋升入库",
            }

    def flush(self, force=False):
        """同步排空内存队列 -> 合并状态 -> 原子落盘 state.json 与 community_feed.json（空闲无变更不落盘）。"""
        with self.lock:
            now_ts = int(self.now_fn())
            drained = 0
            while True:
                try:
                    item = self.q.get_nowait()
                except queue.Empty:
                    break
                self._apply_vote_op(item)
                self._pending_keys.discard((item.get("fp"), item.get("ip")))
                self.q.task_done()
                drained += 1
            self._prune_locked(now_ts, force=force)
            if self._dirty or force:
                self._persist_locked()
                self._dirty = False
            return drained

    def handle_revoke(self, body_bytes, cip, now_ts=None):
        now_ts = int(now_ts or self.now_fn())
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return 400, {"ok": False, "error": "invalid JSON"}
        node_id = str(payload.get("node_id") or "").strip().lower()
        secret = str(payload.get("node_secret") or "").strip().lower()
        if not UUID4_RE.match(node_id) or not SECRET_RE.match(secret):
            return 400, {"ok": False, "error": "invalid node credentials"}
        fp = self._fp(node_id)
        sh = self._sh(secret)
        with self.lock:
            node = self.state["nodes"].get(fp)
            if node is None:
                return 200, {"ok": True, "revoked": 0, "msg": "该节点无未过期上报记录，已完成撤销"}
            if not hmac.compare_digest(node.get("sh") or "", sh):
                return 403, {"ok": False, "error": "node_secret_mismatch"}
            # 先排空队列中属于本节点的未落盘项（直接丢弃队列里本节点条目）
            keep_q = []
            dropped_q = 0
            while True:
                try:
                    item = self.q.get_nowait()
                except queue.Empty:
                    break
                if item.get("fp") == fp:
                    dropped_q += 1
                    self._pending_keys.discard((item.get("fp"), item.get("ip")))
                else:
                    keep_q.append(item)
                self.q.task_done()
            for it in keep_q:
                self.q.put_nowait(it)
            revoked = self._apply_revoke_mem(fp) + dropped_q
            self.state["stats"]["revoked_total"] += revoked
            self._journal_append_locked({"op": "revoke", "fp": fp})
            self._dirty = True
            self.flush()
            return 200, {"ok": True, "revoked": revoked, "msg": "已撤销本节点未过期的全部上报贡献"}

    def handle_status(self, body_bytes, cip, now_ts=None):
        now_ts = int(now_ts or self.now_fn())
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return 400, {"ok": False, "error": "invalid JSON"}
        node_id = str(payload.get("node_id") or "").strip().lower()
        secret = str(payload.get("node_secret") or "").strip().lower()
        if not UUID4_RE.match(node_id) or not SECRET_RE.match(secret):
            return 400, {"ok": False, "error": "invalid node credentials"}
        fp = self._fp(node_id)
        sh = self._sh(secret)
        with self.lock:
            self.flush()
            node = self.state["nodes"].get(fp)
            if node is None:
                return 200, {"ok": True, "registered": False, "node_fp_prefix": fp[:12], "items_24h": 0, "promoted_ips": 0, "distinct_ips_24h": 0, "hour_used": 0, "hour_limit": NODE_HOURLY_LIMIT}
            if not hmac.compare_digest(node.get("sh") or "", sh):
                return 403, {"ok": False, "error": "node_secret_mismatch"}
            hws, hc = int(node["hws"]), int(node["hc"])
            if now_ts - hws >= 3600:
                hws, hc = now_ts, 0
            my_votes = [v for v in self.state["votes"] if v[0] == fp and now_ts - int(v[6]) <= WINDOW_SEC]
            feed = compute_community_feed(self.state, now_ts)
            promoted_ips = len(set(v[2] for v in my_votes if v[2] in feed["webattack"]))
            return 200, {
                "ok": True, "registered": True, "node_fp_prefix": fp[:12],
                "items_24h": len(my_votes), "distinct_ips_24h": len(set(v[2] for v in my_votes)),
                "promoted_ips": promoted_ips, "hour_used": hc, "hour_limit": NODE_HOURLY_LIMIT,
                "window_sec": WINDOW_SEC, "server_time": now_ts,
            }

    def public_stats_for_ip(self, ip_s, now_ts=None):
        now_ts = int(now_ts or self.now_fn())
        with self.lock:
            vts = [v for v in self.state["votes"] if v[2] == ip_s and now_ts - int(v[6]) <= WINDOW_SEC]
            asns = set(v[1] for v in vts)
            fams = sorted(set(str(v[4]) for v in vts if v[4]))
            return {
                "reports_24h_window": len(vts),
                "distinct_asn_24h": len(asns),
                "families_24h": fams[:8],
                "in_high_score_pool": ip_s in compute_community_feed(self.state, now_ts)["webattack"],
            }

    def _worker_loop(self):
        while not self._stop.is_set():
            self._wake.wait(timeout=0.6)
            self._wake.clear()
            try:
                self.flush()
            except Exception:
                time.sleep(0.5)

    def start(self):
        if self._thread is None or not self._thread.is_alive():
            self._stop.clear()
            self._thread = threading.Thread(target=self._worker_loop, name="community-aggregator", daemon=True)
            self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self._thread is not None and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=3)
        try:
            self.flush(force=True)
        except Exception:
            pass
