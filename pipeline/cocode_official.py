"""cocode-official 官方节点实战情报提取与跨节点交叉验证（纯标准库）。

只从自有服务器 kwafd 事件日志中抽取高特异性攻击信号，严格排除 CDN 回源、私网、白名单与噪音规则。
"""
import ipaddress
import json
import time

# 高置信 CRS Web 攻击规则段（明确排除 920350 纯IP Host头、920420 Content-Type、949110 汇总阻断占位等）
STRONG_RULE_RANGES = [
    (930100, 930999),  # LFI / 路径穿越
    (931100, 931199),  # RFI 远程文件包含
    (932000, 932999),  # RCE / OS 命令注入
    (933000, 933999),  # PHP / Perl 代码注入
    (934000, 934999),  # NodeJS / 表达式注入
    (942000, 942999),  # SQLi
    (944000, 944999),  # Java 攻击
]
XSS_RULE_RANGES = [(941100, 941999)]  # XSS 载荷：计分但跨机纯 XSS 不直接进默认拦截池

# Cloudflare 官方 IPv4 回源段静态兜底（流水线会尝试在线刷新最新版）
FALLBACK_CF_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
FALLBACK_CF_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]
PUBLIC_DNS_IPS = [
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "223.5.5.5", "223.6.6.6", "119.29.29.29",
]

TTL_OFFICIAL = 7 * 86400


def _in_ranges(rid, ranges):
    for lo, hi in ranges:
        if lo <= rid <= hi:
            return True
    return False


def classify_event(ev):
    """返回 ('web_strong'|'web_xss'|None, sorted_matched_rule_ids)；不符合高置信条件返回 (None, [])。"""
    cat = ev.get("category")
    action = ev.get("action")
    mode = ev.get("mode")
    rid_list = []
    raw_ids = ev.get("rule_ids") or []
    for x in raw_ids:
        try:
            iv = int(x)
            if iv > 0:
                rid_list.append(iv)
        except (TypeError, ValueError):
            continue
    try:
        single = int(ev.get("rule_id") or 0)
        if single > 0:
            rid_list.append(single)
    except (TypeError, ValueError):
        pass

    if cat == "honeypot" and action in ("ban", "403"):
        return "honeypot", []

    if cat != "web" or action not in ("403", "ban") or mode != "block":
        return None, []

    ids = set(rid_list)
    strong = sorted(r for r in ids if _in_ranges(r, STRONG_RULE_RANGES))
    if strong:
        return "web_strong", strong
    xss = sorted(r for r in ids if _in_ranges(r, XSS_RULE_RANGES))
    if xss:
        return "web_xss", xss
    return None, []


def self_host_cidrs():
    """收集本机公网 IP（避免自有节点自测回源时被自家情报库误伤）。"""
    out = []
    try:
        import subprocess
        res = subprocess.run(["hostname", "-I"], capture_output=True, timeout=3)
        out_s = (res.stdout or b"").decode("utf-8", errors="ignore")
        for tok in out_s.split():
            try:
                ip = ipaddress.ip_address(tok)
            except ValueError:
                continue
            if ip.is_global and not ip.is_multicast:
                out.append(str(ip) + ("/32" if ip.version == 4 else "/128"))
    except Exception:
        pass
    return out


def build_excluded_nets(extra_cidrs=None):
    base = [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
        "240.0.0.0/4", "255.255.255.255/32",
        "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
    ] + list(FALLBACK_CF_V4) + list(FALLBACK_CF_V6)
    base.extend(self_host_cidrs())
    if extra_cidrs:
        base.extend(extra_cidrs)
    nets = []
    for c in base:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    return nets


def ip_is_safe(ip_str, excluded_nets, extra_whitelist_nets=()):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global:
        return False
    for net in excluded_nets:
        if net.version == ip.version and ip in net:
            return False
    for net in extra_whitelist_nets:
        if net.version == ip.version and ip in net:
            return False
    return True


def extract_official_from_events(lines, excluded_nets=None, whitelist_nets=None, now_ts=None, window_sec=TTL_OFFICIAL):
    """从 events.jsonl 可迭代行中聚合单个服务器的候选记录，返回 {ip: rec}。

    rec: {"kinds": [...], "rules": [...], "hits": int, "first_seen": int, "last_seen": int}
    """
    excluded_nets = excluded_nets if excluded_nets is not None else build_excluded_nets()
    whitelist_nets = list(whitelist_nets or [])
    now_ts = int(now_ts or time.time())
    cutoff = now_ts - window_sec
    out = {}
    for line in lines:
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        kind, rules = classify_event(ev)
        if not kind:
            continue
        ip_str = str(ev.get("ip") or "").strip()
        if not ip_is_safe(ip_str, excluded_nets, whitelist_nets):
            continue
        ts = int(ev.get("unix") or 0)
        if ts <= 0 or ts < cutoff or ts > now_ts + 3600:
            continue
        rec = out.get(ip_str)
        if rec is None:
            rec = {"kinds": set(), "rules": set(), "hits": 0, "first_seen": ts, "last_seen": ts}
            out[ip_str] = rec
        rec["kinds"].add(kind)
        rec["rules"].update(r for r in rules if r > 0)
        rec["hits"] += 1
        rec["first_seen"] = min(rec["first_seen"], ts)
        rec["last_seen"] = max(rec["last_seen"], ts)
    for ip_str, rec in list(out.items()):
        rec["kinds"] = sorted(rec["kinds"])
        rec["rules"] = sorted(rec["rules"])[:20]
    return out


def serialize_server_records(server_records):
    """把内存 set 结构转为可 JSON 序列化的列表（用于 103 推送或本地存储）。"""
    items = []
    for ip, rec in server_records.items():
        kinds = rec["kinds"] if isinstance(rec["kinds"], list) else sorted(rec["kinds"])
        rules = rec["rules"] if isinstance(rec["rules"], list) else sorted(rec["rules"])[:20]
        items.append({
            "ip": ip, "kinds": list(kinds), "rules": list(rules),
            "hits": int(rec.get("hits") or 0),
            "first_seen": int(rec.get("first_seen") or 0),
            "last_seen": int(rec.get("last_seen") or 0),
        })
    items.sort(key=lambda x: x["ip"])
    return items


def parse_whitelist_nets(cfg_whitelist):
    nets = []
    for item in cfg_whitelist or []:
        try:
            s = str(item).strip()
            if "/" in s:
                nets.append(ipaddress.ip_network(s, strict=False))
            else:
                ip = ipaddress.ip_address(s)
                nets.append(ipaddress.ip_network(("%s/32" % ip) if ip.version == 4 else ("%s/128" % ip)))
        except ValueError:
            continue
    return nets


def merge_official_servers(per_server_serialized, now_ts=None, ttl=TTL_OFFICIAL):
    """合并多台官方节点记录，计算跨节点交叉验证分数与 TTL。

    per_server_serialized: {server_id: [record, ...]}
    """
    now_ts = int(now_ts or time.time())
    merged = {}
    for sid, records in sorted(per_server_serialized.items()):
        for r in records or []:
            ip = str(r.get("ip") or "").strip()
            ls = int(r.get("last_seen") or 0)
            if not ip or ls <= 0 or now_ts - ls > ttl:
                continue
            m = merged.get(ip)
            if m is None:
                m = {"servers": set(), "kinds": set(), "rules": set(), "hits": 0, "first_seen": ls, "last_seen": ls}
                merged[ip] = m
            m["servers"].add(str(sid))
            m["kinds"].update(r.get("kinds") or [])
            m["rules"].update(int(x) for x in (r.get("rules") or []) if int(x) > 0)
            m["hits"] += int(r.get("hits") or 0)
            m["first_seen"] = min(m["first_seen"], int(r.get("first_seen") or ls))
            m["last_seen"] = max(m["last_seen"], ls)

    result = {}
    for ip, m in merged.items():
        node_count = len(m["servers"])
        has_honeypot = "honeypot" in m["kinds"]
        has_strong = "web_strong" in m["kinds"]
        cross = node_count >= 2
        if has_honeypot:
            score = 90 if cross else 76
            why = "官方双节点蜜饵交叉命中（高恶意意图）" if cross else "官方节点蜜饵陷阱命中（高恶意意图）"
        elif has_strong and cross:
            score = 88
            why = "官方节点双机交叉复现高危Web攻击"
        elif has_strong:
            score = 68
            why = "官方单节点高危Web攻击拦截（待交叉验证）"
        else:
            score = 78 if cross else 68
            why = "官方节点跨机复现XSS载荷" if cross else "官方单节点XSS攻击拦截"
        rules_sample = sorted(m["rules"])[:4]
        evidence = "%s；规则样本 %s；节点数 %d" % (why, ",".join(str(x) for x in rules_sample) if rules_sample else "honeypot", node_count)
        result[ip] = {
            "score": score,
            "sources": ["cocode-official"],
            "evidence": evidence,
            "first_seen": int(m["first_seen"]),
            "last_seen": int(m["last_seen"]),
            "expires_at": int(m["last_seen"]) + ttl,
        }
    return result
