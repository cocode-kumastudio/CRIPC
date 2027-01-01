#!/usr/bin/env python3
"""CRIPC 情报聚合、评分、TTL 清理与 Ed25519 哈希链签名流水线（第一期）。

运行模式：
  - 默认由 systemd timer 每 2 分钟调用一次：
    * cocode-official 每次增量合并（38 本地事件 + 103 推送 inbox）并刷新增量链
    * 外部公开源按间隔门控拉取（默认 4h；Spamhaus DROP 硬限制 24h 最多拉取 1 次）
  - 可选 --full 强制尝试刷新所有非 DROP 源（DROP 仍遵守 24h 门控，可用 --force-all-upstream 显式忽略缓存时间）
"""
import argparse
import datetime
import email.utils
try:
    import fcntl
except ImportError:  # Windows 本地单测回退
    fcntl = None
import hashlib
import ipaddress
import json
import os
import sys
import tempfile
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_srv_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server")
if os.path.isdir(_srv_dir) and _srv_dir not in sys.path:
    sys.path.insert(0, _srv_dir)
import cocode_official as co  # noqa: E402
import ed25519_compat as ec  # noqa: E402

CATEGORIES = ["webattack", "c2", "scanner", "drop-cidr", "tor-exit"]
WEB_SOURCES = ("blocklist-apache", "sw-threats", "cocode-official")
SCANNER_SOURCES = ("blocklist-ssh", "sw-scanners", "cins-army")
GENESIS_HASH = "0" * 64

PUBLIC_FEEDS = [
    {
        "key": "ipsum", "name": "IPsum", "category": "aux",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        "parser": "ipsum", "interval": 14400, "attribution_url": "https://github.com/stamparm/ipsum",
    },
    {
        "key": "blocklist-apache", "name": "blocklist.de Apache", "category": "webattack",
        "url": "https://lists.blocklist.de/lists/apache.txt",
        "parser": "ipset", "interval": 14400, "base_score": 64, "ttl": 7 * 86400,
        "attribution_url": "https://www.blocklist.de/",
    },
    {
        "key": "blocklist-ssh", "name": "blocklist.de SSH", "category": "scanner",
        "url": "https://lists.blocklist.de/lists/ssh.txt",
        "parser": "ipset", "interval": 14400, "base_score": 50, "ttl": 72 * 3600,
        "attribution_url": "https://www.blocklist.de/",
    },
    {
        "key": "sw-threats", "name": "ShadowWhisperer Threats", "category": "webattack",
        "url": "https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Threats",
        "parser": "ipset", "interval": 14400, "base_score": 62, "ttl": 7 * 86400,
        "attribution_url": "https://github.com/ShadowWhisperer/IPs",
    },
    {
        "key": "sw-scanners", "name": "ShadowWhisperer Scanners", "category": "scanner",
        "url": "https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Scanners",
        "parser": "ipset", "interval": 14400, "base_score": 48, "ttl": 72 * 3600,
        "attribution_url": "https://github.com/ShadowWhisperer/IPs",
    },
    {
        "key": "cins-army", "name": "CINS Army List", "category": "scanner",
        "url": "https://cinsscore.com/list/ci-badguys.txt",
        "parser": "ipset", "interval": 14400, "base_score": 48, "ttl": 72 * 3600,
        "attribution_url": "https://www.cinsscore.com/",
    },
    {
        "key": "spamhaus-drop", "name": "Spamhaus DROP", "category": "drop-cidr",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "parser": "cidr", "interval": 86400, "base_score": 95, "ttl": 10 * 86400,
        "attribution_url": "https://www.spamhaus.org/drop/",
    },
    {
        "key": "tor-exit", "name": "Tor Project Exit Nodes", "category": "tor-exit",
        "url": "https://check.torproject.org/torbulkexitlist",
        "parser": "ipset", "interval": 14400, "base_score": 10, "ttl": 24 * 3600,
        "attribution_url": "https://check.torproject.org/",
    },
]

STALE_FEED_MAX_AGE = 7 * 86400  # 上游自报时间超过 7 天视为废弃源拒绝入库


def atomic_write_bytes(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def compact_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def parse_ipsum(text):
    out = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.replace("\t", " ").split()
        if len(parts) < 2:
            continue
        ip, cnt_s = parts[0], parts[1]
        try:
            ipaddress.ip_address(ip)
            cnt = int(cnt_s)
        except ValueError:
            continue
        if cnt > 0:
            out[ip] = cnt
    return out


def parse_ip_lines(text):
    out = set()
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        tok = s.replace(",", " ").split()[0]
        try:
            ipaddress.ip_address(tok)
            out.add(tok)
        except ValueError:
            continue
    return out


def parse_cidr_lines(text):
    out = set()
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(";") or s.startswith("#"):
            continue
        tok = s.replace(",", " ").split()[0]
        try:
            net = ipaddress.ip_network(tok, strict=False)
            out.add(str(net))
        except ValueError:
            continue
    return out


def parse_feed_timestamp(text, http_last_modified=None):
    """从内容头或 HTTP Last-Modified 解析源最新时间（秒级时间戳），解析不到返回 0。"""
    candidates = []
    if http_last_modified:
        candidates.append(http_last_modified)
    for line in text.splitlines()[:40]:
        low = line.lower()
        if ("last update" in low or "last-updated" in low or "last modified" in low) and ("#" in line or ";" in line):
            idx = line.find(":")
            if idx > 0:
                candidates.append(line[idx + 1:].strip())
    for c in candidates:
        c = c.strip()
        try:
            dt = email.utils.parsedate_to_datetime(c)
            if dt is not None:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                return int(dt.timestamp())
        except Exception:
            pass
        try:
            dt = datetime.datetime.fromisoformat(c.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return int(dt.timestamp())
        except Exception:
            continue
    return 0


def cidr_overlaps_any(net, other_nets):
    for other in other_nets:
        if other.version == net.version and net.overlaps(other):
            return True
    return False


def build_items(feed_observations, ipsum_votes, official_items, excluded_nets, whitelist_nets, now_ts, failed_sources=None, prev_items=None,
                community_web=None, community_scan=None, suppressed_ips=None, suppressed_nets=None):
    """核心纯函数：把各源观测合成 5 个分类的最终条目字典 {(cat, value): entry}。

    feed_observations: {source_key: set(values)}
    ipsum_votes: {ip: count}
    official_items: merge_official_servers 输出 {ip: entry}
    failed_sources: 本轮拉取失败的源 key 集合（仅用于旧条目自然 TTL 兜底，不刷新其 last_seen）
    """
    failed_sources = set(failed_sources or [])
    prev_items = prev_items or {}
    items = {}
    now_ts = int(now_ts)

    community_web = community_web or {}
    community_scan = community_scan or {}
    suppressed_ips = set(suppressed_ips or set())
    suppressed_nets = list(suppressed_nets or [])

    def is_suppressed_value(val):
        try:
            addr = ipaddress.ip_address(str(val).split("/")[0])
        except ValueError:
            return False
        if "/" not in str(val) and str(val) in suppressed_ips:
            return True
        for n in suppressed_nets:
            if n.version == addr.version and addr in n:
                return True
        return False

    def is_allowed_ip(ip):
        return (not is_suppressed_value(ip)) and co.ip_is_safe(ip, excluded_nets, whitelist_nets)

    # 1) 投票到 webattack / scanner 各源
    web_votes = {}  # ip -> {source: base_score}
    scanner_votes = {}
    base_map = {f["key"]: f.get("base_score", 50) for f in PUBLIC_FEEDS}
    ttl_map = {f["key"]: f.get("ttl", 7 * 86400) for f in PUBLIC_FEEDS}

    for src_key, values in feed_observations.items():
        fmeta = next((x for x in PUBLIC_FEEDS if x["key"] == src_key), None)
        if not fmeta or fmeta["category"] in ("drop-cidr", "tor-exit", "aux"):
            continue
        cat = fmeta["category"]
        for ip in values:
            if not is_allowed_ip(ip):
                continue
            target = web_votes if cat == "webattack" else scanner_votes
            target.setdefault(ip, {})[src_key] = base_map.get(src_key, 50)

    # 加入 cocode-official 到 web_votes
    for ip, o in official_items.items():
        if is_allowed_ip(ip):
            web_votes.setdefault(ip, {})["cocode-official"] = o["score"]

    # 社区联防投票高分池（>=3 独立 ASN 交叉复现产物）
    for ip, ce in community_web.items():
        if is_allowed_ip(ip):
            web_votes.setdefault(ip, {})["community"] = int(ce.get("score") or 0)

    for ip, sv in web_votes.items():
        scores = sorted(sv.values(), reverse=True)
        base = scores[0]
        distinct_sources = sorted(sv.keys())
        score = base
        if len(distinct_sources) >= 2:
            score += 22
        n_votes = ipsum_votes.get(ip, 0)
        if n_votes >= 3:
            score += min(12, (n_votes - 2) * 3)
        score = min(98, score)
        if score < 60:
            continue
        # official 与外部源交叉时优先保留 official 的证据说明，并拼接外部源
        evid_parts = []
        if "cocode-official" in distinct_sources and ip in official_items:
            evid_parts.append(official_items[ip]["evidence"])
        ext_names = [s for s in distinct_sources if s != "cocode-official"]
        if ext_names:
            evid_parts.append("外部源: " + ", ".join(ext_names))
        if n_votes >= 3:
            evid_parts.append("IPsum %d 个黑名单共现" % n_votes)
        if "community" in distinct_sources and ip in community_web:
            evid_parts.append(community_web[ip].get("evidence") or "社区联防交叉复现")
        last_seen = now_ts
        ttl = 7 * 86400
        if distinct_sources == ["cocode-official"] and ip in official_items:
            last_seen = official_items[ip]["last_seen"]
        elif distinct_sources == ["community"] and ip in community_web:
            last_seen = int(community_web[ip].get("last_seen") or now_ts)
            ttl = 86400
        first_seen = min(official_items[ip]["first_seen"], last_seen) if ip in official_items else last_seen - 86400
        items[("webattack", ip)] = {
            "value": ip, "score": score, "sources": distinct_sources,
            "evidence": "；".join(evid_parts)[:240] or "多源交叉验证",
            "first_seen": int(first_seen), "last_seen": int(last_seen), "expires_at": int(last_seen + ttl),
        }

    for ip, cs in community_scan.items():
        if is_allowed_ip(ip):
            scanner_votes.setdefault(ip, {})[str((cs.get("sources") or ["community-scanner"])[0])] = int(cs.get("score") or 55)

    for ip, sv in scanner_votes.items():
        scores = sorted(sv.values(), reverse=True)
        score = scores[0]
        distinct_sources = sorted(sv.keys())
        if len(distinct_sources) >= 2:
            score += 10
        score = min(98, score)
        if score < 45:
            continue
        ttl = min(ttl_map.get(s, 72 * 3600) for s in distinct_sources)
        items[("scanner", ip)] = {
            "value": ip, "score": score, "sources": distinct_sources,
            "evidence": "扫描/爆破来源: " + ", ".join(distinct_sources),
            "first_seen": now_ts - 86400, "last_seen": now_ts, "expires_at": now_ts + int(ttl),
        }

    # 2) drop-cidr 与 tor-exit
    for cidr in sorted(feed_observations.get("spamhaus-drop", set()), key=lambda s: int(ipaddress.ip_network(s).network_address)):
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if is_suppressed_value(str(net)) or net.is_private or cidr_overlaps_any(net, excluded_nets) or cidr_overlaps_any(net, whitelist_nets):
            continue
        items[("drop-cidr", str(net))] = {
            "value": str(net), "score": 95, "sources": ["spamhaus-drop"],
            "evidence": "Spamhaus DROP 犯罪劫持网段 (c) Spamhaus Project SLU",
            "first_seen": now_ts - 86400, "last_seen": now_ts, "expires_at": now_ts + 10 * 86400,
        }
    for ip in sorted(feed_observations.get("tor-exit", set())):
        if not is_allowed_ip(ip):
            continue
        items[("tor-exit", ip)] = {
            "value": ip, "score": 10, "sources": ["tor-project"],
            "evidence": "Tor Project 官方出口节点（默认仅标签不拦截）",
            "first_seen": now_ts - 86400, "last_seen": now_ts, "expires_at": now_ts + 24 * 3600,
        }

    # 3) c2 分类由可选 Feodo Auth-Key 源提供（若配置了 CRIPC_FEODO_AUTH_KEY）
    for ip in sorted(feed_observations.get("feodo-c2", set())):
        if not is_allowed_ip(ip):
            continue
        items[("c2", ip)] = {
            "value": ip, "score": 90, "sources": ["feodo-c2"],
            "evidence": "abuse.ch Feodo Tracker 僵尸网络 C2",
            "first_seen": now_ts - 86400, "last_seen": now_ts, "expires_at": now_ts + 3 * 86400,
        }

    # 4) 防增量抖动：仅 score / sources / evidence 变化才视为变更；存续未变条目沿用旧的 first_seen/last_seen/expires_at
    for k, e in list(items.items()):
        old = prev_items.get(k)
        if old and old.get("score") == e["score"] and old.get("sources") == e["sources"] and old.get("evidence") == e["evidence"]:
            e["first_seen"] = int(old.get("first_seen") or e["first_seen"])
            e["last_seen"] = int(old.get("last_seen") or e["last_seen"])
            e["expires_at"] = int(old.get("expires_at") or e["expires_at"])
        elif old and int(old.get("first_seen") or 0) < e["first_seen"]:
            e["first_seen"] = int(old["first_seen"])
    return items


def apply_failover_and_ttl(prev_items, fresh_items, failed_sources, now_ts):
    """合并失败源旧条目兜底并清理所有已过 expires_at 的条目。"""
    result = {}
    for k, entry in prev_items.items():
        exp = int(entry.get("expires_at") or 0)
        if exp and exp <= now_ts:
            continue  # TTL 到期自然淘汰
        srcs = set(entry.get("sources") or [])
        if failed_sources and (srcs & failed_sources):
            # 失败源未参与本轮观测，若原条目仍有 TTL 则原样保留（不刷新 last_seen）
            if k not in fresh_items:
                result[k] = entry
    result.update(fresh_items)
    return result


def entry_value_sort_key(value):
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            return (net.version, 0, int(net.network_address), net.prefixlen, value)
        ip = ipaddress.ip_address(value)
        return (ip.version, 1, int(ip), 32 if ip.version == 4 else 128, value)
    except ValueError:
        return (9, 9, 0, 0, value)


def compute_changes(old_items, new_items, start_seq, start_hash):
    """返回 (records_for_log, next_seq, next_hash)；变更顺序固定排序保证哈希链确定性。"""
    changes = []
    all_keys = sorted(set(old_items.keys()) | set(new_items.keys()), key=lambda kv: (kv[0], entry_value_sort_key(kv[1])))
    for k in all_keys:
        old = old_items.get(k)
        new = new_items.get(k)
        if new is None and old is not None:
            changes.append({"cat": k[0], "op": "del", "seq": 0, "value": k[1]})
        elif new is not None and new != old:
            changes.append({"cat": k[0], "entry": new, "op": "upsert", "seq": 0, "value": k[1]})

    records = []
    seq = int(start_seq)
    prev_hash = start_hash or GENESIS_HASH
    for c in changes:
        seq += 1
        c["seq"] = seq
        pj = compact_json(c)
        lh = hashlib.sha256((prev_hash + "\n" + pj).encode("utf-8")).hexdigest()
        records.append((seq, prev_hash, lh, pj))
        prev_hash = lh
    next_hash = prev_hash
    return records, seq, next_hash


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


class PipelineRunner:
    def __init__(self, data_dir, feed_dir, key_path, official_events=None, config_path=None,
                 inbox_dir=None, full_interval=14400, fetch_fn=None):
        self.data_dir = data_dir
        self.feed_dir = feed_dir
        self.cache_dir = os.path.join(data_dir, "upstream_cache")
        self.inbox_dir = inbox_dir or os.path.join(data_dir, "inbox")
        self.key_path = key_path
        self.official_events = official_events
        self.config_path = config_path
        self.full_interval = full_interval
        self.fetch_fn = fetch_fn or self._default_fetch
        with open(key_path, "rb") as _kf:
            self.signer = ec.load_private_key(_kf.read())
        self.pub_raw = self.signer.public_bytes()
        self.pubkey_id = hashlib.sha256(self.pub_raw).hexdigest()[:32]
        os.makedirs(self.cache_dir, exist_ok=True)
        os.makedirs(self.inbox_dir, exist_ok=True)
        os.makedirs(self.feed_dir, exist_ok=True)

    def _default_fetch(self, url, headers=None, timeout=25):
        h = {"User-Agent": "CRIPC-Aggregator/1.0 (+https://cripc.kuma2.cn/)"}
        if headers:
            h.update(headers)
        req = urllib.request.Request(url, headers=h)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(32 * 1024 * 1024)
            return body, dict(r.headers or {})

    def _read_json_file(self, path, default):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return default

    def _fetch_cloudflare_nets(self, now_ts, status):
        cached = os.path.join(self.cache_dir, "cloudflare_ips.txt")
        last_fetch = 0
        try:
            last_fetch = int(os.path.getmtime(cached))
        except OSError:
            pass
        text = ""
        if now_ts - last_fetch < 86400:
            try:
                with open(cached, "r", encoding="utf-8") as _cf:
                    text = _cf.read()
            except OSError:
                text = ""
        if not text:
            try:
                v4, _ = self.fetch_fn("https://www.cloudflare.com/ips-v4/")
                v6, _ = self.fetch_fn("https://www.cloudflare.com/ips-v6/")
                text = v4.decode("utf-8", "ignore") + "\n" + v6.decode("utf-8", "ignore") + "\n"
                atomic_write_bytes(cached, text.encode("utf-8"))
            except Exception as e:
                status["cloudflare_fetch_note"] = "使用本地缓存/内置 CF 段兜底: %s" % str(e)[:120]
        nets = []
        for line in text.splitlines():
            s = line.strip()
            if "/" in s:
                try:
                    nets.append(ipaddress.ip_network(s, strict=False))
                except ValueError:
                    pass
        return nets

    def _load_official_inputs(self, now_ts, excluded_nets, whitelist_nets):
        per_server = {}
        if self.official_events and os.path.exists(self.official_events):
            with open(self.official_events, "r", encoding="utf-8", errors="ignore") as f:
                # 只读末尾 32MB 防止超大日志导致耗时
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - 32 * 1024 * 1024))
                tail = f.read()
            local_map = co.extract_official_from_events(
                tail.splitlines(), excluded_nets=excluded_nets, whitelist_nets=whitelist_nets, now_ts=now_ts
            )
            per_server["38"] = co.serialize_server_records(local_map)
        # 读取 103 或其他节点推送的 inbox 文件
        if os.path.isdir(self.inbox_dir):
            for fn in sorted(os.listdir(self.inbox_dir)):
                if not fn.endswith(".json") or fn.startswith("."):
                    continue
                sid = fn[:-5]
                payload = self._read_json_file(os.path.join(self.inbox_dir, fn), None)
                if isinstance(payload, dict) and isinstance(payload.get("records"), list):
                    per_server[sid] = payload["records"]
        return co.merge_official_servers(per_server, now_ts=now_ts)

    def run(self, force_full=False, now_ts=None):
        lock_path = os.path.join(self.data_dir, "pipeline.lock")
        os.makedirs(self.data_dir, exist_ok=True)
        with open(lock_path, "w") as lock_f:
            if fcntl is not None:
                try:
                    fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return {"ok": False, "skipped": "another pipeline run holds lock"}
            try:
                return self._run_locked(force_full=force_full, now_ts=now_ts)
            finally:
                if fcntl is not None:
                    fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)

    def _run_locked(self, force_full=False, now_ts=None):
        now_ts = int(now_ts or time.time())
        status_path = os.path.join(self.data_dir, "source_status.json")
        prev_status = self._read_json_file(status_path, {})
        status = dict(prev_status)

        cf_nets = self._fetch_cloudflare_nets(now_ts, status)
        base_excluded = co.build_excluded_nets([str(n) for n in cf_nets])
        public_dns_nets = [ipaddress.ip_network(ip + "/32") for ip in co.PUBLIC_DNS_IPS]
        kwaf_whitelist_nets = []
        if self.config_path and os.path.exists(self.config_path):
            cfg = self._read_json_file(self.config_path, {})
            kwaf_whitelist_nets = co.parse_whitelist_nets(cfg.get("whitelist") or [])
        excluded_nets = base_excluded + public_dns_nets
        whitelist_nets = kwaf_whitelist_nets

        feed_obs = {}
        ipsum_votes = {}
        failed_sources = set()

        for f in PUBLIC_FEEDS:
            key = f["key"]
            cache_file = os.path.join(self.cache_dir, key + ".raw")
            prev_meta = prev_status.get(key, {})
            last_fetch = int(prev_meta.get("last_fetch") or 0)
            interval = f["interval"]
            need_fetch = force_full or (now_ts - last_fetch >= interval)
            meta = dict(prev_meta)
            meta["key"] = key
            meta["name"] = f["name"]
            meta["url"] = f["url"]
            meta["attribution_url"] = f["attribution_url"]
            meta["interval_sec"] = interval

            raw_bytes = None
            headers = {}
            fetch_error = None
            if need_fetch:
                try:
                    raw_bytes, headers = self.fetch_fn(f["url"])
                    atomic_write_bytes(cache_file, raw_bytes)
                    last_fetch = now_ts
                    meta["last_fetch"] = last_fetch
                    meta["last_modified"] = headers.get("Last-Modified") or headers.get("last-modified") or ""
                    meta["fetch_error"] = ""
                except Exception as e:
                    fetch_error = str(e)[:200]
                    meta["fetch_error"] = fetch_error

            if raw_bytes is None:
                if os.path.exists(cache_file):
                    try:
                        with open(cache_file, "rb") as _rf:
                            raw_bytes = _rf.read()
                    except OSError:
                        raw_bytes = None
                if raw_bytes is None:
                    meta["ok"] = False
                    meta["stale"] = False
                    meta["reason"] = fetch_error or "首次拉取失败且无本地缓存"
                    meta["included"] = False
                    failed_sources.add(key)
                    status[key] = meta
                    continue
                if need_fetch and fetch_error:
                    meta["from_cache_after_error"] = True

            text = raw_bytes.decode("utf-8", "ignore")
            src_ts = parse_feed_timestamp(text, meta.get("last_modified") or headers.get("Last-Modified"))
            meta["source_updated_at"] = src_ts
            # DROP 自报时间可能跨天，仅对非 DROP 源做 7 天废弃检查
            is_stale_upstream = False
            if f["category"] != "drop-cidr" and src_ts and (now_ts - src_ts > STALE_FEED_MAX_AGE):
                is_stale_upstream = True

            if is_stale_upstream:
                meta["ok"] = False
                meta["stale"] = True
                meta["reason"] = "上游自报最后更新时间超过 7 天（疑似废弃源），拒绝入库"
                meta["included"] = False
                # 上游废弃不是网络失败，不让旧条目无限兜底——让它们自然 TTL 到期或清理
                status[key] = meta
                continue

            if f["parser"] == "ipsum":
                votes = parse_ipsum(text)
                ipsum_votes = votes
                meta["raw_count"] = len(votes)
                meta["used_count"] = sum(1 for n in votes.values() if n >= 3)
            elif f["parser"] == "cidr":
                vals = parse_cidr_lines(text)
                feed_obs[key] = vals
                meta["raw_count"] = len(vals)
                meta["used_count"] = len(vals)
            else:
                vals = parse_ip_lines(text)
                feed_obs[key] = vals
                meta["raw_count"] = len(vals)
                meta["used_count"] = len(vals)
            meta["ok"] = True
            meta["stale"] = False
            meta["included"] = True
            meta["from_cache"] = not need_fetch
            meta["reason"] = ""
            meta["checked_at"] = now_ts
            status[key] = meta

        # 可选 Feodo 认证源（配置 CRIPC_FEODO_AUTH_KEY 才启用）
        feodo_key = os.environ.get("CRIPC_FEODO_AUTH_KEY", "").strip()
        if feodo_key:
            try:
                raw, _ = self.fetch_fn(
                    "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
                    headers={"Auth-Key": feodo_key},
                )
                arr = json.loads(raw.decode("utf-8"))
                c2ips = set()
                for item in arr or []:
                    if item.get("status") in (None, "online") and item.get("ip_address"):
                        c2ips.add(item["ip_address"])
                feed_obs["feodo-c2"] = c2ips
                status["feodo-c2"] = {
                    "key": "feodo-c2", "name": "abuse.ch Feodo (Auth-Key)", "category": "c2",
                    "ok": True, "stale": False, "included": True, "raw_count": len(c2ips), "used_count": len(c2ips),
                    "last_fetch": now_ts, "url": "https://feodotracker.abuse.ch/blocklist/",
                    "attribution_url": "https://feodotracker.abuse.ch/blocklist/",
                }
            except Exception as e:
                status["feodo-c2"] = {"ok": False, "error": str(e)[:160]}
        else:
            status["feodo-c2"] = {
                "ok": True, "stale": True, "included": False, "used_count": 0, "raw_count": 0,
                "name": "abuse.ch Feodo C2", "category": "c2", "url": "https://feodotracker.abuse.ch/blocklist/",
                "attribution_url": "https://feodotracker.abuse.ch/blocklist/",
                "reason": "公开静态列表自 2026-03 起停滞已按废弃源剔除；设置 CRIPC_FEODO_AUTH_KEY 可启用认证新鲜拉取",
            }

        # 载入旧 state 做 diff 与哈希链续接
        state_path = os.path.join(self.data_dir, "state.json")
        prev_state = self._read_json_file(state_path, {})
        old_items_map = {}
        for compound, entry in (prev_state.get("items") or {}).items():
            cat, sep, val = compound.partition("|")
            if sep:
                old_items_map[(cat, val)] = entry
        prev_seq = int(prev_state.get("seq") or 0)

        # ASN 库按月离线缓存（用于上报节点 ASN 投票与档案归属），失败不影响主流程
        try:
            import feed_geo
            feed_geo.ensure_asn_mmdb(self.cache_dir, now_ts=now_ts, fetch_fn=self.fetch_fn)
            feed_geo.ensure_city_mmdb(self.cache_dir)
        except Exception:
            pass

        official_items = self._load_official_inputs(now_ts, excluded_nets, whitelist_nets)
        community_web, community_scan, community_meta = {}, {}, {}
        try:
            from community import compute_community_feed
            c_state = self._read_json_file(os.path.join(self.data_dir, "community", "state.json"), None)
            if isinstance(c_state, dict):
                c_feed = compute_community_feed(c_state, now_ts, quarantined_set=None, quarantined_nets=None)
                community_web = c_feed.get("webattack") or {}
                community_scan = c_feed.get("scanner") or {}
                community_meta = c_feed.get("meta") or {}
        except Exception as _ce:
            status["community_load_note"] = str(_ce)[:120]

        suppressed_ips, suppressed_nets = set(), []
        try:
            from appeals import load_active_suppressions
            suppressed_ips, suppressed_nets = load_active_suppressions(
                os.path.join(self.data_dir, "appeals", "appeals.json"), now_ts=now_ts
            )
        except Exception as _ae:
            status["appeal_load_note"] = str(_ae)[:120]

        # 申诉隔离名单同样作用于社区投票（立即剔除被申诉隔离的 IP）
        if suppressed_ips or suppressed_nets:
            tmp_comm = {"votes": [], "held_ips": {}}
            c_state = self._read_json_file(os.path.join(self.data_dir, "community", "state.json"), {})
            tmp_comm["votes"] = (c_state or {}).get("votes") or []
            tmp_comm["held_ips"] = (c_state or {}).get("held_ips") or {}
            try:
                from community import compute_community_feed as _ccf
                cf2 = _ccf(tmp_comm, now_ts, quarantined_set=suppressed_ips, quarantined_nets=suppressed_nets)
                community_web = cf2.get("webattack") or {}
                community_scan = cf2.get("scanner") or {}
            except Exception:
                pass

        fresh_items = build_items(
            feed_obs, ipsum_votes, official_items, excluded_nets, whitelist_nets, now_ts,
            prev_items=old_items_map, community_web=community_web, community_scan=community_scan,
            suppressed_ips=suppressed_ips, suppressed_nets=suppressed_nets,
        )
        prev_hash = prev_state.get("head_hash") or GENESIS_HASH

        new_items = apply_failover_and_ttl(old_items_map, fresh_items, failed_sources, now_ts)
        delta_file = os.path.join(self.data_dir, "deltas.jsonl")
        if not prev_state.get("bootstrapped"):
            # 创世快照：seq=0、hash=GENESIS_HASH，不为初始全量生成数万条冗余 delta。
            records = []
            next_seq = 0
            next_hash = GENESIS_HASH
            min_seq_for_head = 0
            atomic_write_bytes(delta_file, b"", 0o644)
        else:
            records, next_seq, next_hash = compute_changes(old_items_map, new_items, prev_seq, prev_hash)
            existing_lines = []
            if os.path.exists(delta_file):
                with open(delta_file, "r", encoding="utf-8") as df:
                    existing_lines = [ln.rstrip("\n") for ln in df if ln.strip()]
            new_lines = ["%s\t%s\t%s" % (lh, ph, pj) for (_, ph, lh, pj) in records]
            combined = existing_lines + new_lines
            max_keep = 150000
            if len(combined) > max_keep:
                combined = combined[-max_keep:]
            atomic_write_bytes(delta_file, ("\n".join(combined) + ("\n" if combined else "")).encode("utf-8"), 0o644)
            if combined:
                # 行格式：hash \t prev_hash \t payload_json；取第 3 段解析 seq
                parts = combined[0].split("\t", 2)
                try:
                    min_seq_for_head = int(json.loads(parts[2]).get("seq") or 1) - 1
                except Exception:
                    min_seq_for_head = 0
            else:
                min_seq_for_head = next_seq

        # 写五个分类文件（内容不变则 sha256 不变）
        files_manifest = {}
        grouped = {c: [] for c in CATEGORIES}
        for (cat, _val), entry in new_items.items():
            if cat in grouped:
                grouped[cat].append(entry)
        state_items_serialized = {}
        for cat in CATEGORIES:
            entries = sorted(grouped[cat], key=lambda e: entry_value_sort_key(e["value"]))
            cat_bytes = json.dumps(
                {"version": 1, "category": cat, "count": len(entries), "entries": entries},
                ensure_ascii=True, separators=(",", ":"), sort_keys=False,
            ).encode("utf-8")
            atomic_write_bytes(os.path.join(self.feed_dir, cat + ".json"), cat_bytes)
            files_manifest[cat] = {"sha256": sha256_hex(cat_bytes), "count": len(entries), "bytes": len(cat_bytes)}
            for e in entries:
                state_items_serialized[cat + "|" + e["value"]] = e

        # 签名 delta_head 与 manifest（Ed25519 签名内容本身极小，始终更新）
        head_obj = {"seq": next_seq, "hash": next_hash, "min_seq": min_seq_for_head}
        head_bytes = compact_json(head_obj).encode("utf-8")
        head_sig = base64_encode(self.signer.sign(head_bytes))
        atomic_write_bytes(os.path.join(self.feed_dir, "delta_head.json"), head_bytes)
        atomic_write_bytes(os.path.join(self.feed_dir, "delta_head.sig"), head_sig.encode("ascii") + b"\n")

        updated_iso = datetime.datetime.fromtimestamp(now_ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        manifest_obj = {
            "format": "cripc-feed-v1", "version": 1, "seq": next_seq, "updated_at": updated_iso,
            "delta_head_hash": next_hash, "pubkey_id": self.pubkey_id, "files": files_manifest,
        }
        manifest_bytes = compact_json(manifest_obj).encode("utf-8")
        manifest_sig = base64_encode(self.signer.sign(manifest_bytes))
        atomic_write_bytes(os.path.join(self.feed_dir, "manifest.json"), manifest_bytes)
        atomic_write_bytes(os.path.join(self.feed_dir, "manifest.sig"), manifest_sig.encode("ascii") + b"\n")

        state_obj = {"seq": next_seq, "head_hash": next_hash, "bootstrapped": True, "updated_at": updated_iso, "items": state_items_serialized}
        atomic_write_bytes(state_path, json.dumps(state_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 0o644)
        atomic_write_bytes(status_path, json.dumps(status, ensure_ascii=False, indent=2).encode("utf-8"), 0o644)

        # 信誉历史账本（供第三期档案页曲线/时间线使用，仅记录发生变化的 IP 与首次观测点）
        try:
            self._update_ip_history(records, new_items, now_ts)
        except Exception:
            pass

        return {
            "ok": True, "seq": next_seq, "min_seq": min_seq_for_head, "head_hash": next_hash,
            "delta_changes": len(records),
            "counts": {cat: files_manifest[cat]["count"] for cat in CATEGORIES},
            "official_unique_ips": len(official_items),
            "community_webattack": len(community_web),
            "suppressed_count": len(suppressed_ips),
        }


    def _update_ip_history(self, records, new_items, now_ts):
        hist_dir = os.path.join(self.data_dir, "history")
        os.makedirs(hist_dir, exist_ok=True)
        hpath = os.path.join(hist_dir, "ip_history.json")
        hist = self._read_json_file(hpath, {})
        if not isinstance(hist, dict):
            hist = {}
        touched = set()
        for rec in records:
            # rec: (seq, prev_hash, hash, payload_str)
            try:
                pj = json.loads(rec[3])
            except Exception:
                continue
            val = str(pj.get("value") or "")
            op = pj.get("op")
            if not val or "/" in val:
                continue
            if op == "del":
                hist.setdefault(val, []).append([now_ts, "del", 0, "移出已发布库"])
            else:
                e = pj.get("entry") or {}
                srcs = ",".join(e.get("sources") or [])[:80]
                arr = hist.setdefault(val, [])
                last_pt = arr[-1] if arr else None
                if not last_pt or last_pt[2] != int(e.get("score") or 0):
                    hist_kind = "add" if not arr else "change"
                    arr.append([now_ts, hist_kind, int(e.get("score") or 0), srcs])
            touched.add(val)
        # 为当前在库但尚无历史记录的条目写入基线点（只写一次）
        seeded = 0
        for (cat, val), e in new_items.items():
            if "/" in val or val in hist:
                continue
            hist[val] = [[int(e.get("first_seen") or now_ts), "add", int(e.get("score") or 0), ",".join(e.get("sources") or [])[:80]]]
            seeded += 1
            if seeded >= 4000:
                break
        # 修剪过老/过长条目
        if len(hist) > 80000:
            keys_by_last = sorted(hist.keys(), key=lambda k: hist[k][-1][0] if hist[k] else 0)
            for k in keys_by_last[:len(hist) - 60000]:
                hist.pop(k, None)
        for k, arr in hist.items():
            if len(arr) > 80:
                hist[k] = arr[-80:]
        atomic_write_bytes(hpath, json.dumps(hist, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 0o644)


def base64_encode(b):
    import base64
    return base64.b64encode(b).decode("ascii")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="CRIPC 聚合签名流水线")
    ap.add_argument("--data-dir", default="/www/server/cripc/data")
    ap.add_argument("--feed-dir", default="/www/wwwroot/cripc.kuma2.cn/feed/v1")
    ap.add_argument("--key", default="/www/server/cripc/keys/ed25519_private.pem")
    ap.add_argument("--official-events", default="/www/server/kwaf/logs/events.jsonl")
    ap.add_argument("--kwaf-config", default="/www/server/kwaf/config.json")
    ap.add_argument("--full", action="store_true", help="立即尝试刷新所有非 DROP 上游源")
    args = ap.parse_args()
    runner = PipelineRunner(
        data_dir=args.data_dir, feed_dir=args.feed_dir, key_path=args.key,
        official_events=args.official_events, config_path=args.kwaf_config,
    )
    res = runner.run(force_full=args.full)
    print(json.dumps(res, ensure_ascii=False))
