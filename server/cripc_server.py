#!/usr/bin/env python3
"""CRIPC 公网查询与增量同步后端（只读数据 + Ed25519 签名文件静态读取）。

安全模型：
- 本进程以 www 用户运行，只读访问数据与快照目录，绝不读取或加载 Ed25519 私钥。
- 增量哈希链由 root 流水线离线签名 delta_head 锚定，客户端对每条 payload 原始字符串做 SHA-256 链式校验。
- 除内网推送端点（需共享 Bearer Token）外全部为只读 GET。
"""
import argparse
import bisect
import hmac
import ipaddress
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pipeline"))
import cocode_official as co  # noqa: E402

CATEGORIES = ["webattack", "c2", "scanner", "drop-cidr", "tor-exit"]
SID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")


def now_iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


class DeltaStore:
    """内存缓存 state.json / deltas.jsonl，文件变化时原子重载，读请求无磁盘 IO（除首次重载）。"""

    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.state_path = os.path.join(data_dir, "state.json")
        self.status_path = os.path.join(data_dir, "source_status.json")
        self.delta_path = os.path.join(data_dir, "deltas.jsonl")
        self.lock = threading.RLock()
        self._state_sig = None
        self._status_sig = None
        self._delta_sig = None
        self.items = {}          # cat -> {"exact": {ip: entry}, "cidrs": [(lo, hi, entry)]}
        self.total_unique_ips = 0
        self.cidr_count = 0
        self.seq = 0
        self.updated_at = ""
        self.status = {}
        self.delta_records = []  # list of (seq, prev_hash, hash, payload_str)
        self.min_seq = 0
        self._rebuild_indexes({}, 0, "", {})

    def _rebuild_indexes(self, items_map, seq, updated_at, status):
        by_cat = {}
        all_ips = set()
        cidrs_count = 0
        for cat in CATEGORIES:
            by_cat[cat] = {"exact": {}, "cidr4": [], "cidr6": [], "cidr4_keys": [], "cidr6_keys": []}
        for compound, entry in (items_map or {}).items():
            cat, sep, val = compound.partition("|")
            if not sep or cat not in by_cat:
                continue
            try:
                if "/" in val:
                    net = ipaddress.ip_network(val, strict=False)
                    lo, hi = int(net.network_address), int(net.broadcast_address)
                    key_n = "cidr4" if net.version == 4 else "cidr6"
                    by_cat[cat][key_n].append((lo, hi, entry))
                    cidrs_count += 1
                else:
                    by_cat[cat]["exact"][val] = entry
                    all_ips.add(val)
            except ValueError:
                continue
        for cat in CATEGORIES:
            for ver, arr_k, key_k in ((4, "cidr4", "cidr4_keys"), (6, "cidr6", "cidr6_keys")):
                by_cat[cat][arr_k].sort(key=lambda t: (t[0], t[1]))
                by_cat[cat][key_k] = [t[0] for t in by_cat[cat][arr_k]]
        with self.lock:
            self.items = by_cat
            self.total_unique_ips = len(all_ips)
            self.cidr_count = cidrs_count
            self.seq = int(seq)
            self.updated_at = updated_at
            self.status = status

    def _reload_if_needed(self):
        with self.lock:
            try:
                st = os.stat(self.state_path)
                s_sig = (st.st_mtime_ns, st.st_size)
            except OSError:
                s_sig = None
            if s_sig != self._state_sig and s_sig is not None:
                try:
                    with open(self.state_path, "r", encoding="utf-8") as f:
                        state = json.load(f)
                    status = {}
                    try:
                        with open(self.status_path, "r", encoding="utf-8") as sf:
                            status = json.load(sf)
                    except Exception:
                        pass
                    self._rebuild_indexes(state.get("items") or {}, int(state.get("seq") or 0), state.get("updated_at") or "", status)
                    self._state_sig = s_sig
                except Exception:
                    pass

            try:
                ds = os.stat(self.delta_path)
                d_sig = (ds.st_mtime_ns, ds.st_size)
            except OSError:
                d_sig = None
            if d_sig != self._delta_sig:
                recs = []
                if d_sig is not None:
                    try:
                        with open(self.delta_path, "r", encoding="utf-8") as f:
                            for line in f:
                                line = line.rstrip("\n")
                                if not line:
                                    continue
                                parts = line.split("\t", 2)
                                if len(parts) != 3:
                                    continue
                                lh, ph, pj = parts
                                try:
                                    obj = json.loads(pj)
                                    seq = int(obj.get("seq") or 0)
                                except Exception:
                                    continue
                                recs.append((seq, ph, lh, pj))
                    except OSError:
                        pass
                with self.lock:
                    self.delta_records = recs
                    self.min_seq = (recs[0][0] - 1) if recs else self.seq
                    self._delta_sig = d_sig
                    if self.seq == 0:
                        self.min_seq = 0

    def get_stats(self, manifest_info=None):
        self._reload_if_needed()
        cats = {}
        block_pool = 0
        for c in CATEGORIES:
            b = self.items.get(c) or {"exact": {}, "cidrs": []}
            cidrs_list = (b.get("cidr4") or []) + (b.get("cidr6") or [])
            cnt = len(b["exact"]) + len(cidrs_list)
            cats[c] = cnt
            if c in ("webattack", "c2", "drop-cidr"):
                block_pool += sum(1 for e in list(b["exact"].values()) + [x[2] for x in cidrs_list] if int(e.get("score") or 0) >= 85)
        sources_out = []
        for k, v in sorted(self.status.items()):
            if not isinstance(v, dict):
                continue
            sources_out.append({
                "key": k, "name": v.get("name") or k, "category": v.get("category", ""),
                "ok": bool(v.get("ok")), "stale": bool(v.get("stale")), "included": bool(v.get("included", True)),
                "count": int(v.get("used_count") or v.get("raw_count") or 0),
                "raw_count": int(v.get("raw_count") or 0),
                "last_fetch": int(v.get("last_fetch") or 0),
                "url": v.get("url") or "", "attribution_url": v.get("attribution_url") or v.get("url") or "",
                "reason": v.get("reason") or v.get("fetch_error") or "",
            })
        return {
            "ok": True, "updated_at": self.updated_at, "seq": self.seq,
            "categories": cats, "total_unique_ips": self.total_unique_ips, "cidr_count": self.cidr_count,
            "default_block_pool": block_pool, "sources": sources_out,
        }

    def lookup_ip(self, ip_str):
        self._reload_if_needed()
        ip = ipaddress.ip_address(ip_str)
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        ip_canon = str(ip)
        hits = []
        for c in CATEGORIES:
            b = self.items.get(c) or {}
            e = b.get("exact", {}).get(ip_canon)
            if e is not None:
                hits.append((c, e))
            arr_k = "cidr4" if ip.version == 4 else "cidr6"
            key_k = "cidr4_keys" if ip.version == 4 else "cidr6_keys"
            arr = b.get(arr_k) or []
            keys = b.get(key_k) or []
            if arr and keys:
                ip_int = int(ip)
                # 二分定位 <= ip_int 的最右位置后向前扫描重叠网段
                idx = bisect.bisect_right(keys, ip_int) - 1
                while idx >= 0 and arr[idx][0] <= ip_int:
                    lo, hi, ce = arr[idx]
                    if hi >= ip_int:
                        hits.append((c, ce))
                    idx -= 1
                    if (len(arr) - 1 - idx) >= 64:
                        break
        out_entries = []
        max_score = 0
        for c, e in hits:
            sc = int(e.get("score") or 0)
            max_score = max(max_score, sc)
            block_default = False
            if c in ("c2", "drop-cidr"):
                block_default = sc >= 85
            elif c == "webattack":
                block_default = sc >= 85
            out_entries.append({
                "category": c, "score": sc, "sources": e.get("sources") or [],
                "evidence": e.get("evidence") or "", "first_seen": int(e.get("first_seen") or 0),
                "last_seen": int(e.get("last_seen") or 0), "expires_at": int(e.get("expires_at") or 0),
                "block_in_balanced": block_default,
            })
        out_entries.sort(key=lambda x: (-x["score"], x["category"]))
        cats_hit = [x["category"] for x in out_entries]
        return {
            "ok": True, "found": bool(out_entries), "ip": ip_canon, "max_score": max_score,
            "categories": cats_hit, "entries": out_entries,
            "is_tor_exit": "tor-exit" in cats_hit,
            "portal_url": "https://cripc.kuma2.cn/?ip=" + ip_canon,
        }

    def get_delta_since(self, since):
        self._reload_if_needed()
        with self.lock:
            cur_seq = self.seq
            if since < self.min_seq or since > cur_seq:
                return 409, {
                    "ok": False, "reset": True, "reason": "seq_out_of_window",
                    "min_seq": self.min_seq, "latest_seq": cur_seq,
                }
            matched = [r for r in self.delta_records if r[0] > since]
        page_limit = 3000
        page = matched[:page_limit]
        recs_out = [{"seq": r[0], "prev_hash": r[1], "hash": r[2], "payload": r[3]} for r in page]
        next_seq = page[-1][0] if page else cur_seq
        return 200, {
            "ok": True, "from_seq": since, "next_seq": next_seq, "latest_seq": cur_seq,
            "min_seq": self.min_seq, "partial": len(matched) > page_limit, "records": recs_out,
        }


class RateLimiter:
    def __init__(self):
        self.lock = threading.Lock()
        self.last_hit = {}   # (scope, key) -> ts
        self.window = {}     # (scope, key) -> (start_ts, count)

    def check_interval(self, scope, key, min_gap_sec, now=None):
        now = time.time() if now is None else now
        with self.lock:
            lk = (scope, key)
            last = self.last_hit.get(lk, 0.0)
            if now - last < min_gap_sec:
                return False, int(min_gap_sec - (now - last)) + 1
            self.last_hit[lk] = now
            if len(self.last_hit) > 50000:
                cutoff = now - 86400
                self.last_hit = {k: v for k, v in self.last_hit.items() if v >= cutoff}
            return True, 0

    def check_window(self, scope, key, limit, window_sec, now=None):
        now = time.time() if now is None else now
        with self.lock:
            wk = (scope, key)
            ws, cnt = self.window.get(wk, (now, 0))
            if now - ws >= window_sec:
                ws, cnt = now, 0
            cnt += 1
            self.window[wk] = (ws, cnt)
            if len(self.window) > 50000:
                self.window = {k: v for k, v in self.window.items() if now - v[0] < window_sec * 2}
            if cnt > limit:
                return False, int(ws + window_sec - now) + 1
            return True, 0


class CRIPCServerApp:
    def __init__(self, data_dir, feed_dir, inbox_token="", rate_limits=None):
        self.data_dir = data_dir
        self.feed_dir = feed_dir
        self.store = DeltaStore(data_dir)
        self.inbox_token = inbox_token
        self.rl = RateLimiter()
        self.inbox_dir = os.path.join(data_dir, "inbox")
        os.makedirs(self.inbox_dir, exist_ok=True)
        self.cf_only = [ipaddress.ip_network(c) for c in co.FALLBACK_CF_V4 + co.FALLBACK_CF_V6]
        self.rl_cfg = {"lookup_per_min": 60, "kwaf_delta_min_gap": 60, "public_delta_min_gap": 300}
        if rate_limits:
            self.rl_cfg.update(rate_limits)

    def client_ip(self, handler):
        real_ip = handler.headers.get("X-Real-IP") or (handler.client_address[0] if handler.client_address else "0.0.0.0")
        try:
            peer = ipaddress.ip_address(real_ip.strip())
            if any(peer in n for n in self.cf_only if peer.version == n.version):
                cfc = (handler.headers.get("CF-Connecting-IP") or "").strip()
                if cfc:
                    ipaddress.ip_address(cfc)
                    return cfc
        except ValueError:
            pass
        return real_ip.strip()

    def handle_lookup(self, qs, cip):
        ok, retry = self.rl.check_window("lookup", cip, self.rl_cfg["lookup_per_min"], 60)
        if not ok:
            return 429, {"ok": False, "error": "rate_limited", "retry_after": retry}
        ip = (qs.get("ip") or [""])[0].strip()
        if not ip:
            return 400, {"ok": False, "error": "missing ip parameter"}
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return 400, {"ok": False, "error": "invalid IP address"}
        return 200, self.store.lookup_ip(ip)

    def handle_delta(self, qs, headers, cip):
        ua = headers.get("User-Agent") or ""
        is_kwaf = ua.startswith("KWAF-CRIPC/")
        min_gap = self.rl_cfg["kwaf_delta_min_gap"] if is_kwaf else self.rl_cfg["public_delta_min_gap"]
        if is_kwaf:
            # KWAF 原生同步器每分钟常规 1 次请求，追平窗口时允许最多 15 次/分钟的分页突发
            ok, retry = self.rl.check_window("delta_kwaf", cip, 15, 60)
        else:
            ok, retry = self.rl.check_interval("delta_pub", cip, min_gap)
        if not ok:
            return 429, {
                "ok": False, "error": "rate_limited", "retry_after": retry, "retry_after_sec": retry,
                "hint": ("KWAF 原生增量同步每分钟配额上限 15 次（含分页），请稍后重试" if is_kwaf else ("公共增量接口免费使用，最低调用间隔为 %d 秒" % min_gap)),
            }
        raw_since = (qs.get("since") or [""])[0].strip()
        try:
            since = int(raw_since)
            if since < 0:
                raise ValueError()
        except ValueError:
            return 400, {"ok": False, "error": "invalid since parameter (must be non-negative integer)"}
        return self.store.get_delta_since(since)

    def handle_push_official(self, body_bytes, headers):
        if not self.inbox_token:
            return 403, {"ok": False, "error": "official inbox push disabled on this node"}
        auth = headers.get("Authorization") or ""
        expected = "Bearer " + self.inbox_token
        if not hmac.compare_digest(auth, expected):
            return 401, {"ok": False, "error": "unauthorized"}
        if len(body_bytes) > 8 * 1024 * 1024:
            return 413, {"ok": False, "error": "payload too large"}
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return 400, {"ok": False, "error": "invalid JSON"}
        sid = str(payload.get("server_id") or "").strip()
        if not SID_RE.match(sid) or sid == "38":
            return 400, {"ok": False, "error": "invalid server_id (reserved or malformed)"}
        recs_in = payload.get("records")
        if not isinstance(recs_in, list) or len(recs_in) > 10000:
            return 400, {"ok": False, "error": "records must be a list with <= 10000 items"}
        now = int(time.time())
        clean = []
        allowed_kinds = {"web_strong", "web_xss", "honeypot"}
        for r in recs_in:
            if not isinstance(r, dict):
                continue
            ip_s = str(r.get("ip") or "").strip()
            try:
                ipaddress.ip_address(ip_s)
            except ValueError:
                continue
            kinds = [k for k in (r.get("kinds") or []) if k in allowed_kinds][:3]
            rules = []
            for x in (r.get("rules") or [])[:20]:
                try:
                    iv = int(x)
                    if 0 < iv < 10000000:
                        rules.append(iv)
                except (TypeError, ValueError):
                    pass
            try:
                fs = int(r.get("first_seen") or now)
                ls = int(r.get("last_seen") or now)
                hits = int(r.get("hits") or 1)
            except (TypeError, ValueError):
                continue
            if ls < now - 8 * 86400 or ls > now + 3600:
                continue
            clean.append({"ip": ip_s, "kinds": kinds, "rules": sorted(set(rules)), "hits": max(1, min(hits, 1000000)), "first_seen": fs, "last_seen": ls})
        out = {"server_id": sid, "pushed_at": now, "records": clean}
        from aggregate import atomic_write_bytes
        tmp = os.path.join(self.inbox_dir, ".inbox_%s_%d.json" % (sid, now * 1000))
        final = os.path.join(self.inbox_dir, sid + ".json")
        atomic_write_bytes(tmp, json.dumps(out, ensure_ascii=False).encode("utf-8"), 0o640)
        os.replace(tmp, final)
        return 200, {"ok": True, "accepted": len(clean), "server_id": sid}


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "CRIPC/1.0"

        def log_message(self, fmt, *args):
            # 简洁访问日志输出到 stdout（由 journald 收集），减少高并发开销可在此限流
            sys.stdout.write("%s - %s\n" % (self.client_address[0] if self.client_address else "-", fmt % args))
            sys.stdout.flush()

        def _send_json(self, status, obj, extra_headers=None):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-store")
            if status == 429 and isinstance(obj, dict) and obj.get("retry_after"):
                self.send_header("Retry-After", str(obj["retry_after"]))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query or "")
            cip = app.client_ip(self)
            if path == "/healthz":
                return self._send_json(200, {"ok": True, "service": "cripc-server"})
            if path == "/api/stats":
                return self._send_json(200, app.store.get_stats())
            if path == "/api/lookup":
                code, obj = app.handle_lookup(qs, cip)
                return self._send_json(code, obj)
            if path == "/api/delta":
                code, obj = app.handle_delta(qs, self.headers, cip)
                return self._send_json(code, obj)
            if path.startswith("/api/"):
                return self._send_json(404, {"ok": False, "error": "not_found"})
            return self._send_json(404, {"ok": False, "error": "use /api/* endpoints or https://cripc.kuma2.cn/"})

        def do_POST(self):
            parsed = urlparse(self.path)
            if parsed.path == "/api/report":
                return self._send_json(501, {"ok": False, "error": "community_report_not_open_in_phase_1", "phase_planned": 2, "note": "社区 Opt-in 匿名上报将在第二期开放，届时默认关闭、用户自愿勾选"})
            if parsed.path != "/api/internal/push-official":
                return self._send_json(404, {"ok": False, "error": "not_found"})
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return self._send_json(400, {"ok": False, "error": "bad Content-Length"})
            if length <= 0 or length > 8 * 1024 * 1024:
                return self._send_json(413, {"ok": False, "error": "invalid Content-Length"})
            body = self.rfile.read(length)
            code, obj = app.handle_push_official(body, self.headers)
            return self._send_json(code, obj)

    return Handler


def load_token(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def main():
    ap = argparse.ArgumentParser(description="CRIPC read-only API server")
    ap.add_argument("--listen", default="127.0.0.1:18092")
    ap.add_argument("--data-dir", default="/www/server/cripc/data")
    ap.add_argument("--feed-dir", default="/www/wwwroot/cripc.kuma2.cn/feed/v1")
    ap.add_argument("--inbox-token-file", default="/www/server/cripc/keys/inbox_token")
    args = ap.parse_args()
    host, port_s = args.listen.rsplit(":", 1)
    token = load_token(args.inbox_token_file)
    app = CRIPCServerApp(args.data_dir, args.feed_dir, inbox_token=token)
    app.store._reload_if_needed()
    srv = ThreadingHTTPServer((host, int(port_s)), make_handler(app))
    srv.daemon_threads = True
    print("CRIPC server listening on %s" % args.listen, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
