"""CRIPC 第三期：公开误判申诉、自动归属核验与立即隔离（delete delta）闭环。

安全模型：
- http_token_on_ip：服务端只直连已校验为公网单播的目标 IP 的 80 端口，Host 头携带域名，请求固定路径
  /.well-known/cripc-appeal.txt，绝不跟随重定向 —— 杜绝 SSRF 与 DNS rebinding。
- dns_txt：纯标准库 UDP 53 查询域名 TXT 记录，且要求域名 A/AAAA 解析同时指向目标 IP 才自动通过。
- 爬虫核验：FCrDNS（PTR 后缀白名单 + 正向 A 解析回指同一 IP）。
- appeals.json 只以 root 流水线可读方式存储；公开接口绝不返回 contact / 原始提交正文等隐私字段。
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import random
import re
import secrets
import socket
import struct
import tempfile
import threading
import time
from contextlib import contextmanager

try:
    import fcntl
except ImportError:
    fcntl = None


DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,24}$")
APPEAL_TYPES = {
    "business_egress": "企业业务出口/自有服务器",
    "cdn_proxy": "CDN 回源/反向代理节点",
    "search_crawler": "搜索引擎爬虫",
    "shared_hosting": "共享主机/多租户同 IP",
    "false_positive": "规则误判/正常业务请求",
    "other": "其它（待人工复核）",
}
CRAWLER_SUFFIXES = (
    ".googlebot.com", ".google.com", ".crawl.baidu.com", ".baidu.com",
    ".search.msn.com", ".yandex.ru", ".yandex.net", ".crawl.yahoo.net",
)


def _dir_owner(path):
    """返回 path 所在目录的 (uid, gid)，用于跨进程（root CLI 与 www 服务）保持属主一致。"""
    try:
        st = os.stat(os.path.dirname(os.path.abspath(path)))
        return st.st_uid, st.st_gid
    except OSError:
        return None


def _atomic_write_owned(path, data, mode=0o640):
    """原子写入并在 os.replace 前把属主设为目录属主。

    避免 root 运行 appeal_admin.py 后生成 root:root 0640 文件，导致 www 身份的 API 进程
    读取 EACCES（静默回退为空表）或在空表上覆盖写回造成审批记录丢失。
    """
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_appeal_", dir=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        owner = _dir_owner(path)
        if owner is not None and hasattr(os, "chown"):
            try:
                os.chown(tmp, owner[0], owner[1])
            except OSError:
                pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


@contextmanager
def _file_lock_ctx(path):
    if fcntl is None:
        yield
        return
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o660)
    try:
        owner = _dir_owner(path)
        if owner is not None and hasattr(os, "chown"):
            try:
                os.chmod(path, 0o660)
                os.chown(path, owner[0], owner[1])
            except OSError:
                pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(fd)


APPEAL_TTL_SEC = 14 * 86400
PENDING_EXPIRE_SEC = 7 * 86400
SUBMIT_PER_HOUR_PER_IP = 12


_EXTRA_NON_PUBLIC_NETS = tuple(
    ipaddress.ip_network(n) for n in (
        "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "2001:db8::/32",
    )
)


def _canon_ip(ip_s):
    ip = ipaddress.ip_address(str(ip_s).strip())
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def _valid_public_host_ip(ip_s):
    try:
        canon = _canon_ip(ip_s)
        ip = ipaddress.ip_address(canon)
    except ValueError:
        return False
    if not ip.is_global:
        return False
    return not any(ip.version == n.version and ip in n for n in _EXTRA_NON_PUBLIC_NETS)


def compute_verify_code(pepper, ip_s):
    if isinstance(pepper, str):
        pepper = bytes.fromhex(pepper)
    return hmac.new(pepper, ("appeal-code:" + ip_s).encode("utf-8"), hashlib.sha256).hexdigest()[:24]


def load_active_suppressions(appeals_json_path, now_ts=None):
    """纯函数供 root 流水线调用：返回当前生效的申诉隔离 (ip_set, ip_network_list)。"""
    now_ts = int(now_ts or time.time())
    ips = set()
    nets = []
    try:
        with open(appeals_json_path, "r", encoding="utf-8") as f:
            d = json.load(f)
    except Exception:
        return ips, nets
    items = d.get("items") if isinstance(d, dict) else {}
    for _aid, rec in (items or {}).items():
        try:
            if rec.get("status") != "approved":
                continue
            if int(rec.get("expires_at") or 0) <= now_ts:
                continue
            ip_s = str(rec.get("ip") or "").strip()
            if "/" in ip_s:
                n = ipaddress.ip_network(ip_s, strict=False)
                nets.append(n)
            else:
                ipaddress.ip_address(ip_s)
                ips.add(ip_s)
        except Exception:
            continue
    return ips, nets


def _encode_qname(name):
    parts = str(name).strip(".").split(".")
    out = bytearray()
    for p in parts:
        if not p:
            continue
        b = p.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _skip_dns_name(buf, pos):
    jumped = False
    jumps = 0
    end_pos = pos
    while True:
        if pos >= len(buf):
            raise ValueError("dns name out of range")
        ln = buf[pos]
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= len(buf):
                raise ValueError("bad pointer")
            if not jumped:
                end_pos = pos + 2
            jumped = True
            pos = ((ln & 0x3F) << 8) | buf[pos + 1]
            jumps += 1
            if jumps > 30:
                raise ValueError("dns pointer loop")
        elif ln == 0:
            pos += 1
            if not jumped:
                end_pos = pos
            break
        else:
            pos += 1 + ln
            if not jumped:
                end_pos = pos
    return end_pos


def query_txt_records(domain, timeout=3.5, servers=None):
    """纯标准库 UDP 53 查询 TXT 记录列表，失败/无记录返回 []。"""
    if servers is None:
        servers = []
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver "):
                        ns = line.split()[1]
                        if ":" not in ns:
                            servers.append(ns)
        except OSError:
            pass
        for fallback in ("223.5.5.5", "119.29.29.29", "1.1.1.1"):
            if fallback not in servers:
                servers.append(fallback)
    qid = random.randint(0, 65535)
    pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _encode_qname(domain) + struct.pack(">HH", 16, 1)
    out = []
    for srv in servers[:3]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(pkt, (srv, 53))
            data, _ = sock.recvfrom(4096)
            if len(data) < 12 or int.from_bytes(data[0:2], "big") != qid:
                continue
            ancount = int.from_bytes(data[6:8], "big")
            pos = 12
            for _ in range(int.from_bytes(data[4:6], "big")):
                pos = _skip_dns_name(data, pos) + 4
            for _ in range(ancount):
                pos = _skip_dns_name(data, pos)
                rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
                pos += 10
                rdata = data[pos:pos + rdlen]
                pos += rdlen
                if rtype == 16 and len(rdata) > 0:
                    parts = []
                    i = 0
                    while i < len(rdata):
                        sl = rdata[i]
                        i += 1
                        parts.append(rdata[i:i + sl].decode("utf-8", "ignore"))
                        i += sl
                    out.append("".join(parts))
            return out
        except Exception:
            continue
        finally:
            sock.close()
    return out


def fetch_well_known_on_ip(ip_s, domain, path="/.well-known/cripc-appeal.txt", timeout=4.5):
    """直连目标 IP:80 发送 Host 头请求，不解析域名、不跟随跳转，防 SSRF。"""
    conn = http.client.HTTPConnection(ip_s, port=80, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": domain, "User-Agent": "CRIPC-AppealVerifier/1.0", "Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        raw = resp.read(8192)
        return raw.decode("utf-8", "ignore")
    except Exception:
        return None
    finally:
        conn.close()


def resolve_domain_ips(domain, timeout=3.0):
    try:
        infos = socket.getaddrinfo(domain, 80, proto=socket.IPPROTO_TCP)
        out = set()
        for fam, _, _, _, sa in infos:
            cand = sa[0]
            ipaddress.ip_address(cand)
            out.add(cand)
        return out
    except Exception:
        return set()


def fcrdns_crawler_verify(ip_s):
    try:
        host, _aliases, _addrs = socket.gethostbyaddr(ip_s)
        host_l = host.rstrip(".").lower()
        if not any(host_l.endswith(sfx) for sfx in CRAWLER_SUFFIXES):
            return None
        fwd = resolve_domain_ips(host_l)
        if ip_s in fwd:
            return "FCrDNS 双向解析通过（%s）" % host_l[:60]
        return None
    except Exception:
        return None


class AppealService(object):
    def __init__(self, appeals_dir, trigger_dir, pepper, now_fn=None,
                 dns_txt_fn=None, http_get_fn=None, fcrdns_fn=None, resolve_fn=None, is_ip_in_feed_fn=None):
        self.dir = appeals_dir
        self.trigger_dir = trigger_dir
        os.makedirs(self.dir, exist_ok=True)
        os.makedirs(self.trigger_dir, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self.path = os.path.join(self.dir, "appeals.json")
        self._lock_path = os.path.join(self.dir, ".appeals.lock")
        self.pepper = bytes.fromhex(pepper) if isinstance(pepper, str) else pepper
        self.now_fn = now_fn or time.time
        self.dns_txt_fn = dns_txt_fn or query_txt_records
        self.http_get_fn = http_get_fn or fetch_well_known_on_ip
        self.fcrdns_fn = fcrdns_fn or fcrdns_crawler_verify
        self.resolve_fn = resolve_fn or resolve_domain_ips
        self.is_ip_in_feed_fn = is_ip_in_feed_fn
        self.lock = threading.RLock()
        self._cip_hist = {}
        self.data = self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get("items"), dict):
                return d
        except Exception:
            pass
        return {"version": 1, "items": {}}

    def _save(self):
        _atomic_write_owned(self.path, json.dumps(self.data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 0o640)

    def _touch_trigger(self):
        # 由 systemd .path（PathChanged）监听并立即拉起 root 流水线生成签名 delete delta
        p = os.path.join(self.trigger_dir, "appeals_trigger")
        _atomic_write_owned(p, str(int(time.time() * 1000)).encode("ascii"), 0o640)

    def preflight(self, ip_s):
        ip_s = str(ip_s or "").strip()
        if not _valid_public_host_ip(ip_s):
            return 400, {"ok": False, "error": "无效的公网 IP 地址"}
        ip_s = _canon_ip(ip_s)
        code = compute_verify_code(self.pepper, ip_s)
        return 200, {
            "ok": True, "ip": ip_s, "verify_code": code,
            "http_file_path": "/.well-known/cripc-appeal.txt",
            "http_file_content": "cripc-appeal:%s:%s" % (code, ip_s),
            "dns_txt_value": "cripc-appeal=%s" % code,
            "verify_methods": {
                "http_token_on_ip": "在目标 IP 的 Web 根目录放置 /.well-known/cripc-appeal.txt（内容见 http_file_content），系统自动直连该 IP 核验，通过即立即降权隔离",
                "dns_txt": "为 domain 添加 TXT 记录（dns_txt_value），且该域名 A 记录需解析到本 IP，通过后立即降权隔离",
                "fcrdns_crawler": "搜索引擎爬虫专用：自动做 PTR + 正向 A 反向验证（FCrDNS），通过后立即降权隔离",
                "manual": "不提供自动证明时进入待人工复核队列，不会立即改变库内状态",
            },
        }

    def _public_rec(self, rec, full=False):
        base = {
            "id": rec["id"], "ip": rec["ip"], "type": rec["type"], "type_label": APPEAL_TYPES.get(rec["type"], rec["type"]),
            "status": rec["status"], "verify_method": rec.get("verify_method") or "",
            "verify_detail": rec.get("verify_detail") or "",
            "created_at": rec.get("created_at") or 0, "decided_at": rec.get("decided_at") or 0,
            "expires_at": rec.get("expires_at") or 0,
            "effective": rec.get("status") == "approved" and int(rec.get("expires_at") or 0) > int(self.now_fn()),
        }
        if full:
            base.update({"domain": rec.get("domain") or "", "reason": rec.get("reason") or "", "contact": rec.get("contact") or "", "proof_url": rec.get("proof_url") or ""})
        return base

    def submit(self, body_bytes, cip, now_ts=None):
        now_ts = int(now_ts or self.now_fn())
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return 400, {"ok": False, "error": "invalid JSON"}
        if not isinstance(payload, dict):
            return 400, {"ok": False, "error": "JSON must be an object"}

        ip_s = str(payload.get("ip") or "").strip()
        try:
            ip_obj = ipaddress.ip_address(ip_s)
        except ValueError:
            return 400, {"ok": False, "error": "IP 地址格式无效"}
        ip_s = str(ip_obj.ipv4_mapped if (ip_obj.version == 6 and ip_obj.ipv4_mapped) else ip_obj)
        if not _valid_public_host_ip(ip_s):
            return 400, {"ok": False, "error": "仅支持对公网单播 IP 提交申诉"}
        ip_s = _canon_ip(ip_s)

        atype = str(payload.get("type") or "false_positive").strip()
        if atype not in APPEAL_TYPES:
            return 400, {"ok": False, "error": "无效的申诉类型"}
        reason = str(payload.get("reason") or "").strip()
        reason = "".join(ch for ch in reason if ch in ("\n", "\t") or ord(ch) >= 32)[:1200]
        if len(reason) < 10:
            return 400, {"ok": False, "error": "请填写至少 10 个字的误判说明（业务场景/证据描述）"}

        domain = str(payload.get("domain") or "").strip().lower().rstrip(".")
        if domain and not DOMAIN_RE.match(domain):
            return 400, {"ok": False, "error": "域名格式不正确"}
        vmethod = str(payload.get("verify_method") or "manual").strip()
        if vmethod not in ("manual", "http_token_on_ip", "dns_txt", "fcrdns_crawler"):
            return 400, {"ok": False, "error": "无效的核验方式"}
        if vmethod in ("http_token_on_ip", "dns_txt") and not domain:
            return 400, {"ok": False, "error": "该核验方式需要提供 domain 域名"}
        proof_url = str(payload.get("proof_url") or "").strip()[:500]
        if proof_url and not (proof_url.startswith("https://") or proof_url.startswith("http://")):
            return 400, {"ok": False, "error": "证据链接需以 http:// 或 https:// 开头"}
        contact = str(payload.get("contact") or "").strip()[:120]
        if contact and not EMAIL_RE.match(contact):
            return 400, {"ok": False, "error": "联系邮箱格式不正确"}

        with self.lock, _file_lock_ctx(self._lock_path):
            self.data = self._load()
            # 来源 IP 提交配额
            hist = [t for t in self._cip_hist.get(cip, []) if now_ts - t < 3600]
            if len(hist) >= SUBMIT_PER_HOUR_PER_IP:
                return 429, {"ok": False, "error": "rate_limited", "retry_after": int(hist[0] + 3600 - now_ts), "retry_after_sec": int(hist[0] + 3600 - now_ts)}
            hist.append(now_ts)
            self._cip_hist[cip] = hist

            # 同一 IP 已有进行中/已生效申诉时合并提示，不重复建单
            for _id, r in self.data["items"].items():
                if r.get("ip") != ip_s:
                    continue
                st = r.get("status")
                exp = int(r.get("expires_at") or 0)
                if st == "approved" and exp > now_ts:
                    return 409, {"ok": False, "error": "appeal_already_effective", "status": st, "appeal": self._public_rec(r)}
                if st == "pending_manual" and now_ts - int(r.get("created_at") or 0) < PENDING_EXPIRE_SEC:
                    return 409, {"ok": False, "error": "appeal_already_pending", "status": st, "appeal": self._public_rec(r)}

            code = compute_verify_code(self.pepper, ip_s)
            status = "pending_manual"
            verify_method = "manual_review"
            verify_detail = "已提交人工复核队列，复核期间库内条目维持原状"
            decided_at = 0
            expires_at = 0
            expected_http = "cripc-appeal:%s:%s" % (code, ip_s)

            if vmethod == "http_token_on_ip":
                body = self.http_get_fn(ip_s, domain)
                if body is not None and (expected_http in body or code in body):
                    status = "approved"
                    verify_method = "http_token_on_ip"
                    verify_detail = "已在目标 IP 通过 Host 直连完成令牌文件核验"
                    decided_at = now_ts
                    expires_at = now_ts + APPEAL_TTL_SEC
                else:
                    verify_method = "http_token_failed"
                    verify_detail = "未能从该 IP 读取到匹配令牌文件（确认文件可公网 HTTP 访问且内容准确），已转人工复核"

            elif vmethod == "dns_txt":
                txts = self.dns_txt_fn(domain) or []
                a_ips = self.resolve_fn(domain) or set()
                token_ok = any(code in t for t in txts)
                ip_bound = ip_s in a_ips
                if token_ok and ip_bound:
                    status = "approved"
                    verify_method = "domain_dns_txt"
                    verify_detail = "域名 TXT 令牌匹配且域名解析指向本 IP，自动核验通过"
                    decided_at = now_ts
                    expires_at = now_ts + APPEAL_TTL_SEC
                else:
                    verify_method = "dns_txt_incomplete"
                    if not token_ok:
                        verify_detail = "未查询到匹配的 TXT 令牌记录（DNS 生效可能需数分钟），已转人工复核"
                    else:
                        verify_detail = "TXT 令牌匹配，但域名 A 记录未直接解析至该 IP（如为 CDN 域名可改用 IP 令牌文件方式），已转人工复核"

            elif vmethod == "fcrdns_crawler" or (vmethod == "manual" and atype == "search_crawler"):
                res = self.fcrdns_fn(ip_s)
                if res:
                    status = "approved"
                    verify_method = "fcrdns_crawler"
                    verify_detail = res
                    decided_at = now_ts
                    expires_at = now_ts + APPEAL_TTL_SEC
                else:
                    verify_method = "fcrdns_failed"
                    verify_detail = "反向/正向 DNS 未通过官方爬虫后缀验证，已转人工复核"

            aid = "A" + secrets.token_hex(6).upper()
            qtoken = secrets.token_urlsafe(24)
            rec = {
                "id": aid, "ip": ip_s, "type": atype, "domain": domain,
                "reason": reason, "proof_url": proof_url, "contact": contact,
                "qtoken_sha256": hashlib.sha256(qtoken.encode("utf-8")).hexdigest(),
                "cip_h": hashlib.sha256(self.pepper + b"|appealcip|" + str(cip).encode("utf-8")).hexdigest()[:16],
                "status": status, "verify_method": verify_method, "verify_detail": verify_detail,
                "created_at": now_ts, "decided_at": decided_at, "expires_at": expires_at,
            }
            self.data["items"][aid] = rec
            self._save()
            if status == "approved":
                self._touch_trigger()

            return 200, {
                "ok": True, "id": aid, "query_token": qtoken,
                "status": status, "verify_method": verify_method, "verify_detail": verify_detail,
                "expires_at": expires_at,
                "delta_note": ("已进入隔离降权名单，签名 delete 增量正在自动发布（客户端 90 秒内同步移除）" if status == "approved" else "待人工复核，当前不影响线上库"),
            }

    def status(self, qs, now_ts=None):
        aid = (qs.get("id") or [""])[0].strip().upper()
        token = (qs.get("token") or [""])[0].strip()
        if not aid:
            return 400, {"ok": False, "error": "missing id"}
        with self.lock:
            self.data = self._load()
            rec = self.data["items"].get(aid)
            if rec is None:
                return 404, {"ok": False, "error": "appeal_not_found"}
            full = False
            if token:
                full = hmac.compare_digest(rec.get("qtoken_sha256") or "", hashlib.sha256(token.encode("utf-8")).hexdigest())
            return 200, {"ok": True, "appeal": self._public_rec(rec, full=full), "now": int(now_ts or self.now_fn())}

    def public_summary_for_ip(self, ip_s, now_ts=None):
        now_ts = int(now_ts or self.now_fn())
        with self.lock:
            self.data = self._load()
            rel = [r for r in self.data["items"].values() if r.get("ip") == ip_s]
            active = [r for r in rel if r.get("status") == "approved" and int(r.get("expires_at") or 0) > now_ts]
            latest = max(rel, key=lambda r: int(r.get("created_at") or 0)) if rel else None
            out = {
                "total": len(rel),
                "active_quarantine": len(active),
                "latest_status": latest.get("status") if latest else "",
                "latest_verify_method": latest.get("verify_method") if latest else "",
                "latest_updated_at": (latest.get("decided_at") or latest.get("created_at")) if latest else 0,
            }
            return out

    def admin_decide(self, aid, action, note="", now_ts=None):
        """供服务器 root 管理脚本调用：批准/驳回 pending_manual 申诉并触发立即增量。"""
        now_ts = int(now_ts or self.now_fn())
        with self.lock, _file_lock_ctx(self._lock_path):
            self.data = self._load()
            rec = self.data["items"].get(aid)
            if rec is None:
                return False, "申诉单不存在"
            if action not in ("approve", "reject"):
                return False, "action 需为 approve 或 reject"
            rec["status"] = "approved" if action == "approve" else "rejected"
            rec["decided_at"] = now_ts
            rec["expires_at"] = now_ts + APPEAL_TTL_SEC if action == "approve" else 0
            rec["verify_detail"] = (note or ("人工复核通过" if action == "approve" else "人工复核驳回"))[:200]
            rec["verify_method"] = "manual_admin_" + action
            self._save()
            if action == "approve":
                self._touch_trigger()
            return True, self._public_rec(rec)
