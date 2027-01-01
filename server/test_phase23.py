#!/usr/bin/env python3
"""CRIPC 第二、三期单元测试：社区上报投票/防刷/撤销、MMDB/ASN 归属、档案页、批量查询、申诉核验与 delete 增量。"""
import base64
import gzip
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "pipeline"))

import cocode_official as co  # noqa: E402
import ed25519_compat as ec  # noqa: E402
from aggregate import PipelineRunner, GENESIS_HASH  # noqa: E402
from community import CommunityService, compute_community_feed, classify_sig, NODE_HOURLY_LIMIT  # noqa: E402
from appeals import AppealService, load_active_suppressions, compute_verify_code  # noqa: E402
from profile_page import ProfileBuilder, reputation_band  # noqa: E402
from cripc_server import DeltaStore  # noqa: E402
from mmdb_reader import MMDBReader, METADATA_MARKER  # noqa: E402
from feed_geo import ASNStore, GeoStore, ensure_asn_mmdb  # noqa: E402

STRONG_LABELS_RIDS = [942100, 932160, 930100, 941110]


def make_node():
    return str(uuid.uuid4()), "ab" * 32


def report_body(node_id, secret, items):
    return json.dumps({"node_id": node_id, "node_secret": secret, "reports": items}).encode("utf-8")


# ---------------- 合成 MMDB 构造器（24-bit 搜索树） ----------------
def _enc_uint(n):
    n = int(n)
    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return _pref(6, len(raw)) + raw


def _pref(typ, size):
    if size < 29:
        return bytes([(typ << 5) | size])
    assert size < 285
    return bytes([(typ << 5) | 29, size - 29])


def _enc_str(s):
    b = s.encode("utf-8")
    return _pref(2, len(b)) + b


def _enc_map(d):
    out = bytearray([bytes([(7 << 5) | len(d)])[0]])
    for k, v in d.items():
        out += _enc_str(k) + v
    return bytes(out)


def _enc_arr(items):
    # extended type 11 -> ext byte 4
    out = bytearray([len(items), 4])
    for x in items:
        out += x
    return bytes(out)


def _enc_bool(b):
    return bytes([1 if b else 0, 7])


def _enc_double(x):
    return _pref(3, 8) + struct.pack(">d", x)


def _enc_ptr(off):
    assert off < 2048
    return bytes([0x20 | (off >> 8), off & 0xFF])


class MMDBTestBuilder(object):
    def __init__(self):
        self.nodes = [[None, None]]  # root = 0
        self.data = bytearray()
        self.ops = []

    def add_data(self, raw):
        off = len(self.data)
        self.data.extend(raw)
        return off

    def route(self, ip_prefix, plen, child_val):
        self.ops.append((ip_prefix, plen, child_val))

    def build(self):
        import ipaddress
        # 用 (prefix_tuple) -> node_idx 映射精确构建 trie
        node_for_bits = {(): 0}
        children = {0: [None, None]}
        max_idx = [0]

        def new_node():
            max_idx[0] += 1
            children[max_idx[0]] = [None, None]
            return max_idx[0]

        # 先给所有 route 的中间路径建节点（不覆盖已有子节点）
        resolved = []
        for ip_prefix, plen, child_val in self.ops:
            addr_int = int(ipaddress.ip_address(ip_prefix))
            bits = tuple((addr_int >> i) & 1 for i in range(31, 31 - plen, -1))
            cur = 0
            for b in bits[:-1]:
                if children[cur][b] is None:
                    children[cur][b] = new_node()
                cur = children[cur][b]
            resolved.append((cur, bits[-1], child_val))

        ncount = max_idx[0] + 1
        for parent, last_b, cval in resolved:
            children[parent][last_b] = cval

        out = bytearray()
        for i in range(ncount):
            l, r = children[i]
            lv = ncount if l is None else l
            rv = ncount if r is None else r
            out.extend(lv.to_bytes(3, "big"))
            out.extend(rv.to_bytes(3, "big"))
        out.extend(b"\x00" * 16)
        data_start = len(out)
        out.extend(self.data)
        # child 指针值 = node_count + 16 + data_offset -> pos = data_start + offset
        for parent, last_b, cval in resolved:
            off_in_tree = parent * 6 + last_b * 3
            val = ncount + 16 + cval
            out[off_in_tree:off_in_tree + 3] = val.to_bytes(3, "big")
        out.extend(METADATA_MARKER)
        out.extend(_enc_map({
            "node_count": _enc_uint(ncount),
            "record_size": _enc_uint(24),
            "ip_version": _enc_uint(4),
            "binary_format_major_version": _enc_uint(2),
            "database_type": _enc_str("TestASN"),
        }))
        return bytes(out)


class SyntheticMMDBSuite(unittest.TestCase):
    def test_24bit_tree_and_all_types_pointer(self):
        rec = _enc_map({
            "autonomous_system_number": _enc_uint(64512),
            "autonomous_system_organization": _enc_str("Test ASN Org"),
            "country": _enc_map({"iso_code": _enc_str("JP"), "names": _enc_map({"en": _enc_str("Japan"), "zh-CN": _enc_str("日本")})}),
            "city": _enc_map({"names": _enc_map({"en": _enc_str("Tokyo")})}),
            "location": _enc_map({"latitude": _enc_double(35.68), "longitude": _enc_double(139.76)}),
            "features": _enc_arr([_enc_str("x"), _enc_bool(True), _enc_bool(False)]),
        })
        b = MMDBTestBuilder()
        off_main = b.add_data(rec)
        ptr_bytes = _enc_ptr(off_main)
        off_ptr = b.add_data(ptr_bytes)
        b.route("8.8.8.0", 24, off_main)   # cval 为相对数据区起点的偏移，构建器换算成 node_count+16+offset
        b.route("9.9.9.9", 32, off_ptr)
        raw = b.build()
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "test.mmdb")
            with open(p, "wb") as f:
                f.write(raw)
            r = MMDBReader(p)
            self.assertEqual(r.record_size, 24)
            m = r.lookup("8.8.8.123")
            self.assertIsNotNone(m)
            self.assertEqual(m["autonomous_system_number"], 64512)
            self.assertEqual(m["autonomous_system_organization"], "Test ASN Org")
            self.assertEqual(m["country"]["names"]["zh-CN"], "日本")
            self.assertAlmostEqual(m["location"]["latitude"], 35.68, places=4)
            self.assertEqual(m["features"], ["x", True, False])
            self.assertEqual(r.lookup("9.9.9.9")["autonomous_system_number"], 64512, "pointer 记录必须解析到主记录")
            self.assertIsNone(r.lookup("7.7.7.7"))

            asn_store = ASNStore(p)
            a = asn_store.lookup_asn("8.8.8.8")
            self.assertEqual(a["asn"], 64512)
            self.assertEqual(a["org"], "Test ASN Org")
            geo_store = GeoStore(p, asn_store=asn_store)
            g = geo_store.lookup_geo("8.8.8.8")
            self.assertEqual(g["country"], "日本")
            self.assertEqual(g["city"], "Tokyo")
            self.assertEqual(g["asn"], 64512)
            geo_store.close()
            r.close()


class CommunityServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = [1800000000]
        self.asn_map = {}
        # 排除自有/CF/文档段后挑选测试目标 IP
        self.excluded = co.build_excluded_nets() + [ipaddress_network(x + "/32") for x in co.PUBLIC_DNS_IPS]

        def safe_ip(candidate):
            return co.ip_is_safe(candidate, self.excluded)

        cands = ["45.140.%d.%d" % (a, b) for a in range(10, 40) for b in range(1, 250)]
        self.pool = [ip for ip in cands if safe_ip(ip)]
        assert len(self.pool) > 1000

        self.svc = CommunityService(
            os.path.join(self.tmp.name, "community"),
            pepper="11" * 32, asn_lookup=lambda cip: self.asn_map.get(cip),
            now_fn=lambda: self.clock[0], excluded_nets=self.excluded,
        )

    def tearDown(self):
        self.svc.stop()
        self.tmp.cleanup()

    def _ip(self, idx):
        return self.pool[idx]

    def _cip(self, idx):
        # 公网形式客户端源 IP（非私网）
        return "203.%d.%d.%d" % (10 + (idx // 60000), (idx // 256) % 250, idx % 250 + 1)

    def test_01_privacy_whitelist_and_sig_classification(self):
        self.assertEqual(classify_sig("sqli")[0], "webattack")
        self.assertEqual(classify_sig("crs:942100")[0], "webattack")
        self.assertEqual(classify_sig("941100")[0], "web_xss")
        self.assertEqual(classify_sig("920100"), (None, None))
        self.assertEqual(classify_sig("910100"), (None, None))

        nid, sec = make_node()
        target = self._ip(1)
        payload = [{
            "ip": target, "sig": "crs:942100", "ts": self.clock[0],
            "uri": "/admin/login?secret=xyz", "host": "victim-private-domain.example",
            "user_agent": "Mozilla secretUA", "cookie": "session=supersecretcookie", "body": "password=123456",
        }, {
            "ip": "127.0.0.1", "sig": "sqli", "ts": self.clock[0],
        }, {
            "ip": "192.168.1.10", "sig": "sqli", "ts": self.clock[0],
        }, {
            "ip": "8.8.8.8", "sig": "sqli", "ts": self.clock[0],  # 公共 DNS 拒绝
        }, {
            "ip": target, "sig": "920100", "ts": self.clock[0],  # 非高特异性规则段拒绝
        }, {
            "ip": self._ip(2), "sig": "sqli", "ts": self.clock[0] - 7 * 3600,  # 超 6h 时间窗拒绝
        }]
        code, res = self.svc.handle_report(report_body(nid, sec, payload), self._cip(1))
        self.assertEqual(code, 202)
        self.assertEqual(res["accepted"], 1)
        self.assertEqual(res["rejected_invalid"], 5)
        self.svc.flush()
        with open(self.svc.state_path, "r", encoding="utf-8") as f:
            raw_state = f.read()
        for leak in ("victim-private-domain.example", "/admin/login", "supersecretcookie", "password=123456", "secretUA"):
            self.assertNotIn(leak, raw_state)
        with open(self.svc.journal_path, "r", encoding="utf-8") as f:
            self.assertNotIn("supersecretcookie", f.read())

    def test_02_secret_mismatch_24h_cooldown_and_revoke(self):
        nid, sec = make_node()
        cip = self._cip(5)
        target = self._ip(10)
        self.asn_map[cip] = {"asn": 64501, "org": "A"}
        code, _ = self.svc.handle_report(report_body(nid, sec, [{"ip": target, "sig": "sqli", "ts": self.clock[0]}]), cip)
        self.assertEqual(code, 202)
        # 同节点同 IP 24h 内重复 -> 去重
        _, r2 = self.svc.handle_report(report_body(nid, sec, [{"ip": target, "sig": "rce", "ts": self.clock[0] + 10}]), cip)
        self.assertEqual(r2["accepted"], 0)
        self.assertEqual(r2["dedup_24h"], 1)
        self.svc.flush()
        self.assertEqual(len(self.svc.state["votes"]), 1)

        # 冒用 node_id 但 secret 错误 -> 403
        bad_body = report_body(nid, "cd" * 32, [{"ip": self._ip(11), "sig": "sqli", "ts": self.clock[0]}])
        c403, _ = self.svc.handle_report(bad_body, cip)
        self.assertEqual(c403, 403)
        c_rev_bad, _ = self.svc.handle_revoke(bad_body, cip)
        self.assertEqual(c_rev_bad, 403)

        # 24h 后冷却解除可再次计入
        self.clock[0] += 24 * 3600 + 5
        _, r3 = self.svc.handle_report(report_body(nid, sec, [{"ip": target, "sig": "sqli", "ts": self.clock[0]}]), cip)
        self.assertEqual(r3["accepted"], 1)
        self.svc.flush()
        self.assertEqual(len(self.svc.state["votes"]), 1, "同 IP 同 kind 合并时间而非重复叠加")

        # 正确撤销 -> 立即移除全部票与社区晋升
        self.svc.handle_revoke(report_body(nid, sec, []), cip)
        # handle_revoke 只校验 node_id/secret，不依赖 reports 长度
        self.assertEqual(len(self.svc.state["votes"]), 0)
        feed = compute_community_feed(self.svc.state, self.clock[0])
        self.assertEqual(len(feed["webattack"]), 0)
        # state.json 中不再残留 node secret 原文，仅存 SHA256 摘要
        with open(self.svc.state_path, encoding="utf-8") as _sf:
            self.assertNotIn(sec, _sf.read())

    def test_03_cross_asn_quorum_and_same_asn_anti_sybi(self):
        target_a = self._ip(20)
        target_b = self._ip(21)
        # target_a：AS 1001 两台节点 + AS 1002 一台 + AS 1003 一台
        voters_a = [(self._cip(100), 1001), (self._cip(101), 1001), (self._cip(200), 1002)]
        nodes_a = []
        for idx, (cip, asn) in enumerate(voters_a):
            self.asn_map[cip] = {"asn": asn, "org": "ISP%d" % asn}
            nid, sec = make_node()
            nodes_a.append((nid, sec, cip))
            self.svc.handle_report(report_body(nid, sec, [{"ip": target_a, "sig": "sqli", "ts": self.clock[0]}]), cip)
        self.svc.flush()
        # 3 节点但仅 2 个 ASN -> 不能晋升
        feed2 = compute_community_feed(self.svc.state, self.clock[0])
        self.assertNotIn(target_a, feed2["webattack"])
        # 第 3 个独立 ASN 加入 -> 晋升 89 分
        cip3 = self._cip(300)
        self.asn_map[cip3] = {"asn": 1003, "org": "ISP3"}
        n3, s3 = make_node()
        self.svc.handle_report(report_body(n3, s3, [{"ip": target_a, "sig": "crs:932100", "ts": self.clock[0]}]), cip3)
        self.svc.flush()
        feed3 = compute_community_feed(self.svc.state, self.clock[0])
        self.assertIn(target_a, feed3["webattack"])
        self.assertGreaterEqual(feed3["webattack"][target_a]["score"], 85)

        # target_b：20 个不同指纹节点全部属于同一 ASN 1001 -> 仍只算 1 个 ASN，绝不晋升
        for i in range(20):
            cipx = self._cip(1000 + i)
            self.asn_map[cipx] = {"asn": 1001, "org": "ISP1"}
            nx, sx = make_node()
            self.svc.handle_report(report_body(nx, sx, [{"ip": target_b, "sig": "sqli", "ts": self.clock[0]}]), cipx)
        self.svc.flush()
        feedb = compute_community_feed(self.svc.state, self.clock[0])
        self.assertNotIn(target_b, feedb["webattack"])
        self.assertEqual(self.svc.public_stats_for_ip(target_b)["distinct_asn_24h"], 1)

        # 撤销 1 个独立 ASN 节点 -> target_a 跌回 2 ASN 立即掉出高分池
        _, rev = self.svc.handle_revoke(report_body(n3, s3, []), cip3)
        self.assertTrue(rev["ok"])
        self.assertGreaterEqual(rev["revoked"], 1)
        feed4 = compute_community_feed(self.svc.state, self.clock[0])
        self.assertNotIn(target_a, feed4["webattack"])
        with open(self.svc.feed_path, "r", encoding="utf-8") as f:
            disk_feed = json.loads(f.read())
        self.assertNotIn(target_a, disk_feed["webattack"])
        # 其余节点票保留
        self.assertGreater(len(self.svc.state["votes"]), 10)

    def test_04_wal_crash_replay_and_ttl_expiry(self):
        target = self._ip(30)
        nids = []
        for i, asn in enumerate((5001, 5002, 5003)):
            cip = self._cip(2000 + i)
            self.asn_map[cip] = {"asn": asn, "org": "X"}
            nid, sec = make_node()
            nids.append((nid, sec, cip))
            self.svc.handle_report(report_body(nid, sec, [{"ip": target, "sig": "lfi", "ts": self.clock[0]}]), cip)
        # 不调用 flush（模拟进程崩溃，数据仅在 journal.jsonl 和内存 q）
        # 用全新实例加载同一目录 -> WAL 重放恢复三票
        svc2 = CommunityService(
            self.svc.dir, pepper="11" * 32, asn_lookup=lambda cip: self.asn_map.get(cip),
            now_fn=lambda: self.clock[0], excluded_nets=self.excluded,
        )
        svc2.flush(force=True)
        feed = compute_community_feed(svc2.state, self.clock[0])
        self.assertIn(target, feed["webattack"], "WAL 崩溃重放后必须恢复未落盘队列投票")
        # 24h 后无复现自动过期出池
        self.clock[0] += 25 * 3600
        svc2.flush(force=True)
        self.assertNotIn(target, compute_community_feed(svc2.state, self.clock[0])["webattack"])

    def test_05_hourly_quota_10m_burst_and_node_registration_limit(self):
        # 10 分钟突发 >220 -> 429
        nid, sec = make_node()
        cip = self._cip(400)
        items_b1 = [{"ip": self._ip(100 + i), "sig": "sqli", "ts": self.clock[0]} for i in range(150)]
        c1, _ = self.svc.handle_report(report_body(nid, sec, items_b1), cip)
        self.assertEqual(c1, 202)
        items_b2 = [{"ip": self._ip(300 + i), "sig": "sqli", "ts": self.clock[0]} for i in range(150)]
        c, r = self.svc.handle_report(report_body(nid, sec, items_b2), cip)
        self.assertEqual(c, 429)
        self.assertEqual(r["error"], "node_circuit_open")

        # 每小时 500 配额：分 4 批每批间隔 601s（避开 10m 突发窗口），总耗时 1803s < 3600s
        nid2, sec2 = make_node()
        cip2 = self._cip(401)
        used = 0
        drops = 0
        for batch_idx, count in enumerate((150, 150, 150, 100)):
            self.clock[0] += 601 if batch_idx > 0 else 0
            batch = [{"ip": self._ip(1000 + batch_idx * 200 + j), "sig": "sqli", "ts": self.clock[0]} for j in range(count)]
            _, rb = self.svc.handle_report(report_body(nid2, sec2, batch), cip2)
            used += rb["accepted"]
            drops += rb["quota_dropped"]
        self.assertEqual(used, NODE_HOURLY_LIMIT)
        self.assertEqual(drops, 50)

        # 同一来源 IP 每小时最多注册 10 个新节点 -> 第 11 个 429
        reg_cip = self._cip(999)
        last_c = 0
        for k in range(11):
            nx, sx = make_node()
            last_c, _ = self.svc.handle_report(report_body(nx, sx, [{"ip": self._ip(5000 + k), "sig": "sqli", "ts": self.clock[0]}]), reg_cip)
        self.assertEqual(last_c, 429)

    def test_06_target_velocity_hold_and_xss_non_blocking(self):
        target_hold = self._ip(60)
        for i in range(501):
            cipx = "198.%d.%d.%d" % ((i // 250) + 1, (i % 250) + 1, (i % 100) + 10)
            self.asn_map[cipx] = {"asn": 20000 + i, "org": "Bot"}
            nx, sx = make_node()
            self.svc.handle_report(report_body(nx, sx, [{"ip": target_hold, "sig": "sqli", "ts": self.clock[0]}]), cipx)
        self.svc.flush()
        feed = compute_community_feed(self.svc.state, self.clock[0])
        self.assertNotIn(target_hold, feed["webattack"], "针对单一 IP 的异常爆发必须挂起自动晋升")

        # XSS 满 5 ASN 也只进 scanner 观察分类，绝不进 webattack 硬拦池
        target_xss = self._ip(61)
        for i, asn in enumerate((6101, 6102, 6103, 6104, 6105)):
            cipx = self._cip(6000 + i)
            self.asn_map[cipx] = {"asn": asn, "org": "U"}
            nx, sx = make_node()
            self.svc.handle_report(report_body(nx, sx, [{"ip": target_xss, "sig": "xss", "ts": self.clock[0]}]), cipx)
        self.svc.flush()
        feedx = compute_community_feed(self.svc.state, self.clock[0])
        self.assertNotIn(target_xss, feedx["webattack"])
        self.assertIn(target_xss, feedx["scanner"])


def ipaddress_network(c):
    import ipaddress
    return ipaddress.ip_network(c)


class AppealAndProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clock = [1800001000]
        self.calls = []
        self.http_reply = {True: "ok"}
        self.appeal_dir = os.path.join(self.tmp.name, "appeals")
        self.trigger_dir = os.path.join(self.tmp.name, "community")

        def http_get(ip_s, domain):
            self.calls.append((ip_s, domain))
            return self.http_reply.get("body")

        self.http_get = http_get
        self.dns_txt_val = []
        self.resolve_ips = set()
        self.fcrdns_res = None
        self.svc = AppealService(
            self.appeal_dir, self.trigger_dir, pepper=b"\x22" * 32, now_fn=lambda: self.clock[0],
            dns_txt_fn=lambda d: self.dns_txt_val,
            http_get_fn=http_get,
            fcrdns_fn=lambda ip: self.fcrdns_res,
            resolve_fn=lambda d: self.resolve_ips,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _submit(self, ip, cip="9.9.9.8", **kw):
        body = {"ip": ip, "type": "business_egress", "reason": "公司核心业务出口服务器，正常 API 回调被误判为注入", "contact": "ops@example.com"}
        body.update(kw)
        return self.svc.submit(json.dumps(body).encode("utf-8"), cip)

    def test_01_http_token_approved_and_privacy(self):
        ip = "45.77.123.45"
        self.http_reply["body"] = "welcome\ncripc-appeal:%s:%s\n" % (compute_verify_code(b"\x22" * 32, ip), ip)
        code, res = self._submit(ip, verify_method="http_token_on_ip", domain="example.com")
        self.assertEqual(code, 200)
        self.assertEqual(res["status"], "approved")
        self.assertEqual(self.calls[-1], (ip, "example.com"), "核验必须直连目标 IP 而非解析域名连接")
        self.assertTrue(os.path.exists(os.path.join(self.trigger_dir, "appeals_trigger")))
        ips, _ = load_active_suppressions(self.svc.path, self.clock[0])
        self.assertIn(ip, ips)

        # 无 token 公开查询绝不泄露 contact/reason/domain
        c_pub, pub = self.svc.status({"id": [res["id"]]})
        self.assertEqual(c_pub, 200)
        self.assertNotIn("contact", pub["appeal"])
        self.assertNotIn("reason", pub["appeal"])
        self.assertNotIn("domain", pub["appeal"])
        c_full, full = self.svc.status({"id": [res["id"]], "token": [res["query_token"]]})
        self.assertEqual(full["appeal"]["contact"], "ops@example.com")
        # 错误 token 也不能看全量
        _, wrong = self.svc.status({"id": [res["id"]], "token": ["wrong"]})
        self.assertNotIn("contact", wrong["appeal"])

        # 已有生效隔离单重复提交 -> 409
        c_dup, _ = self._submit(ip)
        self.assertEqual(c_dup, 409)

    def test_02_fallback_manual_dns_and_fcrdns_and_admin(self):
        ip = "45.77.123.46"
        # HTTP 文件不匹配 -> pending_manual 且不隔离
        self.http_reply["body"] = "not found"
        _, r_http = self._submit(ip, cip="9.9.9.10", verify_method="http_token_on_ip", domain="example.com")
        self.assertEqual(r_http["status"], "pending_manual")
        self.assertNotIn(ip, load_active_suppressions(self.svc.path, self.clock[0])[0])

        # DNS TXT 匹配但 A 记录不指向该 IP -> pending_manual
        ip2 = "45.77.123.47"
        self.dns_txt_val = ["cripc-appeal=" + compute_verify_code(b"\x22" * 32, ip2)]
        self.resolve_ips = {"1.2.3.4"}
        _, r_dns = self._submit(ip2, cip="9.9.9.11", verify_method="dns_txt", domain="example.com")
        self.assertEqual(r_dns["status"], "pending_manual")
        self.assertEqual(r_dns["verify_method"], "dns_txt_incomplete")

        # TXT + A 同时匹配 -> approved
        ip3 = "45.77.123.48"
        self.dns_txt_val = ["cripc-appeal=" + compute_verify_code(b"\x22" * 32, ip3)]
        self.resolve_ips = {ip3}
        _, r_dns_ok = self._submit(ip3, cip="9.9.9.12", verify_method="dns_txt", domain="example.com")
        self.assertEqual(r_dns_ok["status"], "approved")

        # FCrDNS 通过（含 manual + search_crawler 自动尝试）
        ip4 = "45.77.123.49"
        self.fcrdns_res = "FCrDNS 双向解析通过（crawl-1.googlebot.com）"
        _, r_crawl = self._submit(ip4, cip="9.9.9.13", verify_method="manual", type="search_crawler")
        self.assertEqual(r_crawl["status"], "approved")

        # root 人工批准 HTTP 失败单 -> 进入隔离
        ok, _ = self.svc.admin_decide(r_http["id"], "approve", note="人工确认业务归属")
        self.assertTrue(ok)
        self.assertIn(ip, load_active_suppressions(self.svc.path, self.clock[0])[0])

    def test_03_ssrf_non_public_rejected_and_rate_limit(self):
        for bad_ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.1.5", "192.0.2.10", "0.0.0.0", "::1", "::ffff:127.0.0.1"):
            c_pre, _ = self.svc.preflight(bad_ip)
            self.assertEqual(c_pre, 400, bad_ip)
            c_sub, _ = self._submit(bad_ip, cip="9.9.9.99", verify_method="http_token_on_ip", domain="example.com")
            self.assertEqual(c_sub, 400, bad_ip)
        self.assertEqual(self.calls, [], "非公网 IP 一律不得发起 HTTP 连接")

        for i in range(12):
            c, _ = self._submit("45.78.1.%d" % (i + 1), cip="9.9.9.200", verify_method="manual")
            self.assertEqual(c, 200)
        c13, r13 = self._submit("45.78.1.250", cip="9.9.9.200", verify_method="manual")
        self.assertEqual(c13, 429)


class PipelinePhase23IntegrationTest(unittest.TestCase):
    def test_community_upsert_and_appeal_del_signed_delta(self):
        pem, pub = ec.generate_private_pem()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        t = tmp.name
        key_path = os.path.join(t, "ed25519.pem")
        with open(key_path, "wb") as f:
            f.write(pem)
        data_dir = os.path.join(t, "data")
        feed_dir = os.path.join(t, "feed")
        os.makedirs(data_dir)
        os.makedirs(os.path.join(data_dir, "community"), exist_ok=True)
        os.makedirs(os.path.join(data_dir, "appeals"), exist_ok=True)

        feeds = {
            "https://lists.blocklist.de/lists/apache.txt": b"",
            "https://lists.blocklist.de/lists/ssh.txt": b"",
            "https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Threats": b"",
            "https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Scanners": b"",
            "https://cinsscore.com/list/ci-badguys.txt": b"",
            "https://www.spamhaus.org/drop/drop.txt": b"",
            "https://check.torproject.org/torbulkexitlist": b"",
            "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt": b"",
            "https://www.cloudflare.com/ips-v4/": b"104.16.0.0/13\n",
            "https://www.cloudflare.com/ips-v6/": b"",
        }

        def fake_fetch(url, headers=None, timeout=25):
            # ensure_asn_mmdb 也调用 fetcher(url)：非 feed URL 抛错让其跳过 ASN 下载
            if url not in feeds:
                raise RuntimeError("no asn mmdb in test")
            return feeds[url], {}

        now = 1800005000
        target = "45.141.88.19"  # 确保公网非排除段
        excluded = co.build_excluded_nets()
        self.assertTrue(co.ip_is_safe(target, excluded))

        c_state = {
            "votes": [
                ["fp1", "AS111", target, "webattack", "SQL 注入", now - 50, now - 10],
                ["fp2", "AS222", target, "webattack", "SQL 注入", now - 40, now - 10],
                ["fp3", "AS333", target, "webattack", "SQL 注入", now - 30, now - 10],
            ]
        }
        with open(os.path.join(data_dir, "community", "state.json"), "w") as f:
            json.dump(c_state, f)
        # 伪造新鲜 ASN 缓存文件避免 25 天窗口判断干扰（内容为 dummy 含魔数但不会被流水线解析）
        cache_dir = os.path.join(data_dir, "upstream_cache")
        os.makedirs(cache_dir, exist_ok=True)
        with open(os.path.join(cache_dir, "dbip-asn-lite.mmdb"), "wb") as f:
            f.write(b"x" * 100 + b"\xab\xcd\xefMaxMind.com")

        runner = PipelineRunner(data_dir, feed_dir, key_path, official_events=os.path.join(t, "none.jsonl"), fetch_fn=fake_fetch)
        r1 = runner.run(force_full=True, now_ts=now)
        self.assertTrue(r1["ok"])
        with open(os.path.join(data_dir, "state.json"), encoding="utf-8") as f:
            st1 = json.load(f)
        self.assertIn("webattack|" + target, st1["items"])
        self.assertGreaterEqual(st1["items"]["webattack|" + target]["score"], 85)
        self.assertIn("community", st1["items"]["webattack|" + target]["sources"])
        self.assertIn("SQL", st1["items"]["webattack|" + target]["evidence"])

        # 历史账本已记录
        with open(os.path.join(data_dir, "history", "ip_history.json"), encoding="utf-8") as f:
            hist = json.load(f)
        self.assertIn(target, hist)

        # 申诉批准隔离 -> 下次流水线生成 op=del 的签名增量并全分类剔除
        appeal_doc = {"version": 1, "items": {"A1": {"id": "A1", "ip": target, "status": "approved", "expires_at": now + 86400 * 14}}}
        with open(os.path.join(data_dir, "appeals", "appeals.json"), "w") as f:
            json.dump(appeal_doc, f)

        r2 = runner.run(now_ts=now + 120)
        self.assertTrue(r2["ok"])
        with open(os.path.join(data_dir, "state.json"), encoding="utf-8") as f:
            st2 = json.load(f)
        self.assertNotIn("webattack|" + target, st2["items"])
        self.assertEqual(r2["suppressed_count"], 1)

        with open(os.path.join(data_dir, "deltas.jsonl")) as f:
            dlines = f.read().strip().splitlines()
        found_del = False
        prev_h = st1["head_hash"]
        for ln in dlines:
            lh, ph, pj = ln.split("\t", 2)
            obj = json.loads(pj)
            if obj.get("value") == target and obj.get("op") == "del":
                found_del = True
                self.assertEqual(ph, prev_h)
                self.assertEqual(hashlib.sha256((ph + "\n" + pj).encode()).hexdigest(), lh)
            prev_h = lh
        self.assertTrue(found_del, "申诉批准必须产生签名 delete delta")

        # 档案构建与 XSS 转义：在 store 中注入恶意 evidence/source 名称
        class _FakeStore(object):
            def lookup_ip(self, ip):
                return {
                    "ok": True, "found": True, "max_score": 92, "block_in_balanced": True,
                    "categories": ["webattack"],
                    "entries": [{
                        "category": "webattack", "score": 92, "sources": ["<img src=x onerror=alert(1)>"],
                        "evidence": "<script>alert(1)</script> 942100", "first_seen": now - 100, "last_seen": now, "expires_at": now + 3600,
                        "block_in_balanced": True,
                    }],
                }
        store = _FakeStore()
        prof_b = ProfileBuilder(store, history_path=os.path.join(data_dir, "history", "ip_history.json"), now_fn=lambda: now + 200)
        prof = prof_b.build_profile(target)
        self.assertEqual(prof["reputation_score"], 8)
        html_out = prof_b.render_html(prof)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertNotIn('<img src=x onerror=alert(1)>', html_out)
        self.assertIn("&lt;script&gt;", html_out)
        self.assertIn("SQL", html_out)  # 规则族 942100 -> SQL 注入
        self.assertIn("https://db-ip.com/", html_out)

        # 批量查询：51 个 IP 拒绝、每日 600 个有效 IP 上限
        code51, _ = prof_b.batch_lookup({"ips": ["8.8.8.8"] * 51}, "8.8.4.4", lambda *a: (True, 0))
        self.assertEqual(code51, 400)
        for i in range(12):
            cb, ob = prof_b.batch_lookup({"ips": ["11.0.%d.%d" % (i, j) for j in range(50)]}, "8.8.4.5", lambda *a: (True, 0))
            self.assertEqual(cb, 200)
        c_over, o_over = prof_b.batch_lookup({"ips": ["11.2.3.4"]}, "8.8.4.5", lambda *a: (True, 0))
        self.assertEqual(c_over, 429)
        self.assertEqual(o_over["error"], "daily_ip_quota_exceeded")


class AppealCrossProcessOwnershipTest(unittest.TestCase):
    def test_root_admin_write_preserves_dir_owner_and_visible_to_server(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as t:
            adir = os.path.join(t, "appeals")
            cdir = os.path.join(t, "community")
            os.makedirs(cdir, exist_ok=True)
            pepper_hex = "ab" * 32
            svc_srv = AppealService(adir, cdir, pepper=pepper_hex)
            target = "1.10.247.84"
            code, resp = svc_srv.submit(json.dumps({
                "ip": target, "type": "false_positive", "verify_method": "manual",
                "reason": "Cross process visibility regression test", "contact": "ops@example.com",
            }).encode("utf-8"), "11.22.33.44")
            self.assertEqual(code, 200, resp)
            aid = resp["id"]

            # Simulate root CLI process approving: capture os.chown targets and verify dir-owner semantics
            chown_calls = []
            with mock.patch.object(os, "chown", side_effect=lambda p, u, g: chown_calls.append((u, g)), create=True):
                cli_svc = AppealService(adir, cdir, pepper=pepper_hex)
                ok, info = cli_svc.admin_decide(aid, "approve", note="manual review ok")
                self.assertTrue(ok, info)

            dst = os.stat(adir)
            self.assertTrue(chown_calls, "root write path must chown temp files to directory owner")
            self.assertTrue(all(u == dst.st_uid and g == dst.st_gid for u, g in chown_calls), chown_calls)
            if os.name == "posix":
                self.assertEqual(os.stat(svc_srv.path).st_mode & 0o777, 0o640)
                self.assertEqual(os.stat(svc_srv._lock_path).st_mode & 0o777, 0o660)

            # Fresh instance representing the www API process sees approved status and active quarantine
            api_svc = AppealService(adir, cdir, pepper=pepper_hex)
            st_code, st_body = api_svc.status({"id": [aid]})
            self.assertEqual(st_code, 200)
            self.assertEqual(st_body["appeal"]["status"], "approved")
            self.assertTrue(st_body["appeal"]["effective"])
            summ = api_svc.public_summary_for_ip(target)
            self.assertEqual(summ["total"], 1)
            self.assertEqual(summ["active_quarantine"], 1)

            # And www-side subsequent submit does not lose the CLI-approved record
            code2, resp2 = api_svc.submit(json.dumps({
                "ip": "1.10.247.85", "type": "false_positive", "verify_method": "manual",
                "reason": "Another concurrent submission", "contact": "ops@example.com",
            }).encode("utf-8"), "11.22.33.45")
            self.assertEqual(code2, 200, resp2)
            check = AppealService(adir, cdir, pepper=pepper_hex)
            self.assertIn(aid, check.data["items"])
            self.assertIn(resp2["id"], check.data["items"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
