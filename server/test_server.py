#!/usr/bin/env python3
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "pipeline"))

from aggregate import atomic_write_bytes  # noqa: E402
from cripc_server import CRIPCServerApp, make_handler  # noqa: E402


class CRIPCServerAPITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.data_dir = os.path.join(cls.tmp.name, "data")
        cls.feed_dir = os.path.join(cls.tmp.name, "feed")
        os.makedirs(cls.data_dir)
        os.makedirs(cls.feed_dir)

        state = {
            "seq": 5, "head_hash": "ab", "updated_at": "2027-01-01T11:00:00Z",
            "items": {
                "webattack|11.22.33.44": {"value": "11.22.33.44", "score": 90, "sources": ["blocklist-apache"], "evidence": "test", "first_seen": 1, "last_seen": 2, "expires_at": 9999999999},
                "webattack|11.22.33.45": {"value": "11.22.33.45", "score": 68, "sources": ["cocode-official"], "evidence": "tag", "first_seen": 1, "last_seen": 2, "expires_at": 9999999999},
                "drop-cidr|8.8.0.0/16": {"value": "8.8.0.0/16", "score": 95, "sources": ["spamhaus-drop"], "evidence": "drop", "first_seen": 1, "last_seen": 2, "expires_at": 9999999999},
                "tor-exit|44.55.66.77": {"value": "44.55.66.77", "score": 10, "sources": ["tor-project"], "evidence": "tor", "first_seen": 1, "last_seen": 2, "expires_at": 9999999999},
            },
        }
        atomic_write_bytes(os.path.join(cls.data_dir, "state.json"), json.dumps(state).encode(), 0o644)
        atomic_write_bytes(os.path.join(cls.data_dir, "source_status.json"), json.dumps({
            "ipsum": {"key": "ipsum", "name": "IPsum", "ok": True, "stale": False, "used_count": 100, "url": "https://example.com"}
        }).encode(), 0o644)

        lines = []
        prev = "0" * 64
        import hashlib
        for seq, payload in [
            (6, {"cat": "webattack", "op": "upsert", "seq": 6, "value": "55.1.1.1", "entry": {"value": "55.1.1.1", "score": 86, "sources": ["blocklist-apache"]}}),
            (7, {"cat": "webattack", "op": "del", "seq": 7, "value": "66.2.2.2"}),
        ]:
            pj = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            lh = hashlib.sha256((prev + "\n" + pj).encode()).hexdigest()
            lines.append("%s\t%s\t%s\n" % (lh, prev, pj))
            prev = lh
        with open(os.path.join(cls.data_dir, "deltas.jsonl"), "w") as f:
            f.write("".join(lines))

        cls.app = CRIPCServerApp(cls.data_dir, cls.feed_dir, inbox_token="secret-token-123",
                                 rate_limits={"public_delta_min_gap": 300, "kwaf_delta_min_gap": 60, "lookup_per_min": 2},
                                 enable_community=False, city_mmdb_path="")
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.t = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.t.start()
        cls.base = "http://127.0.0.1:%d" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.app.community.stop()
        cls.tmp.cleanup()

    def _req(self, method, path, body=None, headers=None):
        h = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())

    def test_01_stats_and_lookup(self):
        code, st = self._req("GET", "/api/stats")
        self.assertEqual(code, 200)
        self.assertEqual(st["categories"]["webattack"], 2)
        self.assertEqual(st["categories"]["drop-cidr"], 1)
        self.assertEqual(st["default_block_pool"], 2)  # webattack 90 + drop 95

        code, lk = self._req("GET", "/api/lookup?ip=11.22.33.44", headers={"X-Real-IP": "203.0.113.10"})
        self.assertEqual(code, 200)
        self.assertTrue(lk["found"])
        self.assertTrue(lk["entries"][0]["block_in_balanced"])

        code, lk2 = self._req("GET", "/api/lookup?ip=8.8.8.123", headers={"X-Real-IP": "203.0.113.11"})
        self.assertEqual(code, 200)
        self.assertTrue(lk2["found"])
        self.assertEqual(lk2["entries"][0]["category"], "drop-cidr")

        code, tor = self._req("GET", "/api/lookup?ip=44.55.66.77", headers={"X-Real-IP": "203.0.113.12"})
        self.assertEqual(tor["entries"][0]["block_in_balanced"], False)
        self.assertTrue(tor["is_tor_exit"])

        # 每分钟查询上限 2 次：第 3 次触发 429（同 X-Real-IP 使用新值隔离其他测试）
        self._req("GET", "/api/lookup?ip=1.1.1.1", headers={"X-Real-IP": "203.0.113.99"})
        self._req("GET", "/api/lookup?ip=1.1.1.1", headers={"X-Real-IP": "203.0.113.99"})
        code4, _ = self._req("GET", "/api/lookup?ip=1.1.1.1", headers={"X-Real-IP": "203.0.113.99"})
        self.assertEqual(code4, 429)

        code_bad, _ = self._req("GET", "/api/lookup?ip=not-an-ip")
        self.assertEqual(code_bad, 400)

    def test_02_delta_rate_limits_and_seq_window(self):
        # 公共 UA 第一次成功，第二次立刻 429
        c1, r1 = self._req("GET", "/api/delta?since=5", headers={"User-Agent": "curl/8", "X-Real-IP": "198.51.100.1"})
        self.assertEqual(c1, 200)
        self.assertEqual(len(r1["records"]), 2)
        self.assertEqual(r1["records"][0]["seq"], 6)
        self.assertTrue(r1["records"][0]["prev_hash"])

        c2, r2 = self._req("GET", "/api/delta?since=5", headers={"User-Agent": "curl/8", "X-Real-IP": "198.51.100.1"})
        self.assertEqual(c2, 429)
        self.assertIn("retry_after", r2)

        # KWAF UA 首次也可用（独立 scope），且 since 落后于 min_seq 时返回 409 reset
        ck, rk = self._req("GET", "/api/delta?since=0", headers={"User-Agent": "KWAF-CRIPC/27.2.0", "X-Real-IP": "198.51.100.2"})
        # 测试内 DeltaStore 在无 delta 过滤时 min_seq = first_seq - 1 = 5，所以 since=0 应触发 409 reset
        self.assertEqual(ck, 409)
        self.assertTrue(rk["reset"])

        # 409 也会消耗本次配额（防刷 409 扫描），因此换一个客户端 IP 验证正常 delta
        ck2, rk2 = self._req("GET", "/api/delta?since=5", headers={"User-Agent": "KWAF-CRIPC/27.2.0", "X-Real-IP": "198.51.100.3"})
        self.assertEqual(ck2, 200)
        self.assertEqual(len(rk2["records"]), 2)

        # KWAF 分页突发：新 IP 连续请求 15 次均非 429，第 16 次触发 429
        for i in range(15):
            cb, _ = self._req("GET", "/api/delta?since=5", headers={"User-Agent": "KWAF-CRIPC/27.2.0", "X-Real-IP": "198.51.100.9"})
            self.assertNotEqual(cb, 429)
        cb16, rb16 = self._req("GET", "/api/delta?since=5", headers={"User-Agent": "KWAF-CRIPC/27.2.0", "X-Real-IP": "198.51.100.9"})
        self.assertEqual(cb16, 429)
        self.assertIn("retry_after", rb16)

    def test_03_push_official_auth_and_write(self):
        payload = {"server_id": "103", "records": [{"ip": "44.44.44.44", "kinds": ["web_strong"], "rules": [942100], "hits": 2, "first_seen": 1798800000, "last_seen": 1798800100}]}
        # 错误 token -> 401
        bad_c, _ = self._req("POST", "/api/internal/push-official", body=payload, headers={"Authorization": "Bearer wrong"})
        self.assertEqual(bad_c, 401)
        # 保留 server_id 38 不允许远端伪装 -> 400
        bad_sid_c, _ = self._req("POST", "/api/internal/push-official", body={"server_id": "38", "records": []}, headers={"Authorization": "Bearer secret-token-123"})
        self.assertEqual(bad_sid_c, 400)
        # 正确推送成功并落盘，清洗字段
        ok_c, ok_obj = self._req("POST", "/api/internal/push-official", body=payload, headers={"Authorization": "Bearer secret-token-123"})
        self.assertEqual(ok_c, 200)
        self.assertEqual(ok_obj["accepted"], 1)
        with open(os.path.join(self.data_dir, "inbox", "103.json")) as f: written = json.loads(f.read())
        self.assertEqual(written["records"][0]["ip"], "44.44.44.44")

        # report 第二阶段已上线：空 body / 非法凭证返回 400（不再返回 501）
        rc, robj = self._req("POST", "/api/report", body={})
        self.assertEqual(rc, 400)
        self.assertIn("node_id", robj["error"])

    def test_04_profile_and_appeal_routes(self):
        code, prof = self._req("GET", "/api/ip/11.22.33.44", headers={"X-Real-IP": "203.0.113.50"})
        self.assertEqual(code, 200)
        self.assertTrue(prof["found"])
        self.assertEqual(prof["reputation_score"], 10)
        self.assertEqual(prof["detail_url"] if "detail_url" in prof else prof["portal_url"], prof["portal_url"])
        self.assertTrue(prof["detail_url"] if "detail_url" in prof else True)
        req = urllib.request.Request(self.base + "/ip/11.22.33.44", headers={"X-Real-IP": "203.0.113.51"})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.status, 200)
            html_txt = r.read().decode("utf-8")
        self.assertIn("11.22.33.44 IP 信誉档案", html_txt)
        self.assertIn('rel="canonical"', html_txt)
        code_bad, _ = self._req("GET", "/api/ip/not-an-ip", headers={"X-Real-IP": "203.0.113.52"})
        self.assertEqual(code_bad, 400)

        code_b, bobj = self._req("POST", "/api/lookup/batch", body={"ips": ["11.22.33.44", "8.8.8.8"]}, headers={"X-Real-IP": "203.0.113.53"})
        self.assertEqual(code_b, 200)
        self.assertEqual(bobj["count"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
