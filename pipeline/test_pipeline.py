#!/usr/bin/env python3
import base64
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cocode_official as co
import ed25519_compat as ec
from aggregate import (
    GENESIS_HASH, PipelineRunner, build_items, compute_changes, parse_ipsum,
)


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vector1(self):
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        expect_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        expect_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
            "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(ec._py_pubkey_from_seed(seed), expect_pub)
        self.assertEqual(ec._py_sign(seed, b""), expect_sig)
        self.assertTrue(ec._py_verify(expect_pub, b"", expect_sig))
        self.assertFalse(ec._py_verify(expect_pub, b"tamper", expect_sig))
        self.assertTrue(ec.verify_signature(expect_pub, b"", expect_sig))

    def test_pem_sign_verify_roundtrip(self):
        pem, pub = ec.generate_private_pem()
        signer = ec.load_private_key(pem)
        msg = b'{"seq":1,"hash":"abc"}'
        sig = signer.sign(msg)
        self.assertTrue(ec.verify_signature(signer.public_bytes(), msg, sig))
        self.assertTrue(ec.verify_signature(pub, msg, sig))
        self.assertFalse(ec.verify_signature(pub, msg + b" ", sig))


class OfficialSourceTests(unittest.TestCase):
    def test_excludes_noisy_rules_and_cf_and_private(self):
        excl = co.build_excluded_nets()
        now = 1798800000
        events = [
            {"category": "web", "action": "403", "mode": "block", "rule_id": 920350, "ip": "11.11.11.1", "unix": now - 10},
            {"category": "web", "action": "403", "mode": "block", "rule_ids": [949110, 920420], "ip": "11.11.11.2", "unix": now - 10},
            {"category": "web", "action": "403", "mode": "block", "rule_ids": [949110, 942100], "ip": "11.11.11.3", "unix": now - 10},
            {"category": "web", "action": "403", "mode": "block", "rule_id": 942100, "ip": "172.64.1.2", "unix": now - 10},  # CF edge
            {"category": "web", "action": "403", "mode": "block", "rule_id": 942100, "ip": "192.168.1.5", "unix": now - 10},
            {"category": "web", "action": "observe", "mode": "observe", "rule_id": 942100, "ip": "11.11.11.9", "unix": now - 10},
            {"category": "honeypot", "action": "ban", "mode": "block", "rule_id": 0, "ip": "11.11.11.20", "unix": now - 20},
        ]
        res = co.extract_official_from_events([json.dumps(e) for e in events], excluded_nets=excl, now_ts=now)
        self.assertEqual(set(res.keys()), {"11.11.11.3", "11.11.11.20"})
        self.assertEqual(res["11.11.11.3"]["kinds"], ["web_strong"])
        self.assertEqual(res["11.11.11.20"]["kinds"], ["honeypot"])

    def test_merge_cross_node_thresholds(self):
        now = 1798800000
        s38 = [{"ip": "11.0.0.1", "kinds": ["web_strong"], "rules": [942100], "hits": 2, "first_seen": now - 100, "last_seen": now - 10},
               {"ip": "11.0.0.2", "kinds": ["web_xss"], "rules": [941100], "hits": 1, "first_seen": now - 100, "last_seen": now - 10},
               {"ip": "11.0.0.9", "kinds": ["honeypot"], "rules": [], "hits": 1, "first_seen": now - 100, "last_seen": now - 10}]
        s103 = [{"ip": "11.0.0.1", "kinds": ["web_strong"], "rules": [930100], "hits": 1, "first_seen": now - 50, "last_seen": now - 5},
                {"ip": "11.0.0.2", "kinds": ["web_xss"], "rules": [941100], "hits": 1, "first_seen": now - 50, "last_seen": now - 5},
                {"ip": "11.0.0.9", "kinds": ["honeypot"], "rules": [], "hits": 1, "first_seen": now - 50, "last_seen": now - 5}]
        m = co.merge_official_servers({"38": s38, "103": s103}, now_ts=now)
        self.assertEqual(m["11.0.0.1"]["score"], 88)
        self.assertEqual(m["11.0.0.2"]["score"], 78)  # 纯 XSS 跨机保守不硬拦
        self.assertEqual(m["11.0.0.9"]["score"], 90)

        single = co.merge_official_servers({"38": s38}, now_ts=now)
        self.assertEqual(single["11.0.0.1"]["score"], 68)  # 单机高危拦截默认只进标签层
        self.assertLess(single["11.0.0.1"]["score"], 85)


class ScoringAndChainTests(unittest.TestCase):
    def test_web_scoring_and_ipsum_not_standalone(self):
        now = 1798800000
        excl = co.build_excluded_nets()
        feed_obs = {
            "blocklist-apache": {"1.2.3.4", "5.6.7.8", "104.16.1.2"},
            "sw-threats": {"1.2.3.4"},
            "blocklist-ssh": {"9.9.9.10"},
        }
        ipsum_votes = {"6.7.8.9": 9, "1.2.3.4": 5}
        items = build_items(feed_obs, ipsum_votes, {}, excl, [], now)
        # 双 Web 源交叉：64 + 22 + IPsum(5-> +9) = 95 封顶 98
        self.assertEqual(items[("webattack", "1.2.3.4")]["score"], 95)
        # IPsum 单独高分不创建 webattack 条目（防 SSH 类 IP 混入）
        self.assertNotIn(("webattack", "6.7.8.9"), items)
        # 单 Web 源 64 入库但不到 85
        self.assertEqual(items[("webattack", "5.6.7.8")]["score"], 64)
        # CF 回源 IP 不进入库
        self.assertNotIn(("webattack", "104.16.1.2"), items)
        # scanner 分类
        self.assertIn(("scanner", "9.9.9.10"), items)

    def test_hash_chain_continuity(self):
        now = 1000
        a = {("webattack", "1.1.1.1"): {"value": "1.1.1.1", "score": 86}}
        b = {("webattack", "1.1.1.1"): {"value": "1.1.1.1", "score": 88}, ("webattack", "2.2.2.2"): {"value": "2.2.2.2", "score": 90}}
        recs1, s1, h1 = compute_changes({}, a, 0, GENESIS_HASH)
        self.assertEqual(len(recs1), 1)
        recs2, s2, h2 = compute_changes(a, b, s1, h1)
        self.assertEqual(len(recs2), 2)  # upsert + upsert
        import hashlib
        cur = h1
        for seq, ph, lh, pj in recs2:
            self.assertEqual(ph, cur)
            calc = hashlib.sha256((cur + "\n" + pj).encode()).hexdigest()
            self.assertEqual(calc, lh)
            cur = lh
        self.assertEqual(cur, h2)


class PipelineEndToEndTests(unittest.TestCase):
    def test_run_signatures_delta_and_drop_24h_cache(self):
        pem, pub = ec.generate_private_pem()
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "ed25519.pem")
            with open(key_path, "wb") as f: f.write(pem)
            data_dir = os.path.join(tmp, "data")
            feed_dir = os.path.join(tmp, "feed")
            os.makedirs(data_dir)

            feeds = {
                "https://lists.blocklist.de/lists/apache.txt": b"11.11.11.1\n",
                "https://lists.blocklist.de/lists/ssh.txt": b"22.22.22.1\n",
                "https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Threats": b"11.11.11.1\n",
                "https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Scanners": b"",
                "https://cinsscore.com/list/ci-badguys.txt": b"",
                "https://www.spamhaus.org/drop/drop.txt": b"; Spamhaus DROP\n198.51.0.0/24 ; SBL123\n",
                "https://check.torproject.org/torbulkexitlist": b"",
                "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt": b"",
                "https://www.cloudflare.com/ips-v4/": b"104.16.0.0/13\n",
                "https://www.cloudflare.com/ips-v6/": b"",
            }
            calls = {}

            def fake_fetch(url, headers=None, timeout=25):
                calls[url] = calls.get(url, 0) + 1
                body = feeds.get(url)
                if body is None:
                    raise RuntimeError("unexpected url " + url)
                return body, {"Last-Modified": "Thu, 01 Jan 2027 10:00:00 GMT"}

            # 注意 198.51.0.0/24 属于 RFC5737 保留段会被过滤，换一个公网段 203.0.0.0/24 也会保留检查——改用公网 101.201.0.0/24
            feeds["https://www.spamhaus.org/drop/drop.txt"] = b"101.201.0.0/24 ; SBL999\n"

            ev_file = os.path.join(tmp, "events.jsonl")
            now = 1798800000
            with open(ev_file, "w") as f: f.write(json.dumps({"category": "web", "action": "403", "mode": "block", "rule_id": 942100, "ip": "33.33.33.3", "unix": now - 10}) + "\n")

            runner = PipelineRunner(data_dir, feed_dir, key_path, official_events=ev_file, fetch_fn=fake_fetch)
            r1 = runner.run(now_ts=now)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["seq"], 0)
            self.assertEqual(r1["counts"]["webattack"], 2)  # 11.11.11.1(双源86) + 33.33.33.3(单机68标签层)

            with open(os.path.join(feed_dir, "manifest.json"), "rb") as f: manifest_raw = f.read()
            with open(os.path.join(feed_dir, "manifest.sig")) as f: manifest_sig = base64.b64decode(f.read().strip())
            self.assertTrue(ec.verify_signature(pub, manifest_raw, manifest_sig))

            # 第 2 次：时间过去 2 分钟，不触发外部源重新拉取，但新增一条 103 推送
            inbox = os.path.join(data_dir, "inbox")
            os.makedirs(inbox, exist_ok=True)
            with open(os.path.join(inbox, "103.json"), "w") as f:
                f.write(json.dumps({
                    "server_id": "103",
                    "records": [{"ip": "33.33.33.3", "kinds": ["web_strong"], "rules": [942100], "hits": 1, "first_seen": now - 5, "last_seen": now + 50}],
                }))
            # 官方源两条 IP 互不交叉各自 68 分；交叉 33.33.33.3 变 88
            r2 = runner.run(now_ts=now + 120)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["seq"], 1)
            self.assertEqual(calls.get("https://www.spamhaus.org/drop/drop.txt"), 1, "DROP 24h 内不得重复拉取")
            self.assertEqual(calls.get("https://lists.blocklist.de/lists/apache.txt"), 1, "4h 内不得重复拉取 apache 源")

            with open(os.path.join(feed_dir, "delta_head.json"), "rb") as f: head_raw = f.read()
            with open(os.path.join(feed_dir, "delta_head.sig")) as f: head_sig = base64.b64decode(f.read().strip())
            self.assertTrue(ec.verify_signature(pub, head_raw, head_sig))
            head_obj = json.loads(head_raw.decode())
            self.assertEqual(head_obj["seq"], 1)
            self.assertEqual(head_obj["min_seq"], 0)

            with open(os.path.join(data_dir, "deltas.jsonl")) as f: lines = f.read().strip().splitlines()
            self.assertEqual(len(lines), 1)
            lh, ph, pj = lines[0].split("\t", 2)
            import hashlib
            self.assertEqual(ph, GENESIS_HASH)
            self.assertEqual(hashlib.sha256((ph + "\n" + pj).encode()).hexdigest(), lh)
            self.assertEqual(head_obj["hash"], lh)

            # 第 3 次：跨 4h 触发刷新，IP 从 apache 与 threats 消失 -> 自动 TTL 不在源中移除（fresh_items 不含该 key）产生 del
            feeds["https://lists.blocklist.de/lists/apache.txt"] = b""
            feeds["https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Threats"] = b""
            r3 = runner.run(force_full=True, now_ts=now + 4 * 3600 + 300)
            self.assertTrue(r3["ok"])
            with open(os.path.join(data_dir, "state.json")) as f: state = json.loads(f.read())
            # 11.11.11.1 在外部源消失且非 cocode-official 观测到（33.33.33.3 是 official），应被移除
            self.assertNotIn("webattack|11.11.11.1", state["items"])
            self.assertIn("webattack|33.33.33.3", state["items"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
