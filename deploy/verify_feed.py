#!/usr/bin/env python3
"""离线/在线验证 CRIPC 签名快照与哈希链增量（仅需 Python 3 标准库）。

用法：
  python3 verify_feed.py --pubkey-hex <CRIPC官方Ed25519公钥hex> [--feed-base https://cripc.kuma2.cn/feed/v1]
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pipeline"))
import ed25519_compat as ec  # noqa: E402

GENESIS = "0" * 64


def fetch(base, name):
    req = urllib.request.Request(base.rstrip("/") + "/" + name, headers={"User-Agent": "CRIPC-Verifier/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pubkey-hex", required=True, help="CRIPC 官方 Ed25519 原始公钥（32 字节 hex）")
    ap.add_argument("--feed-base", default="https://cripc.kuma2.cn/feed/v1")
    args = ap.parse_args()

    pub = bytes.fromhex(args.pubkey_hex.strip())
    if len(pub) != 32:
        raise SystemExit("pubkey must be 32 bytes")

    m_raw = fetch(args.feed_base, "manifest.json")
    m_sig = base64.b64decode(fetch(args.feed_base, "manifest.sig").strip())
    assert ec.verify_signature(pub, m_raw, m_sig), "manifest Ed25519 signature INVALID"
    manifest = json.loads(m_raw)
    print("[OK] manifest.json Ed25519 签名有效，seq =", manifest["seq"], "updated_at =", manifest["updated_at"])

    for cat, meta in sorted(manifest["files"].items()):
        body = fetch(args.feed_base, cat + ".json")
        assert hashlib.sha256(body).hexdigest() == meta["sha256"], "sha256 mismatch for " + cat
        obj = json.loads(body)
        assert obj["count"] == meta["count"] == len(obj["entries"]), "count mismatch for " + cat
        print("[OK] %-12s 条数=%-7d sha256 匹配" % (cat, meta["count"]))

    h_raw = fetch(args.feed_base, "delta_head.json")
    h_sig = base64.b64decode(fetch(args.feed_base, "delta_head.sig").strip())
    assert ec.verify_signature(pub, h_raw, h_sig), "delta_head Ed25519 signature INVALID"
    head = json.loads(h_raw)
    print("[OK] delta_head.json 签名有效，链头 seq =", head["seq"], "hash =", head["hash"][:16] + "…")
    if head["seq"] == 0:
        assert head["hash"] == GENESIS
    print("全部校验通过。")


if __name__ == "__main__":
    main()
