#!/usr/bin/env python3
"""部署在官方卫星节点（如 103）上的 cocode-official 候选推送客户端。

只提取 IP、规则类别/规则 ID 数字、命中次数与时间戳，不读取也不上传域名、URI 参数、Cookie 或请求体。
"""
import argparse
import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cocode_official as co  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server-id", default="103")
    ap.add_argument("--url", default="https://cripc.kuma2.cn/api/internal/push-official")
    ap.add_argument("--token-file", default="/www/server/cripc-sensor/token")
    ap.add_argument("--events", default="/www/server/kwaf/logs/events.jsonl")
    ap.add_argument("--kwaf-config", default="/www/server/kwaf/config.json")
    args = ap.parse_args()

    token = ""
    with open(args.token_file, "r", encoding="utf-8") as f:
        token = f.read().strip()
    if not token:
        print("empty token", file=sys.stderr)
        sys.exit(1)

    excluded = co.build_excluded_nets()
    whitelist_nets = []
    try:
        with open(args.kwaf_config, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        whitelist_nets = co.parse_whitelist_nets(cfg.get("whitelist") or [])
    except Exception:
        pass

    lines = []
    if os.path.exists(args.events):
        with open(args.events, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 32 * 1024 * 1024))
            lines = f.read().splitlines()

    raw_map = co.extract_official_from_events(lines, excluded_nets=excluded, whitelist_nets=whitelist_nets)
    records = co.serialize_server_records(raw_map)
    body = json.dumps({"server_id": args.server_id, "records": records}).encode("utf-8")

    last_err = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(
                args.url, data=body, method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + token,
                    "User-Agent": "CRIPC-Official-Sensor/1.0",
                },
            )
            with urllib.request.urlopen(req, timeout=20) as r:
                resp = json.loads(r.read().decode("utf-8"))
                if r.status == 200 and resp.get("ok"):
                    print("pushed %d records for node %s" % (len(records), args.server_id))
                    return
                last_err = "HTTP %s %s" % (r.status, resp)
        except Exception as e:
            last_err = str(e)
        time.sleep(2 * (attempt + 1))
    print("push failed: %s" % last_err, file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
