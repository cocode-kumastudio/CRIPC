#!/usr/bin/env python3
"""CRIPC 误判申诉人工复核 CLI（仅在服务器上以 root 运行）。

用法：
  python3 appeal_admin.py list [--status pending_manual]
  python3 appeal_admin.py approve <APPEAL_ID> [--note "人工复核说明"]
  python3 appeal_admin.py reject  <APPEAL_ID> [--note "驳回原因"]
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP_ROOT = os.path.dirname(HERE)
for sub in (os.path.join(APP_ROOT, "server"), os.path.join(APP_ROOT, "pipeline")):
    if os.path.isdir(sub) and sub not in sys.path:
        sys.path.insert(0, sub)

from appeals import AppealService  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="CRIPC appeal admin")
    ap.add_argument("action", choices=["list", "approve", "reject"])
    ap.add_argument("appeal_id", nargs="?", default="")
    ap.add_argument("--status", default="")
    ap.add_argument("--note", default="")
    ap.add_argument("--data-dir", default="/www/server/cripc/data")
    args = ap.parse_args()

    community_dir = os.path.join(args.data_dir, "community")
    pepper_path = os.path.join(community_dir, "pepper")
    with open(pepper_path, "r", encoding="utf-8") as f:
        pepper = f.read().strip()
    svc = AppealService(os.path.join(args.data_dir, "appeals"), community_dir, pepper=pepper)

    if args.action == "list":
        rows = []
        for aid, r in sorted(svc.data["items"].items(), key=lambda kv: -int(kv[1].get("created_at") or 0)):
            if args.status and r.get("status") != args.status:
                continue
            rows.append({
                "id": aid, "ip": r.get("ip"), "type": r.get("type"), "status": r.get("status"),
                "verify_method": r.get("verify_method"), "domain": r.get("domain"),
                "contact": r.get("contact"), "created_at": r.get("created_at"), "reason": r.get("reason"),
            })
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0

    if not args.appeal_id:
        print("appeal_id is required for approve/reject", file=sys.stderr)
        return 2
    ok, info = svc.admin_decide(args.appeal_id, args.action, note=args.note)
    print(json.dumps({"ok": ok, "result": info}, ensure_ascii=False, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
