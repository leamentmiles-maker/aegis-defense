"""Command line entry."""
import argparse
import os
import sys

from . import updater
from .config import load_cfg, save_cfg
from .engine import Engine
from .feeds import update_all
from .store import DB, Quarantine
from .util import CLEAN, RESTORE_DIR, THREAT, ensure_dirs, human


def main(argv):
    ap = argparse.ArgumentParser(prog="aegis", description="Aegis local antivirus console")
    ap.add_argument("--gui", action="store_true", help="open the console")
    sub = ap.add_subparsers(dest="cmd")

    p_scan = sub.add_parser("scan", help="scan paths")
    p_scan.add_argument("paths", nargs="+")
    p_scan.add_argument("-s", "--min-severity", choices=("suspect", "threat"),
                        default="suspect", help="only report this severity or worse")

    p_url = sub.add_parser("check-url", help="check a URL against the live blocklist")
    p_url.add_argument("url")

    p_restore = sub.add_parser("restore", help="restore vault ids")
    p_restore.add_argument("ids", nargs="+", type=int)

    p_del = sub.add_parser("delete", help="permanently delete vault ids")
    p_del.add_argument("ids", nargs="+", type=int)

    sub.add_parser("purge-quarantine", help="permanently delete everything in the vault")
    sub.add_parser("list", help="list vault")
    sub.add_parser("blocklist", help="show live blocklist size")
    sub.add_parser("update-feeds", help="refresh intel feeds")

    p_key = sub.add_parser("set-key", help="optional abuse.ch Auth-Key")
    p_key.add_argument("key")

    p_cu = sub.add_parser("check-update", help="check for a program self-update")
    p_cu.add_argument("--manifest", default="")
    p_cu.add_argument("--channel", default="stable")

    p_su = sub.add_parser("self-update", help="download and install a self-update")
    p_su.add_argument("--manifest", default="")
    p_su.add_argument("--channel", default="stable")

    sub.add_parser("list-backups", help="list rollback backups")

    p_rb = sub.add_parser("rollback", help="rollback to a backup")
    p_rb.add_argument("path", nargs="?")

    args = ap.parse_args(argv)
    ensure_dirs()
    cfg = load_cfg()

    if not args.cmd or args.gui:
        try:
            from .ui import main as gui_main
        except Exception as e:
            print(f"GUI failed to load: {type(e).__name__}: {e}", file=sys.stderr)
            print("Text commands still work: scan, check-url, list, restore, delete, "
                  "purge-quarantine, blocklist, update-feeds, check-update, "
                  "self-update, rollback, list-backups", file=sys.stderr)
            return 1
        gui_main()
        return 0

    db = DB()
    quar = Quarantine(db, cfg["quar_key"])

    if args.cmd == "set-key":
        cfg["abuse_key"] = args.key.strip()
        save_cfg(cfg)
        db.meta("abuse_key", cfg["abuse_key"])
        print("abuse.ch key stored (optional)")
        return 0

    if args.cmd == "scan":
        eng = Engine(db, cfg)
        total = 0
        for p in args.paths:
            for f in eng.walk(p):
                hits = eng.scan_file(f)
                if not hits:
                    continue
                for h in hits:
                    if args.min_severity == "threat" and h["severity"] != THREAT:
                        continue
                    total += 1
                    print(f"{h['severity']:<7} {h['path']}  ({h['label']})")
                    if h["severity"] == THREAT:
                        qid = quar.vault(h["path"], os.path.basename(h["path"]), THREAT)
                        print(f"        -> quarantined #{qid}")
        print(f"\n{total} hit(s)")
        return 0 if total == 0 else 1

    if args.cmd == "check-url":
        res = Engine(db, cfg).check_url(args.url)
        print(f"{res['verdict']}  score={res['score']}")
        for r in res["reasons"]:
            print(f"  - {r}")
        return 0 if res["verdict"] == CLEAN else 1

    if args.cmd == "restore":
        ok, bad = quar.restore_many(args.ids, RESTORE_DIR)
        for qid, target in ok:
            print(f"restored #{qid} -> {target}")
        for qid, err in bad:
            print(f"failed #{qid}: {err}")
        return 0 if not bad else 1

    if args.cmd == "delete":
        ok, bad = quar.delete_many(args.ids)
        for qid, name in ok:
            print(f"deleted #{qid} {name}")
        for qid, err in bad:
            print(f"failed #{qid}: {err}")
        return 0 if not bad else 1

    if args.cmd == "purge-quarantine":
        ok, bad = quar.delete_all()
        print(f"deleted {len(ok)} item(s), {len(bad)} failed")
        return 0 if not bad else 1

    if args.cmd == "list":
        rows = quar.rows()
        if not rows:
            print("vault empty")
        for row in rows:
            print(f"#{row['id']:<5} {row['status']:<9} {human(row['size']):>9}  {row['name']}")
        return 0

    if args.cmd == "blocklist":
        print(f"{db.count_sigs()} file signatures, {db.count_vulns()} URLs")
        return 0

    if args.cmd == "update-feeds":
        print(update_all(db))
        return 0

    if args.cmd == "check-update":
        url = args.manifest or cfg.get("update_manifest") or ""
        channel = args.channel or cfg.get("update_channel") or "stable"
        try:
            info = updater.check_for_update(url, channel)
        except Exception as e:
            print(f"error: {e}")
            return 1
        print(f"current: {info['current']}  remote: {info['remote']}  "
              f"newer: {info['newer']}")
        if info.get("notes"):
            print(info["notes"])
        return 0 if info["newer"] else 2

    if args.cmd == "self-update":
        url = args.manifest or cfg.get("update_manifest") or ""
        channel = args.channel or cfg.get("update_channel") or "stable"
        try:
            res = updater.perform_update(url, channel,
                                         progress=lambda m: print(f"[*] {m}"))
        except Exception as e:
            print(f"error: {e}")
            return 1
        print(res)
        return 0

    if args.cmd == "list-backups":
        for b in updater.list_backups():
            print(f"{b.get('ts')}  v{b.get('version')}  {b.get('path')}")
        return 0

    if args.cmd == "rollback":
        try:
            res = updater.rollback(args.path)
        except Exception as e:
            print(f"error: {e}")
            return 1
        print(res)
        return 0

    ap.print_help()
    return 0
