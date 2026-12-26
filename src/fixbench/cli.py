import argparse
import sys

from . import clone, config


def main() -> int:
    ap = argparse.ArgumentParser(prog="fixbench", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for cmd, arg, text in [("check", "project", "compare data rules with the live schema (reads no rows)"),
                           ("clone", "project", "make a sanitized local copy"),
                           ("destroy", "copy", "delete a copy")]:
        sub.add_parser(cmd, help=text).add_argument(arg)
    sub.add_parser("list", help="show existing copies")
    q = sub.add_parser("query", help="run read-only SQL on a copy")
    q.add_argument("copy")
    q.add_argument("sql")
    a = ap.parse_args()
    try:
        if a.cmd == "check":
            issues = clone.check(config.load(a.project))
            print("\n".join(issues) or "Every text column has a rule.")
            return bool(issues)
        if a.cmd == "clone":
            print("Copy ready:", clone.create(config.load(a.project)))
        elif a.cmd == "list":
            print("\n".join(clone.copies()) or "No copies.")
        elif a.cmd == "query":
            print(clone.query(a.copy, a.sql))
        elif a.cmd == "destroy":
            clone.destroy(a.copy)
            print("Deleted", a.copy)
    except config.FixbenchError as e:
        print(f"fixbench: {e}", file=sys.stderr)
        return 1
    return 0
