#!/usr/bin/env python3
"""Checks that every snapshot in a plain (unencrypted) repository declares
tree order and is in it. For repositories written by the m68k build.

Usage: check_order.py <repository> [expected number of snapshots]
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
import amisnap_reader as reader  # noqa: E402


def check(manifest, name):
    if manifest.snap.get("order") != reader.ORDER_TREE:
        return ["%s does not declare tree order" % name]
    return ["%s: %r follows %r" % (name, b, a) for a, b in manifest.order_violations()]


if __name__ == "__main__":
    repo = sys.argv[1]
    ids = reader.list_snapshot_ids(repo)
    problems = [] if ids else ["no snapshots in %s" % repo]
    if len(sys.argv) > 2 and len(ids) != int(sys.argv[2]):
        problems.append("%d snapshots, expected %s" % (len(ids), sys.argv[2]))
    for snapid in ids:
        problems += check(reader.load_manifest(repo, snapid), snapid)
    for p in problems:
        print("order: " + p)
    if not problems:
        print("order: %d snapshots in tree order" % len(ids))
    sys.exit(1 if problems else 0)
