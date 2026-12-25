#!/usr/bin/env python3
"""Drives the real m68k AmiSnap under volamos through an encrypted
repository, typing the passphrase at its prompts through a pseudo-terminal,
then restores the result with tools/amisnap_reader.py.

RESTORE by AmiSnap itself is left out until volamos has SetOwner().

Usage: encrypted.py <AmiSnap binary> <work directory, wiped>
"""
import os
import pty
import re
import select
import shutil
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
READER = os.path.join(ROOT, "tools", "amisnap_reader.py")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import amisnap_reader  # noqa: E402

FILES = {
    "root.txt": b"root file\n",
    "Sub/nested.txt": b"nested\n",
    "Sub/Deep/deeper.txt": b"deeper\n",
    "Sub/empty": b"",
    "Sub.info": b"icon\n",       # sorts between Sub and Sub/... in plain byte order
    "Sub-2/other.txt": b"other\n",
    "Zed": b"zed\n",
}

# format.md "Entry order"
ORDER = ["", "Sub", "Sub/Deep", "Sub/Deep/deeper.txt", "Sub/empty", "Sub/nested.txt",
         "Sub-2", "Sub-2/other.txt", "Sub.info", "Zed", "root.txt"]


def run(argv, passphrase, limit=120):
    """Runs argv, answering every passphrase prompt. Returns (rc, output)."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    out, answered, start = b"", 0, time.time()
    while True:
        if time.time() - start > limit:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            sys.exit("FAIL: timed out: %s\n%s" % (" ".join(argv), out.decode("latin-1")))
        if not select.select([fd], [], [], 1)[0]:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:  # Linux: the child has closed its end
            break
        if not data:
            break
        out += data
        while answered < out.lower().count(b"passphrase: "):
            time.sleep(0.2)  # let it turn echo off first
            os.write(fd, passphrase + b"\n")
            answered += 1
    os.close(fd)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), out.decode("latin-1")


def damage_only_manifest(repo, offset):
    (name,) = os.listdir(os.path.join(repo, "snapshots"))
    with open(os.path.join(repo, "snapshots", name), "r+b") as f:
        f.seek(offset, os.SEEK_END)
        byte = f.read(1)[0]
        f.seek(offset, os.SEEK_END)
        f.write(bytes([byte ^ 1]))


def main():
    binary, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    src, repo, dest = (os.path.join(work, d) for d in ("src", "repo", "dest"))
    good, failed = b"correct horse battery", []

    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(repo)
    for name, data in FILES.items():
        path = os.path.join(src, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)

    def check(what, argv, want_rc, pattern, passphrase=good):
        rc, out = run(argv, passphrase)
        ok = rc == want_rc and re.search(pattern, out)
        print("%s: %s" % ("ok" if ok else "FAIL", what))
        if not ok:
            failed.append(what)
            print("  rc=%d, wanted %d and /%s/\n%s" % (rc, want_rc, pattern, out))

    def amisnap(*args):
        return ["volamos", "--cpu", "68020", "-V", "Src:" + src, "-V", "Repo:" + repo,
                binary, "REPO=Repo:"] + list(args)

    check("INIT", amisnap("ACTION=INIT", "PASSPHRASE"), 0, "initialized encrypted repository")
    check("first SNAPSHOT", amisnap("ACTION=SNAPSHOT", "SOURCE=Src:"), 0,
          r"4 dirs, 7 files \(0 unchanged, 0 failed\)")
    check("second SNAPSHOT", amisnap("ACTION=SNAPSHOT", "SOURCE=Src:"), 0,
          r"4 dirs, 7 files \(7 unchanged, 0 failed\)")
    check("wrong passphrase", amisnap("ACTION=LIST"), 20, "cannot unlock", b"wrong")
    held = {p: open(os.path.join(d, p), "rb").read() for d, _, names in os.walk(repo) for p in names}
    check("COMPARE", amisnap("ACTION=COMPARE"), 0, "0 added, 0 removed, 0 changed, 0 with other metadata, 11 the same")
    check("COMPARE FULL", amisnap("ACTION=COMPARE", "SOURCE=src:", "FULL"), 0, "11 the same")
    extra = os.path.join(src, "zz-extra")
    with open(extra, "w") as f:
        f.write("new")
    check("COMPARE, one more", amisnap("ACTION=COMPARE"), 5, r"Added:    zz-extra\s(?s:.*)1 added, 0 removed")
    os.remove(extra)
    ids = sorted(n[:16] for n in os.listdir(os.path.join(repo, "snapshots")))
    check("COMPARE AGAINST", amisnap("ACTION=COMPARE", "SNAPID=" + ids[0], "AGAINST=" + ids[1]), 0,
          "0 added, 0 removed, 0 changed, 0 with other metadata")  # the first run touched the drawers
    check("COMPARE AGAINST none", amisnap("ACTION=COMPARE", "AGAINST=" + "0" * 40), 20, "cannot read snapshot 0{16} ")
    check("COMPARE, both", amisnap("ACTION=COMPARE", "AGAINST=x", "SOURCE=Src:"), 10, "no SOURCE with it")
    check("COMPARE, unknown source", amisnap("ACTION=COMPARE", "SOURCE=Repo:"), 20, "no snapshot of")
    if held != {p: open(os.path.join(d, p), "rb").read() for d, _, names in os.walk(repo) for p in names}:
        failed.append("COMPARE wrote")
        print("FAIL: COMPARE changed the repository")
    check("PRUNE", amisnap("ACTION=PRUNE", "KEEP_LAST=1"), 0, "1 snapshots, 0 objects")
    # A damaged base must not reach the new snapshot. Here the MAC fails on
    # the first block, before anything was used.
    damage_only_manifest(repo, -1)
    check("SNAPSHOT, damaged base", amisnap("ACTION=SNAPSHOT", "SOURCE=Src:"), 0,
          r"(?s)could not use previous snapshot.*4 dirs, 7 files \(0 unchanged, 0 failed\)")
    if os.listdir(os.path.join(repo, "tmp")):
        failed.append("tmp")
        print("FAIL: left in tmp/: %r" % os.listdir(os.path.join(repo, "tmp")))
    check("VERIFY FULL", amisnap("ACTION=VERIFY", "FULL"), 0,
          "6 objects checked, 0 missing, 0 corrupt")
    check("reader restore", [sys.executable, READER, "restore", repo, dest], 0, "")

    # In a plain repository END_HASH is what fails, after every entry has been
    # copied from the base: the snapshot must start again without it.
    plain = os.path.join(work, "plain")
    os.makedirs(plain)
    argv = ["volamos", "--cpu", "68020", "-V", "Src:" + src, "-V", "Repo:" + plain, binary,
            "ACTION=SNAPSHOT", "SOURCE=Src:", "REPO=Repo:"]
    check("plain SNAPSHOT", argv, 0, r"4 dirs, 7 files \(\d unchanged, 0 failed\)")
    damage_only_manifest(plain, -40)
    check("plain SNAPSHOT, damaged base", argv, 0,
          r"(?s)is damaged -- starting again.*4 dirs, 7 files \(0 unchanged, 0 failed\)")
    if os.listdir(os.path.join(plain, "tmp")):
        failed.append("tmp")
        print("FAIL: left in tmp/: %r" % os.listdir(os.path.join(plain, "tmp")))

    # Exclude rules are recorded, shown and applied; a .keep file protects.
    with open(os.path.join(plain, "rules"), "w") as f:
        f.write("# none of this\n#?deeper.txt\n/nothing/\n")
    check("plain SNAPSHOT, EXCLUDE", argv + ["EXCLUDE=Repo:rules"], 0, "and 1 files excluded")
    check("LIST", argv[:-3] + ["ACTION=LIST", "REPO=Repo:"], 5,  # warns: one is damaged
          r"manifest invalid(?s:.*)entries  Src:\s(?s:.*)entries  Src:  \(2 exclude rules\)")
    newest = sorted(n for n in os.listdir(os.path.join(plain, "snapshots")))[-1][:16]
    mf = amisnap_reader.load_manifest(plain, newest, None)
    if mf.volumes[0][0].get("exclude") != [b"*deeper.txt", b"/nothing/"]:
        failed.append("exclude")
        print("FAIL: volume record %r" % mf.volumes[0][0])
    base = argv[:-3] + ["REPO=Repo:"]
    oldest = sorted(os.listdir(os.path.join(plain, "snapshots")))[0][:16]
    check("PROTECT", base + ["ACTION=PROTECT", "SNAPID=" + oldest], 0, oldest + " is now protected")
    check("UNPROTECT", base + ["ACTION=UNPROTECT", "SNAPID=" + oldest], 0, oldest + " is now unprotected")
    check("UNPROTECT without SNAPID", base + ["ACTION=UNPROTECT"], 10, "needs")
    check("PROTECT, no id", base + ["ACTION=PROTECT", "SNAPID=../x"], 10, "not a snapshot id")
    check("PROTECT, no such snapshot", base + ["ACTION=PROTECT", "SNAPID=" + "0" * 16], 20, "there is no")
    check("PROTECT the newest", base + ["ACTION=PROTECT"], 0, newest + " is now protected")
    check("PROTECT again", base + ["ACTION=PROTECT"], 0, newest + " was already protected")
    check("LIST, protected", base + ["ACTION=LIST"], 5, newest + r"  .*rules\)  protected\s")
    if os.path.exists(os.path.join(plain, "amisnap.lock")):
        failed.append("lock")
        print("FAIL: PROTECT left the lock")
    prune = argv[:-3] + ["ACTION=PRUNE", "REPO=Repo:"]
    check("PRUNE a protected snapshot", prune + ["SNAPID=" + newest], 20, "is protected")
    check("PRUNE KEEP_LAST=0 around it", prune + ["KEEP_LAST=0"], 0,
          "Protected, not deleted: " + newest + r"\s(?s:.*): \d+ snapshots")
    check("reader list", [sys.executable, READER, "list", plain], 0, newest + r"  \d+ entries  protected\s")
    left = sorted(os.listdir(os.path.join(plain, "snapshots")))
    if left != [newest + ".keep", newest + ".mf"]:
        failed.append("keep")
        print("FAIL: snapshots/ holds %r" % left)

    for name, data in FILES.items():
        try:
            with open(os.path.join(dest, name), "rb") as f:
                same = f.read() == data
        except OSError:
            same = False
        if not same:
            failed.append(name)
            print("FAIL: %s was not restored" % name)

    amisnap_reader.getpass.getpass = lambda prompt: good.decode()
    keys = amisnap_reader.open_repo_key(amisnap_reader.read_repo_header(repo))
    snapid = amisnap_reader.resolve_snapid(repo, None)
    mf = amisnap_reader.load_manifest(repo, snapid, keys)
    paths = [e["path"].decode() for e in mf.all_entries()]
    if mf.volumes[0][0].get("maxnamelen") != len("deeper.txt"):
        failed.append("caps")
        print("FAIL: volume record %r" % mf.volumes[0][0])
    if mf.volumes[0][0].get("missed") != []:
        failed.append("missed")
        print("FAIL: volume record %r" % mf.volumes[0][0])
    if mf.snap.get("order") != amisnap_reader.ORDER_TREE or paths != ORDER:
        failed.append("order")
        print("FAIL: order %r, entries %r" % (mf.snap.get("order"), paths))

    for folder, _, names in os.walk(repo):
        for name in names:
            with open(os.path.join(folder, name), "rb") as f:
                if b"nested" in f.read():
                    failed.append(name)
                    print("FAIL: %s holds plain text" % name)

    print("FAIL" if failed else "PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
