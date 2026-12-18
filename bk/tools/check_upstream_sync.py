#!/usr/bin/env python3
"""Check the vendored upstream libsecp256k1 files against bk/UPSTREAM.md.

Checks:
1. Every file listed in the "Vendored upstream files" table exists and has
   the recorded git blob SHA-1 (upstream 813a75e), so it is unmodified.
2. secp256k1/ contains no file that is not listed.
3. Every upstream header included directly or transitively by bk/src/ (the
   library includes bk/src first, then secp256k1/src, as the compiler does)
   is listed.
"""

import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIB_DIR = os.path.dirname(HERE)
ROOT_DIR = os.path.dirname(LIB_DIR)
UPSTREAM_MD = os.path.join(LIB_DIR, "UPSTREAM.md")
LIB_SRC = os.path.join(LIB_DIR, "src")
SECP_DIR = os.path.join(ROOT_DIR, "secp256k1")
UP_SRC = os.path.join(SECP_DIR, "src")
INC_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.M)


def git_blob_sha1(path):
    with open(path, "rb") as f:
        data = f.read()
    header = ("blob %d\0" % len(data)).encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def rel(path):
    return os.path.relpath(path, ROOT_DIR).replace(os.sep, "/")


def collect_reused_upstream_headers():
    """Walk #include "..." from the library sources and transitively through secp256k1/src."""
    reused = set()
    queue = []
    for dirpath, _, filenames in os.walk(LIB_SRC):
        for fn in filenames:
            if not fn.endswith((".c", ".h")):
                continue
            with open(os.path.join(dirpath, fn)) as f:
                text = f.read()
            for inc in INC_RE.findall(text):
                if os.path.isfile(os.path.join(dirpath, inc)) or os.path.isfile(os.path.join(LIB_SRC, inc)):
                    continue
                cand = os.path.normpath(os.path.join(UP_SRC, inc))
                if cand.startswith(UP_SRC + os.sep) and os.path.isfile(cand) and rel(cand) not in reused:
                    reused.add(rel(cand))
                    queue.append(cand)
    while queue:
        cur = queue.pop()
        with open(cur) as f:
            text = f.read()
        for inc in INC_RE.findall(text):
            if os.path.isfile(os.path.join(LIB_SRC, inc)):
                continue
            for base in (os.path.dirname(cur), UP_SRC):
                cand = os.path.normpath(os.path.join(base, inc))
                if cand.startswith(SECP_DIR + os.sep) and os.path.isfile(cand):
                    if rel(cand) not in reused:
                        reused.add(rel(cand))
                        queue.append(cand)
                    break
    return reused


def main():
    with open(UPSTREAM_MD) as f:
        text = f.read()
    entries = re.findall(r"\|\s*`(secp256k1/[^`]+)`\s*\|\s*`([0-9a-f]{40})`\s*\|", text)
    errors = []
    recorded = set()
    for path, want in entries:
        recorded.add(path)
        full = os.path.join(ROOT_DIR, path)
        if not os.path.isfile(full):
            errors.append("missing vendored file: %s" % path)
            continue
        got = git_blob_sha1(full)
        if got != want:
            errors.append("%s: blob hash changed (recorded %s, current %s)" % (path, want, got))
    present = set()
    for dirpath, _, filenames in os.walk(SECP_DIR):
        for fn in filenames:
            present.add(rel(os.path.join(dirpath, fn)))
    for path in sorted(present - recorded):
        errors.append("%s: in secp256k1/ but not listed in UPSTREAM.md" % path)
    reused = collect_reused_upstream_headers()
    for path in sorted(reused - recorded):
        errors.append("%s: reused by the library but missing from UPSTREAM.md" % path)
    if errors:
        for e in errors:
            print("FAIL:", e, file=sys.stderr)
        return 1
    print("check_upstream_sync: all %d vendored files match upstream 813a75e (%d reused by the library)" % (
        len(entries), len(reused)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
