#!/usr/bin/env python3
"""Check the public headers include/satp521d1*.h.

Checks:
1. All 8 public headers exist.
2. No C++ // comments and no comment lines > 80 chars (excluding unbreakable
   hex constants).
3. With --check-exports: every symbol declared with SATP521D1_API is exported
   by the static archive, and the archive exports no other global symbol.
"""

import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
INC_DIR = os.path.join(ROOT_DIR, "include")

SUFFIXES = [
    ".h",
    "_preallocated.h",
    "_ecdh.h",
    "_recovery.h",
    "_extrakeys.h",
    "_schnorrsig.h",
    "_musig.h",
    "_silentpayments.h",
]


def strip_comments(text):
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def check_style(path, text):
    errors = []
    for idx, line in enumerate(text.splitlines(), 1):
        if "//" in line and "https://" not in line and "http://" not in line:
            errors.append("%s:%d: C++ // comment forbidden in C89 header" % (path, idx))
        if len(line) > 80 and (line.lstrip().startswith("*") or line.lstrip().startswith("/*")):
            # Allow unbreakable hex curve-order constants (0x3FFF...).
            if not re.match(r"^\s*\*\s+0x[0-9A-Fa-f]{64,},?$", line):
                errors.append("%s:%d: comment exceeds 80 chars (%d)" % (path, idx, len(line)))
    return errors


def declared_api_symbols(cname):
    """Extract all <CURVE>_API symbol names declared across the public headers."""
    prefix = cname.upper() + "_API"
    sym_re = re.compile(r"\b(" + cname + r"_[a-zA-Z0-9_]+)\s*(?:\(|;)")
    syms = set()
    for suf in SUFFIXES:
        path = os.path.join(INC_DIR, cname + suf)
        with open(path) as f:
            code = strip_comments(f.read())
        # Collapse multi-line declarations starting with <CURVE>_API up to ';'.
        for m in re.finditer(r"\b" + prefix + r"\b[^;]*;", code, flags=re.S):
            decl = m.group(0)
            # Match function/object name immediately preceding '(' or ';'.
            sm = sym_re.search(decl)
            if sm:
                syms.add(sm.group(1))
    return syms


def check_archive_exports(nm_bin, libsatp):
    """Verify every declared public symbol is exported and no unexpected globals exist."""
    errors = []
    libs = [("satp521d1", libsatp)]
    for cname, lib in libs:
        res = subprocess.run([nm_bin, "-g", "--defined-only", lib],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if res.returncode != 0:
            errors.append("%s failed on %s: %s" % (nm_bin, lib, res.stderr.strip()))
            continue
        exported = set()
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            sym_type, sym_name = parts[-2], parts[-1]
            if len(sym_type) != 1 or not ("A" <= sym_type <= "Z"):
                continue
            # Strip optional leading '_' (Mach-O / 32-bit COFF) and ignore PE-COFF / i686 thunks.
            if sym_name.startswith(".refptr.") or "__x86.get_pc_thunk." in sym_name:
                continue
            norm = sym_name[1:] if sym_name.startswith("_" + cname + "_") else sym_name
            if not norm.startswith(cname + "_"):
                errors.append("%s: unexpected global symbol %s (%s)" % (lib, sym_name, sym_type))
            else:
                exported.add(norm)
        declared = declared_api_symbols(cname)
        # Precomputed table arrays have hidden visibility (SECP256K1_LOCAL_VAR)
        # in shared libs and external linkage across archive members in static libs.
        internal_tables = {
            cname + "_pre_g",
            cname + "_pre_g_split",
            cname + "_ecmult_gen_prec_table",
        }
        missing = sorted(declared - exported)
        extra = sorted(exported - declared - internal_tables)
        if missing:
            errors.append("%s: missing declared API symbols: %s" % (lib, ", ".join(missing)))
        if extra:
            errors.append("%s: exported symbols not declared in public headers: %s" % (lib, ", ".join(extra)))
    return errors


def main():
    errors = []
    for suf in SUFFIXES:
        p = os.path.join(INC_DIR, "satp521d1" + suf)
        if not os.path.exists(p):
            errors.append("Missing header: %s" % p)
            continue
        with open(p) as f:
            errors.extend(check_style(p, f.read()))
    if len(sys.argv) == 4 and sys.argv[1] == "--check-exports":
        errors.extend(check_archive_exports(sys.argv[2], sys.argv[3]))
    elif len(sys.argv) > 1:
        print("Usage: check_headers.py [--check-exports <nm> <libsatp521d1.a>]", file=sys.stderr)
        return 2
    if errors:
        for e in errors:
            print("FAIL:", e, file=sys.stderr)
        return 1
    print("check_headers: all %d public headers clean" % len(SUFFIXES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
