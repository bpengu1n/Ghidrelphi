#!/usr/bin/env python3
"""
build_delphi_fidb.py -- one command: a directory of IDR knowledge bases -> a
single Ghidra Function ID database.

For every kb*.bin / syskb*.bin in the input directory this runs:

    1. idr_kb_to_sigs.py            KB -> code-dump blob + layout map
                                    (and a masked-pattern .json as a bonus)
    2. pyghidraRun              import the blob as a raw binary, then
         -postScript DelphiKBBuildFidProgram.py   lay out + name the functions
         -postScript DelphiKBWriteFidDb.py        write/append the .fidb

Each KB becomes its own LIBRARY RECORD inside one shared .fidb, so a single
database can cover Delphi 5, 7, 2005, 2007, 2009, 2010, ... simultaneously.

WHY A PROGRAM IS STILL INVOLVED
    FID hashes cannot be computed from raw bytes -- the only way to get a
    FidHashQuad is FidHasher.hash(Function), which needs a real Program with
    disassembled instructions and SLEIGH-derived operand masks. The synthetic
    blob program exists solely to satisfy that; it is created, used, and (with
    --keep-project omitted) thrown away.

EXAMPLE
    python3 build_delphi_fidb.py ./kbs -o delphi.fidb \\
        --ghidra /opt/ghidra_11.3_PUBLIC

    python3 build_delphi_fidb.py ./kbs -o delphi.fidb --dry-run
    python3 build_delphi_fidb.py ./kbs -o delphi.fidb --only syskb7,syskb2010

REQUIREMENTS
    * Ghidra install (pyghidraRun on PATH, or --ghidra <install dir>)
    * idr_kb_to_sigs.py, DelphiKBBuildFidProgram.py and DelphiKBWriteFidDb.py
      in the same directory as this script (or --script-dir)
"""

import argparse
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.common import find_headless, run, script_path_arg

HERE = os.path.dirname(os.path.abspath(__file__))


def kb_metadata(path):
    """Derive (version, variant) from a KB filename.

    syskb2005.bin -> ("2005", "system")   -- System/SysInit knowledge base
    kb2005.bin    -> ("2005", "vcl")      -- full VCL knowledge base
    """
    base = os.path.basename(path)
    stem = os.path.splitext(base)[0]
    variant = "system" if stem.lower().startswith("syskb") else "vcl"
    m = re.search(r"(\d+(?:\.\d+)?)", stem)
    version = m.group(1) if m else "unknown"
    return version, variant


def main():
    ap = argparse.ArgumentParser(
        description="Build one Ghidra .fidb from a directory of IDR knowledge bases.")
    ap.add_argument("kbdir", help="directory containing kb*.bin / syskb*.bin")
    ap.add_argument("-o", "--out", default="delphi.fidb",
                    help="output .fidb path (default delphi.fidb)")
    ap.add_argument("--ghidra", help="Ghidra install directory "
                                     "(default: find pyghidraRun on PATH)")
    ap.add_argument("--script-dir", default=HERE,
                    help="directory holding the converter and Ghidra scripts")
    ap.add_argument("--processor", default="x86:LE:32:default",
                    help="Ghidra language id for the blob (default x86:LE:32:default)")
    ap.add_argument("--family", default="Delphi RTL",
                    help="FID library family name (default 'Delphi RTL')")
    ap.add_argument("--cspec-filter", default="borlanddelphi",
                    help="compiler spec recorded on each library. On Ghidra <=11 "
                         "this FILTERS which programs the library applies to "
                         "(Delphi-only targeting). On Ghidra >=12 FidFilter was "
                         "removed and applicability is gated by LANGUAGE ONLY, so "
                         "this becomes provenance metadata. 'borlanddelphi' is the "
                         "correct value either way.")
    ap.add_argument("--min-bytes", type=int, default=8,
                    help="skip KB dumps shorter than this (default 8)")
    ap.add_argument("--only", help="comma-separated list of KB stems to process")
    ap.add_argument("--project-dir", help="where to put the scratch Ghidra project "
                                          "(default: a temp dir)")
    ap.add_argument("--keep-project", action="store_true",
                    help="keep the scratch Ghidra project for inspection")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the commands without running them")
    args = ap.parse_args()

    # --- locate the pieces ----------------------------------------------------
    conv = os.path.join(args.script_dir, "idr_kb_to_sigs.py")
    build_script = os.path.join(args.script_dir, "DelphiKBBuildFidProgram.py")
    write_script = os.path.join(args.script_dir, "DelphiKBWriteFidDb.py")
    for p in (conv, build_script, write_script):
        if not os.path.isfile(p):
            print("ERROR: missing %s (use --script-dir)" % p, file=sys.stderr)
            return 2

    headless = find_headless(args.ghidra)
    if not headless and not args.dry_run:
        print("ERROR: could not find pyghidraRun. Pass --ghidra <install dir>.",
              file=sys.stderr)
        return 2
    headless = headless or "pyghidraRun"
    print("pyghidraRun: %s" % headless)

    # --- collect KBs ----------------------------------------------------------
    if not os.path.isdir(args.kbdir):
        print("ERROR: %s is not a directory" % args.kbdir, file=sys.stderr)
        return 2
    kbs = sorted(os.path.join(args.kbdir, f)
                 for f in os.listdir(args.kbdir)
                 if f.lower().endswith(".bin") and "kb" in f.lower())
    if args.only:
        wanted = set(s.strip().lower() for s in args.only.split(","))
        kbs = [k for k in kbs
               if os.path.splitext(os.path.basename(k))[0].lower() in wanted]
    if not kbs:
        print("ERROR: no kb*.bin / syskb*.bin found in %s" % args.kbdir,
              file=sys.stderr)
        return 2

    out_fidb = os.path.abspath(args.out)
    if os.path.exists(out_fidb):
        print("NOTE: %s already exists -- each KB will be APPENDED as a new "
              "library record." % out_fidb)

    print("\nfound %d knowledge base(s):" % len(kbs))
    for k in kbs:
        v, var = kb_metadata(k)
        print("   %-24s -> version %-8s variant %s"
              % (os.path.basename(k), v, var))

    # --- scratch space --------------------------------------------------------
    tmpdir = args.project_dir or tempfile.mkdtemp(prefix="delphi_fidb_")
    os.makedirs(tmpdir, exist_ok=True)
    proj_dir = os.path.join(tmpdir, "proj")
    blob_dir = os.path.join(tmpdir, "blobs")
    os.makedirs(proj_dir, exist_ok=True)
    os.makedirs(blob_dir, exist_ok=True)
    print("\nscratch: %s" % tmpdir)

    ok, failed = [], []

    for kb in kbs:
        stem = os.path.splitext(os.path.basename(kb))[0]
        version, variant = kb_metadata(kb)
        print("\n" + "=" * 72)
        print("KB: %s   (version %s, variant %s)" % (kb, version, variant))
        print("=" * 72)

        prefix = os.path.join(blob_dir, stem + "_fid")
        sigs_json = os.path.join(blob_dir, stem + "_sigs.json")

        # 1. KB -> blob + layout
        rc, out = run([sys.executable, conv, kb,
                       "-o", sigs_json,
                       "--fid-blob", prefix,
                       "--fid-min-bytes", str(args.min_bytes)],
                      dry_run=args.dry_run, log_prefix="  ", capture=True)
        if not args.dry_run:
            for line in out.splitlines():
                if any(t in line for t in ("FID blob", "signature", "WARNING",
                                           "unusable", "ERROR")):
                    print("    | " + line.strip())
            if rc != 0:
                print("  !! conversion failed (rc=%d) -- skipping" % rc)
                failed.append((stem, "convert rc=%d" % rc))
                continue

        blob_bin = prefix + ".bin"
        layout = prefix + "_layout.json"
        if not args.dry_run and not os.path.isfile(blob_bin):
            print("  !! no blob produced -- skipping")
            failed.append((stem, "no blob"))
            continue

        # 2. headless: import blob, lay out functions, write fidb
        cmd = [
            headless, "-H",
	    proj_dir, "DelphiFID",
            "-import", blob_bin,
            "-overwrite",
            "-noanalysis",                       # our script does the layout
            "-loader", "BinaryLoader",
            "-loader-baseAddr", "0",
            "-processor", args.processor,
            "-scriptPath", args.script_dir,
            "-postScript", os.path.basename(build_script), layout,
            "-postScript", os.path.basename(write_script),
            out_fidb, args.family, version, variant,
            args.cspec_filter,
        ]
        rc, out = run(cmd, dry_run=args.dry_run, log_prefix="  ", capture=True)
        if args.dry_run:
            continue

        lines = out.splitlines()
        interesting = [l for l in lines
                       if "[KBFid]" in l or "[FidWrite]" in l
                       or "ERROR" in l or "Exception" in l]
        for line in interesting:
            print("    | " + line.strip())

        # A Ghidra script traceback spans many lines that carry none of the
        # tags above, so tag-filtering alone truncates it to its first line.
        # Print the whole tail whenever anything went wrong.
        # A Ghidra postScript that errors does NOT make pyghidraRun exit
        # non-zero, so rc alone will happily report success on a failed write.
        # Treat the writer's own markers as authoritative.
        wrote_ok = any("[FidWrite] saved" in l for l in lines)
        script_failed = any(("[FidWrite] FAILED" in l or "[FidWrite] ABORT" in l
                             or "Exception" in l or "ERROR" in l) for l in lines)
        failed_run = rc != 0 or script_failed or not wrote_ok
        if failed_run:
            print("    +-- full output tail " + "-" * 40)
            for line in lines[-60:]:
                print("    | " + line.rstrip())
            print("    +" + "-" * 60)

        if failed_run:
            print("  !! headless step failed (rc=%d)" % rc)
            failed.append((stem, "headless rc=%d" % rc))
        else:
            ok.append(stem)

    # --- summary --------------------------------------------------------------
    print("\n" + "=" * 72)
    if args.dry_run:
        print("dry run complete -- nothing was executed")
    else:
        print("succeeded: %d  (%s)" % (len(ok), ", ".join(ok) if ok else "-"))
        if failed:
            print("failed   : %d" % len(failed))
            for stem, why in failed:
                print("    %-20s %s" % (stem, why))
        if ok:
            print("\nfidb: %s" % out_fidb)
            print("Add it in Ghidra via Tools > Function ID > Choose active FidDbs "
                  "(it is also auto-registered as a user FID file by the writer "
                  "script when run in the GUI).")

    if not args.keep_project and not args.project_dir and not args.dry_run:
        shutil.rmtree(tmpdir, ignore_errors=True)
    else:
        print("scratch kept: %s" % tmpdir)

    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
