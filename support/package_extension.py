#!/usr/bin/env python3
"""
package_extension.py -- one command from a directory of IDR knowledge bases to
a fully self-contained Ghidra extension zip.

Chain:

    kbs/*.bin
      -> build_delphi_fidb.py        (headless: blob -> program -> .fidb)
      -> ConvertFidbToRaw.java       (headless: .fidb packed -> .fidbf raw)
      -> gradle -PFIDBF=...          (bundle + build extension zip)

The result installs via File > Install Extensions and includes:

    * two auto-analyzers (Delphi RTTI/VMT, Delphi Strings)
    * the RTL Function ID database automatically set up
    * the deeper recovery scripts, listed in the Script Manager

EXAMPLE
    # full chain, and keep the converted database for next time
    python3 package_extension.py ./kbs \\
        --ghidra /path/to/ghidra \\
        --ext-dir ./Ghidrelphi \\
        --keep-fidbf ./delphi.fidbf

    # reuse an existing PACKED database: skips the KB build (stage 1),
    # still converts to raw
    python3 package_extension.py --fidb ./delphi.fidb --ghidra /opt/.../libexec

    # reuse an existing RAW database: skips the KB build AND the conversion
    python3 package_extension.py --fidbf ./delphi.fidbf --ghidra /opt/.../libexec

    # skip the FID entirely and just package the analyzers + scripts
    python3 package_extension.py --no-fid --ext-dir ./Ghidrelphi \\
        --ghidra /opt/.../libexec

STAGES
    1  knowledge bases -> packed .fidb      (skipped by --fidb/--fidbf/--no-fid)
    2  packed .fidb    -> raw .fidbf        (skipped by --fidbf/--no-fid)
    3  gradle          -> extension zip     (always)

    Only a RAW .fidbf can be bundled: Ghidra auto-discovers installed FID data
    via findFilesByExtensionInApplication(".fidbf"), so a packed .fidb placed
    in an extension is silently ignored.
"""

import argparse
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.common import find_headless, run, script_path_arg

HERE = os.path.dirname(os.path.abspath(__file__))

def main():
    ap = argparse.ArgumentParser(
        description="Package the Delphi analyzers, scripts and FID database "
                    "into one installable Ghidra extension.")
    ap.add_argument("kbdir", nargs="?",
                    help="directory of IDR knowledge bases (omit with --no-fid)")
    ap.add_argument("--ext-dir", default=os.path.join(HERE, ".."),
                    help="the extension source directory (contains build.gradle); defaults to the parent of this script's directory")
    ap.add_argument("--ghidra", help="Ghidra install dir (…/libexec on brew)")
    ap.add_argument("--gradle", default="gradle", help="gradle executable")
    ap.add_argument("--no-fid", action="store_true",
                    help="skip building/bundling the FID database")
    ap.add_argument("--fidb",
                    help="reuse an existing PACKED .fidb: skips the knowledge-base "
                         "build and only converts it to raw .fidbf")
    ap.add_argument("--fidbf",
                    help="reuse an existing RAW .fidbf: skips both the "
                         "knowledge-base build and the conversion")
    ap.add_argument("--keep-fidbf", metavar="PATH",
                    help="also write the converted .fidbf here, so later runs can "
                         "reuse it with --fidbf instead of converting again")
    ap.add_argument("--keep-temp", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    ext_dir = os.path.abspath(args.ext_dir)
    if not os.path.isfile(os.path.join(ext_dir, "build.gradle")):
        print("ERROR: no build.gradle in %s (use --ext-dir)" % ext_dir, file=sys.stderr)
        return 2

    ghidra = args.ghidra or os.environ.get("GHIDRA_INSTALL_DIR")
    if not ghidra:
        print("ERROR: pass --ghidra or set GHIDRA_INSTALL_DIR", file=sys.stderr)
        return 2

    tmp = tempfile.mkdtemp(prefix="delphi_pkg_")
    fidbf = args.fidbf
    fidb = args.fidb

    if fidbf and not os.path.isfile(fidbf):
        print("ERROR: --fidbf not found: %s" % fidbf, file=sys.stderr)
        return 2
    if fidb and not os.path.isfile(fidb):
        print("ERROR: --fidb not found: %s" % fidb, file=sys.stderr)
        return 2
    if fidbf:
        print("reusing raw database %s -- skipping stages 1 and 2" % fidbf)
    elif fidb:
        print("reusing packed database %s -- skipping stage 1" % fidb)

    try:
        # ---- 1/3 build the FID database ------------------------------------
        if not args.no_fid and not fidbf and not fidb:
            if not args.kbdir:
                print("ERROR: give a KB directory, or --no-fid, or --fidb/--fidbf",
                      file=sys.stderr)
                return 2
            builder = os.path.join(HERE, "build_delphi_fidb.py")
            if not os.path.isfile(builder):
                print("ERROR: build_delphi_fidb.py not found next to this script",
                      file=sys.stderr)
                return 2
            fidb = os.path.join(tmp, "delphi.fidb")
            print("\n=== 1/3  knowledge bases -> %s ===" % os.path.basename(fidb))
            rc, _ = run([sys.executable, builder, args.kbdir, "-o", fidb,
                         "--ghidra", ghidra,
                         "--script-dir", os.path.join(ext_dir, "support")],
                        dry_run=args.dry_run)
            if rc != 0 and not args.dry_run:
                print("!! FID build failed", file=sys.stderr)
                return 1

        # ---- 2/3 packed -> raw ----------------------------------------------
        # Runs whenever we have a packed .fidb but not yet a raw one -- either
        # freshly built above, or handed in with --fidb.
        if not args.no_fid and not fidbf and fidb:
            print("\n=== 2/3  %s -> raw .fidbf ===" % os.path.basename(fidb))
            headless = find_headless(ghidra)
            if not headless:
                print("ERROR: pyghidraRun not found under %s" % ghidra,
                      file=sys.stderr)
                return 2
            fidbf = os.path.join(tmp, "delphi.fidbf")
            proj = os.path.join(tmp, "convproj")
            os.makedirs(proj, exist_ok=True)
            # A program is required only because postScripts need one; any
            # trivial file will do -- the conversion itself is program-agnostic.
            stub = os.path.join(tmp, "stub.bin")
            if not args.dry_run:
                with open(stub, "wb") as fh:
                    fh.write(b"\x90" * 256)
            # ConvertFidbToRaw.java lives in ghidra_scripts/, while the KB
            # post-scripts live in support/ -- pass BOTH. Ghidra splits
            # -scriptPath on ';' (HeadlessOptions.setScriptDirectories).
            rc, _ = run([headless, "-H", proj, "Conv", "-import", stub, "-overwrite",
                         "-noanalysis", "-loader", "BinaryLoader",
                         "-loader-baseAddr", "0", "-processor", "x86:LE:32:default",
                         "-scriptPath", script_path_arg(
                             os.path.join(ext_dir, "ghidra_scripts"),
                             os.path.join(ext_dir, "support")),
                         "-postScript", "ConvertFidbToRaw.java", fidb, fidbf],
                        dry_run=args.dry_run)
            if not args.dry_run and not os.path.isfile(fidbf):
                print("!! conversion produced no .fidbf", file=sys.stderr)
                if rc != 0:
                    print("   pyghidraRun exited %d -- check the output above. If it "
                          "says \"Script not found: ConvertFidbToRaw.java\", the "
                          "-scriptPath is missing %s"
                          % (rc, os.path.join(ext_dir, "ghidra_scripts")),
                          file=sys.stderr)
                return 1

            # Optionally keep the raw database so later runs can pass --fidbf
            # and skip both the KB build and this conversion entirely.
            if args.keep_fidbf and not args.dry_run:
                keep = args.keep_fidbf
                if not keep.lower().endswith(".fidbf"):
                    keep += ".fidbf"
                shutil.copy2(fidbf, keep)
                print("kept raw database: %s" % keep)
                print("   reuse with:  --fidbf %s" % keep)

        # ---- 3/3 build the extension ---------------------------------------
        print("\n=== 3/3  building extension ===")
        cmd = [args.gradle, "-PGHIDRA_INSTALL_DIR=%s" % ghidra]
        if fidbf:
            cmd.append("-PFIDBF=%s" % fidbf)
        rc, _ = run(cmd, cwd=ext_dir, dry_run=args.dry_run)
        if rc != 0 and not args.dry_run:
            print("!! gradle build failed", file=sys.stderr)
            return 1

        dist = os.path.join(ext_dir, "dist")
        if os.path.isdir(dist):
            zips = [os.path.join(dist, f) for f in os.listdir(dist) if f.endswith(".zip")]
            zips.sort(key=os.path.getmtime, reverse=True)
            if zips:
                print("\nextension: %s" % zips[0])
                print("Install via File > Install Extensions, then restart Ghidra.")
                if fidbf:
                    print("The FID database is bundled and will be auto-registered "
                          "at startup -- no Choose active FidDbs step needed.")
        return 0

    finally:
        if args.keep_temp:
            print("temp kept: %s" % tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
