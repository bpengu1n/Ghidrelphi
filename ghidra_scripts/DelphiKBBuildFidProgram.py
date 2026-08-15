# Build a FID-ready program from an IDR knowledge base blob
# ------------------------------------------------------------------------------
# Ghidra's Function ID databases are built FROM a Program -- the hashes are
# computed over disassembled instructions, not over raw byte patterns. So the
# route from an IDR knowledge base to a .fidb is:
#
#   1. python3 idr_kb_to_sigs.py syskb2005.bin -o d2005.json --fid-blob d2005_fid
#        -> d2005_fid.bin          all KB code dumps, 16-byte aligned
#        -> d2005_fid_layout.json  offset / size / name / module / convention
#
#   2. In Ghidra: File > Import File > d2005_fid.bin
#        Format:   Raw Binary
#        Language: x86:LE:32:default  (use  x86:LE:64:default  for a 64-bit KB)
#        Options > Base Address: 0
#      Do NOT run auto-analysis first -- this script lays the functions out.
#
#   3. Run THIS script and pick d2005_fid_layout.json.
#      It disassembles each dump and creates a named function over exactly its
#      recorded byte range, so every function boundary is exact rather than
#      guessed.
#
#   4. Tools > Function ID > Create new empty FidDb   (e.g. delphi.fidb)
#      Tools > Function ID > Populate FidDb from programs
#         Library Family Name:  Delphi RTL
#         Version / Variant:    e.g. 2005 / system
#         select this program as the input
#
#   5. The .fidb now applies automatically to any Delphi binary you open.
#
# WHY BOTHER, given DelphiKBApply.py already matches these patterns directly?
#   The masked-pattern applier is self-contained and needs no FID setup, but FID
#   is integrated into Ghidra's analysis pipeline, is shareable as a single
#   .fidb, and scales better across many library versions at once. Use whichever
#   fits -- they are built from the same KB data and do not conflict.
#
# NOTE ON CALL TARGETS
#   Dumps are laid out contiguously, so a call/jump inside one function points
#   at a meaningless offset in this synthetic program. That is expected and
#   harmless: FID masks out most operand variance when hashing, and the dumps
#   are only ever used to produce hashes -- never executed or decompiled for
#   meaning. Each dump is followed by an 0xCC byte so a runaway disassembly
#   cannot flow from one function into the next.
#
# Jython / Ghidrathon / PyGhidra.
# @category Delphi
# ------------------------------------------------------------------------------

import json

from ghidra.program.model.address import AddressSet
from ghidra.program.model.symbol import SourceType

CONV_MAP = {
    "cdecl": "__cdecl",
    "pascal": "__pascal",
    "stdcall": "__stdcall",
    "safecall": "__stdcall",
    "register": "__fastcall",
}

monitor = getMonitor()
listing = currentProgram.getListing()


def main():
    # Headless: layout-map path is passed as the first script argument.
    # GUI: fall back to a file chooser.
    script_args = getScriptArgs()
    if script_args and len(script_args) >= 1:
        layout_path = str(script_args[0])
        print("[KBFid] headless mode, layout map: %s" % layout_path)
    else:
        layout_path = askFile("Load KB FID layout map (PREFIX_layout.json)",
                              "Load").getAbsolutePath()
    fh = open(layout_path, "r")
    try:
        doc = json.load(fh)
    finally:
        fh.close()

    if doc.get("format") != "idr-kb-fidblob/1":
        print("[KBFid] unexpected format %r -- expected idr-kb-fidblob/1"
              % doc.get("format"))
        return

    funcs = doc.get("functions", [])
    base = currentProgram.getImageBase()
    print("[KBFid] layout describes %d function(s); image base is %s"
          % (len(funcs), base))

    # sanity: does the program look like the blob this map describes?
    last = funcs[-1] if funcs else None
    if last:
        need = last["offset"] + last["size"]
        maxaddr = currentProgram.getMaxAddress()
        span = maxaddr.subtract(base) + 1
        if span < need:
            print("[KBFid] ABORT: program is %d bytes but the layout needs at "
                  "least %d. Wrong file imported, or a non-zero base offset?"
                  % (span, need))
            return

    created = 0
    disasm_fail = 0
    func_fail = 0

    monitor.initialize(len(funcs))
    for i, fn in enumerate(funcs):
        if monitor.isCancelled():
            break
        monitor.incrementProgress(1)
        start = base.add(fn["offset"])
        end = base.add(fn["offset"] + fn["size"] - 1)
        name = fn["name"]

        # clear whatever is there, then disassemble exactly this range
        try:
            clearListing(start, end)
        except Exception:
            pass
        try:
            disassemble(start)
        except Exception:
            pass
        if getInstructionAt(start) is None:
            disasm_fail += 1
            continue

        existing = getFunctionAt(start)
        if existing is not None:
            func = existing
        else:
            try:
                # create over the exact recorded body -- boundaries are known,
                # so don't let Ghidra guess them
                body = AddressSet(start, end)
                func = createFunction(start, name)
                if func is not None:
                    try:
                        func.setBody(body)
                    except Exception:
                        pass
            except Exception:
                func = None

        if func is None:
            func_fail += 1
            continue

        try:
            func.setName(name, SourceType.IMPORTED)
        except Exception:
            # duplicate names do occur across modules; disambiguate
            try:
                func.setName("%s_%s" % (name, fn.get("module", "x")),
                             SourceType.IMPORTED)
            except Exception:
                pass

        conv = CONV_MAP.get(fn.get("conv", "register"))
        if conv:
            try:
                func.setCallingConvention(conv)
            except Exception:
                pass

        try:
            setPlateComment(start, "%s.%s  [%s, %s]  (IDR KB)"
                            % (fn.get("module", "?"), name,
                               fn.get("kind", "?"), fn.get("conv", "?")))
        except Exception:
            pass

        created += 1

    print("[KBFid] created/named %d function(s)" % created)
    if disasm_fail:
        print("[KBFid]   %d dump(s) would not disassemble" % disasm_fail)
    if func_fail:
        print("[KBFid]   %d function creation failure(s)" % func_fail)
    print("[KBFid] Next: Tools > Function ID > Create new empty FidDb, then "
          "Populate FidDb from programs (select this program).")


main()
