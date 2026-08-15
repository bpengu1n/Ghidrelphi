# Delphi RTL function signatures for Ghidra -- export / apply
# ------------------------------------------------------------------------------
# PURPOSE
#   Removes the per-binary dependence on IDR.
#
#   Of everything an IDR-produced .idc contributes, exactly ONE category is not
#   derivable from the binary itself: the names of compiled RTL functions
#   (@LStrClr, SysGetMem, FloatToDecimal, ...). Those come from IDR's signature
#   knowledge base, not from RTTI -- no amount of VMT/RTTI parsing recovers
#   them. (Imports come from the PE import table; VMT_/RTTI_ names and the
#   ShortStrings come from RTTI, which the other scripts already handle.)
#
#   So: run IDR ONCE on a representative binary of a given Delphi/RTL version,
#   EXPORT the RTL names to a portable signature file with this script, then
#   APPLY that file to every later binary built with the same RTL -- no IDR.
#
# HOW MATCHING WORKS
#   Raw byte hashing fails across binaries: absolute addresses, relocations and
#   relative call/jmp displacements all differ. So each function is hashed
#   address-blind, the way FLIRT/Ghidra-FID do it:
#     * iterate the first N instructions in address order
#     * record the mnemonic
#     * record each operand's TYPE bits, with address-bearing operands
#       (ADDRESS / CODE / DATA / RELATIVE) collapsed to a single "ADDR" token
#       and scalars kept only when small (large constants are usually addresses)
#   The result is stable across builds of the same RTL but still specific
#   enough to identify a function.
#
#   Every signature also records the instruction count and total byte length,
#   and a match requires both to agree -- cheap extra discrimination that
#   eliminates most accidental collisions between tiny stubs.
#
# COLLISION HANDLING
#   Short functions (thunks, 3-instruction wrappers) genuinely collide. Any
#   hash that maps to more than one DISTINCT name is marked ambiguous and is
#   never applied. Nothing is renamed on a guess.
#
# USAGE
#   1. On the IDR-processed binary:   run this script -> choose "export"
#      -> writes a JSON signature file.
#   2. On any later binary:           run this script -> choose "apply"
#      -> pick that JSON, functions are matched and renamed.
#
#   Apply is conservative by default: it only renames functions whose current
#   name is a Ghidra default (FUN_*/SUB_*, SourceType.DEFAULT). Existing real
#   names are never overwritten. Set OVERWRITE_EXISTING = True to change that.
#
# Jython / Ghidrathon / PyGhidra.
# @category Delphi
# ------------------------------------------------------------------------------

import json
import hashlib

from ghidra.program.model.lang import OperandType
from ghidra.program.model.symbol import SourceType

# --- tunables ---------------------------------------------------------------

MAX_INSNS = 24          # instructions hashed per function (prefix signature)
MIN_INSNS = 4           # skip functions shorter than this -- too collision-prone
SMALL_SCALAR_MAX = 0x1000   # scalars below this are kept literally; larger ones
                            # are usually addresses/offsets and get masked
OVERWRITE_EXISTING = False  # if True, apply over non-default names too

# Only export functions whose name looks like an RTL/library symbol rather than
# something specific to the analyzed program. Set to None to export everything.
# Delphi RTL names are typically @-prefixed compiler helpers or CamelCase RTL
# routines; program-specific names would just be noise in a shared signature
# file (and could leak names between unrelated targets).
EXPORT_ALL = False

mem = currentProgram.getMemory()
fm = currentProgram.getFunctionManager()
monitor = getMonitor()

ADDRESSY = (OperandType.ADDRESS | OperandType.CODE
            | OperandType.DATA | OperandType.RELATIVE)


def op_token(insn, i):
    """Address-blind token for one operand."""
    t = insn.getOperandType(i)
    if t & ADDRESSY:
        return "ADDR"
    parts = []
    if t & OperandType.REGISTER:
        # register identity is stable and highly discriminating -- keep it
        try:
            reps = insn.getDefaultOperandRepresentationList(i)
            parts.append("R:" + ",".join(str(r) for r in reps))
        except Exception:
            parts.append("R")
    if t & OperandType.SCALAR:
        try:
            sc = insn.getScalar(i)
            v = sc.getUnsignedValue() if sc is not None else None
        except Exception:
            v = None
        if v is None:
            parts.append("S")
        elif v <= SMALL_SCALAR_MAX:
            parts.append("S:%d" % v)      # small constants are real constants
        else:
            parts.append("S:BIG")         # large ones are usually addresses
    if not parts:
        parts.append("T:%d" % (t & ~ADDRESSY))
    return "|".join(parts)


def signature_of(func):
    """Return (hash, insn_count, byte_len) or None if unsuitable."""
    body = func.getBody()
    insn = getInstructionAt(func.getEntryPoint())
    if insn is None:
        return None
    tokens = []
    count = 0
    nbytes = 0
    while insn is not None and count < MAX_INSNS:
        if not body.contains(insn.getAddress()):
            break
        row = [insn.getMnemonicString()]
        try:
            for i in range(insn.getNumOperands()):
                row.append(op_token(insn, i))
        except Exception:
            pass
        tokens.append(" ".join(row))
        nbytes += insn.getLength()
        count += 1
        insn = insn.getNext()
    if count < MIN_INSNS:
        return None
    h = hashlib.sha1("\n".join(tokens).encode("utf-8")).hexdigest()[:20]
    return (h, count, nbytes)


def looks_like_rtl(name):
    if EXPORT_ALL:
        return True
    if name.startswith("@"):            # compiler helpers: @LStrClr etc.
        return True
    if name.startswith("FUN_") or name.startswith("SUB_"):
        return False
    if "." in name:                     # imported API: kernel32.WriteFile
        return False
    # CamelCase / known RTL shapes
    return name[:1].isalpha()


# --- export ------------------------------------------------------------------

def do_export():
    out = askFile("Save Delphi RTL signature file", "Save")
    sigs = {}
    ambiguous = set()
    total = 0
    skipped_short = 0

    it = fm.getFunctions(True)
    while it.hasNext():
        if monitor.isCancelled():
            break
        f = it.next()
        name = f.getName()
        if f.isThunk():
            continue
        if f.getSymbol().getSource() == SourceType.DEFAULT:
            continue                    # nothing to teach from an unnamed func
        if not looks_like_rtl(name):
            continue
        sig = signature_of(f)
        if sig is None:
            skipped_short += 1
            continue
        h, count, nbytes = sig
        key = "%s:%d:%d" % (h, count, nbytes)
        if key in sigs and sigs[key] != name:
            ambiguous.add(key)
        else:
            sigs[key] = name
        total += 1

    for k in ambiguous:
        sigs.pop(k, None)

    doc = {
        "format": "delphi-rtl-sigs/1",
        "program": currentProgram.getName(),
        "max_insns": MAX_INSNS,
        "min_insns": MIN_INSNS,
        "small_scalar_max": SMALL_SCALAR_MAX,
        "signatures": sigs,
    }
    fh = open(out.getAbsolutePath(), "w")
    try:
        json.dump(doc, fh, indent=1, sort_keys=True)
    finally:
        fh.close()

    print("[RTLSigs] exported %d signature(s) from %d named function(s)"
          % (len(sigs), total))
    print("[RTLSigs]   %d dropped as ambiguous (same code shape, different names)"
          % len(ambiguous))
    print("[RTLSigs]   %d skipped as too short (< %d instructions)"
          % (skipped_short, MIN_INSNS))
    print("[RTLSigs] wrote %s" % out.getAbsolutePath())


# --- apply -------------------------------------------------------------------

def do_apply():
    src = askFile("Load Delphi RTL signature file", "Load")
    fh = open(src.getAbsolutePath(), "r")
    try:
        doc = json.load(fh)
    finally:
        fh.close()

    if doc.get("format") != "delphi-rtl-sigs/1":
        print("[RTLSigs] unrecognized file format: %r" % doc.get("format"))
        return

    # the hash is only comparable under identical tunables
    if (doc.get("max_insns") != MAX_INSNS
            or doc.get("min_insns") != MIN_INSNS
            or doc.get("small_scalar_max") != SMALL_SCALAR_MAX):
        print("[RTLSigs] REFUSING to apply: file was built with different "
              "hashing parameters (max_insns=%s min_insns=%s small_scalar_max=%s) "
              "than this script (%d/%d/%d). Hashes are not comparable."
              % (doc.get("max_insns"), doc.get("min_insns"),
                 doc.get("small_scalar_max"),
                 MAX_INSNS, MIN_INSNS, SMALL_SCALAR_MAX))
        return

    sigs = doc.get("signatures", {})
    print("[RTLSigs] loaded %d signature(s) from %s"
          % (len(sigs), doc.get("program", "?")))

    renamed = 0
    matched_but_kept = 0
    unmatched = 0

    it = fm.getFunctions(True)
    while it.hasNext():
        if monitor.isCancelled():
            break
        f = it.next()
        if f.isThunk():
            continue
        sig = signature_of(f)
        if sig is None:
            continue
        h, count, nbytes = sig
        name = sigs.get("%s:%d:%d" % (h, count, nbytes))
        if name is None:
            unmatched += 1
            continue
        is_default = f.getSymbol().getSource() == SourceType.DEFAULT
        if not is_default and not OVERWRITE_EXISTING:
            if f.getName() != name:
                matched_but_kept += 1
            continue
        try:
            f.setName(name, SourceType.IMPORTED)
            print("  %s -> %s" % (f.getEntryPoint(), name))
            renamed += 1
        except Exception as e:
            print("  rename failed at %s: %s" % (f.getEntryPoint(), e))

    print("[RTLSigs] renamed %d function(s)" % renamed)
    if matched_but_kept:
        print("[RTLSigs]   %d matched but left alone (already named; set "
              "OVERWRITE_EXISTING=True to change)" % matched_but_kept)
    print("[RTLSigs]   %d function(s) had no matching signature" % unmatched)


# --- driver ------------------------------------------------------------------

from java.util import ArrayList          # explicit Java List: askChoice's
_choices = ArrayList()                    # parameter resolves the same way
_choices.add("export")                    # under Jython, Jep and JPype
_choices.add("apply")

mode = askChoice("Delphi RTL signatures",
                 "Export signatures from this (IDR-processed) program, "
                 "or apply a signature file to it?",
                 _choices, "apply")

if str(mode) == "export":
    do_export()
else:
    do_apply()
