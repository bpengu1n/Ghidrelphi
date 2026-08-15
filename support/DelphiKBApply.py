# Apply IDR knowledge-base signatures in Ghidra
# ------------------------------------------------------------------------------
# Consumes the JSON produced by idr_kb_to_sigs.py (which converts IDR's
# kb*.bin / syskb*.bin knowledge base into masked byte patterns), and uses it to
# name RTL functions in the current program -- removing the need to run IDR on
# each binary.
#
# WHAT IT APPLIES
#   * function name          (from the KB proc record)
#   * calling convention     cdecl / pascal / stdcall / safecall, or Delphi's
#                            default __fastcall (register) when the KB says so
#   * a plate comment recording the full KB prototype: module, kind, result
#     type, and each argument's name / type / passing location
#
#   Argument types are recorded as a comment rather than forced into the
#   function signature: KB type names are Pascal ("AnsiString", "TObject") and
#   don't map 1:1 onto Ghidra data types, so writing them blind would produce
#   confidently-wrong prototypes. Set APPLY_PARAM_NAMES = True to additionally
#   push argument NAMES onto the existing (Ghidra-inferred) parameters, which
#   is safe because it leaves the inferred types alone.
#
# MATCHING
#   Each signature is a byte pattern plus a mask -- mask byte 0xFF means "must
#   match", 0x00 means "wildcard" (a relocated byte, i.e. an address that
#   legitimately differs between binaries). This is the same principle as
#   FLIRT/FID, but the data comes straight from IDR's own knowledge base.
#
#   Patterns are indexed by their first 4 fixed bytes so each function only
#   compares against a handful of candidates rather than the whole set.
#   Signatures whose first 4 bytes contain a wildcard go into a fallback list
#   that is always checked.
#
# SAFETY
#   * Only functions whose name is still a Ghidra default (FUN_*, SourceType
#     DEFAULT) are renamed, unless OVERWRITE_EXISTING is set.
#   * When several signatures match one function, the LONGEST pattern wins; if
#     two equally long patterns disagree on the name, the function is skipped
#     and reported rather than guessed at.
#
# USAGE
#   1. python3 idr_kb_to_sigs.py kb70.bin -o d7.json      (once per Delphi ver)
#   2. run this script, pick d7.json
#
# Jython / Ghidrathon / PyGhidra.
# @category Delphi
# ------------------------------------------------------------------------------

import json

from ghidra.program.model.symbol import SourceType

OVERWRITE_EXISTING = False
APPLY_PARAM_NAMES = False      # push KB argument names onto existing params
MAX_SCAN = 256                 # max bytes read per function for matching

mem = currentProgram.getMemory()
fm = currentProgram.getFunctionManager()
monitor = getMonitor()

# KB CallKind -> Ghidra calling convention name. Delphi's default is
# 'register' (Borland fastcall): EAX/EDX/ECX, callee-cleaned -- Ghidra's
# __fastcall is the closest built-in match.
CONV_MAP = {
    "cdecl": "__cdecl",
    "pascal": "__pascal",
    "stdcall": "__stdcall",
    "safecall": "__stdcall",   # safecall is stdcall + HRESULT + hidden out-param
    "register": "__fastcall",
}


def read_bytes(addr, n):
    try:
        b = getBytes(addr, n)
    except Exception:
        return None
    # Java signed bytes -> unsigned ints
    return [(x & 0xFF) for x in b]


def unhex(s):
    return [int(s[i:i + 2], 16) for i in range(0, len(s), 2)]


def load_sigs(path):
    fh = open(path, "r")
    try:
        doc = json.load(fh)
    finally:
        fh.close()
    if doc.get("format") != "idr-kb-sigs/1":
        print("[KBSigs] unrecognized file format: %r" % doc.get("format"))
        return None
    return doc


def index_sigs(doc):
    """Bucket by first 4 fixed bytes; wildcarded prefixes go to a fallback."""
    buckets = {}
    fallback = []
    for s in doc["signatures"]:
        pat = unhex(s["pattern"])
        mask = unhex(s["mask"])
        entry = (pat, mask, s)
        if len(mask) >= 4 and all(mask[i] == 0xFF for i in range(4)):
            key = (pat[0], pat[1], pat[2], pat[3])
            buckets.setdefault(key, []).append(entry)
        else:
            fallback.append(entry)
    return buckets, fallback


def matches(data, pat, mask):
    if len(data) < len(pat):
        return False
    for i in range(len(pat)):
        if mask[i] and data[i] != pat[i]:
            return False
    return True


def prototype_comment(s):
    lines = []
    ret = (" : " + s["ret"]) if s.get("ret") else ""
    lines.append("%s.%s%s" % (s.get("module", "?"), s["name"], ret))
    lines.append("kind: %s   convention: %s" % (s.get("kind", "?"), s.get("conv", "?")))
    args = s.get("args") or []
    if args:
        lines.append("args:")
        for a in args:
            where = ("reg#%d" % a["ndx"]) if a.get("register") else ("stack+%d" % a["ndx"])
            lines.append("  %-4s %-20s %-22s %s"
                         % (a.get("tag", ""), a.get("name", ""), a.get("type", ""), where))
    lines.append("(from IDR knowledge base)")
    return "\n".join(lines)


def apply_sig(func, s):
    name = s["name"]
    try:
        func.setName(name, SourceType.IMPORTED)
    except Exception as e:
        print("  rename failed at %s: %s" % (func.getEntryPoint(), e))
        return False

    conv = CONV_MAP.get(s.get("conv", "register"))
    if conv:
        try:
            func.setCallingConvention(conv)
        except Exception:
            pass   # convention not defined for this language; name still applied

    try:
        setPlateComment(func.getEntryPoint(), prototype_comment(s))
    except Exception:
        pass

    if APPLY_PARAM_NAMES:
        kb_args = [a for a in (s.get("args") or [])]
        params = func.getParameters()
        for i, p in enumerate(params):
            if i >= len(kb_args):
                break
            nm = kb_args[i].get("name")
            if nm:
                try:
                    p.setName(nm, SourceType.IMPORTED)
                except Exception:
                    pass
    return True


# --- driver ------------------------------------------------------------------

f = askFile("Load IDR KB signature file (from idr_kb_to_sigs.py)", "Load")
doc = load_sigs(f.getAbsolutePath())
if doc is None:
    print("[KBSigs] aborted.")
else:
    buckets, fallback = index_sigs(doc)
    print("[KBSigs] loaded %d signature(s) (Delphi ver %s, %s)"
          % (len(doc["signatures"]), doc.get("delphi_ver"),
             doc.get("description", "")[:60]))
    print("[KBSigs]   %d prefix bucket(s), %d wildcard-prefix fallback(s)"
          % (len(buckets), len(fallback)))

    renamed = 0
    kept = 0
    conflicts = 0
    scanned = 0

    it = fm.getFunctions(True)
    while it.hasNext():
        if monitor.isCancelled():
            break
        func = it.next()
        if func.isThunk():
            continue
        scanned += 1
        ep = func.getEntryPoint()
        data = read_bytes(ep, MAX_SCAN)
        if data is None:
            # near the end of a block -- retry with whatever is available
            for smaller in (128, 64, 32, 16):
                data = read_bytes(ep, smaller)
                if data is not None:
                    break
            if data is None:
                continue

        cands = []
        if len(data) >= 4:
            cands.extend(buckets.get((data[0], data[1], data[2], data[3]), []))
        cands.extend(fallback)

        best = None
        best_len = -1
        conflict = False
        for (pat, mask, s) in cands:
            if not matches(data, pat, mask):
                continue
            fixed = sum(1 for m in mask if m)
            if fixed > best_len:
                best, best_len, conflict = s, fixed, False
            elif fixed == best_len and best is not None and s["name"] != best["name"]:
                conflict = True

        if best is None:
            continue
        if conflict:
            print("  AMBIGUOUS at %s: equally strong matches disagree "
                  "(%s vs ...) -- skipped" % (ep, best["name"]))
            conflicts += 1
            continue

        is_default = func.getSymbol().getSource() == SourceType.DEFAULT
        if not is_default and not OVERWRITE_EXISTING:
            if func.getName() != best["name"]:
                kept += 1
            continue

        if apply_sig(func, best):
            print("  %s -> %s   [%s, %s]"
                  % (ep, best["name"], best.get("module", "?"), best.get("conv", "?")))
            renamed += 1

    print("[KBSigs] scanned %d function(s)" % scanned)
    print("[KBSigs] renamed %d" % renamed)
    if kept:
        print("[KBSigs]   %d matched but already named (set OVERWRITE_EXISTING=True "
              "to replace)" % kept)
    if conflicts:
        print("[KBSigs]   %d ambiguous match(es) skipped" % conflicts)
