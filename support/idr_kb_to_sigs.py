#!/usr/bin/env python3
"""
idr_kb_to_sigs.py -- convert an IDR knowledge base (kb*.bin / syskb*.bin) into
a masked-pattern signature file for Ghidra.

WHY THIS EXISTS
    Of everything an IDR-produced .idc contributes to a Delphi RE session, only
    ONE category is not derivable from the target binary itself: the names of
    compiled RTL functions. Those live in IDR's knowledge base, which is
    effectively already a FLIRT-style signature database -- each procedure
    record carries the function's actual binary dump AND a per-byte relocation
    mask, plus calling convention, result type and typed arguments.

    Converting the KB once per Delphi version removes the need to run IDR at
    all on subsequent binaries.

FORMAT (reconstructed from crypto2011/IDR KnowledgeBase.cpp / KnowledgeBase.h)

    HEADER (293 bytes)
        char  signature[24]    "IDD Knowledge Base File" | "IDR Knowledge Base File"
        bool  isMSIL           1
        int   delphiVer        4
        DWORD crc              4
        char  description[256]
        DWORD kbVer            4     1 = old format, 2 = new

    FOOTER
        last 4 bytes of the file = SectionsOffset

    AT SectionsOffset -- six sections, in this order:
        Modules, Consts, Types, Vars, ResStrs, Procs
        each:  int Count; int MaxDataSize; OFFSETSINFO[Count]

    OFFSETSINFO (16 bytes)
        DWORD Offset; DWORD Size; int ModId; int NamId
        the record itself lives at file[Offset : Offset+Size]

    PSTR (on disk)
        WORD len; char data[len]; char NUL      -> advances len + 3
        (confirmed by GetResStrIdx: "len = *((WORD*)p); p += len + 3;"
         and by the name comparisons at p+4 = WORD ModuleID + WORD len)

    PROC RECORD
        WORD  ModuleID
        PSTR  ProcName
        BYTE  Embedded
        BYTE  DumpType        'C' code, 'D' data
        BYTE  MethodKind      'M' method 'P' procedure 'F' function
                              'C' constructor 'D' destructor
        BYTE  CallKind        1 cdecl, 2 pascal, 3 stdcall, 4 safecall
                              (anything else -> Delphi default 'register')
        int   VProc
        PSTR  TypeDef         result type
        DWORD DumpTotal, DumpSz, FixupNum
        BYTE  Dump[DumpSz]        the function's bytes
        BYTE  Relocs[DumpSz]      per-byte mask: nonzero = relocated/variable
        FIXUPINFO Fixups[FixupNum]    BYTE Type ('A'/'J'/'D'); DWORD Ofs; PSTR Name
        DWORD ArgsTotal; WORD ArgsNum; ARGINFO Args[ArgsNum]
        DWORD LocalsTotal; WORD LocalsNum; LOCALINFO Locals[LocalsNum]

    ARGINFO   (9 bytes before the strings -- VERIFIED against syskb2005.bin)
        BYTE Tag          0x21 "val", 0x22 "var"
        int  Flags        purpose not conclusively identified; observed values
                          3 (stack-passed stdcall args), 9/11 (register args),
                          19/49/51 (...). Preserved raw as "flags".
        int  Ndx          register slot, or stack offset (NEGATIVE values do
                          occur, confirming this is the offset field).
                          For register args the slot is positional in Delphi
                          register order: 0=EAX, 1=EDX, 2=ECX -- verified by
                          Move(Source,Dest,Count) -> 0,1,2.
                          NOTE: KnowledgeBase.h comments this as
                          "0-EAX, 1-ECX, 2-EDX", which contradicts both the
                          real Delphi register convention and this data.
        PSTR Name
        PSTR TypeDef

        The .h declares "bool Register" between Tag and Ndx, but there is no
        such byte on disk -- the record is exactly 1+4+4 before Name.

STATUS / IMPORTANT
    The layout above is derived from IDR's source, not from a KB file I was
    able to test against -- the knowledge bases are hosted outside the IDR
    repository. Record parsing is therefore defensive: every record is bounds
    checked and a record that does not parse cleanly is counted and skipped
    rather than guessed at. Run with --inspect first on a real KB and check
    that the reported names/module names look sane before trusting the output.

USAGE
    python3 idr_kb_to_sigs.py --inspect kb70.bin
    python3 idr_kb_to_sigs.py kb70.bin -o delphi7_rtl.json
    python3 idr_kb_to_sigs.py kb70.bin -o d7.json --min-bytes 12 --max-bytes 128
"""

import argparse
import json
import struct
import sys

HEADER_SIZE = 24 + 1 + 4 + 4 + 256 + 4      # 293
OFFSETSINFO_SIZE = 16

CALLKIND = {1: "cdecl", 2: "pascal", 3: "stdcall", 4: "safecall"}
METHODKIND = {0x4D: "method", 0x50: "procedure", 0x46: "function",
              0x43: "constructor", 0x44: "destructor"}


class Reader(object):
    """Bounds-checked little-endian cursor over a bytes object."""

    def __init__(self, buf, pos=0, end=None):
        self.buf = buf
        self.pos = pos
        self.end = len(buf) if end is None else end

    def need(self, n):
        if self.pos + n > self.end:
            raise ValueError("read past end (want %d at %d, end %d)"
                             % (n, self.pos, self.end))

    def u8(self):
        self.need(1)
        v = self.buf[self.pos]
        self.pos += 1
        return v

    def u16(self):
        self.need(2)
        v = struct.unpack_from("<H", self.buf, self.pos)[0]
        self.pos += 2
        return v

    def u32(self):
        self.need(4)
        v = struct.unpack_from("<I", self.buf, self.pos)[0]
        self.pos += 4
        return v

    def i32(self):
        self.need(4)
        v = struct.unpack_from("<i", self.buf, self.pos)[0]
        self.pos += 4
        return v

    def raw(self, n):
        self.need(n)
        v = self.buf[self.pos:self.pos + n]
        self.pos += n
        return v

    def pstr(self):
        """WORD len; chars[len]; NUL"""
        n = self.u16()
        self.need(n + 1)
        s = self.buf[self.pos:self.pos + n]
        self.pos += n + 1               # skip the terminating NUL
        try:
            return s.decode("latin-1")
        except Exception:
            return s.decode("latin-1", "replace")


def parse_header(buf):
    if len(buf) < HEADER_SIZE + 4:
        raise ValueError("file too small to be a KB")
    sig = buf[:24].split(b"\x00")[0].decode("latin-1")
    r = Reader(buf, 24)
    is_msil = r.u8()
    delphi_ver = r.i32()
    crc = r.u32()
    desc = buf[r.pos:r.pos + 256].split(b"\x00")[0].decode("latin-1", "replace")
    r.pos += 256
    kb_ver = r.u32()
    if sig not in ("IDD Knowledge Base File", "IDR Knowledge Base File"):
        raise ValueError("unrecognized signature %r -- not an IDR knowledge base"
                         % sig)
    return {
        "signature": sig,
        "is_msil": bool(is_msil),
        "delphi_ver": delphi_ver,
        "crc": crc,
        "description": desc,
        "kb_ver": kb_ver,
    }


def parse_sections(buf):
    sections_offset = struct.unpack_from("<i", buf, len(buf) - 4)[0]
    if not (0 < sections_offset < len(buf)):
        raise ValueError("implausible SectionsOffset %d (file is %d bytes)"
                         % (sections_offset, len(buf)))
    r = Reader(buf, sections_offset)
    out = {}
    for name in ("modules", "consts", "types", "vars", "resstrs", "procs"):
        count = r.i32()
        max_size = r.i32()
        if count < 0 or count > 5_000_000:
            raise ValueError("implausible %s count %d" % (name, count))
        entries = []
        for _ in range(count):
            off, size, mod_id, nam_id = struct.unpack_from("<IIii", buf, r.pos)
            r.pos += OFFSETSINFO_SIZE
            entries.append((off, size))
        out[name] = {"count": count, "max_size": max_size, "entries": entries}
    return out


def parse_module(buf, off, size):
    r = Reader(buf, off, off + size)
    mod_id = r.u16()
    name = r.pstr()
    return mod_id, name


def parse_proc(buf, off, size, want_locals=False):
    r = Reader(buf, off, off + size)
    rec = {}
    rec["module_id"] = r.u16()
    rec["name"] = r.pstr()
    rec["embedded"] = bool(r.u8())
    rec["dump_type"] = chr(r.u8())
    mk = r.u8()
    rec["method_kind"] = METHODKIND.get(mk, "?%02X" % mk)
    ck = r.u8()
    rec["call_kind"] = CALLKIND.get(ck, "register")
    rec["vproc"] = r.i32()
    rec["type_def"] = r.pstr()

    r.u32()                                   # DumpTotal (unused: bounds come
    dump_sz = r.u32()                         # from DumpSz/FixupNum directly)
    fixup_num = r.u32()
    if dump_sz > size or fixup_num > size:
        raise ValueError("implausible DumpSz=%d FixupNum=%d for a %d byte record"
                         % (dump_sz, fixup_num, size))

    rec["dump"] = r.raw(dump_sz)
    rec["relocs"] = r.raw(dump_sz)

    fixups = []
    for _ in range(fixup_num):
        ftype = chr(r.u8())
        fofs = r.u32()
        fname = r.pstr()
        fixups.append({"type": ftype, "ofs": fofs, "name": fname})
    rec["fixups"] = fixups

    # Arguments
    args = []
    try:
        r.u32()                               # ArgsTotal
        args_num = r.u16()
        for _ in range(args_num):
            tag = r.u8()
            flags = r.i32()
            ndx = r.i32()
            aname = r.pstr()
            atype = r.pstr()
            args.append({
                "tag": "var" if tag == 0x22 else "val",
                "flags": flags,
                "ndx": ndx,
                "name": aname,
                "type": atype,
            })
    except ValueError:
        # Argument block absent or truncated -- the dump is still usable.
        pass
    rec["args"] = args
    return rec


def build_pattern(rec, min_bytes, max_bytes):
    """Return (hex_pattern, hex_mask) or None.

    mask byte 0xFF = must match, 0x00 = wildcard (relocated / variable).
    Relocs is a per-byte array over the dump: nonzero means that byte is part
    of a relocated value and therefore differs between binaries.
    """
    dump = rec["dump"]
    relocs = rec["relocs"]
    if not dump or len(relocs) != len(dump):
        return None
    n = min(len(dump), max_bytes)
    pat = bytearray(dump[:n])
    mask = bytearray(b"\xFF" * n)
    for i in range(n):
        if relocs[i]:
            pat[i] = 0
            mask[i] = 0
    # require enough FIXED bytes to be discriminating
    fixed = sum(1 for b in mask if b)
    if fixed < min_bytes:
        return None
    return pat.hex(), mask.hex()


def write_fid_blob(buf, secs, modules, args):
    """Emit a flat binary of all code dumps + a layout map.

    Ghidra's Function ID databases are built FROM a Program, not from raw
    patterns -- the hashes are computed over disassembled instructions. So the
    route to a .fidb is: lay every KB function dump out in a synthetic program,
    name them, then let Ghidra's own FID ingest hash them.

    Dumps are emitted VERBATIM (relocated bytes left as-is, not zeroed) so they
    disassemble cleanly; FID's own hashing handles operand variance.
    Each function is 16-byte aligned and separated by 0xCC padding so one
    function's trailing bytes never flow into the next.
    """
    ALIGN = 16
    blob = bytearray()
    layout = []
    skipped = 0

    for off, size in secs["procs"]["entries"]:
        try:
            rec = parse_proc(buf, off, size)
        except Exception:
            continue
        if rec["dump_type"] != "C":
            continue
        dump = rec["dump"]
        if len(dump) < args.fid_min_bytes:
            skipped += 1
            continue
        while len(blob) % ALIGN:
            blob.append(0xCC)
        layout.append({
            "offset": len(blob),
            "size": len(dump),
            "name": rec["name"],
            "module": modules.get(rec["module_id"], ""),
            "conv": rec["call_kind"],
            "kind": rec["method_kind"],
        })
        blob.extend(dump)
        blob.append(0xCC)          # hard stop between functions

    bin_path = args.fid_blob + ".bin"
    map_path = args.fid_blob + "_layout.json"
    with open(bin_path, "wb") as fh:
        fh.write(bytes(blob))
    with open(map_path, "w") as fh:
        json.dump({"format": "idr-kb-fidblob/1",
                   "source_kb": args.kbfile,
                   "functions": layout}, fh, indent=1)

    print("\nFID blob: %d function(s), %d bytes -> %s"
          % (len(layout), len(blob), bin_path))
    print("          layout map -> %s" % map_path)
    print("          (%d dump(s) skipped as shorter than %d bytes)"
          % (skipped, args.fid_min_bytes))
    print("          next: import %s into Ghidra as raw binary, language "
          "x86:LE:32:default, base 0x0; run DelphiKBBuildFidProgram.py; then "
          "Tools > Function ID > Populate FidDb from programs" % bin_path)


def main():
    ap = argparse.ArgumentParser(
        description="Convert an IDR knowledge base into a masked signature file.")
    ap.add_argument("kbfile")
    ap.add_argument("-o", "--out", help="output JSON path")
    ap.add_argument("--inspect", action="store_true",
                    help="print header/section/sample info and exit "
                         "(run this FIRST to validate parsing against a real KB)")
    ap.add_argument("--min-bytes", type=int, default=10,
                    help="minimum number of non-wildcard bytes (default 10)")
    ap.add_argument("--max-bytes", type=int, default=256,
                    help="max pattern length in bytes (default 256)")
    ap.add_argument("--limit", type=int, default=0,
                    help="only process the first N proc records (debugging)")
    ap.add_argument("--fid-blob", metavar="PREFIX",
                    help="also emit PREFIX.bin (all code dumps concatenated) and "
                         "PREFIX_layout.json (offset/size/name per function), for "
                         "building a Ghidra Function ID database -- import the .bin "
                         "as raw x86:LE:32:default at image base 0x0, then run "
                         "DelphiKBBuildFidProgram.py")
    ap.add_argument("--fid-min-bytes", type=int, default=8,
                    help="skip dumps shorter than this in the FID blob (default 8)")
    args = ap.parse_args()

    with open(args.kbfile, "rb") as fh:
        buf = fh.read()

    try:
        hdr = parse_header(buf)
        secs = parse_sections(buf)
    except ValueError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        print("This does not look like an IDR knowledge base. The KB files are "
              "the kb*.bin / syskb*.bin downloads referenced from the IDR "
              "README -- not the .idp project file and not a generated .idc.",
              file=sys.stderr)
        return 2

    print("KB: %s" % args.kbfile)
    print("  signature   : %s" % hdr["signature"])
    print("  kb version  : %d" % hdr["kb_ver"])
    print("  delphi ver  : %d" % hdr["delphi_ver"])
    print("  MSIL        : %s" % hdr["is_msil"])
    print("  description : %s" % hdr["description"][:120])
    for k in ("modules", "consts", "types", "vars", "resstrs", "procs"):
        print("  %-9s : %d records" % (k, secs[k]["count"]))

    # module id -> name
    modules = {}
    for off, size in secs["modules"]["entries"]:
        try:
            mid, mname = parse_module(buf, off, size)
            modules[mid] = mname
        except Exception:
            continue

    if args.inspect:
        print("\n--- sample modules ---")
        for mid in sorted(modules)[:15]:
            print("  %5d  %s" % (mid, modules[mid]))
        print("\n--- sample procs ---")
        shown = 0
        for off, size in secs["procs"]["entries"]:
            try:
                rec = parse_proc(buf, off, size)
            except Exception as e:
                continue
            pat = build_pattern(rec, args.min_bytes, args.max_bytes)
            print("  %-38s mod=%-18s kind=%-11s conv=%-8s dump=%4d args=%d%s"
                  % (rec["name"][:38], modules.get(rec["module_id"], "?")[:18],
                     rec["method_kind"], rec["call_kind"], len(rec["dump"]),
                     len(rec["args"]),
                     "" if pat else "  [no usable pattern]"))
            shown += 1
            if shown >= 25:
                break
        print("\nIf the names and module names above look wrong, the record "
              "layout differs for this KB version -- do not use the output.")
        return 0

    sigs = {}
    ambiguous = set()
    stats = dict(total=0, parse_fail=0, not_code=0, no_pattern=0, collisions=0)

    entries = secs["procs"]["entries"]
    if args.limit:
        entries = entries[:args.limit]

    for off, size in entries:
        stats["total"] += 1
        try:
            rec = parse_proc(buf, off, size)
        except Exception:
            stats["parse_fail"] += 1
            continue
        if rec["dump_type"] != "C":
            stats["not_code"] += 1
            continue
        built = build_pattern(rec, args.min_bytes, args.max_bytes)
        if built is None:
            stats["no_pattern"] += 1
            continue
        pat, mask = built
        key = pat + ":" + mask
        entry = {
            "name": rec["name"],
            "module": modules.get(rec["module_id"], ""),
            "kind": rec["method_kind"],
            "conv": rec["call_kind"],
            "ret": rec["type_def"],
            "args": rec["args"],
            "pattern": pat,
            "mask": mask,
        }
        if key in sigs and sigs[key]["name"] != rec["name"]:
            ambiguous.add(key)
        else:
            sigs[key] = entry

    for k in ambiguous:
        sigs.pop(k, None)
    stats["collisions"] = len(ambiguous)

    out = args.out or (args.kbfile.rsplit(".", 1)[0] + "_sigs.json")
    doc = {
        "format": "idr-kb-sigs/1",
        "source_kb": args.kbfile,
        "kb_version": hdr["kb_ver"],
        "delphi_ver": hdr["delphi_ver"],
        "description": hdr["description"],
        "min_bytes": args.min_bytes,
        "max_bytes": args.max_bytes,
        "signatures": list(sigs.values()),
    }
    with open(out, "w") as fh:
        json.dump(doc, fh, indent=1)

    print("\nprocessed %d proc record(s)" % stats["total"])
    print("  %d unusable record layout (skipped)" % stats["parse_fail"])
    print("  %d non-code (data) records" % stats["not_code"])
    print("  %d without a discriminating pattern (< %d fixed bytes)"
          % (stats["no_pattern"], args.min_bytes))
    print("  %d dropped: identical pattern, different names" % stats["collisions"])
    print("wrote %d signature(s) -> %s" % (len(sigs), out))

    if args.fid_blob:
        write_fid_blob(buf, secs, modules, args)
    if stats["parse_fail"] > stats["total"] * 0.2:
        print("\nWARNING: over 20%% of records failed to parse. The record "
              "layout probably differs for this KB version -- re-run with "
              "--inspect and check the sample output before using this file.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
