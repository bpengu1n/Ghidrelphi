# Delphi managed-field recovery for Ghidra  (vmtInitTable pass)
# ------------------------------------------------------------------------------
# Companion to DelphiClassRecovery.py. vmtInitTable points at a tkRecord
# type-info that lists a class's MANAGED fields -- the strings, interfaces,
# dynamic arrays and variants the published field table omits -- as
# (TypeRef, Offset) pairs. This pass parses that table and fills those fields
# into the /Delphi/<Class> struct.
#
# NOTE: init-table entries carry NO field names, only offsets + type refs, so
# names are synthesized (e.g. f1C_UStr) with the real type in the comment.
#
# Layout is auto-detected and every entry is validated (offset in range +
# TypeRef resolves to a genuine managed TTypeKind) before anything is written,
# so a wrong layout guess is rejected rather than corrupting the struct.
#
# Run AFTER DelphiClassRecovery.py (enriches its structs) or standalone
# (creates minimal structs). Jython / Ghidrathon / PyGhidra.
# @category Delphi
# ------------------------------------------------------------------------------

from ghidra.program.model.data import (StructureDataType, PointerDataType,
                                        CategoryPath, DataTypeConflictHandler)

PTR = currentProgram.getDefaultPointerSize()
mem = currentProgram.getMemory()
dtm = currentProgram.getDataTypeManager()
monitor = getMonitor()

CAT = CategoryPath("/Delphi")

if PTR == 4:
    SELF_DISTS = [88, 76, 84, 80]
else:
    SELF_DISTS = [176, 152]

INITTABLE_REL = 3 * PTR     # vmtInitTable
CLASSNAME_REL = 8 * PTR
INSTSIZE_REL  = 9 * PTR

# managed TTypeKind values that can appear in an init table
K_LSTR, K_WSTR, K_VAR, K_ARR, K_REC, K_INTF = 10, 11, 12, 13, 14, 15
K_DYNARR, K_USTR, K_MREC = 17, 18, 22
MANAGED = set([K_LSTR, K_WSTR, K_VAR, K_ARR, K_REC, K_INTF, K_DYNARR, K_USTR, K_MREC])
POINTER_KINDS = set([K_LSTR, K_WSTR, K_INTF, K_DYNARR, K_USTR])
KIND_NAME = {K_LSTR: "AnsiString", K_WSTR: "WideString", K_VAR: "Variant",
             K_ARR: "Array", K_REC: "Record", K_INTF: "Interface",
             K_DYNARR: "DynArray", K_USTR: "UnicodeString", K_MREC: "MRecord"}
KIND_SHORT = {K_LSTR: "LStr", K_WSTR: "WStr", K_VAR: "Var", K_ARR: "Arr",
              K_REC: "Rec", K_INTF: "Intf", K_DYNARR: "DynArr",
              K_USTR: "UStr", K_MREC: "MRec"}

# --- readers -----------------------------------------------------------------

_SPACE = currentProgram.getAddressFactory().getDefaultAddressSpace()
_ADDR_MASK = (1 << (8 * PTR)) - 1

def toaddr(off):
    return _SPACE.getAddress(off & _ADDR_MASK)

def get_byte(a):
    return getByte(a) & 0xff

def get_word(a):
    return getShort(a) & 0xffff

def get_dword(a):
    return getInt(a) & 0xffffffff

def get_native(a):
    if PTR == 4:
        return get_dword(a)
    return getLong(a) & 0xffffffffffffffff

def get_ptr(a):
    try:
        return toaddr(get_native(a))
    except:
        return None

def in_mem(a):
    if a is None:
        return False
    b = mem.getBlock(a)
    return b is not None and b.isInitialized()

def read_shortstring(a):
    try:
        n = get_byte(a)
        if n < 1 or n > 255:
            return None
        out = []
        for i in range(n):
            c = get_byte(a.add(1 + i))
            if c < 0x20 or c > 0x7e:
                return None
            out.append(chr(c))
        return "".join(out)
    except:
        return None

def classname_at_base(base, dist):
    if base is None:
        return None
    cn = get_ptr(base.subtract(dist).add(CLASSNAME_REL))
    return read_shortstring(cn) if cn else None

# --- VMT scan ----------------------------------------------------------------

def scan_vmts():
    classes = {}
    for block in mem.getBlocks():
        if not block.isInitialized():
            continue
        a = block.getStart()
        while a.getOffset() % PTR != 0 and a.compareTo(block.getEnd()) < 0:
            a = a.add(1)
        end = block.getEnd()
        while a.compareTo(end) < 0:
            if monitor.isCancelled():
                return classes
            p = get_ptr(a)
            if p is not None:
                try:
                    dist = int(p.subtract(a))
                except:
                    dist = -1
                if dist in SELF_DISTS:
                    name = classname_at_base(p, dist)
                    if name is not None:
                        try:
                            isz = get_dword(a.add(INSTSIZE_REL))
                        except:
                            isz = 0
                        if PTR <= isz <= 0x1000000 and name not in classes:
                            classes[name] = {"name": name, "self": a,
                                             "dist": dist, "size": int(isz)}
            a = a.add(PTR)
    return classes

# --- init table parsing ------------------------------------------------------

def parse_entries(entries, count, instsize):
    """Read+validate `count` managed-field entries. Return list or None."""
    fields = []
    e = entries
    for _ in range(count):
        if not in_mem(e):
            return None
        vref = get_ptr(e)                    # PPTypeInfo value
        foff = get_native(e.add(PTR))        # field offset in instance
        if vref is None:
            return None
        ti = get_ptr(vref)                   # -> PTypeInfo
        if not in_mem(ti):
            return None
        k = get_byte(ti)
        if k not in MANAGED:
            return None
        if foff < PTR or foff >= instsize:
            return None
        tn = read_shortstring(ti.add(1))
        fields.append((int(foff), k, tn))
        e = e.add(2 * PTR)
    return fields if fields else None

def parse_init(c):
    """Return (size, [(offset, kind, typename)]) or None."""
    ti = get_ptr(c["self"].add(INITTABLE_REL))
    if not in_mem(ti):
        return None
    kind = get_byte(ti)
    if kind not in (K_REC, K_MREC):
        return None
    nlen = get_byte(ti.add(1))
    ft = ti.add(2 + nlen)                    # field table = TypeInfo+nameLen+2
    if not in_mem(ft):
        return None
    # Layout A: [Size:u32][Count:u32][entries]
    try:
        cnt = get_dword(ft.add(4))
        if 0 < cnt <= 4096:
            res = parse_entries(ft.add(8), cnt, c["size"])
            if res is not None:
                return (get_dword(ft), res)
    except:
        pass
    # Layout B (fallback): [X:u16][Size:u32][Count:u32][entries]
    try:
        cnt = get_dword(ft.add(6))
        if 0 < cnt <= 4096:
            res = parse_entries(ft.add(10), cnt, c["size"])
            if res is not None:
                return (get_dword(ft.add(2)), res)
    except:
        pass
    return None

# --- struct enrichment -------------------------------------------------------

_variant_dt = [None]

def variant_type():
    if _variant_dt[0] is None:
        v = dtm.getDataType(CAT, "Variant")
        if v is None:
            v = StructureDataType(CAT, "Variant", 16)   # TVarData, inline
            v = dtm.addDataType(v, DataTypeConflictHandler.KEEP_HANDLER)
        _variant_dt[0] = v
    return _variant_dt[0]

def get_or_make_struct(c):
    st = dtm.getDataType(CAT, c["name"])
    if st is not None:
        return st
    st = StructureDataType(CAT, c["name"], c["size"])
    st = dtm.addDataType(st, DataTypeConflictHandler.REPLACE_HANDLER)
    try:
        st.replaceAtOffset(0, PointerDataType(), PTR, "VMT", "vtable pointer")
    except:
        pass
    return st

def occupied(st, off):
    try:
        comp = st.getComponentContaining(off)
        return comp is not None and comp.getFieldName() is not None
    except:
        return False

def enrich(c, size, fields):
    st = get_or_make_struct(c)
    placed, logged = 0, 0
    for (foff, k, tn) in fields:
        if k in POINTER_KINDS:
            dt, length = PointerDataType(), PTR
        elif k == K_VAR:
            dt, length = variant_type(), 16
        else:                                 # inline array/record: size unknown
            print("    %-24s @+0x%-4X %-10s (inline -- place by hand)"
                  % (c["name"], foff, KIND_NAME.get(k, "?")))
            logged += 1
            continue
        if foff + length > st.getLength() or occupied(st, foff):
            continue
        fname = "f%X_%s" % (foff, KIND_SHORT.get(k, "m"))
        cmt = "managed %s%s" % (KIND_NAME.get(k, "?"),
                                (": " + tn) if tn else "")
        try:
            st.replaceAtOffset(foff, dt, length, fname, cmt)
            placed += 1
        except Exception as ex:
            print("    place failed %s@+0x%X: %s" % (c["name"], foff, ex))
    return placed, logged

# --- driver ------------------------------------------------------------------

print("[Delphi managed-field (vmtInitTable) pass] pointer size = %d" % PTR)
classes = scan_vmts()
print("VMTs found: %d" % len(classes))
total_p, total_l, with_mgd = 0, 0, 0
for name, c in sorted(classes.items()):
    parsed = parse_init(c)
    if parsed is None:
        continue
    size, fields = parsed
    p, l = enrich(c, size, fields)
    if p or l:
        with_mgd += 1
        print("  %-28s %d managed field(s) [%d placed]" % (name, len(fields), p))
    total_p += p
    total_l += l
print("Done. %d class(es) with managed fields; %d field(s) placed, "
      "%d inline field(s) logged for manual placement." %
      (with_mgd, total_p, total_l))
