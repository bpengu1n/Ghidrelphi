# Delphi extended-RTTI pass for Ghidra  (vmtTypeInfo / properties)
# ------------------------------------------------------------------------------
# Entry point is vmtTypeInfo (a tkClass type-info), not the classic tables.
# Recovers the reliably-parseable, high-value extended RTTI:
#   * UnitName -> set as the struct description and a plate comment on the VMT,
#   * published properties (TPropData) -> for each property the Get/Set proc is
#     decoded (top byte $FF=field, $FE=virtual, else static address):
#       - field access reveals a backing-field OFFSET: a field F<Prop> is placed
#         and typed from the property's type-info (ordinals sized via OrdType,
#         floats via FloatType, pointer kinds as pointers; unsure sizes logged),
#       - static/virtual access resolves to a method: the function is created,
#         namespaced, and named Get<Prop>/Set<Prop> (real names preserved).
#
# NOT parsed: the visibility/attribute-tagged extended field & method tables for
# purely private members -- variable-length attribute blobs make that fragile;
# published properties already surface most externally-meaningful fields.
# Everything here validates before writing.
#
# Run AFTER DelphiClassRecovery.py. Jython / Ghidrathon / PyGhidra.
# @category Delphi
# ------------------------------------------------------------------------------

from ghidra.program.model.data import (StructureDataType, PointerDataType,
                                        CategoryPath, DataTypeConflictHandler,
                                        ByteDataType, WordDataType,
                                        IntegerDataType, FloatDataType,
                                        DoubleDataType, CharDataType)
from ghidra.program.model.symbol import SourceType

PTR = currentProgram.getDefaultPointerSize()
mem = currentProgram.getMemory()
dtm = currentProgram.getDataTypeManager()
symtab = currentProgram.getSymbolTable()
gns = currentProgram.getGlobalNamespace()
monitor = getMonitor()

CAT = CategoryPath("/Delphi")

if PTR == 4:
    SELF_DISTS = [88, 76, 84, 80]
else:
    SELF_DISTS = [176, 152]

TYPEINFO_REL  = 4 * PTR      # vmtTypeInfo
CLASSNAME_REL = 8 * PTR
INSTSIZE_REL  = 9 * PTR

tkInteger, tkChar, tkEnumeration, tkFloat, tkString = 1, 2, 3, 4, 5
tkSet, tkClass, tkMethod, tkWChar, tkLString = 6, 7, 8, 9, 10
tkWString, tkVariant, tkArray, tkRecord, tkInterface = 11, 12, 13, 14, 15
tkInt64, tkDynArray, tkUString, tkClassRef, tkPointer = 16, 17, 18, 19, 20
tkProcedure, tkMRecord = 21, 22

PTR_KINDS = set([tkClass, tkInterface, tkDynArray, tkLString, tkWString,
                 tkUString, tkPointer, tkClassRef, tkProcedure])

# --- readers -----------------------------------------------------------------

_SPACE = currentProgram.getAddressFactory().getDefaultAddressSpace()
_ADDR_MASK = (1 << (8 * PTR)) - 1

def toaddr(off):
    return _SPACE.getAddress(off & _ADDR_MASK)

def get_byte(a):  return getByte(a) & 0xff
def get_word(a):  return getShort(a) & 0xffff
def get_dword(a): return getInt(a) & 0xffffffff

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

def is_code(a):
    if a is None:
        return False
    b = mem.getBlock(a)
    return b is not None and b.isInitialized() and b.isExecute()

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
                            classes[name] = {"name": name, "base": p,
                                             "self": a, "dist": dist,
                                             "size": int(isz), "ns": None}
            a = a.add(PTR)
    return classes

# --- type-info -> Ghidra field type ------------------------------------------

def prop_type_info(p):
    # TPropInfo.PropType is PPTypeInfo: value at p -> cell -> PTypeInfo
    cell = get_ptr(p)
    if cell is None:
        return None
    return get_ptr(cell)

def field_dt_for(ti):
    """Return (dataType, length) sized from the property's type-info, or None
    when the size can't be established confidently."""
    if not in_mem(ti):
        return None
    k = get_byte(ti)
    nlen = get_byte(ti.add(1))
    td = ti.add(2 + nlen)                 # TTypeData
    try:
        if k in PTR_KINDS:
            return (PointerDataType(), PTR)
        if k == tkMethod:
            return (PointerDataType(), 2 * PTR)   # TMethod = code + data
        if k == tkVariant:
            return (_variant(), 16)
        if k == tkInt64:
            return (IntegerDataType(), 8)
        if k in (tkInteger, tkChar, tkEnumeration, tkWChar):
            ordt = get_byte(td)           # 0/1 byte,2/3 word,4/5 long
            sz = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4}.get(ordt)
            if sz == 1:
                return (CharDataType() if k in (tkChar, tkWChar)
                        else ByteDataType(), 1)
            if sz == 2:
                return (WordDataType(), 2)
            if sz == 4:
                return (IntegerDataType(), 4)
            return None
        if k == tkFloat:
            ft = get_byte(td)             # 0 single,1 double,2 ext,3 comp,4 curr
            if ft == 0:
                return (FloatDataType(), 4)
            if ft in (1, 3, 4):
                return (DoubleDataType(), 8)
            return None                   # extended (10) -> place by hand
        if k == tkString:                 # ShortString: MaxLength byte at td
            n = get_byte(td)
            return (None, n + 1)          # place a char[] marker size only
    except:
        return None
    return None                           # set/array/record -> log

_VAR = [None]
def _variant():
    if _VAR[0] is None:
        v = dtm.getDataType(CAT, "Variant")
        if v is None:
            v = dtm.addDataType(StructureDataType(CAT, "Variant", 16),
                                DataTypeConflictHandler.KEEP_HANDLER)
        _VAR[0] = v
    return _VAR[0]

# --- proc decoding -----------------------------------------------------------

def decode_proc(v):
    top = (v >> 24) & 0xff
    if top == 0xFF:
        return ("field", v & 0x00FFFFFF)
    if top == 0xFE:
        return ("virtual", v & 0x0000FFFF)
    return ("static", v)

def resolve_method_addr(c, kind, val):
    if kind == "static":
        return toaddr(val)
    if kind == "virtual":
        return get_ptr(c["base"].add(val))
    return None

_stats = {"disasm": 0, "created": 0}

def ensure_func(addr):
    if not is_code(addr):
        return None
    fn = getFunctionAt(addr)
    if fn is not None:
        return fn
    if getInstructionAt(addr) is None:
        try:
            if disassemble(addr):
                _stats["disasm"] += 1
        except:
            pass
    try:
        fn = createFunction(addr, None)
    except:
        fn = None
    if fn is not None:
        _stats["created"] += 1
    return fn

def place_in_ns(fn, ns, name):
    if fn is None:
        return
    try:
        if fn.getParentNamespace().isGlobal():
            fn.setParentNamespace(ns)
        if fn.getSymbol().getSource() == SourceType.DEFAULT:
            fn.setName(name, SourceType.USER_DEFINED)
    except:
        pass

# --- class type-info: unit name + properties ---------------------------------

def get_ns(c):
    if c["ns"] is None:
        try:
            c["ns"] = symtab.createClass(gns, c["name"], SourceType.USER_DEFINED)
        except Exception:
            c["ns"] = symtab.getNamespace(c["name"], gns)
    return c["ns"]

def process_class(c):
    ti = get_ptr(c["self"].add(TYPEINFO_REL))
    if not in_mem(ti):
        return (None, 0, 0)
    if get_byte(ti) != tkClass:
        return (None, 0, 0)
    nlen = get_byte(ti.add(1))
    td = ti.add(2 + nlen)                 # tkClass TTypeData
    # ClassType(ptr), ParentInfo(ptr), PropCount(SmallInt), UnitName(ShortStr)
    prop_count = get_word(td.add(2 * PTR))
    uoff = td.add(2 * PTR + 2)
    unit = read_shortstring(uoff)
    ulen = get_byte(uoff)
    # find TPropData: right after UnitName, but tolerate up to PTR alignment pad
    st = dtm.getDataType(CAT, c["name"])
    if unit and st is not None:
        try:
            st.setDescription("unit " + unit)
        except:
            pass
    if unit:
        try:
            setPlateComment(c["base"], "class %s (unit %s)" % (c["name"], unit))
        except:
            pass
    base = uoff.add(1 + ulen)
    propdata = None
    for pad in range(0, PTR + 1):
        cand = base.add(pad)
        if in_mem(cand) and get_word(cand) == prop_count and prop_count <= 4096:
            propdata = cand
            break
    if propdata is None or prop_count == 0:
        return (unit, 0, 0)
    return _properties(c, propdata, prop_count, unit)

def _properties(c, propdata, count, unit):
    ns = get_ns(c)
    st = dtm.getDataType(CAT, c["name"])
    p = propdata.add(2)
    placed = meth = 0
    for _ in range(count):
        if not in_mem(p):
            break
        # TPropInfo: PropType(ptr) Get(ptr) Set(ptr) Stored(ptr) Index(4)
        #            Default(4) NameIndex(2) Name(ShortString)
        propti = prop_type_info(p)
        getp = get_dword(p.add(PTR))
        setp = get_dword(p.add(2 * PTR))
        name_off = p.add(4 * PTR + 10)         # 4 ptrs + Index(4)+Default(4)+NameIndex(2)
        pname = read_shortstring(name_off)
        nlen = get_byte(name_off)
        if not pname:
            break
        # field-backed property -> name the backing field
        for proc in (getp, setp):
            kind, val = decode_proc(proc)
            if kind == "field" and st is not None:
                foff = val
                if PTR <= foff < c["size"]:
                    dtl = field_dt_for(propti) if propti else None
                    fname = "F" + pname
                    if dtl and dtl[0] is not None and foff + dtl[1] <= c["size"]:
                        try:
                            comp = st.getComponentContaining(foff)
                            if comp is None or comp.getFieldName() is None:
                                st.replaceAtOffset(foff, dtl[0], dtl[1], fname,
                                                   "prop " + pname)
                                placed += 1
                        except Exception as e:
                            print("    field %s.%s@%d: %s"
                                  % (c["name"], fname, foff, e))
                    else:
                        print("    %-24s F%-16s @+0x%X (size?; place by hand)"
                              % (c["name"], pname, foff))
                break  # a field getter fixes the field; don't double-place
        # method-backed accessors -> create + namespace
        gk, gv = decode_proc(getp)
        if gk in ("static", "virtual"):
            a = resolve_method_addr(c, gk, gv)
            fn = ensure_func(a)
            if fn is not None:
                place_in_ns(fn, ns, "Get" + pname)
                meth += 1
        sk, sv = decode_proc(setp)
        if sk in ("static", "virtual"):
            a = resolve_method_addr(c, sk, sv)
            fn = ensure_func(a)
            if fn is not None:
                place_in_ns(fn, ns, "Set" + pname)
                meth += 1
        p = name_off.add(1 + nlen)
    return (unit, placed, meth)

# --- driver ------------------------------------------------------------------

print("[Delphi extended-RTTI pass] pointer size = %d" % PTR)
classes = scan_vmts()
print("VMTs found: %d" % len(classes))
units = fields = methods = 0
for name, c in sorted(classes.items()):
    if monitor.isCancelled():
        break
    unit, pf, pm = process_class(c)
    if unit:
        units += 1
    if pf or pm:
        print("  %-28s unit=%-18s fields+%d methods+%d"
              % (name, unit or "?", pf, pm))
    fields += pf
    methods += pm
print("Done. %d class(es) with unit info; %d backing field(s) named, "
      "%d accessor method(s) created/namespaced (%d newly disassembled)."
      % (units, fields, methods, _stats["disasm"]))
