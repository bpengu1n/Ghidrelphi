# Delphi class recovery for Ghidra  (v2: creates VMT-referenced functions and
# namespaces virtual/dynamic/interface methods inheritance-aware)
# ------------------------------------------------------------------------------
# For every Delphi VMT found via the self-pointer heuristic this script:
#   * builds an instance StructureDataType sized to vmtInstanceSize (vtable ptr
#     at 0, published fields placed and typed to their own class),
#   * parses the published method table -> renames those functions
#     <Class>.<Method> in a Ghidra class namespace,
#   * walks the positive VMT slots, CREATES A FUNCTION at every owned target
#     that isn't one yet, and namespaces/names virtuals inheritance-aware
#     (inherited slots are left to the ancestor that owns them),
#   * parses the dynamic method table (dynamic/message methods) the same way,
#   * builds a <Class>__vtbl struct named from the recovered function names,
#   * reports vmtIntfTable interfaces and creates/namespaces their vtable stubs.
#
# Namespacing rule: parent namespace is set only when the function is still
# global (won't fight Dhrake/IDR); a name is overwritten only when it is still
# Ghidra-default (SourceType.DEFAULT), so real names survive.
#
# Run AFTER auto-analysis and any IDR/Dhrake import.
# Jython / Ghidrathon / PyGhidra.
# @category Delphi
# ------------------------------------------------------------------------------

from ghidra.program.model.data import (StructureDataType, PointerDataType,
                                        CategoryPath, DataTypeConflictHandler)
from ghidra.program.model.symbol import SourceType

PTR = currentProgram.getDefaultPointerSize()
mem = currentProgram.getMemory()
dtm = currentProgram.getDataTypeManager()
symtab = currentProgram.getSymbolTable()
gns = currentProgram.getGlobalNamespace()
monitor = getMonitor()

CAT = CategoryPath("/Delphi")
VCAT = CategoryPath("/Delphi/vtbl")

# The distance between a class's metadata block (vmtSelfPtr) and the class
# reference stored there IS the Delphi generation marker -- measured per class
# from the binary, never assumed. Offsets cross-checked against
# ImNotAVirus/delphi_ninja constants.py (all agree).
#
#   D2      dist 0x34 (52) : NO IntfTable/AutoTable -- every field shifts down
#                            8 bytes; ClassName +24; 4 builtins at +36
#   D3      dist 0x40 (64) : metadata as classic; 5 builtins at +44
#   D4-D7,
#   2005-7  dist 0x4C (76) : 8 builtins at +44
#   2009+   dist 0x58 (88) : 11 builtins at +44 (Equals/GetHashCode/ToString
#                            inserted FIRST, before SafeCallException)
#   x64     dist 0xB0(176) : as 2009+, pointer-scaled
#
# NOTE: the builtin region is NOT universally vmtSelfPtr+11*PTR -- that holds
# from D3 on, but D2 lacks two metadata pointers and starts at +9*PTR. Hence an
# explicit per-generation table rather than a single formula.

B_D2 = ["DefaultHandler", "NewInstance", "FreeInstance", "Destroy"]
B_D3 = ["SafeCallException"] + B_D2
B_CLASSIC = ["SafeCallException", "AfterConstruction", "BeforeDestruction",
             "Dispatch", "DefaultHandler", "NewInstance", "FreeInstance",
             "Destroy"]
B_UNICODE = ["Equals", "GetHashCode", "ToString"] + B_CLASSIC

# name, selfDist, classNameRel, instSizeRel, parentRel, fieldTableRel,
# intfTableRel, initTableRel, methodTableRel, dynTableRel, typeInfoRel,
# builtinStartRel, auxFirstRel, auxLastRel, builtins
LAYOUTS = [
    dict(name="Delphi 2", dist=13 * PTR,
         classname=6 * PTR, instsize=7 * PTR, parent=8 * PTR,
         fieldtable=3 * PTR, intftable=None, inittable=1 * PTR,
         methodtable=4 * PTR, dyntable=5 * PTR, typeinfo=2 * PTR,
         builtin_start=9 * PTR, aux_first=1 * PTR, aux_last=6 * PTR,
         builtins=B_D2),
    dict(name="Delphi 3", dist=16 * PTR,
         classname=8 * PTR, instsize=9 * PTR, parent=10 * PTR,
         fieldtable=5 * PTR, intftable=1 * PTR, inittable=3 * PTR,
         methodtable=6 * PTR, dyntable=7 * PTR, typeinfo=4 * PTR,
         builtin_start=11 * PTR, aux_first=1 * PTR, aux_last=8 * PTR,
         builtins=B_D3),
    dict(name="Delphi 4-7 / 2005-2007", dist=19 * PTR,
         classname=8 * PTR, instsize=9 * PTR, parent=10 * PTR,
         fieldtable=5 * PTR, intftable=1 * PTR, inittable=3 * PTR,
         methodtable=6 * PTR, dyntable=7 * PTR, typeinfo=4 * PTR,
         builtin_start=11 * PTR, aux_first=1 * PTR, aux_last=8 * PTR,
         builtins=B_CLASSIC),
    dict(name="Delphi 2009+", dist=22 * PTR,
         classname=8 * PTR, instsize=9 * PTR, parent=10 * PTR,
         fieldtable=5 * PTR, intftable=1 * PTR, inittable=3 * PTR,
         methodtable=6 * PTR, dyntable=7 * PTR, typeinfo=4 * PTR,
         builtin_start=11 * PTR, aux_first=1 * PTR, aux_last=8 * PTR,
         builtins=B_UNICODE),
]

SELF_DISTS = [l["dist"] for l in LAYOUTS]


def layout_for(dist):
    for l in LAYOUTS:
        if l["dist"] == dist:
            return l
    return None


def known_distances():
    return ", ".join("%d=%s" % (l["dist"], l["name"]) for l in LAYOUTS)


# D3+ defaults, used only where no layout was resolved
INTFTABLE_REL  = 1 * PTR
INITTABLE_REL  = 3 * PTR
FIELDTABLE_REL = 5 * PTR
METHODTABLE_REL= 6 * PTR
DYNTABLE_REL   = 7 * PTR
CLASSNAME_REL  = 8 * PTR
INSTSIZE_REL   = 9 * PTR
PARENT_REL     = 10 * PTR

CAP_VTBL = 400
CAP_INTF = 200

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
    """base = class reference; dist = measured selfDist. The classname offset
    is generation-dependent (D2 has no IntfTable/AutoTable, so it sits 8 bytes
    earlier), hence the layout lookup rather than a fixed CLASSNAME_REL."""
    if base is None:
        return None
    lay = layout_for(dist)
    rel = lay["classname"] if lay else CLASSNAME_REL
    cn = get_ptr(base.subtract(dist).add(rel))
    return read_shortstring(cn) if cn else None

def resolve_field_class(slot_value, dist):
    v = slot_value
    for _ in range(2):
        nm = classname_at_base(v, dist)
        if nm:
            return nm
        v = get_ptr(v)
        if v is None:
            break
    return None

# --- function helpers --------------------------------------------------------

_stats = {"disasm": 0, "created": 0, "failed": 0}

def ensure_func(addr):
    if not is_code(addr):
        return None
    fn = getFunctionAt(addr)
    if fn is not None:
        return fn
    if getInstructionAt(addr) is None:                 # never disassembled
        try:
            if disassemble(addr):
                _stats["disasm"] += 1
        except Exception as e:
            print("    disasm failed @%s: %s" % (addr, e))
    try:
        fn = createFunction(addr, None)
    except:
        fn = None
    if fn is not None:
        _stats["created"] += 1
    else:
        _stats["failed"] += 1
    return fn

def place_in_ns(fn, ns, fallback_name):
    if fn is None:
        return
    try:
        if fn.getParentNamespace().isGlobal():
            fn.setParentNamespace(ns)
        if fn.getSymbol().getSource() == SourceType.DEFAULT:
            fn.setName(fallback_name, SourceType.USER_DEFINED)
    except Exception as e:
        print("    ns/name failed @%s: %s" % (fn.getEntryPoint(), e))

# --- pass 1: locate VMTs -----------------------------------------------------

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
                    lay = layout_for(dist)
                    name = classname_at_base(p, dist)
                    if name is not None:
                        try:
                            isz = get_dword(a.add(lay["instsize"]))
                        except:
                            isz = 0
                        if PTR <= isz <= 0x1000000 and name not in classes:
                            classes[name] = {"name": name, "base": p,
                                             "self": a, "dist": dist,
                                             "layout": lay,
                                             "size": int(isz), "ns": None}
            a = a.add(PTR)
    return classes

# --- pass 2: stubs + namespaces ----------------------------------------------

def make_stubs(classes):
    for name, c in classes.items():
        try:
            s = StructureDataType(CAT, name, c["size"])
            dtm.addDataType(s, DataTypeConflictHandler.REPLACE_HANDLER)
        except Exception as e:
            print("  stub struct failed %s: %s" % (name, e))
        try:
            c["ns"] = symtab.createClass(gns, name, SourceType.USER_DEFINED)
        except Exception:
            c["ns"] = symtab.getNamespace(name, gns)

# --- published method table (authoritative names) ----------------------------

def parse_methods(c, pubmethods):
    mt = get_ptr(c["self"].add(c["layout"]["methodtable"]))
    if not in_mem(mt):
        return
    try:
        count = get_word(mt)
    except:
        return
    if count == 0 or count > 4000:
        return
    p = mt.add(2)
    for _ in range(count):
        if not in_mem(p):
            break
        size = get_word(p)
        if size < 7:
            break
        addr = get_ptr(p.add(2))
        nm = read_shortstring(p.add(2 + PTR))
        if addr is not None and nm:
            pubmethods[addr.getOffset()] = (c["name"], nm)
            fn = ensure_func(addr)
            if fn is not None:
                try:
                    if fn.getParentNamespace().isGlobal():
                        fn.setParentNamespace(c["ns"])
                    fn.setName(nm, SourceType.USER_DEFINED)  # RTTI name is best
                except Exception as e:
                    print("    method rename failed %s.%s: %s"
                          % (c["name"], nm, e))
        p = p.add(size)

# --- vtable slot lists -------------------------------------------------------

def vtable_slots(c):
    base = c["base"]
    slots = []
    k = 0
    while k < CAP_VTBL:
        v = get_ptr(base.add(k * PTR))
        if not is_code(v):
            break
        slots.append(v)
        k += 1
    return slots

# --- pass 3: inheritance-aware virtual ownership -----------------------------

def parent_name(c):
    par = get_ptr(c["self"].add(c["layout"]["parent"]))
    if par is None or par.getOffset() == 0:
        return None
    return classname_at_base(par, c["dist"])

def assign_virtuals(classes, vt, pubmethods):
    for name, c in classes.items():
        if monitor.isCancelled():
            return
        slots = vt.get(name, [])
        pslots = vt.get(parent_name(c), [])
        for i, addr in enumerate(slots):
            fn = ensure_func(addr)                 # disassemble+create every slot
            if i < len(pslots) and pslots[i].getOffset() == addr.getOffset():
                continue                           # inherited: leave to ancestor
            if addr.getOffset() in pubmethods:
                continue                           # already named by its class
            place_in_ns(fn, c["ns"], "vfunc_%d" % i)

# --- dynamic (message) methods ----------------------------------------------

def parse_dynamic(c):
    dmt = get_ptr(c["self"].add(c["layout"]["dyntable"]))
    if not in_mem(dmt):
        return
    try:
        count = get_word(dmt)
    except:
        return
    if count == 0 or count > 4000:
        return
    sel_base = dmt.add(2)
    addr_base = dmt.add(2 + 2 * count)
    for i in range(count):
        if not in_mem(addr_base.add(i * PTR)):
            break
        sel = get_word(sel_base.add(2 * i))
        addr = get_ptr(addr_base.add(i * PTR))
        fn = ensure_func(addr)
        place_in_ns(fn, c["ns"], "dyn_%d" % sel)

# --- pass 4: assemble structs ------------------------------------------------

def parse_fields(c):
    fields = []
    ft = get_ptr(c["self"].add(c["layout"]["fieldtable"]))
    if not in_mem(ft):
        return fields
    try:
        count = get_word(ft)
    except:
        return fields
    if count == 0 or count > 4000:
        return fields
    classtab = get_ptr(ft.add(2))
    entry = ft.add(2 + PTR)
    for _ in range(count):
        if not in_mem(entry):
            break
        foff = get_dword(entry)
        tidx = get_word(entry.add(4))
        nlen = get_byte(entry.add(6))
        nm = read_shortstring(entry.add(6))
        if nm is None or foff < PTR or foff >= c["size"]:
            break
        cls = None
        if in_mem(classtab) and tidx >= 1:
            # ClassTable: Word Count, then Count entries of ^TClass. Bound the
            # 1-based index against that count so a desynced/garbage typeIndex
            # can't send us reading past the table.
            try:
                ctcount = get_word(classtab)
            except:
                ctcount = 0
            if 1 <= tidx <= ctcount:
                slot = get_ptr(classtab.add(2 + (tidx - 1) * PTR))
                if slot is not None:
                    cls = resolve_field_class(slot, c["dist"])
        fields.append((int(foff), nm, cls))
        entry = entry.add(7 + nlen)
    return fields

def builtin_slots(c):
    """TObject's own virtual methods: the region from vmtParent+PTR up to the
    class reference. These sit at NEGATIVE offsets from the class reference and
    so never appear in the positive-offset walk. Names are version-derived --
    on 2009+ the three added methods come FIRST, so using the classic order
    there would mislabel all 11."""
    lay = c["layout"]
    if lay is None:
        return []
    names = lay["builtins"]
    out = []
    for i, nm in enumerate(names):
        v = get_ptr(c["self"].add(lay["builtin_start"] + PTR * i))
        if is_code(v):
            out.append((nm, v))
    return out


def build_vtbl_struct(c, slots):
    builtins = builtin_slots(c)
    if not slots and not builtins:
        return None
    vt = StructureDataType(VCAT, c["name"] + "__vtbl", 0)
    used = {}
    for (nm, v) in builtins:
        fn = ensure_func(v)
        place_in_ns(fn, c["ns"], nm)
        used[nm] = True
        try:
            vt.add(PointerDataType(), PTR, nm, "TObject builtin -> " + str(v))
        except Exception:
            pass
    for i, v in enumerate(slots):
        fn = getFunctionAt(v)
        nm = fn.getName() if fn is not None else ("vfunc_%d" % i)
        if nm in used:
            nm = "%s_%d" % (nm, i)
        used[nm] = True
        try:
            vt.add(PointerDataType(), PTR, nm, "-> " + str(v))
        except Exception:
            vt.add(PointerDataType(), PTR, "vfunc_%d" % i, str(v))
    try:
        return dtm.addDataType(vt, DataTypeConflictHandler.REPLACE_HANDLER)
    except Exception as e:
        print("  vtbl add failed %s: %s" % (c["name"], e))
        return None

def assemble(classes, vt):
    for name, c in classes.items():
        if monitor.isCancelled():
            return
        vtbl = build_vtbl_struct(c, vt.get(name, []))
        st = dtm.getDataType(CAT, name)
        if st is None:
            continue
        try:
            vptr = PointerDataType(vtbl) if vtbl is not None else PointerDataType()
            st.replaceAtOffset(0, vptr, PTR, "VMT", "vtable pointer")
        except Exception as e:
            print("  vmt field failed %s: %s" % (name, e))
        for (foff, fname, fcls) in parse_fields(c):
            if foff + PTR > c["size"]:
                continue
            fdt = None
            if fcls is not None:
                child = dtm.getDataType(CAT, fcls)
                if child is None:
                    # The field's class is named but wasn't recovered (declared
                    # in another module, or not yet processed). Forward-declare
                    # it so the field still gets a meaningful named type rather
                    # than a bare void*.
                    try:
                        child = dtm.addDataType(
                            StructureDataType(CAT, fcls, 0),
                            DataTypeConflictHandler.KEEP_HANDLER)
                    except Exception:
                        child = None
                if child is not None:
                    fdt = PointerDataType(child)
            if fdt is None:
                fdt = PointerDataType()
            try:
                st.replaceAtOffset(foff, fdt, PTR, fname,
                                   ("-> " + fcls) if fcls else None)
            except Exception as e:
                print("    field failed %s.%s@%d: %s" % (name, fname, foff, e))

# --- interfaces --------------------------------------------------------------

def format_guid(a):
    try:
        d1 = get_dword(a); d2 = get_word(a.add(4)); d3 = get_word(a.add(6))
        t = [get_byte(a.add(8 + i)) for i in range(8)]
        return "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}" % (
            d1, d2, d3, t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7])
    except:
        return None

def create_intf_funcs(c, vtbl):
    if not in_mem(vtbl):
        return
    names0 = ["QueryInterface", "AddRef", "Release"]
    k = 0
    while k < CAP_INTF:
        v = get_ptr(vtbl.add(k * PTR))
        if not is_code(v):
            break
        fn = ensure_func(v)
        nm = names0[k] if k < 3 else ("imethod_%d" % k)
        place_in_ns(fn, c["ns"], nm)
        k += 1

def report_interfaces(classes):
    print("----- implemented interfaces (vmtIntfTable) -----")
    any_found = False
    for name, c in sorted(classes.items()):
        it = get_ptr(c["self"].add(c["layout"]["intftable"])) \
             if c["layout"]["intftable"] is not None else None
        if not in_mem(it):
            continue
        try:
            ecount = get_dword(it)
        except:
            continue
        if ecount == 0 or ecount > 256:
            continue
        for stride in (16 + PTR + 4, 16 + PTR + 8):
            ok = True
            ep = it.add(4)
            rows = []
            for _ in range(ecount):
                if not in_mem(ep):
                    ok = False
                    break
                guid = format_guid(ep)
                vtbl = get_ptr(ep.add(16))
                ioff = get_dword(ep.add(16 + PTR))
                if guid is None:
                    ok = False
                    break
                rows.append((guid, ioff, vtbl))
                ep = ep.add(stride)
            if ok:
                for (guid, ioff, vtbl) in rows:
                    any_found = True
                    print("  %-28s %s  @+%d" % (name, guid, ioff))
                    if in_mem(vtbl):
                        try:
                            createLabel(vtbl, "IntfVtbl_%s_%s"
                                        % (name, guid[1:9]), True)
                        except:
                            pass
                        create_intf_funcs(c, vtbl)
                break
    if not any_found:
        print("  (none)")
    print("  -> run DelphiIID.py to name these GUIDs")

# --- driver ------------------------------------------------------------------

print("[Delphi class recovery v2] pointer size = %d" % PTR)
classes = scan_vmts()
print("VMTs found: %d" % len(classes))
make_stubs(classes)

pubmethods = {}
for _, c in classes.items():
    parse_methods(c, pubmethods)

vt = {}
for name, c in classes.items():
    vt[name] = vtable_slots(c)

assign_virtuals(classes, vt, pubmethods)
for _, c in classes.items():
    parse_dynamic(c)

assemble(classes, vt)
gens = {}
for _n, _c in classes.items():
    _k = _c["layout"]["name"]
    gens[_k] = gens.get(_k, 0) + 1
if len(gens) > 1:
    print("WARNING: mixed VMT layouts detected %s -- one set is probably being "
          "misread; verify a class of each kind by hand" % (gens,))
elif gens:
    _name = list(gens.keys())[0]
    _lay = [l for l in LAYOUTS if l["name"] == _name][0]
    print("Delphi generation: %s (vmtSelfPtr distance %d, %d built-in methods, "
          "%d class(es))" % (_name, _lay["dist"], len(_lay["builtins"]),
                             gens[_name]))

report_interfaces(classes)
print("VMT-referenced code: %d newly disassembled, %d functions created, "
      "%d create-failures." % (_stats["disasm"], _stats["created"],
                               _stats["failed"]))
print("Done. VMT targets promoted to functions; virtual/dynamic/interface "
      "methods placed in class namespaces. See /Delphi in the Data Type "
      "Manager and the Symbol Tree.")
