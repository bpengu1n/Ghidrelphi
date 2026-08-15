# Delphi / COM IID matcher for Ghidra
# ------------------------------------------------------------------------------
# Scans initialized memory for well-known interface GUIDs (stored as 16-byte
# little-endian TGUIDs), labels each hit IID_<name>, applies a GUID data type,
# and comments every reference site -- so QueryInterface/vtbl[0] arguments and
# vmtIntfTable entries get named with the interface being negotiated.
#
# Extend KNOWN with IIDs pulled from the target's own type library.
# Jython 2.7 or Ghidrathon.
# @category Delphi
# ------------------------------------------------------------------------------

mem = currentProgram.getMemory()
monitor = getMonitor()
listing = currentProgram.getListing()

KNOWN = {
    "IUnknown":                  "{00000000-0000-0000-C000-000000000046}",
    "IClassFactory":             "{00000001-0000-0000-C000-000000000046}",
    "IMalloc":                   "{00000002-0000-0000-C000-000000000046}",
    "IMarshal":                  "{00000003-0000-0000-C000-000000000046}",
    "IStream":                   "{0000000C-0000-0000-C000-000000000046}",
    "IStorage":                  "{0000000B-0000-0000-C000-000000000046}",
    "IPersist":                  "{0000010C-0000-0000-C000-000000000046}",
    "IPersistStream":            "{00000109-0000-0000-C000-000000000046}",
    "IDispatch":                 "{00020400-0000-0000-C000-000000000046}",
    "ITypeInfo":                 "{00020401-0000-0000-C000-000000000046}",
    "ITypeLib":                  "{00020402-0000-0000-C000-000000000046}",
    "IEnumVARIANT":              "{00020404-0000-0000-C000-000000000046}",
    "ISequentialStream":         "{0C733A30-2A1C-11CE-ADE5-00AA0044773D}",
    "IErrorInfo":                "{1CF2B120-547D-101B-8E65-08002B2BD119}",
    "ISupportErrorInfo":         "{DF0B3D60-548F-101B-8E65-08002B2BD119}",
    "IProvideClassInfo":         "{B196B283-BAB4-101A-B69C-00AA00341D07}",
    "IConnectionPoint":          "{B196B286-BAB4-101A-B69C-00AA00341D07}",
    "IConnectionPointContainer": "{B196B284-BAB4-101A-B69C-00AA00341D07}",
    # Delphi RTL: IInterface shares IUnknown's IID; IInvokable is its own:
    "IInvokable":                "{E28B1858-EC86-4559-8FCD-6B4F824151ED}",
}

def guid_to_membytes(g):
    parts = g.strip("{}").split("-")
    d1 = int(parts[0], 16)
    d2 = int(parts[1], 16)
    d3 = int(parts[2], 16)
    tail = parts[3] + parts[4]                      # 16 hex chars, as-written
    b = [d1 & 0xff, (d1 >> 8) & 0xff, (d1 >> 16) & 0xff, (d1 >> 24) & 0xff,
         d2 & 0xff, (d2 >> 8) & 0xff,
         d3 & 0xff, (d3 >> 8) & 0xff]
    for i in range(0, 16, 2):
        b.append(int(tail[i:i + 2], 16))
    return b                                         # 16 little-endian bytes

try:
    import jarray                       # Jython (Ghidra's built-in interpreter)
    def jbytes(vals):
        return jarray.array([v if v < 128 else v - 256 for v in vals], "b")
except ImportError:
    def jbytes(vals):                   # Ghidrathon / CPython: Jep converts bytes
        return bytes(vals)

def apply_guid_type(addr):
    try:
        from ghidra.program.model.data import GuidDataType
        try:
            clearListing(addr, addr.add(15))
        except:
            pass
        createData(addr, GuidDataType())
    except:
        pass

def comment_refs(addr, name):
    n = 0
    for ref in getReferencesTo(addr):
        src = ref.getFromAddress()
        try:
            setPreComment(src, "IID_" + name)
        except:
            pass
        fn = getFunctionContaining(src)
        where = fn.getName() if fn is not None else str(src)
        print("      ref in %s" % where)
        n += 1
    return n

def scan_one(name, patt):
    hits = 0
    jb = jbytes(patt)
    for block in mem.getBlocks():
        if not block.isInitialized():
            continue
        a = block.getStart()
        end = block.getEnd()
        while True:
            if monitor.isCancelled():
                return hits
            found = mem.findBytes(a, jb, None, True, monitor)
            if found is None or found.compareTo(end) > 0:
                break
            createLabel(found, "IID_" + name, True)
            apply_guid_type(found)
            print("  %-28s %s" % (name, found))
            comment_refs(found, name)
            hits += 1
            a = found.add(1)
    return hits

print("[Delphi IID matcher] scanning for %d known interface GUIDs" % len(KNOWN))
total = 0
for name, g in sorted(KNOWN.items()):
    total += scan_one(name, guid_to_membytes(g))
print("Done. %d IID occurrence(s) labeled and cross-referenced." % total)
