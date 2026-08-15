/* Delphi RTTI / VMT analyzer.
 *
 * Scans for Delphi VMT metadata blocks, and for each class recovers:
 *   - the class name (ShortString at vmtClassName)
 *   - an instance struct sized to vmtInstanceSize, with published fields
 *     typed from the field table's ClassTable
 *   - a vtable struct
 *   - TObject's built-in virtual methods (at NEGATIVE offsets from the class
 *     reference -- invisible to a forward walk) plus the class's own
 *     user-declared virtuals
 *   - published methods from vmtMethodTable, named and namespaced
 *
 * Runs BEFORE the Function ID analyzer so the functions it creates from
 * vtables exist for FID to hash.
 */
package delphi.analyzer;

import java.util.*;

import delphi.analyzer.DelphiVmt.Layout;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class DelphiRttiAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Delphi RTTI / VMT";
	private static final String DESCRIPTION =
		"Recovers Delphi classes from VMT metadata: instance structs with published " +
			"fields, vtable structs, and named virtual/published methods placed in class " +
			"namespaces. Detects the Delphi generation per class from the vmtSelfPtr " +
			"distance (D2 / D3 / D4-2007 / 2009+).";

	private static final String OPT_CREATE_FUNCS = "Create functions from vtable slots";
	private static final String OPT_CREATE_STRUCTS = "Create instance and vtable structs";
	private static final String OPT_NAMESPACE = "Place methods in class namespaces";

	private boolean createFunctions = true;
	private boolean createStructs = true;
	private boolean useNamespaces = true;

	private static final CategoryPath CAT = new CategoryPath("/Delphi");
	private static final CategoryPath VCAT = new CategoryPath("/Delphi/vtbl");

	public DelphiRttiAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// Before FID so vtable-only functions exist to be hashed, but after
		// normal function analysis so we are not fighting the disassembler.
		setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		// Cheap structural test: a couple of valid VMT metadata blocks.
		// Deliberately NOT keyed on the compiler spec -- Ghidra's PE loader
		// only sometimes identifies Delphi (it keys on e_lfanew == 0x100, a
		// CODE section, or the Borland DOS stub), and plenty of real Delphi
		// binaries load as 'windows'.
		return DelphiVmt.looksLikeDelphi(program, 3);
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPT_CREATE_FUNCS, createFunctions, null,
			"Disassemble and create functions at vtable slot targets.");
		options.registerOption(OPT_CREATE_STRUCTS, createStructs, null,
			"Create <Class> and <Class>VT structures in the data type manager.");
		options.registerOption(OPT_NAMESPACE, useNamespaces, null,
			"Place recovered methods in a namespace named after their class.");
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		createFunctions = options.getBoolean(OPT_CREATE_FUNCS, createFunctions);
		createStructs = options.getBoolean(OPT_CREATE_STRUCTS, createStructs);
		useNamespaces = options.getBoolean(OPT_NAMESPACE, useNamespaces);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {

		int ptr = program.getDefaultPointerSize();
		Map<String, Integer> generations = new LinkedHashMap<>();
		List<Address> vmts = new ArrayList<>();
		Map<Address, Layout> layoutOf = new HashMap<>();

		monitor.setMessage("Delphi: scanning for VMTs");
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			monitor.checkCancelled();
			if (!block.isInitialized()) {
				continue;
			}
			Address a = block.getStart();
			Address end = block.getEnd();
			while (a.compareTo(end) <= 0) {
				monitor.checkCancelled();
				Layout l = DelphiVmt.probe(program, a);
				if (l != null) {
					vmts.add(a);
					layoutOf.put(a, l);
					generations.merge(l.name, 1, Integer::sum);
				}
				try {
					a = a.add(ptr);
				}
				catch (AddressOutOfBoundsException e) {
					break;
				}
			}
		}

		if (vmts.isEmpty()) {
			return false;
		}

		if (generations.size() > 1) {
			log.appendMsg(NAME, "WARNING: mixed VMT layouts detected " + generations +
				" -- one set is probably being misread");
		}
		else {
			Map.Entry<String, Integer> only = generations.entrySet().iterator().next();
			log.appendMsg(NAME, Ghidrelphi.banner() + " -- generation: " + only.getKey() +
				" (" + only.getValue() + " classes)");
		}

		monitor.initialize(vmts.size());
		monitor.setMessage("Delphi: recovering classes");
		int recovered = 0;
		for (Address vmt : vmts) {
			monitor.checkCancelled();
			monitor.incrementProgress(1);
			if (processClass(program, vmt, layoutOf.get(vmt), log)) {
				recovered++;
			}
		}
		log.appendMsg(NAME, "recovered " + recovered + " class(es)");
		return true;
	}

	private boolean processClass(Program program, Address vmt, Layout layout, MessageLog log) {
		try {
			long vt = DelphiVmt.readPointer(program, vmt);
			Address namePtr =
				DelphiVmt.toAddr(program, DelphiVmt.readPointer(program, vmt.add(layout.className)));
			String className = DelphiVmt.readShortString(program, namePtr);
			if (className == null) {
				return false;
			}

			SymbolTable st = program.getSymbolTable();
			try {
				program.getSymbolTable()
						.createLabel(vmt, "VMT_" + className, SourceType.ANALYSIS);
			}
			catch (Exception e) {
				// label collisions are not fatal
			}

			Namespace ns = null;
			if (useNamespaces) {
				try {
					ns = st.getNamespace(className, program.getGlobalNamespace());
					if (ns == null) {
						ns = st.createClass(program.getGlobalNamespace(), className,
							SourceType.ANALYSIS);
					}
				}
				catch (Exception e) {
					ns = null;
				}
			}

			int instanceSize =
				(int) (program.getMemory().getInt(vmt.add(layout.instanceSize)) & 0xFFFFFFFFL);

			StructureDataType vtbl = new StructureDataType(VCAT, className + "VT", 0);

			// TObject's own virtuals: NEGATIVE offsets from the class reference,
			// so a forward walk never sees them. Names/count are layout-driven --
			// on 2009+ Equals/GetHashCode/ToString come FIRST, and D2/D3 have
			// fewer builtins entirely.
			for (int i = 0; i < layout.builtins.length; i++) {
				Address slot = vmt.add(layout.builtinStart + (long) i * program
						.getDefaultPointerSize());
				addSlot(program, vtbl, ns, slot, layout.builtins[i]);
			}

			// The class's own virtuals, walked forward from the class reference.
			// Delphi records no method count, so stop at the first slot that
			// does not resolve to code -- that means we have run into whichever
			// structure the linker placed after the method array.
			long cap = methodArrayBound(program, vmt, vt, layout);
			int idx = 0;
			for (long p = vt; p < cap; p += program.getDefaultPointerSize(), idx++) {
				if (!addSlot(program, vtbl, ns, DelphiVmt.toAddr(program, p), null)) {
					break;
				}
			}

			// Published methods carry real names.
			applyMethodTable(program, vmt, layout, ns);

			if (createStructs) {
				DataTypeManager dtm = program.getDataTypeManager();
				DataType vtblDt = dtm.addDataType(vtbl, DataTypeConflictHandler.REPLACE_HANDLER);
				StructureDataType base = new StructureDataType(CAT, className, 0);
				if (instanceSize >= program.getDefaultPointerSize() &&
					instanceSize <= 0x1000000) {
					base.growStructure(instanceSize);
					base.replaceAtOffset(0, dtm.getPointer(vtblDt),
						program.getDefaultPointerSize(), "vt", "Virtual Function Table");
					applyFieldTable(program, vmt, layout, base, instanceSize);
				}
				else {
					base.add(dtm.getPointer(vtblDt), "vt", "Virtual Function Table");
				}
				dtm.addDataType(base, DataTypeConflictHandler.REPLACE_HANDLER);
			}
			return true;
		}
		catch (Exception e) {
			return false;
		}
	}

	/** Nearest metadata pointer after vt bounds the method array (defensive cap only). */
	private long methodArrayBound(Program program, Address vmt, long vt, Layout layout) {
		long bound = vt + 200L * program.getDefaultPointerSize();
		int[] rels = { layout.intfTable, layout.initTable, layout.typeInfo, layout.fieldTable,
			layout.methodTable, layout.dynTable, layout.className };
		for (int rel : rels) {
			if (rel < 0) {
				continue;
			}
			try {
				long v = DelphiVmt.readPointer(program, vmt.add(rel));
				if (v > vt && v < bound) {
					bound = v;
				}
			}
			catch (Exception e) {
				// unreadable field: other fields / the cap still apply
			}
		}
		return bound;
	}

	/** Resolve one vtable slot to a function; returns false if it is not code. */
	private boolean addSlot(Program program, StructureDataType vtbl, Namespace ns, Address slot,
			String preferredName) {
		try {
			long off = DelphiVmt.readPointer(program, slot);
			Address ep = DelphiVmt.toAddr(program, off);
			if (!DelphiVmt.isCode(program, ep)) {
				return false;
			}
			Function f = program.getFunctionManager().getFunctionAt(ep);
			if (f == null && createFunctions) {
				// createFunction silently fails on bytes that were never
				// disassembled -- and vtable-only methods, reached solely by
				// indirect dispatch, are usually in exactly that state.
				if (program.getListing().getInstructionAt(ep) == null) {
					ghidra.app.cmd.disassemble.DisassembleCommand cmd =
						new ghidra.app.cmd.disassemble.DisassembleCommand(ep, null, true);
					cmd.applyTo(program);
				}
				ghidra.app.cmd.function.CreateFunctionCmd fc =
					new ghidra.app.cmd.function.CreateFunctionCmd(ep);
				fc.applyTo(program);
				f = program.getFunctionManager().getFunctionAt(ep);
			}
			if (f == null) {
				return false;
			}
			if (ns != null && f.getParentNamespace().isGlobal()) {
				try {
					f.setParentNamespace(ns);
				}
				catch (Exception e) {
					// keep going; naming is cosmetic
				}
			}
			if (preferredName != null && f.getSymbol().getSource() == SourceType.DEFAULT) {
				try {
					f.setName(preferredName, SourceType.ANALYSIS);
				}
				catch (Exception e) {
					// ignore
				}
			}
			vtbl.add(new PointerDataType(), program.getDefaultPointerSize(), f.getName(),
				null);
			return true;
		}
		catch (Exception e) {
			return false;
		}
	}

	/** vmtMethodTable: Word Count, then {Word size; Pointer addr; ShortString name}. */
	private void applyMethodTable(Program program, Address vmt, Layout layout, Namespace ns) {
		try {
			Address mt = DelphiVmt.toAddr(program,
				DelphiVmt.readPointer(program, vmt.add(layout.methodTable)));
			if (!DelphiVmt.inMemory(program, mt)) {
				return;
			}
			int count = program.getMemory().getShort(mt) & 0xFFFF;
			if (count == 0 || count > 4000) {
				return;
			}
			Address p = mt.add(2);
			int ptr = program.getDefaultPointerSize();
			for (int i = 0; i < count; i++) {
				int size = program.getMemory().getShort(p) & 0xFFFF;
				if (size < 7) {
					return;
				}
				Address ep = DelphiVmt.toAddr(program, DelphiVmt.readPointer(program, p.add(2)));
				String nm = DelphiVmt.readShortString(program, p.add(2 + ptr));
				if (nm != null && DelphiVmt.isCode(program, ep)) {
					Function f = program.getFunctionManager().getFunctionAt(ep);
					if (f != null) {
						try {
							if (ns != null && f.getParentNamespace().isGlobal()) {
								f.setParentNamespace(ns);
							}
							f.setName(nm, SourceType.ANALYSIS);
						}
						catch (Exception e) {
							// ignore
						}
					}
				}
				p = p.add(size);
			}
		}
		catch (Exception e) {
			// no method table
		}
	}

	/**
	 * vmtFieldTable: Word Count; Pointer ClassTable; then per field
	 * {Cardinal offset; Word typeIndex; ShortString name}. typeIndex is a
	 * 1-based index into ClassTable, which lets each field be typed as a
	 * pointer to its own declared class rather than a bare void*.
	 */
	private void applyFieldTable(Program program, Address vmt, Layout layout,
			StructureDataType base, int instanceSize) {
		try {
			Address ft = DelphiVmt.toAddr(program,
				DelphiVmt.readPointer(program, vmt.add(layout.fieldTable)));
			if (!DelphiVmt.inMemory(program, ft)) {
				return;
			}
			Memory mem = program.getMemory();
			int count = mem.getShort(ft) & 0xFFFF;
			if (count == 0 || count > 4000) {
				return;
			}
			int ptr = program.getDefaultPointerSize();
			Address classTable = DelphiVmt.toAddr(program, DelphiVmt.readPointer(program, ft.add(2)));
			Address entry = ft.add(2 + ptr);
			DataTypeManager dtm = program.getDataTypeManager();

			for (int i = 0; i < count; i++) {
				long foff = mem.getInt(entry) & 0xFFFFFFFFL;
				int typeIndex = mem.getShort(entry.add(4)) & 0xFFFF;
				int nameLen = mem.getByte(entry.add(6)) & 0xFF;
				String nm = DelphiVmt.readShortString(program, entry.add(6));
				if (nm == null || foff < ptr || foff >= instanceSize) {
					return;   // desync: stop rather than write garbage
				}
				String fieldClass = resolveFieldClass(program, classTable, typeIndex, layout);
				DataType fdt = null;
				if (fieldClass != null) {
					DataType child = dtm.getDataType(CAT, fieldClass);
					if (child == null) {
						child = dtm.addDataType(new StructureDataType(CAT, fieldClass, 0),
							DataTypeConflictHandler.KEEP_HANDLER);
					}
					fdt = dtm.getPointer(child);
				}
				if (fdt == null) {
					fdt = new PointerDataType();
				}
				try {
					base.replaceAtOffset((int) foff, fdt, ptr, nm,
						fieldClass != null ? ("-> " + fieldClass) : null);
				}
				catch (Exception e) {
					// field would not fit; skip it
				}
				entry = entry.add(7 + nameLen);
			}
		}
		catch (Exception e) {
			// no field table
		}
	}

	private String resolveFieldClass(Program program, Address classTable, int typeIndex,
			Layout layout) {
		if (!DelphiVmt.inMemory(program, classTable) || typeIndex < 1) {
			return null;
		}
		try {
			int n = program.getMemory().getShort(classTable) & 0xFFFF;
			if (typeIndex > n) {
				return null;
			}
			int ptr = program.getDefaultPointerSize();
			long v = DelphiVmt.readPointer(program, classTable.add(2 + (long) (typeIndex - 1) * ptr));
			for (int deref = 0; deref < 2; deref++) {
				Address cand = DelphiVmt.toAddr(program, v);
				if (!DelphiVmt.inMemory(program, cand)) {
					return null;
				}
				Address meta = cand.subtract(layout.selfDist);
				if (DelphiVmt.inMemory(program, meta)) {
					String nm = DelphiVmt.readShortString(program,
						DelphiVmt.toAddr(program,
							DelphiVmt.readPointer(program, meta.add(layout.className))));
					if (nm != null) {
						return nm;
					}
				}
				v = DelphiVmt.readPointer(program, cand);
			}
		}
		catch (Exception e) {
			// unresolved is fine
		}
		return null;
	}
}
