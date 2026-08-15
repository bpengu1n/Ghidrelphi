/* Delphi Form Module (DFM) analyzer.
 *
 * Finds the form descriptions Delphi embeds as RT_RCDATA resources, parses
 * them, and -- the part that actually matters for RE -- wires each control's
 * event handlers to the corresponding published method in the form class.
 *
 * WHAT IT DOES
 *   1. scans initialized memory for "TPF0"/"TPF1" stream magic
 *   2. parses each stream into a component tree
 *   3. labels the stream DFM_<FormClass> and attaches the rendered text .dfm
 *      as a plate comment
 *   4. for every On* event (a vaIdent value naming a method), finds that
 *      method in the form class's published method table and:
 *        - renames it <FormClass>.<Handler> if it is still a default name
 *        - places it in the form class namespace
 *        - comments it with the control that triggers it, e.g.
 *          "DFM: Button1: TButton.OnClick"
 *      This turns an anonymous FUN_ into "the code that runs when the user
 *      clicks Button1", which is usually the fastest way into a GUI program's
 *      real logic.
 *
 * Runs after the RTTI analyzer so the method tables it depends on have already
 * been parsed.
 */
package delphi.analyzer;

import java.util.*;

import delphi.analyzer.DfmParser.DfmObject;
import delphi.analyzer.DfmParser.DfmProperty;
import delphi.analyzer.DelphiVmt.Layout;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class DelphiDfmAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Delphi DFM (forms)";
	private static final String DESCRIPTION =
		"Finds Delphi form resources (TPF0 streams), parses the component tree, and binds " +
			"each control's On* event handlers to the matching published method -- naming " +
			"and commenting them with the control that triggers them.";

	private static final String OPT_COMMENT_DFM = "Attach form text as a comment";
	private static final String OPT_BIND_EVENTS = "Bind event handlers to methods";
	private static final String OPT_RENAME = "Rename handlers to Class.Handler";

	private boolean commentDfm = true;
	private boolean bindEvents = true;
	private boolean renameHandlers = true;

	public DelphiDfmAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// After the RTTI analyzer: event binding reads the method tables it
		// parses, and the handlers themselves may be functions it created.
		setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return DelphiVmt.looksLikeDelphi(program, 3);
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPT_COMMENT_DFM, commentDfm, null,
			"Attach the rendered text .dfm as a plate comment on the resource.");
		options.registerOption(OPT_BIND_EVENTS, bindEvents, null,
			"Comment each event handler with the control and event that reach it.");
		options.registerOption(OPT_RENAME, renameHandlers, null,
			"Rename default-named handlers to <FormClass>.<HandlerName>.");
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		commentDfm = options.getBoolean(OPT_COMMENT_DFM, commentDfm);
		bindEvents = options.getBoolean(OPT_BIND_EVENTS, bindEvents);
		renameHandlers = options.getBoolean(OPT_RENAME, renameHandlers);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {

		List<Address> hits = findDfmStreams(program, monitor);
		if (hits.isEmpty()) {
			return false;
		}

		// method name -> function, per form class, built from the VMT method tables
		Map<String, Map<String, Function>> methodsByClass = collectPublishedMethods(program,
			monitor);

		int forms = 0, bound = 0, blobs = 0;
		for (Address addr : hits) {
			monitor.checkCancelled();
			try {
				byte[] data = readTo(program, addr, 0x200000);
				if (data == null) {
					continue;
				}
				DfmObject root = DfmParser.parse(data, 0);
				if (root == null) {
					continue;
				}
				forms++;

				try {
					program.getSymbolTable().createLabel(addr,
						"DFM_" + sanitize(root.className), SourceType.ANALYSIS);
				}
				catch (Exception e) {
					// label collision is not fatal
				}

				if (commentDfm) {
					String text = DfmParser.toText(root);
					if (text.length() > 8000) {
						text = text.substring(0, 8000) + "\n... (truncated)";
					}
					program.getListing().setComment(addr, CodeUnit.PLATE_COMMENT, text);
				}

				Map<String, Function> classMethods = methodsByClass.get(root.className);
				List<String> unresolved = new ArrayList<>();
				if (bindEvents) {
					bound += bindTree(program, root, root.className, classMethods, unresolved);
				}
				blobs += countBinaries(root);

				log.appendMsg(NAME, String.format(
					"%s at %s: %d component(s), %d event(s), %d embedded blob(s)%s",
					root.className, addr, countComponents(root), countEvents(root),
					countBinaries(root),
					unresolved.isEmpty() ? ""
							: "  [unresolved handlers: " + String.join(", ", unresolved) + "]"));
			}
			catch (Exception e) {
				log.appendMsg(NAME, "parse failed at " + addr + ": " + e.getMessage());
			}
		}

		log.appendMsg(NAME, String.format(
			Ghidrelphi.banner() + " -- %d form(s), %d handler(s) bound, %d embedded blob(s). " +
				"Run the DelphiFormViewer script for the interactive tree.",
			forms, bound, blobs));
		return forms > 0;
	}

	// ---- discovery -----------------------------------------------------------

	/**
	 * Scan for stream magic rather than walking the PE resource directory:
	 * this finds forms whether or not the resource section was loaded, and
	 * also catches DFMs in packed/appended data.
	 */
	private List<Address> findDfmStreams(Program program, TaskMonitor monitor)
			throws CancelledException {
		List<Address> out = new ArrayList<>();
		Memory mem = program.getMemory();
		for (MemoryBlock block : mem.getBlocks()) {
			monitor.checkCancelled();
			if (!block.isInitialized()) {
				continue;
			}
			Address a = block.getStart();
			Address end = block.getEnd();
			while (a.compareTo(end) <= 0) {
				monitor.checkCancelled();
				try {
					if ((mem.getByte(a) & 0xFF) == 'T' &&
						(mem.getByte(a.add(1)) & 0xFF) == 'P' &&
						(mem.getByte(a.add(2)) & 0xFF) == 'F') {
						int d = mem.getByte(a.add(3)) & 0xFF;
						if (d == '0' || d == '1') {
							out.add(a);
						}
					}
				}
				catch (Exception e) {
					break;
				}
				try {
					a = a.add(1);
				}
				catch (AddressOutOfBoundsException e) {
					break;
				}
			}
		}
		return out;
	}

	private byte[] readTo(Program program, Address addr, int max) {
		try {
			MemoryBlock block = program.getMemory().getBlock(addr);
			if (block == null) {
				return null;
			}
			long avail = block.getEnd().subtract(addr) + 1;
			int n = (int) Math.min(avail, max);
			byte[] b = new byte[n];
			program.getMemory().getBytes(addr, b);
			return b;
		}
		catch (Exception e) {
			return null;
		}
	}

	// ---- published method lookup --------------------------------------------

	/** class name -> (method name -> function), from every VMT's method table. */
	private Map<String, Map<String, Function>> collectPublishedMethods(Program program,
			TaskMonitor monitor) throws CancelledException {
		Map<String, Map<String, Function>> out = new HashMap<>();
		int ptr = program.getDefaultPointerSize();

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
					try {
						Address namePtr = DelphiVmt.toAddr(program,
							DelphiVmt.readPointer(program, a.add(l.className)));
						String cls = DelphiVmt.readShortString(program, namePtr);
						if (cls != null) {
							Map<String, Function> m = readMethodTable(program, a, l);
							if (!m.isEmpty()) {
								out.put(cls, m);
							}
						}
					}
					catch (Exception e) {
						// skip this VMT
					}
				}
				try {
					a = a.add(ptr);
				}
				catch (AddressOutOfBoundsException e) {
					break;
				}
			}
		}
		return out;
	}

	private Map<String, Function> readMethodTable(Program program, Address vmt, Layout layout) {
		Map<String, Function> out = new HashMap<>();
		try {
			Address mt = DelphiVmt.toAddr(program,
				DelphiVmt.readPointer(program, vmt.add(layout.methodTable)));
			if (!DelphiVmt.inMemory(program, mt)) {
				return out;
			}
			int count = program.getMemory().getShort(mt) & 0xFFFF;
			if (count == 0 || count > 4000) {
				return out;
			}
			int ptr = program.getDefaultPointerSize();
			Address p = mt.add(2);
			for (int i = 0; i < count; i++) {
				int size = program.getMemory().getShort(p) & 0xFFFF;
				if (size < 7) {
					break;
				}
				Address ep = DelphiVmt.toAddr(program, DelphiVmt.readPointer(program, p.add(2)));
				String nm = DelphiVmt.readShortString(program, p.add(2 + ptr));
				if (nm != null && DelphiVmt.isCode(program, ep)) {
					Function f = program.getFunctionManager().getFunctionAt(ep);
					if (f == null) {
						f = program.getFunctionManager().getFunctionContaining(ep);
					}
					if (f != null) {
						out.put(nm, f);
					}
				}
				p = p.add(size);
			}
		}
		catch (Exception e) {
			// no usable method table
		}
		return out;
	}

	// ---- event binding -------------------------------------------------------

	private int bindTree(Program program, DfmObject o, String formClass,
			Map<String, Function> classMethods, List<String> unresolved) {
		int n = 0;
		for (DfmProperty ev : o.events()) {
			String handler = ev.value.text;
			Function f = classMethods == null ? null : classMethods.get(handler);
			if (f == null) {
				unresolved.add(handler);
				continue;
			}
			String who = String.format("DFM: %s: %s.%s",
				(o.name == null || o.name.isEmpty()) ? "(form)" : o.name,
				o.className, ev.name);
			try {
				String existing = program.getListing().getComment(CodeUnit.PLATE_COMMENT,
					f.getEntryPoint());
				if (existing == null || !existing.contains(who)) {
					program.getListing().setComment(f.getEntryPoint(), CodeUnit.PLATE_COMMENT,
						existing == null ? who : existing + "\n" + who);
				}
			}
			catch (Exception e) {
				// comment failure is cosmetic
			}
			if (renameHandlers && f.getSymbol().getSource() == SourceType.DEFAULT) {
				try {
					f.setName(formClass + "." + handler, SourceType.ANALYSIS);
				}
				catch (Exception e) {
					// name collision: leave it
				}
			}
			n++;
		}
		for (DfmObject c : o.children) {
			n += bindTree(program, c, formClass, classMethods, unresolved);
		}
		return n;
	}

	// ---- counting ------------------------------------------------------------

	private int countComponents(DfmObject o) {
		int n = 1;
		for (DfmObject c : o.children) {
			n += countComponents(c);
		}
		return n;
	}

	private int countEvents(DfmObject o) {
		int n = o.events().size();
		for (DfmObject c : o.children) {
			n += countEvents(c);
		}
		return n;
	}

	private int countBinaries(DfmObject o) {
		int n = o.binaries().size();
		for (DfmObject c : o.children) {
			n += countBinaries(c);
		}
		return n;
	}

	private static String sanitize(String s) {
		return s.replaceAll("[^A-Za-z0-9_]", "_");
	}
}
