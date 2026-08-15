/* Delphi string literal analyzer.
 *
 * Delphi long strings (AnsiString / UnicodeString) are refcounted and carry a
 * StrRec header at NEGATIVE offsets from the pointer the program actually
 * holds. Ghidra's generic string analyzer sees only the character data and
 * misses the header entirely, so the length/refcount/codepage stay untyped and
 * the literal boundaries are guesses.
 *
 * A compile-time literal is never freed, so its refCount field is -1
 * (0xFFFFFFFF). That -1 is the anchor this analyzer scans for:
 *
 *   Unicode (D2009+)          Classic (<= D2007)
 *   -12 codePage   (Word)     -8  refCount (Integer) == -1
 *   -10 elemSize   (Word)     -4  length   (Integer)
 *    -8 refCount   (int) -1    0  char data (1 byte/char) + NUL
 *    -4 length     (int)
 *     0 UTF-16 data + NUL
 *
 * For each candidate the length field is validated against the actual data
 * (correct terminator, printable content) before anything is created, so a
 * stray -1 dword cannot produce a bogus string.
 */
package delphi.analyzer;

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class DelphiStringAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Delphi Strings";
	private static final String DESCRIPTION =
		"Finds Delphi refcounted string literals by their StrRec header (refCount == -1) " +
			"and creates correctly-typed, correctly-bounded string data plus a header " +
			"structure. Handles both classic AnsiString (8-byte header) and UnicodeString " +
			"(12-byte header with codePage/elemSize).";

	private static final String OPT_LABEL = "Create labels for string literals";
	private static final String OPT_MAXLEN = "Maximum string length";

	private boolean createLabels = true;
	private int maxLength = 0x10000;

	private static final CategoryPath CAT = new CategoryPath("/Delphi");

	public DelphiStringAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// After references so we do not fight reference-driven data creation,
		// and in the DATA stage where string creation belongs.
		setPriority(AnalysisPriority.DATA_ANALYSIS);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return DelphiVmt.looksLikeDelphi(program, 3);
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPT_LABEL, createLabels, null,
			"Create a label at each recovered string literal.");
		options.registerOption(OPT_MAXLEN, maxLength, null,
			"Reject candidates whose declared length exceeds this.");
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		createLabels = options.getBoolean(OPT_LABEL, createLabels);
		maxLength = options.getInt(OPT_MAXLEN, maxLength);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {

		Memory mem = program.getMemory();
		Listing listing = program.getListing();
		int created = 0;

		monitor.setMessage("Delphi: scanning for string literals");
		for (MemoryBlock block : mem.getBlocks()) {
			monitor.checkCancelled();
			if (!block.isInitialized() || block.isExecute() == false && !block.isRead()) {
				continue;
			}
			Address a = block.getStart();
			Address end = block.getEnd();
			while (a.compareTo(end) <= 0) {
				monitor.checkCancelled();
				try {
					if ((mem.getInt(a) & 0xFFFFFFFFL) == 0xFFFFFFFFL) {
						// a is a candidate refCount field
						if (tryCreate(program, listing, a, true)) {
							created++;
						}
						else if (tryCreate(program, listing, a, false)) {
							created++;
						}
					}
				}
				catch (MemoryAccessException e) {
					// unreadable: move on
				}
				try {
					a = a.add(4);
				}
				catch (AddressOutOfBoundsException e) {
					break;
				}
			}
		}
		if (created > 0) {
			log.appendMsg(NAME, "created " + created + " string literal(s)");
		}
		return created > 0;
	}

	/**
	 * @param unicode true to test the 12-byte UnicodeString header, false for
	 *                the 8-byte classic AnsiString header
	 */
	private boolean tryCreate(Program program, Listing listing, Address refCountAddr,
			boolean unicode) {
		try {
			Memory mem = program.getMemory();
			int length = mem.getInt(refCountAddr.add(4));
			if (length <= 0 || length > maxLength) {
				return false;
			}

			int charSize = unicode ? 2 : 1;
			Address data = refCountAddr.add(8);
			Address header = unicode ? refCountAddr.subtract(4) : refCountAddr;

			if (unicode) {
				int elemSize = mem.getShort(refCountAddr.subtract(2)) & 0xFFFF;
				if (elemSize != 2) {
					return false;   // not a UnicodeString header
				}
			}

			// Validate: the declared length must land exactly on a terminator,
			// and the content must be plausible text. This is what stops a
			// stray 0xFFFFFFFF dword from producing a bogus string.
			long bytes = (long) length * charSize;
			Address terminator = data.add(bytes);
			if (!DelphiVmt.inMemory(program, terminator)) {
				return false;
			}
			if (unicode) {
				if ((mem.getShort(terminator) & 0xFFFF) != 0) {
					return false;
				}
			}
			else if ((mem.getByte(terminator) & 0xFF) != 0) {
				return false;
			}
			int printable = 0;
			for (int i = 0; i < Math.min(length, 64); i++) {
				int c = unicode ? (mem.getShort(data.add((long) i * 2)) & 0xFFFF)
						: (mem.getByte(data.add(i)) & 0xFF);
				if (c == 0) {
					return false;   // embedded NUL before the declared end
				}
				if (c == 9 || c == 10 || c == 13 || (c >= 0x20 && c < 0x7F) || c > 0xA0) {
					printable++;
				}
			}
			if (printable < Math.min(length, 64) * 3 / 4) {
				return false;
			}

			// Do not stomp on anything already defined.
			if (listing.getDefinedDataAt(data) != null) {
				return false;
			}

			DataTypeManager dtm = program.getDataTypeManager();
			StructureDataType rec =
				new StructureDataType(CAT, unicode ? "UStrRec" : "LStrRec", 0);
			if (unicode) {
				rec.add(WordDataType.dataType, "codePage", null);
				rec.add(WordDataType.dataType, "elemSize", null);
			}
			rec.add(IntegerDataType.dataType, "refCount", "-1 for literals");
			rec.add(IntegerDataType.dataType, "length", null);
			DataType recDt = dtm.addDataType(rec, DataTypeConflictHandler.KEEP_HANDLER);

			listing.clearCodeUnits(header, terminator, false);
			listing.createData(header, recDt);
			DataType strDt = unicode ? new UnicodeDataType() : new StringDataType();
			listing.createData(data, strDt, (int) bytes + charSize);

			if (createLabels) {
				try {
					String preview = previewOf(program, data, length, unicode);
					program.getSymbolTable()
							.createLabel(data, (unicode ? "u_" : "s_") + preview,
								SourceType.ANALYSIS);
				}
				catch (Exception e) {
					// label collision is not fatal
				}
			}
			return true;
		}
		catch (Exception e) {
			return false;
		}
	}

	private String previewOf(Program program, Address data, int length, boolean unicode)
			throws MemoryAccessException {
		StringBuilder sb = new StringBuilder();
		Memory mem = program.getMemory();
		for (int i = 0; i < Math.min(length, 24); i++) {
			int c = unicode ? (mem.getShort(data.add((long) i * 2)) & 0xFFFF)
					: (mem.getByte(data.add(i)) & 0xFF);
			sb.append((c >= 0x30 && c < 0x7F) ? (char) c : '_');
		}
		return sb.toString();
	}
}
