/* Delphi VMT layout knowledge, shared by the analyzers.
 *
 * Offsets cross-checked against ImNotAVirus/delphi_ninja constants.py and
 * against real IDR knowledge bases (syskb5/7/2005/2007/2009/2010).
 */
package delphi.analyzer;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;

public class DelphiVmt {

	/** Names of TObject's own virtual methods, per generation. */
	public static final String[] B_D2 =
		{ "DefaultHandler", "NewInstance", "FreeInstance", "Destroy" };
	public static final String[] B_D3 =
		{ "SafeCallException", "DefaultHandler", "NewInstance", "FreeInstance", "Destroy" };
	public static final String[] B_CLASSIC = { "SafeCallException", "AfterConstruction",
		"BeforeDestruction", "Dispatch", "DefaultHandler", "NewInstance", "FreeInstance",
		"Destroy" };
	public static final String[] B_UNICODE = { "Equals", "GetHashCode", "ToString",
		"SafeCallException", "AfterConstruction", "BeforeDestruction", "Dispatch",
		"DefaultHandler", "NewInstance", "FreeInstance", "Destroy" };

	/**
	 * One Delphi generation's VMT layout. All offsets are relative to the
	 * metadata block start (the vmtSelfPtr slot), in bytes.
	 *
	 * The distance between the metadata block and the class-reference value
	 * stored there IS the generation marker -- measured per class, never
	 * assumed. Note Delphi 2 lacks IntfTable/AutoTable, so its fields sit
	 * 8 bytes (2 pointers) earlier than every later generation's; that is why
	 * this is an explicit table and not a single formula.
	 */
	public static class Layout {
		public final String name;
		public final int selfDist;
		public final int intfTable;      // -1 when absent (Delphi 2)
		public final int initTable;
		public final int typeInfo;
		public final int fieldTable;
		public final int methodTable;
		public final int dynTable;
		public final int className;
		public final int instanceSize;
		public final int parent;
		public final int builtinStart;
		public final String[] builtins;

		Layout(String name, int ptr, int selfMult, int intfMult, int initMult, int typeMult,
				int fieldMult, int methodMult, int dynMult, int nameMult, int sizeMult,
				int parentMult, int builtinMult, String[] builtins) {
			this.name = name;
			this.selfDist = selfMult * ptr;
			this.intfTable = intfMult < 0 ? -1 : intfMult * ptr;
			this.initTable = initMult * ptr;
			this.typeInfo = typeMult * ptr;
			this.fieldTable = fieldMult * ptr;
			this.methodTable = methodMult * ptr;
			this.dynTable = dynMult * ptr;
			this.className = nameMult * ptr;
			this.instanceSize = sizeMult * ptr;
			this.parent = parentMult * ptr;
			this.builtinStart = builtinMult * ptr;
			this.builtins = builtins;
		}
	}

	public static Layout[] layouts(int ptr) {
		return new Layout[] {
			//            name          ptr  self intf init type fld meth dyn name size par builtin
			new Layout("Delphi 2", ptr, 13, -1, 1, 2, 3, 4, 5, 6, 7, 8, 9, B_D2),
			new Layout("Delphi 3", ptr, 16, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, B_D3),
			new Layout("Delphi 4-7 / 2005-2007", ptr, 19, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11,
				B_CLASSIC),
			new Layout("Delphi 2009+", ptr, 22, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, B_UNICODE),
		};
	}

	public static Layout layoutFor(int ptr, long selfDist) {
		for (Layout l : layouts(ptr)) {
			if (l.selfDist == selfDist) {
				return l;
			}
		}
		return null;
	}

	// ---- memory helpers ------------------------------------------------------

	public static long readPointer(Program p, Address a) throws MemoryAccessException {
		if (p.getDefaultPointerSize() == 4) {
			return p.getMemory().getInt(a) & 0xFFFFFFFFL;
		}
		return p.getMemory().getLong(a);
	}

	public static boolean inMemory(Program p, Address a) {
		if (a == null) {
			return false;
		}
		MemoryBlock b = p.getMemory().getBlock(a);
		return b != null && b.isInitialized();
	}

	public static boolean isCode(Program p, Address a) {
		if (a == null) {
			return false;
		}
		MemoryBlock b = p.getMemory().getBlock(a);
		return b != null && b.isInitialized() && b.isExecute();
	}

	/** Reads a Delphi ShortString (length byte + printable chars). */
	public static String readShortString(Program p, Address a) {
		if (!inMemory(p, a)) {
			return null;
		}
		try {
			Memory mem = p.getMemory();
			int n = mem.getByte(a) & 0xFF;
			if (n < 1 || n > 255) {
				return null;
			}
			StringBuilder sb = new StringBuilder(n);
			for (int i = 0; i < n; i++) {
				int c = mem.getByte(a.add(1 + i)) & 0xFF;
				if (c < 0x20 || c > 0x7E) {
					return null;
				}
				sb.append((char) c);
			}
			return sb.toString();
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return null;
		}
	}

	/**
	 * Tests whether {@code addr} is a VMT metadata block: the pointer stored
	 * there must equal addr + selfDist for a known generation, and both the
	 * class name and instance size must be plausible.
	 *
	 * @return the matching layout, or null
	 */
	public static Layout probe(Program p, Address addr) {
		try {
			long v = readPointer(p, addr);
			long dist = v - addr.getOffset();
			if (dist <= 0 || dist > 0x200) {
				return null;
			}
			Layout l = layoutFor(p.getDefaultPointerSize(), dist);
			if (l == null) {
				return null;
			}
			Address namePtr = p.getAddressFactory()
					.getDefaultAddressSpace()
					.getAddress(readPointer(p, addr.add(l.className)));
			if (readShortString(p, namePtr) == null) {
				return null;
			}
			long size = p.getMemory().getInt(addr.add(l.instanceSize)) & 0xFFFFFFFFL;
			if (size < p.getDefaultPointerSize() || size > 0x1000000) {
				return null;
			}
			return l;
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return null;
		}
	}

	public static Address toAddr(Program p, long off) {
		return p.getAddressFactory().getDefaultAddressSpace().getAddress(off);
	}

	/**
	 * Quick whole-program test for "does this look like Delphi at all".
	 * Stops as soon as enough VMTs are found, so it is cheap on non-Delphi
	 * programs too (they simply never accumulate hits).
	 */
	public static boolean looksLikeDelphi(Program p, int needed) {
		int ptr = p.getDefaultPointerSize();
		int found = 0;
		for (MemoryBlock block : p.getMemory().getBlocks()) {
			if (!block.isInitialized()) {
				continue;
			}
			Address a = block.getStart();
			Address end = block.getEnd();
			while (a.compareTo(end) > 0 == false) {
				if (probe(p, a) != null) {
					if (++found >= needed) {
						return true;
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
		return false;
	}
}
