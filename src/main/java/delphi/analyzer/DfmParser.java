/* Binary Delphi Form Module (DFM) parser.
 *
 * Delphi stores form descriptions as RT_RCDATA resources whose stream begins
 * with the magic "TPF0" (TPF1 in newer releases). The stream is a recursive
 * component tree, written by TWriter / read by TReader:
 *
 *   stream  := "TPF0" object
 *   object  := [prefix] ClassName ObjectName property* 0x00 object* 0x00
 *   prefix  := byte >= 0xF0   -- low nibble is TFilerFlags:
 *                                  ffInherited=1 ffChildPos=2 ffInline=4
 *                                and if ffChildPos, a typed integer follows
 *   property:= PropName value
 *
 * ClassName / ObjectName / PropName are ShortStrings (length byte + chars).
 * Each value begins with a TValueType byte; see the VA_* constants below for
 * the full set and its encodings.
 *
 * The two things that matter most for RE:
 *   - vaIdent values on On* properties are EVENT HANDLER METHOD NAMES, which
 *     tie a control to a published method in the form class's method table.
 *   - vaBinary values are embedded files (icons, images, scripts, payloads).
 */
package delphi.analyzer;

import java.io.UnsupportedEncodingException;
import java.util.ArrayList;
import java.util.List;

public class DfmParser {

	public static final byte[] MAGIC_TPF0 = { 'T', 'P', 'F', '0' };
	public static final byte[] MAGIC_TPF1 = { 'T', 'P', 'F', '1' };

	// TValueType, in Classes.pas declaration order (ordinal == wire byte)
	public static final int VA_NULL = 0, VA_LIST = 1, VA_INT8 = 2, VA_INT16 = 3,
			VA_INT32 = 4, VA_EXTENDED = 5, VA_STRING = 6, VA_IDENT = 7, VA_FALSE = 8,
			VA_TRUE = 9, VA_BINARY = 10, VA_SET = 11, VA_LSTRING = 12, VA_NIL = 13,
			VA_COLLECTION = 14, VA_SINGLE = 15, VA_CURRENCY = 16, VA_DATE = 17,
			VA_WSTRING = 18, VA_INT64 = 19, VA_UTF8STRING = 20, VA_DOUBLE = 21;

	// TFilerFlags
	public static final int FF_INHERITED = 1, FF_CHILDPOS = 2, FF_INLINE = 4;

	/** One property: a name plus a decoded value. */
	public static class DfmProperty {
		public final String name;
		public final DfmValue value;

		DfmProperty(String name, DfmValue value) {
			this.name = name;
			this.value = value;
		}

		@Override
		public String toString() {
			return name + " = " + value;
		}
	}

	/** A decoded property value. */
	public static class DfmValue {
		public final int type;
		/** Rendered form, as it would appear in a text .dfm. */
		public final String text;
		/** Raw bytes for vaBinary, else null. */
		public final byte[] binary;
		/** Element values for vaList / vaSet / vaCollection, else null. */
		public final List<DfmValue> items;

		DfmValue(int type, String text, byte[] binary, List<DfmValue> items) {
			this.type = type;
			this.text = text;
			this.binary = binary;
			this.items = items;
		}

		public boolean isIdent() {
			return type == VA_IDENT;
		}

		public boolean isBinary() {
			return type == VA_BINARY;
		}

		@Override
		public String toString() {
			return text;
		}
	}

	/** One component in the form tree. */
	public static class DfmObject {
		public String className;
		public String name;
		public int flags;
		public int childPos = -1;
		public final List<DfmProperty> properties = new ArrayList<>();
		public final List<DfmObject> children = new ArrayList<>();
		public DfmObject parent;

		/** Event handler bindings on this component: property name -> method name. */
		public List<DfmProperty> events() {
			List<DfmProperty> out = new ArrayList<>();
			for (DfmProperty p : properties) {
				// An event is an identifier-valued property naming a method.
				// The On* convention covers the standard VCL events; identifier
				// values on other properties are enum members (alClient etc),
				// which is why the name check is required as well.
				if (p.value.isIdent() && p.name.length() > 2 && p.name.startsWith("On")) {
					out.add(p);
				}
			}
			return out;
		}

		/** Properties holding embedded binary blobs. */
		public List<DfmProperty> binaries() {
			List<DfmProperty> out = new ArrayList<>();
			for (DfmProperty p : properties) {
				if (p.value.isBinary()) {
					out.add(p);
				}
			}
			return out;
		}

		public boolean hasEventDeep() {
			if (!events().isEmpty()) {
				return true;
			}
			for (DfmObject c : children) {
				if (c.hasEventDeep()) {
					return true;
				}
			}
			return false;
		}

		public boolean hasBinaryDeep() {
			if (!binaries().isEmpty()) {
				return true;
			}
			for (DfmObject c : children) {
				if (c.hasBinaryDeep()) {
					return true;
				}
			}
			return false;
		}

		@Override
		public String toString() {
			return (name == null || name.isEmpty() ? "(unnamed)" : name) + ": " + className;
		}
	}

	// ---- cursor --------------------------------------------------------------

	private final byte[] buf;
	private int pos;

	private DfmParser(byte[] buf, int pos) {
		this.buf = buf;
		this.pos = pos;
	}

	private int u8() {
		return buf[pos++] & 0xFF;
	}

	private int peek() {
		return buf[pos] & 0xFF;
	}

	private int i16() {
		int v = (buf[pos] & 0xFF) | ((buf[pos + 1] & 0xFF) << 8);
		pos += 2;
		return (short) v;
	}

	private int i32() {
		int v = (buf[pos] & 0xFF) | ((buf[pos + 1] & 0xFF) << 8) |
			((buf[pos + 2] & 0xFF) << 16) | ((buf[pos + 3] & 0xFF) << 24);
		pos += 4;
		return v;
	}

	private long i64() {
		long v = 0;
		for (int i = 0; i < 8; i++) {
			v |= ((long) (buf[pos + i] & 0xFF)) << (8 * i);
		}
		pos += 8;
		return v;
	}

	private String shortString() {
		int n = u8();
		String s = str(pos, n, "ISO-8859-1");
		pos += n;
		return s;
	}

	private String str(int off, int len, String enc) {
		try {
			return new String(buf, off, len, enc);
		}
		catch (UnsupportedEncodingException e) {
			return new String(buf, off, len);
		}
	}

	// ---- values --------------------------------------------------------------

	private DfmValue value() {
		int t = u8();
		switch (t) {
			case VA_NULL:
				return new DfmValue(t, "", null, null);
			case VA_INT8:
				return new DfmValue(t, Integer.toString((byte) u8()), null, null);
			case VA_INT16:
				return new DfmValue(t, Integer.toString(i16()), null, null);
			case VA_INT32:
				return new DfmValue(t, Integer.toString(i32()), null, null);
			case VA_INT64:
				return new DfmValue(t, Long.toString(i64()), null, null);
			case VA_EXTENDED: {
				// 80-bit x87 long double; render the raw bytes rather than
				// pretending Java can represent it exactly.
				StringBuilder sb = new StringBuilder("extended:0x");
				for (int i = 9; i >= 0; i--) {
					sb.append(String.format("%02X", buf[pos + i] & 0xFF));
				}
				pos += 10;
				return new DfmValue(t, sb.toString(), null, null);
			}
			case VA_SINGLE:
				return new DfmValue(t, Float.toString(Float.intBitsToFloat(i32())), null, null);
			case VA_DOUBLE:
			case VA_DATE:
				return new DfmValue(t, Double.toString(Double.longBitsToDouble(i64())), null,
					null);
			case VA_CURRENCY:
				return new DfmValue(t, Double.toString(i64() / 10000.0), null, null);
			case VA_STRING:
				return new DfmValue(t, "'" + shortString() + "'", null, null);
			case VA_LSTRING: {
				int n = i32();
				String s = str(pos, n, "ISO-8859-1");
				pos += n;
				return new DfmValue(t, "'" + s + "'", null, null);
			}
			case VA_UTF8STRING: {
				int n = i32();
				String s = str(pos, n, "UTF-8");
				pos += n;
				return new DfmValue(t, "'" + s + "'", null, null);
			}
			case VA_WSTRING: {
				int n = i32();             // count of UTF-16 units
				String s = str(pos, n * 2, "UTF-16LE");
				pos += n * 2;
				return new DfmValue(t, "'" + s + "'", null, null);
			}
			case VA_IDENT:
				return new DfmValue(t, shortString(), null, null);
			case VA_FALSE:
				return new DfmValue(t, "False", null, null);
			case VA_TRUE:
				return new DfmValue(t, "True", null, null);
			case VA_NIL:
				return new DfmValue(t, "nil", null, null);
			case VA_BINARY: {
				int n = i32();
				byte[] b = new byte[Math.max(0, n)];
				System.arraycopy(buf, pos, b, 0, b.length);
				pos += n;
				return new DfmValue(t, "{ " + b.length + " bytes }", b, null);
			}
			case VA_SET: {
				// sequence of ShortString idents, terminated by a zero length
				List<DfmValue> items = new ArrayList<>();
				StringBuilder sb = new StringBuilder("[");
				while (true) {
					String s = shortString();
					if (s.isEmpty()) {
						break;
					}
					if (items.size() > 0) {
						sb.append(", ");
					}
					sb.append(s);
					items.add(new DfmValue(VA_IDENT, s, null, null));
				}
				sb.append("]");
				return new DfmValue(t, sb.toString(), null, items);
			}
			case VA_LIST: {
				List<DfmValue> items = new ArrayList<>();
				StringBuilder sb = new StringBuilder("(");
				while (peek() != VA_NULL) {
					DfmValue v = value();
					if (items.size() > 0) {
						sb.append(" ");
					}
					sb.append(v.text);
					items.add(v);
				}
				u8();                       // consume the terminator
				sb.append(")");
				return new DfmValue(t, sb.toString(), null, items);
			}
			case VA_COLLECTION: {
				List<DfmValue> items = new ArrayList<>();
				StringBuilder sb = new StringBuilder("<");
				while (peek() != VA_NULL) {
					// an item may be preceded by a typed integer position
					if (peek() == VA_INT8 || peek() == VA_INT16 || peek() == VA_INT32) {
						value();
					}
					StringBuilder item = new StringBuilder("item");
					while (peek() != VA_NULL) {
						String pname = shortString();
						DfmValue pv = value();
						item.append(" ").append(pname).append(" = ").append(pv.text);
					}
					u8();                   // end of this item's properties
					item.append(" end");
					items.add(new DfmValue(VA_COLLECTION, item.toString(), null, null));
					sb.append(item);
				}
				u8();                       // end of collection
				sb.append(">");
				return new DfmValue(t, sb.toString(), null, items);
			}
			default:
				throw new IllegalStateException(
					String.format("unknown TValueType 0x%02X at offset %d", t, pos - 1));
		}
	}

	// ---- objects -------------------------------------------------------------

	private DfmObject object() {
		DfmObject o = new DfmObject();

		if (peek() >= 0xF0) {
			int p = u8();
			o.flags = p & 0x0F;
			if ((o.flags & FF_CHILDPOS) != 0) {
				DfmValue v = value();
				try {
					o.childPos = Integer.parseInt(v.text);
				}
				catch (NumberFormatException e) {
					o.childPos = -1;
				}
			}
		}

		o.className = shortString();
		o.name = shortString();

		while (peek() != 0) {
			String pname = shortString();
			DfmValue pv = value();
			o.properties.add(new DfmProperty(pname, pv));
		}
		u8();                               // end of properties

		while (peek() != 0) {
			DfmObject child = object();
			child.parent = o;
			o.children.add(child);
		}
		u8();                               // end of children

		return o;
	}

	/**
	 * Parse a DFM stream starting at {@code offset} (which must point at the
	 * "TPF0"/"TPF1" magic).
	 *
	 * @return the root object, or null if this is not a DFM stream
	 * @throws Exception if the stream is malformed partway through
	 */
	public static DfmObject parse(byte[] data, int offset) throws Exception {
		if (!isMagicAt(data, offset)) {
			return null;
		}
		DfmParser p = new DfmParser(data, offset + 4);
		return p.object();
	}

	/** How many bytes the parsed stream consumed, for sizing/labelling. */
	public static int parsedLength(byte[] data, int offset) {
		try {
			DfmParser p = new DfmParser(data, offset + 4);
			p.object();
			return p.pos - offset;
		}
		catch (Exception e) {
			return -1;
		}
	}

	public static boolean isMagicAt(byte[] data, int off) {
		if (off < 0 || off + 4 > data.length) {
			return false;
		}
		return (data[off] == 'T' && data[off + 1] == 'P' && data[off + 2] == 'F' &&
			(data[off + 3] == '0' || data[off + 3] == '1'));
	}

	// ---- rendering -----------------------------------------------------------

	/** Render as a text .dfm, the format Delphi's convert.exe produces. */
	public static String toText(DfmObject o) {
		StringBuilder sb = new StringBuilder();
		render(o, sb, 0, true);
		return sb.toString();
	}

	private static void render(DfmObject o, StringBuilder sb, int depth, boolean root) {
		String pad = "  ".repeat(depth);
		String kw = "object";
		if ((o.flags & FF_INHERITED) != 0) {
			kw = "inherited";
		}
		else if ((o.flags & FF_INLINE) != 0) {
			kw = "inline";
		}
		sb.append(pad).append(kw).append(' ');
		if (o.name != null && !o.name.isEmpty()) {
			sb.append(o.name).append(": ");
		}
		sb.append(o.className).append('\n');
		for (DfmProperty p : o.properties) {
			sb.append(pad).append("  ").append(p.name).append(" = ")
					.append(p.value.text).append('\n');
		}
		for (DfmObject c : o.children) {
			render(c, sb, depth + 1, false);
		}
		sb.append(pad).append("end\n");
	}
}
