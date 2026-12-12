/* Ghidrelphi product version.
 *
 * NOTE: this is deliberately separate from the extension.properties "version"
 * field. That field MUST stay @extversion@, which buildExtension.gradle
 * substitutes with the GHIDRA version:
 *
 *     String version = "${ghidra_version}"
 *     filter (ReplaceTokens, tokens: [extversion: version])
 *
 * Ghidra's Extensions dialog compares that field against the running Ghidra
 * version and shows the extension in red when they differ, so putting a
 * product version like "0.2" there would make Ghidrelphi permanently appear
 * incompatible. The product version lives here (and in the properties
 * description text) instead.
 */
package delphi.analyzer;

public final class Ghidrelphi {

	/** Ghidrelphi's own release version, independent of the Ghidra version. */
	public static final String VERSION = "0.2.2";

	public static final String NAME = "Ghidrelphi";

	/** e.g. "Ghidrelphi 0.2" -- for log lines and window subtitles. */
	public static String banner() {
		return NAME + " " + VERSION;
	}

	private Ghidrelphi() {
		// constants only
	}
}
