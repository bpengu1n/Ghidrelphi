/* Convert a packed FID database (.fidb) into a raw one (.fidbf).
 *
 * WHY THIS MATTERS FOR PACKAGING
 *   Ghidra discovers FID databases two different ways:
 *
 *     user-added   .fidb   packed   -- registered in per-user Preferences,
 *                                      must be added by hand via
 *                                      Tools > Function ID > Choose active FidDbs
 *     delivered    .fidbf  raw      -- auto-discovered at startup by
 *                                      FidFileManager.findDeliveredFidFiles(),
 *                                      which calls
 *                                      Application.findFilesByExtensionInApplication(
 *                                          FID_RAW_DATABASE_FILE_EXTENSION)
 *
 *   The auto-discovery scan looks for ".fidbf" ONLY. So a .fidb dropped into
 *   an extension is invisible, while a .fidbf inside an installed module's
 *   data/ directory is registered automatically with no user action at all.
 *   FidDB confirms the split: fidFile.isInstalled() ? openRawDatabaseFile()
 *   : openPackedDatabase().
 *
 *   Hence: build with the packed .fidb (it is the writable form), then convert
 *   with this script and ship the .fidbf inside the extension.
 *
 * USAGE
 *   GUI      : run, pick input .fidb then output .fidbf
 *   headless : -postScript ConvertFidbToRaw.java <in.fidb> <out.fidbf>
 *
 * @category Delphi
 */

import java.io.File;

import db.DBHandle;
import ghidra.app.script.GhidraScript;
import ghidra.framework.store.db.PackedDatabase;
import ghidra.util.task.TaskMonitor;

public class ConvertFidbToRaw extends GhidraScript {

	@Override
	protected void run() throws Exception {

		File in;
		File out;

		String[] args = getScriptArgs();
		if (args != null && args.length >= 2) {
			in = new File(args[0]);
			out = new File(args[1]);
			println("[fidb2raw] headless: " + in + " -> " + out);
		}
		else {
			in = askFile("Packed FID database to convert (.fidb)", "Select");
			out = askFile("Output raw FID database (.fidbf)", "Save");
		}

		if (!in.isFile()) {
			println("[fidb2raw] ERROR: input does not exist: " + in);
			return;
		}
		String outPath = out.getAbsolutePath();
		if (!outPath.toLowerCase().endsWith(".fidbf")) {
			outPath = outPath + ".fidbf";
			out = new File(outPath);
			println("[fidb2raw] note: output renamed to " + out.getName() +
				" -- auto-discovery only scans for .fidbf");
		}
		if (out.exists() && !out.delete()) {
			println("[fidb2raw] ERROR: could not overwrite " + out);
			return;
		}

		PackedDatabase pdb = null;
		DBHandle handle = null;
		try {
			println("[fidb2raw] opening packed database ...");
			pdb = PackedDatabase.getPackedDatabase(in, TaskMonitor.DUMMY);
			handle = pdb.open(TaskMonitor.DUMMY);

			println("[fidb2raw] writing raw database ...");
			// associateWithNewFile=false: leave the handle bound to the packed
			// original, we only want a copy written out in raw form.
			handle.saveAs(out, false, monitor);

			println("[fidb2raw] wrote " + out.getAbsolutePath() +
				" (" + out.length() + " bytes)");
			println("[fidb2raw] place this in your extension's data/ directory; " +
				"Ghidra will auto-register it at startup.");
		}
		finally {
			if (handle != null) {
				try {
					handle.close();
				}
				catch (Exception e) {
					// ignore
				}
			}
			if (pdb != null) {
				try {
					pdb.dispose();
				}
				catch (Exception e) {
					// ignore
				}
			}
		}
	}
}
