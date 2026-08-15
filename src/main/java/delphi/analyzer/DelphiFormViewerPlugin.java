/* Delphi Form Viewer plugin.
 *
 * Registers a dockable component provider, so the form tree behaves like any
 * other Ghidra window (Symbol Table, Function Graph, ...): it appears under
 * Window > Delphi Forms, can be docked/floated/stacked, remembers its position
 * in the tool, and follows the active program automatically.
 *
 * This supersedes the standalone DelphiFormViewer.java script, which had to
 * open a bare JFrame that Ghidra knew nothing about.
 */
package delphi.analyzer;

import ghidra.app.CorePluginPackage;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.services.GoToService;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;

//@formatter:off
@PluginInfo(
	status = PluginStatus.STABLE,
	packageName = CorePluginPackage.NAME,
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "Delphi Form (DFM) Viewer",
	description = "Displays an interactive tree of the Delphi form resources (TPF0 " +
		"streams) embedded in the program: components, properties, event handlers and " +
		"embedded binaries. Clicking an event navigates to its handler function; " +
		"clicking a form navigates to its VMT. Embedded binaries can be extracted and " +
		"forms exported as text .dfm.",
	servicesRequired = { GoToService.class }
)
//@formatter:on
public class DelphiFormViewerPlugin extends ProgramPlugin {

	private DelphiFormProvider provider;

	public DelphiFormViewerPlugin(PluginTool tool) {
		super(tool);
	}

	@Override
	protected void init() {
		provider = new DelphiFormProvider(this);
	}

	@Override
	protected void programActivated(Program program) {
		if (provider != null) {
			provider.setProgram(program);
		}
	}

	@Override
	protected void programDeactivated(Program program) {
		if (provider != null) {
			provider.setProgram(null);
		}
	}

	@Override
	protected void dispose() {
		if (provider != null) {
			provider.dispose();
			provider = null;
		}
	}

	GoToService getGoToService() {
		return tool.getService(GoToService.class);
	}
}
