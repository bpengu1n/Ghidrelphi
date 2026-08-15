/* Dockable Delphi Form Viewer pane.
 *
 * Appears under Window > Delphi Forms, docks like any other Ghidra provider,
 * and follows the active program.
 *
 * Visual conventions mirror ESET's DelphiHelper Delphi Form Viewer:
 *   BOLD   -- this component (or something beneath it) has an event handler
 *   BLUE   -- the event itself; click to jump to the handler function
 *   GREEN  -- an embedded binary lives here; click a green leaf after
 *             extracting to see where it was written
 *   root   -- click a form to jump to that form's VMT
 */
package delphi.analyzer;

import java.awt.*;
import java.awt.event.*;
import java.io.File;
import java.io.FileOutputStream;
import java.util.*;
import java.util.List;

import javax.swing.*;
import javax.swing.tree.*;

import delphi.analyzer.DfmParser.DfmObject;
import delphi.analyzer.DfmParser.DfmProperty;
import docking.WindowPosition;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.Msg;
import ghidra.util.task.TaskLauncher;

public class DelphiFormProvider extends ComponentProviderAdapter {

	private static final String TITLE = "Delphi Forms";
	private static final String SUBTITLE = Ghidrelphi.banner();

	private final DelphiFormViewerPlugin plugin;
	private JPanel mainPanel;
	private JTree tree;
	private JLabel status;
	private JButton extractButton;
	private JButton exportButton;
	private JButton refreshButton;

	private Program program;
	private final List<Object[]> forms = new ArrayList<>();      // {Address, DfmObject}
	private final Map<String, String> extracted = new HashMap<>();
	private File extractDir;

	public DelphiFormProvider(DelphiFormViewerPlugin plugin) {
		super(plugin.getTool(), TITLE, plugin.getName());
		this.plugin = plugin;

		// Appears under Window > Delphi Forms; grouped so any future Delphi
		// windows stack together.
		setWindowMenuGroup("Delphi");
		setDefaultWindowPosition(WindowPosition.WINDOW);
		buildPanel();
		addToTool();
	}

	// ---- UI ------------------------------------------------------------------

	private void buildPanel() {
		mainPanel = new JPanel(new BorderLayout());

		DefaultMutableTreeNode empty =
			new DefaultMutableTreeNode(new NodeInfo("(no program)"));
		tree = new JTree(new DefaultTreeModel(empty));
		tree.setRootVisible(true);
		tree.setCellRenderer(new FormTreeRenderer());
		tree.addMouseListener(new MouseAdapter() {
			@Override
			public void mouseClicked(MouseEvent e) {
				navigateFromClick(e);
			}
		});

		status = new JLabel(" ");
		status.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));

		refreshButton = new JButton("Scan for forms");
		refreshButton.addActionListener(a -> rescan());
		extractButton = new JButton("Extract embedded files");
		extractButton.addActionListener(a -> doExtract());
		exportButton = new JButton("Export .dfm text");
		exportButton.addActionListener(a -> doExport());

		JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
		buttons.add(refreshButton);
		buttons.add(extractButton);
		buttons.add(exportButton);

		mainPanel.add(status, BorderLayout.NORTH);
		mainPanel.add(new JScrollPane(tree), BorderLayout.CENTER);
		mainPanel.add(buttons, BorderLayout.SOUTH);

		setButtonsEnabled(false);
	}

	private void setButtonsEnabled(boolean b) {
		extractButton.setEnabled(b);
		exportButton.setEnabled(b);
		refreshButton.setEnabled(program != null);
	}

	@Override
	public JComponent getComponent() {
		return mainPanel;
	}

	public void dispose() {
		removeFromTool();
	}

	// ---- program lifecycle ---------------------------------------------------

	public void setProgram(Program p) {
		this.program = p;
		forms.clear();
		extracted.clear();
		tree.setModel(new DefaultTreeModel(new DefaultMutableTreeNode(
			new NodeInfo(p == null ? "(no program)" : p.getName()))));
		setButtonsEnabled(false);
		if (p == null) {
			status.setText(" ");
			return;
		}
		extractDir = new File(extractRoot(), "_extracted_" + p.getName());
		status.setText(SUBTITLE + " -- press \"Scan for forms\" to parse the DFM resources in " +
			p.getName());
	}

	/**
	 * Scanning every byte of the program for the stream magic is slow enough to
	 * be worth a task monitor, so it runs off the Swing thread.
	 */
	private void rescan() {
		if (program == null) {
			return;
		}
		final Program p = program;
		status.setText("Scanning " + p.getName() + " for Delphi form resources ...");
		setButtonsEnabled(false);

		TaskLauncher.launchModal("Scanning for Delphi forms", monitor -> {
			List<Object[]> found = new ArrayList<>();
			Memory mem = p.getMemory();
			try {
				for (MemoryBlock block : mem.getBlocks()) {
					if (monitor.isCancelled()) {
						break;
					}
					if (!block.isInitialized()) {
						continue;
					}
					monitor.setMessage("scanning " + block.getName());
					Address a = block.getStart();
					Address end = block.getEnd();
					while (a.compareTo(end) <= 0) {
						if (monitor.isCancelled()) {
							break;
						}
						try {
							if ((mem.getByte(a) & 0xFF) == 'T' &&
								(mem.getByte(a.add(1)) & 0xFF) == 'P' &&
								(mem.getByte(a.add(2)) & 0xFF) == 'F') {
								int d = mem.getByte(a.add(3)) & 0xFF;
								if (d == '0' || d == '1') {
									byte[] data = read(p, a, 0x200000);
									if (data != null) {
										try {
											DfmObject o = DfmParser.parse(data, 0);
											if (o != null && o.className != null &&
												!o.className.isEmpty()) {
												found.add(new Object[] { a, o });
											}
										}
										catch (Exception ignore) {
											// not a real DFM, or truncated
										}
									}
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
			}
			catch (Exception e) {
				Msg.error(this, "Delphi form scan failed", e);
			}

			SwingUtilities.invokeLater(() -> {
				forms.clear();
				forms.addAll(found);
				rebuildTree();
			});
		});
	}

	private void rebuildTree() {
		DefaultMutableTreeNode root = new DefaultMutableTreeNode(
			new NodeInfo(program == null ? "(no program)" : program.getName()));
		for (Object[] f : forms) {
			root.add(buildFormNode((Address) f[0], (DfmObject) f[1]));
		}
		tree.setModel(new DefaultTreeModel(root));
		for (int i = 0; i < tree.getRowCount() && i < 40; i++) {
			tree.expandRow(i);
		}
		setButtonsEnabled(!forms.isEmpty());
		status.setText(forms.isEmpty()
				? "No Delphi form (TPF0) resources found."
				: forms.size() + " form(s).  Bold = has event, blue = event (click to " +
					"jump), green = embedded binary.");
	}

	private static byte[] read(Program p, Address addr, int max) {
		try {
			MemoryBlock b = p.getMemory().getBlock(addr);
			long avail = b.getEnd().subtract(addr) + 1;
			byte[] out = new byte[(int) Math.min(avail, max)];
			p.getMemory().getBytes(addr, out);
			return out;
		}
		catch (Exception e) {
			return null;
		}
	}

	// ---- tree ----------------------------------------------------------------

	private static class NodeInfo {
		Address navigateTo;
		boolean hasEvent;
		boolean hasBinary;
		boolean isEvent;
		String extractedPath;
		String label;
		String propName;
		String formClass;

		NodeInfo(String label) {
			this.label = label;
		}

		@Override
		public String toString() {
			return extractedPath != null ? label + "   ->   " + extractedPath : label;
		}
	}

	private class FormTreeRenderer extends DefaultTreeCellRenderer {
		@Override
		public Component getTreeCellRendererComponent(JTree t, Object value, boolean sel,
				boolean expanded, boolean leaf, int row, boolean focus) {
			Component c = super.getTreeCellRendererComponent(t, value, sel, expanded, leaf, row,
				focus);
			Object uo = ((DefaultMutableTreeNode) value).getUserObject();
			if (uo instanceof NodeInfo) {
				NodeInfo ni = (NodeInfo) uo;
				Font f = getFont();
				if (f != null) {
					setFont(ni.hasEvent || ni.isEvent ? f.deriveFont(Font.BOLD)
							: f.deriveFont(Font.PLAIN));
				}
				if (!sel) {
					if (ni.isEvent) {
						setForeground(new Color(0x1565C0));
					}
					else if (ni.hasBinary) {
						setForeground(new Color(0x2E7D32));
					}
				}
				if (ni.isEvent && ni.navigateTo == null) {
					setToolTipText("No matching published method found for this handler");
				}
				else if (ni.navigateTo != null) {
					setToolTipText("Click to navigate to " + ni.navigateTo);
				}
				else {
					setToolTipText(null);
				}
			}
			return c;
		}
	}

	private void navigateFromClick(MouseEvent e) {
		TreePath path = tree.getPathForLocation(e.getX(), e.getY());
		if (path == null) {
			return;
		}
		Object uo = ((DefaultMutableTreeNode) path.getLastPathComponent()).getUserObject();
		if (!(uo instanceof NodeInfo)) {
			return;
		}
		NodeInfo ni = (NodeInfo) uo;
		if (ni.navigateTo != null && plugin.getGoToService() != null) {
			plugin.getGoToService().goTo(ni.navigateTo);
		}
	}

	private DefaultMutableTreeNode buildFormNode(Address addr, DfmObject form) {
		NodeInfo info = new NodeInfo(form.className + "   [" + addr + "]");
		info.hasEvent = form.hasEventDeep();
		info.hasBinary = form.hasBinaryDeep();
		info.formClass = form.className;
		Address vmt = findVmtFor(form.className);
		info.navigateTo = vmt != null ? vmt : addr;
		DefaultMutableTreeNode node = new DefaultMutableTreeNode(info);
		addComponent(node, form, form.className);
		return node;
	}

	private void addComponent(DefaultMutableTreeNode parent, DfmObject o, String formClass) {
		if (!o.properties.isEmpty()) {
			NodeInfo pinfo = new NodeInfo("Properties");
			pinfo.hasEvent = !o.events().isEmpty();
			pinfo.hasBinary = !o.binaries().isEmpty();
			DefaultMutableTreeNode props = new DefaultMutableTreeNode(pinfo);
			for (DfmProperty p : o.properties) {
				NodeInfo vi = new NodeInfo(p.name + " = " + p.value.text);
				vi.propName = p.name;
				vi.formClass = formClass;
				if (p.value.isIdent() && p.name.startsWith("On")) {
					vi.isEvent = true;
					vi.navigateTo = findHandler(formClass, p.value.text);
					if (vi.navigateTo == null) {
						vi.label += "   [handler not found]";
					}
				}
				else if (p.value.isBinary()) {
					vi.hasBinary = true;
					vi.label = p.name + "   { " + p.value.binary.length + " bytes }";
				}
				props.add(new DefaultMutableTreeNode(vi));
			}
			parent.add(props);
		}
		for (DfmObject c : o.children) {
			NodeInfo ci = new NodeInfo(
				(c.name == null || c.name.isEmpty() ? "(unnamed)" : c.name) + ": " + c.className);
			ci.hasEvent = c.hasEventDeep();
			ci.hasBinary = c.hasBinaryDeep();
			ci.formClass = formClass;
			DefaultMutableTreeNode cn = new DefaultMutableTreeNode(ci);
			parent.add(cn);
			addComponent(cn, c, formClass);
		}
	}

	// ---- symbol lookup -------------------------------------------------------

	private Address findVmtFor(String className) {
		if (program == null) {
			return null;
		}
		for (String cand : new String[] { "VMT_" + className, className }) {
			SymbolIterator it = program.getSymbolTable().getSymbols(cand);
			if (it.hasNext()) {
				return it.next().getAddress();
			}
		}
		return null;
	}

	private Address findHandler(String formClass, String handler) {
		if (program == null) {
			return null;
		}
		// the DFM analyzer renames bound handlers to <FormClass>.<Handler>
		for (String cand : new String[] { formClass + "." + handler, handler }) {
			SymbolIterator it = program.getSymbolTable().getSymbols(cand);
			while (it.hasNext()) {
				Symbol s = it.next();
				Function f = program.getFunctionManager().getFunctionAt(s.getAddress());
				if (f != null) {
					return f.getEntryPoint();
				}
			}
		}
		Namespace ns = program.getSymbolTable().getNamespace(formClass,
			program.getGlobalNamespace());
		if (ns != null) {
			for (Symbol s : program.getSymbolTable().getSymbols(handler, ns)) {
				Function f = program.getFunctionManager().getFunctionAt(s.getAddress());
				if (f != null) {
					return f.getEntryPoint();
				}
			}
		}
		return null;
	}

	// ---- extraction / export -------------------------------------------------

	private File extractRoot() {
		try {
			if (program != null && program.getExecutablePath() != null) {
				File dir = new File(program.getExecutablePath()).getParentFile();
				if (dir != null && dir.isDirectory() && dir.canWrite()) {
					return dir;
				}
			}
		}
		catch (Exception e) {
			// fall through to temp
		}
		return new File(System.getProperty("java.io.tmpdir"));
	}

	private void doExtract() {
		if (forms.isEmpty()) {
			return;
		}
		if (!extractDir.isDirectory() && !extractDir.mkdirs()) {
			Msg.showError(this, mainPanel, "Delphi Forms", "Could not create " + extractDir);
			return;
		}
		extracted.clear();
		int n = 0;
		for (Object[] f : forms) {
			DfmObject form = (DfmObject) f[1];
			n += extractFrom(form, form.className, "");
		}
		annotate((DefaultMutableTreeNode) tree.getModel().getRoot());
		((DefaultTreeModel) tree.getModel()).reload();
		status.setText(n + " file(s) extracted to " + extractDir);
	}

	private int extractFrom(DfmObject o, String formClass, String path) {
		int n = 0;
		String here = path.isEmpty()
				? (o.name == null || o.name.isEmpty() ? o.className : o.name)
				: path + "_" + (o.name == null || o.name.isEmpty() ? o.className : o.name);
		for (DfmProperty p : o.binaries()) {
			String fname = sanitize(formClass + "_" + here + "_" + p.name) + ".bin";
			File out = new File(extractDir, fname);
			try (FileOutputStream fos = new FileOutputStream(out)) {
				fos.write(p.value.binary);
				extracted.put(p.name + "|" + p.value.binary.length, out.getAbsolutePath());
				n++;
			}
			catch (Exception e) {
				Msg.error(this, "extract failed for " + fname, e);
			}
		}
		for (DfmObject c : o.children) {
			n += extractFrom(c, formClass, here);
		}
		return n;
	}

	private void annotate(DefaultMutableTreeNode node) {
		Object uo = node.getUserObject();
		if (uo instanceof NodeInfo) {
			NodeInfo ni = (NodeInfo) uo;
			if (ni.hasBinary && ni.propName != null) {
				for (Map.Entry<String, String> e : extracted.entrySet()) {
					String prop = e.getKey().substring(0, e.getKey().indexOf('|'));
					String size = e.getKey().substring(e.getKey().indexOf('|') + 1);
					if (prop.equals(ni.propName) && ni.label.contains("{ " + size + " bytes }")) {
						ni.extractedPath = e.getValue();
						break;
					}
				}
			}
		}
		for (int i = 0; i < node.getChildCount(); i++) {
			annotate((DefaultMutableTreeNode) node.getChildAt(i));
		}
	}

	private void doExport() {
		if (forms.isEmpty()) {
			return;
		}
		if (!extractDir.isDirectory() && !extractDir.mkdirs()) {
			Msg.showError(this, mainPanel, "Delphi Forms", "Could not create " + extractDir);
			return;
		}
		int n = 0;
		for (Object[] f : forms) {
			DfmObject form = (DfmObject) f[1];
			File out = new File(extractDir, sanitize(form.className) + ".dfm");
			try (FileOutputStream fos = new FileOutputStream(out)) {
				fos.write(DfmParser.toText(form).getBytes("UTF-8"));
				n++;
			}
			catch (Exception e) {
				Msg.error(this, "export failed", e);
			}
		}
		status.setText(n + " .dfm file(s) written to " + extractDir);
	}

	private static String sanitize(String s) {
		return s.replaceAll("[^A-Za-z0-9_.-]", "_");
	}
}
