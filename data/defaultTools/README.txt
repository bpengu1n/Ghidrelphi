Drop a .tool file here to have it appear in every user's tool chest with its
plugins already enabled.

ToolUtils.getDefaultApplicationTools() finds them via
    ResourceManager.getResourceNames("defaultTools", ".tool")

To produce one:
  1. In the CodeBrowser, File > Configure > Ghidra Core > Configure,
     tick DelphiFormViewerPlugin (and any other plugins you want).
  2. File > Export > Export Default Tool...   (omits personal settings)
  3. Save it here as DelphiCodeBrowser.tool and rebuild the extension.

Export from a real tool rather than hand-writing the XML -- .tool files list
every plugin plus window geometry, and are specific to the Ghidra version.
