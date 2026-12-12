# Ghidrelphi — a Delphi reverse engineering extension for Ghidra

Two analyzers that participate in Ghidra's auto-analysis, so Delphi structure
is recovered as part of the normal analysis pass rather than by running scripts
by hand afterwards.

**When they actually run:** during **auto-analysis** — not at import. In the
GUI those are separate steps: importing creates the program, and analyzers only
execute once analysis starts (the "Analyze now?" prompt, or Analysis → Auto
Analyze, or Analysis → One Shot for a single analyzer). A program can sit
imported and unanalyzed indefinitely. Under `analyzeHeadless`, `-import` runs
analysis by default, so there the two coincide unless `-noanalysis` is passed.

| Analyzer | Stage | What it does |
|---|---|---|
| **Delphi RTTI / VMT** | `FUNCTION_ANALYSIS.after()` | Finds VMT metadata blocks; recovers class names, instance structs (published fields typed via the field table's ClassTable), vtable structs, TObject built-in virtuals, the class's own virtuals, and published method names — all placed in class namespaces. |
| **Delphi DFM (forms)** | `FUNCTION_ANALYSIS.after().after()` | Finds form resources (TPF0/TPF1 streams), parses the component tree, and binds each control's `On*` event handlers to the matching published method — naming them `<FormClass>.<Handler>` and commenting them with the control that triggers them. |
| **Delphi Strings** | `DATA_ANALYSIS` | Finds refcounted string literals by their `StrRec` header (`refCount == -1`), creates the header struct and correctly-bounded string data. Handles both classic AnsiString (8-byte header) and UnicodeString (12-byte, with `codePage`/`elemSize`). |

Both appear in **Analysis Options** with individual settings, and both support
one-shot re-runs via **Analysis → One Shot**.

## What's in the package

```
Ghidrelphi/
  src/main/java/delphi/analyzer/   the two auto-analyzers
  ghidra_scripts/                  deeper recovery scripts (Script Manager)
    DelphiClassRecovery.py         VMT scan, structs, vtables, methods
    DelphiInitFields.py            managed fields via vmtInitTable
    DelphiExtRTTI.py               published properties -> backing fields
    DelphiIID.py                   COM/interface GUID labelling
    DelphiKBBuildFidProgram.py     KB blob -> named functions
    DelphiKBWriteFidDb.py          write/append a .fidb
    DelphiKBApply.py               masked-pattern matching (no FID needed)
    ConvertFidbToRaw.java          .fidb (packed) -> .fidbf (raw)
  support/                         host-side tooling (run with python3)
    idr_kb_to_sigs.py              IDR knowledge base -> blob + signatures
    build_delphi_fidb.py           directory of KBs -> one .fidb
    package_extension.py           the whole chain -> extension zip
  data/fid/                        bundled .fidbf lands here (auto-registered)
```

Anything in `ghidra_scripts/` shows up in the Script Manager automatically once
the extension is installed. Anything in `support/` is host tooling, not loaded
by Ghidra.

## One-command build (analyzers + scripts + FID database)

```bash
python3 support/package_extension.py ./kbs \
    --ghidra /path/to/ghidra
```

Chain: knowledge bases → `.fidb` (headless) → `.fidbf` (headless) → gradle zip.
The result installs in one step and needs **no** "Choose active FidDbs".

### Reusing an existing FID database

Rebuilding from knowledge bases is the slow part (the VCL KBs run to tens of
thousands of functions), so both intermediate forms can be handed back in:

```bash
# build once, keeping the raw database
python3 support/package_extension.py ./kbs --ghidra /path/to/ghidra \
    --keep-fidbf ./delphi.fidbf

# later: reuse the RAW database -- skips the KB build AND the conversion
python3 support/package_extension.py --fidbf ./delphi.fidbf --ghidra /path/to/ghidra

# or reuse a PACKED database -- skips the KB build, still converts
python3 support/package_extension.py --fidb ./delphi.fidb --ghidra /path/to/ghidra
```

| Flag | Stage 1 (KBs → .fidb) | Stage 2 (→ .fidbf) | Stage 3 (gradle) |
|---|---|---|---|
| *(none)* | run | run | run |
| `--fidb` | skip | run | run |
| `--fidbf` | skip | skip | run |
| `--no-fid` | skip | skip | run (no database bundled) |

Without a FID database:

```bash
python3 support/package_extension.py --no-fid --ghidra /path/to/ghidra
```

With one you already built:

```bash
python3 support/package_extension.py --fidbf ./delphi.fidbf --ghidra /path/to/ghidra
```

## Delphi Form Viewer

A dockable tool window, like the Symbol Table or Function Graph — open it from
**Window → Delphi Forms**. It docks, floats, stacks, remembers its position in
the tool, and follows the active program.

> **Enable it once.** Extension plugins are not added to a tool
> automatically. In the CodeBrowser: **File → Configure → Ghidra Core →
> Configure**, tick **DelphiFormViewerPlugin**. That choice is saved in the
> tool config, so it is a one-time step.
>
> Ghidra *can* prompt for this ("New Plugins Found!"). Because the extension
> was renamed to **Ghidrelphi**, tools that already knew the old
> `DelphiAnalyzer` name will treat this as a brand-new extension and should
> prompt on next open. After that, the prompt will not fire again for this
> extension -- these conditions suppress it:
>
> * `ExtensionManager.getExtensions()` filters out extensions installed
>   **inside the Ghidra installation folder**
>   (`isInstalledInInstallationFolder()`). A Homebrew-style install where the
>   extension lands under `.../libexec/Ghidra/Extensions/` never prompts.
>   Installing to the *user* extensions directory (via **File → Install
>   Extensions**) keeps the prompt working.
> * The prompt diffs the extension list recorded in the tool's saved XML
>   against what is installed now, matching **by extension NAME only** --
>   `knownExtensionNames.contains(ext.getName())`, with no version comparison
>   anywhere. Once a tool has recorded the name, *plugins later added to that
>   same extension are never announced*. It also only fires on a tool's first
>   `setVisible`, and a tool that was never saved has no baseline to diff.

### Making it enabled by default

To skip the manual step entirely — for yourself or a team — ship a tool
template. `ToolUtils.getDefaultApplicationTools()` scans for them with
`ResourceManager.getResourceNames("defaultTools", ".tool")`, so any `.tool`
file in the extension's `data/defaultTools/` becomes an application tool in the
tool chest with its plugins already enabled:

1. Configure the plugin into your CodeBrowser once (above).
2. **File → Export → Export Default Tool…** — this exports the tool *without*
   personal settings.
3. Save the result as `data/defaultTools/DelphiCodeBrowser.tool` in this
   extension and rebuild.

Everyone who installs the extension then gets a **DelphiCodeBrowser** in their
tool chest with the pane pre-enabled. Export from a working tool rather than
hand-writing the XML: `.tool` files enumerate every plugin plus window
geometry and are version-specific.

Note there is no supported way to inject a plugin into a user's *existing*
CodeBrowser — tool configuration is per-user state that extensions
deliberately cannot rewrite.

Press **Scan for forms** to parse the program's DFM resources (it runs under a
task monitor, so it is cancellable on large binaries). The tree is closely
modelled on the Delphi Form Viewer in ESET's DelphiHelper:

* **Bold** node — this component, or something beneath it, has an event handler.
  Follow bold nodes down to a bold `Properties` node.
* **Blue** item — the event itself. **Click it to jump to the handler function**
  in the Listing/Decompiler.
* **Green** node — an embedded binary lives under here; green leaves show the
  extracted path once you press *Extract embedded files*.
* **Root** node — click a form to jump to that form's VMT.

Two buttons: *Extract embedded files* writes every `vaBinary` blob (icons,
images, scripts, payloads) to `_extracted_<ProgramName>/`, and *Export .dfm
text* writes each form as a readable text `.dfm`.

Run it after analysis — the DFM analyzer does the event-to-method binding the
viewer navigates with.

### What the DFM support covers

The parser implements the full binary form stream:

```
stream  := "TPF0" object                     (TPF1 also accepted)
object  := [prefix] ClassName ObjectName property* 0x00 object* 0x00
prefix  := byte >= 0xF0, low nibble = ffInherited|ffChildPos|ffInline
           (+ a typed integer position when ffChildPos)
```

All 22 `TValueType` encodings are handled: the integer widths, `vaExtended`
(80-bit), `vaSingle`/`vaDouble`/`vaDate`/`vaCurrency`, all four string forms
(`vaString`, `vaLString`, `vaWString`, `vaUTF8String`), `vaIdent`, `vaSet`,
`vaList`, `vaCollection`, `vaBinary`, `vaNil`, `vaFalse`/`vaTrue`.

Forms are located by scanning for the stream magic rather than walking the PE
resource directory, so they're found whether or not the resource section was
loaded — the equivalent of IDA's "Load resources" checkbox is not a
prerequisite here.

**Why event binding is the valuable part:** an `On*` property whose value is a
`vaIdent` names a published method of the form class. Matching that name
against the class's method table turns an anonymous `FUN_00123456` into
"the code that runs when the user clicks Button1", which is usually the
shortest path into a GUI program's real logic.

## Why the FID database must be `.fidbf`, not `.fidb`

Ghidra discovers FID databases two ways, and only one works for a shipped file:

| Form | Extension | Discovery |
|---|---|---|
| packed | `.fidb` | per-user `Preferences`; user adds it by hand |
| raw | `.fidbf` | **auto-discovered at startup** by `FidFileManager.findDeliveredFidFiles()` |

That scan is `Application.findFilesByExtensionInApplication(FID_RAW_DATABASE_FILE_EXTENSION)`
— it matches `.fidbf` **only**. A packed `.fidb` placed inside an extension is
silently ignored. `FidDB` confirms the split:
`fidFile.isInstalled() ? openRawDatabaseFile() : openPackedDatabase()`.

So the build refuses a non-`.fidbf`, and `ConvertFidbToRaw.java` does the
conversion (`PackedDatabase.open()` → `DBHandle.saveAs(file, false, monitor)`).

## Building manually

Requires a Ghidra installation and Gradle.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
gradle
```

or:

```bash
gradle -PGHIDRA_INSTALL_DIR=/path/to/ghidra

# bundle a FID database too (must be .fidbf)
gradle -PGHIDRA_INSTALL_DIR=/path/to/ghidra -PFIDBF=/path/to/delphi.fidbf
```

This produces `dist/ghidra_<version>_<date>_Ghidrelphi.zip`.

## Continuous integration

`.github/workflows/` builds against **the latest patch of each supported Ghidra
series** — currently 12.0.x and 12.1.x — resolved at build time rather than
pinned, so a new patch release is picked up automatically.

| Workflow | Trigger | Does |
|---|---|---|
| `ci.yml` | push / PR to `main` | builds both series (no release) |
| `release.yml` | push of a `v*` tag | builds both series, publishes a GitHub release with both zips |
| `build.yml` | called by the other two | resolve + build (reusable) |

Cutting a release:

```bash
# bump Ghidrelphi.VERSION and the description= line first
git tag v0.2.2 && git push origin v0.2.2
```

Why the Ghidra download URL is resolved rather than constructed: release assets
carry a build-date suffix (`ghidra_12.1.2_PUBLIC_20251111.zip`) that can't be
derived from the version, so the workflow queries the GitHub releases API,
filters to non-prerelease assets matching `ghidra_<x.y[.z]>_PUBLIC_<date>.zip`,
and takes the highest patch in each series. `--paginate` is used because an
older series drops off page one once a newer one ships.

Build environment matches what Ghidra 12.x requires (from its
`application.properties`): **JDK 21** (`application.java.min=21`,
`application.java.compiler=21`) and **Gradle ≥ 8.5** (`application.gradle.min=8.5`,
no max) — the workflow uses Gradle 8.10. The ~400 MB distribution zip is cached
per resolved version.

Because `buildExtension.gradle` names the output
`ghidra_<ghidraVersion>_<date>_Ghidrelphi.zip`, the two series' artifacts are
already distinct without renaming, and each records the Ghidra version it was
built against — which is exactly what the Extensions dialog checks.

## Versioning

Ghidrelphi carries **two** versions, and they are not the same thing:

| Where | Value | Meaning |
|---|---|---|
| `extension.properties` → `version` | `@extversion@` | **Must stay as-is.** `buildExtension.gradle` substitutes the *Ghidra* version (`filter(ReplaceTokens, tokens: [extversion: ghidra_version])`), and the Extensions dialog shows the row in **red** when it does not match the running Ghidra. Putting a product version here makes Ghidrelphi look permanently incompatible. |
| `Ghidrelphi.VERSION` (+ the properties `description`) | `0.2.2` | Ghidrelphi's own release version. Stamped into analyzer log lines and the Delphi Forms pane. |

To cut a release, bump `Ghidrelphi.VERSION` and the number in the
`description=` line of `extension.properties`. Leave `version=@extversion@`
alone.

## Version compatibility

Verified API-identical across **Ghidra 12.0.3 and 12.1.2** (all 24 analyzer and
FID APIs used here). `LibrariesTable.VERSION = 6` in both, so a database built
under either is readable by the other.

Build the zip against the version you will run it on — Ghidra checks the
extension's recorded version at load time and warns or refuses on a mismatch
even when the bytecode is fine. For 11.x, note `FidDB.createNewLibrary` takes
the older 9-argument form; `DelphiKBWriteFidDb.py` handles both, but the
analyzers are only tested on 12.x.

## Installing

**File → Install Extensions → +**, pick the zip, restart Ghidra.

Or unzip straight into `<ghidra>/Ghidra/Extensions/`, or into your user
extensions dir (`~/.config/ghidra/ghidra_<ver>/Extensions/` on Linux/macOS).

Verify: open a Delphi binary and check **Analysis Options** for "Delphi RTTI /
VMT" and "Delphi Strings".

## Detection

`canAnalyze()` uses a **structural** test — it scans for a few valid VMT
metadata blocks (self-pointer at a known generation distance, plausible class
name, plausible instance size).

It deliberately does **not** key on the compiler spec. Ghidra's PE loader only
identifies Delphi via `e_lfanew == 0x100`, a `CODE` section, or the Borland DOS
stub, and plenty of real Delphi binaries load as `windows` instead of
`borlanddelphi`. Keying on the spec would silently skip those.

## Generation handling

The distance between a class's metadata block (`vmtSelfPtr`) and the class
reference stored there identifies the Delphi generation — measured per class,
never assumed:

| Generation | selfDist (x86) | Built-ins | Note |
|---|---|---|---|
| Delphi 2 | 52 (0x34) | 4 | **No** IntfTable/AutoTable — all fields shift 8 bytes earlier |
| Delphi 3 | 64 (0x40) | 5 | Metadata as classic |
| Delphi 4–7, 2005–2007 | 76 (0x4C) | 8 | |
| Delphi 2009+ | 88 (0x58) | 11 | `Equals`/`GetHashCode`/`ToString` inserted **first** |

Because Delphi 2 lacks two metadata pointers, the built-in region is *not*
universally `selfPtr + 11*ptr` — hence an explicit per-generation table rather
than one formula. Offsets cross-checked against `ImNotAVirus/delphi_ninja` and
against real IDR knowledge bases (syskb5/7/2005/2007/2009/2010).

If a program contains classes reporting different generations, that is logged
as a warning — it almost always means one set is being misread.

## Relationship to the other tooling

* **FID database** (`build_delphi_fidb.py`) names *RTL library* functions from
  IDR knowledge bases. These analyzers recover *the target program's own*
  classes and strings. Complementary — run both.
* The equivalent standalone scripts (`DelphiClassRecovery.py`,
  `DelphiInitFields.py`, `DelphiExtRTTI.py`, `DelphiIID.py`) still cover ground
  these analyzers don't: managed fields via `vmtInitTable`, published
  properties via extended RTTI, and COM interface GUIDs. Run those after
  analysis for the deeper passes.

## Caveats

* x86 32-bit assumed throughout. The layout table is pointer-size aware, but
  x64 Delphi has not been validated — check one class by hand first.
* Field recovery covers **published** fields only. Managed fields
  (strings/interfaces/dynamic arrays) come from `vmtInitTable` — see
  `DelphiInitFields.py`.
