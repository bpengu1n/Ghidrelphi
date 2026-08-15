# Write a Ghidra Function ID database (.fidb) directly from the current program
# ------------------------------------------------------------------------------
# ROUTE 2 of the IDR-knowledge-base -> FID pipeline.
#
# Route 1 (DelphiKBBuildFidProgram.py + Tools > Function ID > Populate FidDb)
# goes through the GUI ingest wizard. This script skips the wizard and writes
# the .fidb itself using Ghidra's FidDB API:
#
#     FidFileManager.getInstance().createNewFidDatabase(file)
#     fidFile.getFidDB(true)                       -> open for update
#     fidDb.createNewLibrary(family, version, variant, ghidraVersion,
#                            languageID, langVersion, langMinorVersion,
#                            compilerSpecs, sourceLanguages)
#     fidDb.createNewFunction(library, hashQuad, name, entryPoint,
#                             domainPath, hasTerminator)
#     fidDb.saveDatabase(comment, monitor)
#
# WHY A PROGRAM IS STILL REQUIRED
#   FID hashes cannot be computed from raw bytes. The only way to obtain a
#   FidHashQuad is FidHasher.hash(Function) -- and MessageDigestFidHasher needs
#   real analysis state: the function's CodeUnit extent, the program's Memory
#   and RelocationTable, and above all the SLEIGH-derived instruction/operand
#   masks (InstructionPrototype.getInstructionMask() /
#   getOperandValueMask(i)) that give FID its address-blindness. So the KB dumps
#   must still be laid out and disassembled in a Program first -- what this
#   script removes is the wizard, not that requirement.
#
# WORKFLOW
#   1. python3 idr_kb_to_sigs.py syskb2005.bin -o d2005.json --fid-blob d2005_fid
#   2. Ghidra: import d2005_fid.bin as Raw Binary, x86:LE:32:default, base 0x0
#   3. Run DelphiKBBuildFidProgram.py  (lays out + names the functions)
#   4. Run THIS script -> writes the .fidb
#
#   Steps 2-4 can be repeated for each KB version against the SAME .fidb: point
#   this script at the existing file and it appends a new library rather than
#   overwriting, so all Delphi versions can live in one database.
#
# NOTES
#   * Functions shorter than FidService.SHORT_HASH_CODE_UNIT_LENGTH (4 code
#     units) hash to null and are skipped -- this matches stock FID behaviour,
#     not a limitation of this script.
#   * hasTerminator is computed the same way FidServiceLibraryIngest does:
#     true if any instruction in the body has a terminal flow type.
#   * Relations (caller/callee records) are NOT populated. They are an optional
#     disambiguation aid; on a synthetic blob the call targets are meaningless
#     offsets, so writing relations from it would be actively misleading.
#
# Jython / Ghidrathon / PyGhidra.
# @category Delphi
# ------------------------------------------------------------------------------

import os
import traceback

from ghidra.feature.fid.db import FidFileManager
from ghidra.program.model.lang import CompilerSpecID
from ghidra.feature.fid.service import FidService
from ghidra.framework import Application
from ghidra.program.model.listing import Instruction
from java.io import File


def _dump_exception(e):
    """Print the full Python traceback AND the underlying Java exception.

    Ghidra script errors are often a thin Python wrapper around a Java
    exception whose real message is only in the cause chain.
    """
    print("[FidWrite] --- python traceback ---")
    traceback.print_exc()
    print("[FidWrite] --- exception detail ---")
    print("[FidWrite]   type: %s" % type(e).__name__)
    print("[FidWrite]   str : %s" % e)
    jt = getattr(e, "javaException", None) or getattr(e, "getCause", None)
    try:
        cause = e.javaException if hasattr(e, "javaException") else None
        depth = 0
        while cause is not None and depth < 6:
            print("[FidWrite]   java: %s: %s"
                  % (cause.getClass().getName(), cause.getMessage()))
            cause = cause.getCause()
            depth += 1
    except Exception:
        pass


def find_terminator(func):
    """True if any instruction in the body has a terminal flow.

    Mirrors FidServiceLibraryIngest.findTerminator().
    """
    body = func.getBody()
    it = currentProgram.getListing().getCodeUnits(body, True)
    while it.hasNext():
        cu = it.next()
        if isinstance(cu, Instruction):
            if cu.getFlowType().isTerminal():
                return True
    return False


def main():
    monitor = getMonitor()

    lang = currentProgram.getLanguage()
    language_id = lang.getLanguageID()
    compiler_spec = currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString()

    print("[FidWrite] program : %s" % currentProgram.getName())
    print("[FidWrite] language: %s (v%d.%d), compiler spec: %s"
          % (language_id, lang.getVersion(), lang.getMinorVersion(), compiler_spec))

    # --- inputs: headless args, or dialogs when run from the GUI --------------
    # headless usage:
    #   -postScript DelphiKBWriteFidDb.py <fidb> <family> <version> <variant> [cspec]
    #
    # <cspec> is the compiler spec recorded on the library.
    #
    # IMPORTANT -- what this does depends on the Ghidra version:
    #   <= 11.x : FidFilter.test() gated applicability on language ID AND
    #             compiler spec, so recording "borlanddelphi" gave automatic
    #             Delphi-only targeting.
    #   >= 12.x : FidFilter no longer exists. FidFile.canProcessLanguage()
    #             checks the LANGUAGE ONLY; the compiler spec is stored on the
    #             LibraryRecord as metadata but does NOT gate matching. So on
    #             Ghidra 12+ this value is provenance, not a filter -- the
    #             library is consulted for any program with a matching
    #             language (x86:LE:32:default), Delphi or not.
    # Recording "borlanddelphi" is still the right value either way: correct
    # metadata, and real filtering on older Ghidra.
    # Legacy: "true" is accepted as a synonym for "use the blob's own spec".
    script_args = getScriptArgs()
    headless = bool(script_args) and len(script_args) >= 4

    if headless:
        path = str(script_args[0])
        family = str(script_args[1])
        version = str(script_args[2])
        variant = str(script_args[3])
        cspec_arg = str(script_args[4]) if len(script_args) >= 5 else ""
        if cspec_arg.lower() in ("1", "true", "yes", "restrict"):
            cspec_filter = compiler_spec          # legacy: blob's own spec
        elif cspec_arg.lower() in ("0", "false", "no", "all", ""):
            cspec_filter = ""                     # unrestricted
        else:
            cspec_filter = cspec_arg              # explicit, e.g. borlanddelphi
        print("[FidWrite] headless mode: %s / %s / %s -> %s"
              % (family, version, variant, path))
        print("[FidWrite] compiler-spec filter: %s"
              % (cspec_filter if cspec_filter else "(all specs)"))
    else:
        path = askFile("Fid database (.fidb) -- new or existing to append to",
                       "Select").getAbsolutePath()
    if not path.lower().endswith(".fidb"):
        path += ".fidb"
    jf = File(path)

    ffm = FidFileManager.getInstance()
    if not jf.exists():
        print("[FidWrite] creating new database: %s" % path)
        try:
            ffm.createNewFidDatabase(jf)
        except Exception as e:
            print("[FidWrite] ABORT: could not create database: %s" % e)
            return
    else:
        print("[FidWrite] appending to existing database: %s" % path)

    # Each of the next three calls is instrumented separately: they are the
    # only things between here and the "library:" line, so a failure needs to
    # say WHICH one broke and why.
    try:
        print("[FidWrite] registering file with FidFileManager ...")
        fid_file = ffm.addUserFidFile(jf)
    except Exception as e:
        print("[FidWrite] FAILED in addUserFidFile(%s)" % path)
        _dump_exception(e)
        return
    if fid_file is None:
        print("[FidWrite] ABORT: addUserFidFile returned null for %s" % path)
        print("[FidWrite]   -> FidFile.isValidFile() rejected it. Usual causes:")
        print("[FidWrite]      * schema mismatch (this Ghidra expects "
              "LibrariesTable VERSION 6)")
        print("[FidWrite]      * the file exists but is not a valid packed FID db")
        print("[FidWrite]      * a stale lock file (<name>.lock / .ulock) beside it")
        return
    print("[FidWrite] registered: %s" % fid_file)

    # --- library metadata -----------------------------------------------------
    if not headless:
        family = askString("FID library", "Library family name (e.g. 'Delphi RTL')",
                           "Delphi RTL")
        version = askString("FID library", "Library version (e.g. '2005')", "unknown")
        variant = askString("FID library", "Library variant (e.g. 'system')", "system")

    service = FidService()
    hasher = service.getHasher(currentProgram)

    # Domain path is recorded per function record for provenance. A program
    # that has not been saved into the project yet may not have a usable one.
    try:
        domain_path = currentProgram.getDomainFile().getPathname()
    except Exception:
        domain_path = "/" + currentProgram.getName()
    if not domain_path:
        domain_path = "/" + currentProgram.getName()

    fid_db = None
    try:
        try:
            print("[FidWrite] opening database for update ...")
            fid_db = fid_file.getFidDB(True)
        except Exception as e:
            print("[FidWrite] FAILED in getFidDB(openForUpdate=True)")
            _dump_exception(e)
            return
        if fid_db is None:
            print("[FidWrite] ABORT: getFidDB returned null (database not "
                  "writable, or already open elsewhere)")
            return
        print("[FidWrite] opened for update")

        # compilerSpecs: a comma-separated allow-list; an EMPTY string means
        # "all compiler specs allowed" (see LibraryRecord.getGhidraCompilerSpecID
        # -- zero length maps to null = unrestricted).
        #
        # The blob was imported as a raw binary, so its compiler spec is
        # whatever the import defaulted to -- typically 'windows'. Real Delphi
        # targets may load as 'borlanddelphi' instead. Restricting the library
        # to the blob's own spec would therefore silently exclude exactly the
        # programs this database exists to match, so leave it unrestricted by
        # default and let the language ID do the filtering.
        if not headless:
            # The filter gates which programs this library is consulted for.
            # Recording 'borlanddelphi' gives automatic Delphi-only targeting:
            # Ghidra's PE loader assigns that spec to binaries it identifies as
            # Borland Pascal/Delphi, and FidFilter.test() then skips this
            # library entirely for everything else. Note this is independent of
            # the blob's own spec (%s) -- the blob is a raw-binary import and
            # its spec is irrelevant to matching.
            if askYesNo("FID library",
                        "Target Delphi programs only?\n\n"
                        "Yes  -> record compiler-spec filter 'borlanddelphi', so this "
                        "library is only consulted for binaries Ghidra identifies as "
                        "Borland/Delphi.\n\n"
                        "No   -> no filter; the library is consulted for every "
                        "program with matching language %s."
                        % (compiler_spec, language_id)):
                cspec_filter = "borlanddelphi"
            else:
                cspec_filter = ""
        compiler_specs_arg = cspec_filter

        # createNewLibrary's signature CHANGED in Ghidra 12:
        #   <= 11.x : (..., String compilerSpecs, String sourceLanguages)   9 args
        #             compilerSpecs was a comma-separated allow-list; ""=all
        #   >= 12.x : (..., CompilerSpecID compilerSpecID)                  8 args
        #             a single CompilerSpecID object; sourceLanguages removed
        # Try the modern form first, fall back to the legacy one.
        library = None
        errors = []
        gv = Application.getApplicationVersion()

        try:
            cs_id = CompilerSpecID(compiler_specs_arg) if compiler_specs_arg else None
        except Exception as e:
            print("[FidWrite] WARNING: %r is not a valid CompilerSpecID (%s); "
                  "falling back to the program's own spec %r"
                  % (compiler_specs_arg, e, compiler_spec))
            cs_id = CompilerSpecID(compiler_spec)

        # Ghidra 12+: 8 args, CompilerSpecID object
        try:
            library = fid_db.createNewLibrary(
                family, version, variant, gv,
                language_id, lang.getVersion(), lang.getMinorVersion(),
                cs_id if cs_id is not None else CompilerSpecID(compiler_spec))
        except TypeError as e:
            errors.append("12.x form: %s" % e)

        # Ghidra <= 11.x: 9 args, compilerSpecs string + sourceLanguages string
        if library is None:
            try:
                library = fid_db.createNewLibrary(
                    family, version, variant, gv,
                    language_id, lang.getVersion(), lang.getMinorVersion(),
                    compiler_specs_arg, "")
            except TypeError as e:
                errors.append("11.x form: %s" % e)
            except Exception as e:
                print("[FidWrite] FAILED in createNewLibrary (legacy form)")
                _dump_exception(e)
                return

        if library is None and errors:
            print("[FidWrite] FAILED: no createNewLibrary overload matched.")
            for msg in errors:
                print("[FidWrite]   %s" % msg)
            return
        if library is None:
            print("[FidWrite] ABORT: createNewLibrary returned null "
                  "(is the database read-only?)")
            return
        print("[FidWrite] library: %s / %s / %s" % (family, version, variant))

        # --- add every function ----------------------------------------------
        fm = currentProgram.getFunctionManager()
        total = fm.getFunctionCount()
        monitor.initialize(total)

        added = 0
        too_short = 0
        failed = 0
        thunks = 0

        it = fm.getFunctions(True)
        while it.hasNext():
            if monitor.isCancelled():
                break
            monitor.incrementProgress(1)
            func = it.next()
            if func.isThunk():
                thunks += 1
                continue

            try:
                quad = hasher.hash(func)
            except Exception as e:
                failed += 1
                continue

            if quad is None:
                # fewer than SHORT_HASH_CODE_UNIT_LENGTH (4) code units
                too_short += 1
                continue

            try:
                term = find_terminator(func)
            except Exception:
                term = False

            rec = fid_db.createNewFunction(
                library, quad, func.getName(),
                func.getEntryPoint().getOffset(),
                domain_path,
                term)
            if rec is None:
                failed += 1
            else:
                added += 1

        print("[FidWrite] added %d function record(s)" % added)
        print("[FidWrite]   %d too short to hash (< 4 code units)" % too_short)
        if thunks:
            print("[FidWrite]   %d thunk(s) skipped" % thunks)
        if failed:
            print("[FidWrite]   %d failure(s)" % failed)

        fid_db.saveDatabase("Delphi RTL from IDR knowledge base", monitor)
        print("[FidWrite] saved %s" % path)

    finally:
        if fid_db is not None:
            try:
                fid_db.close()
            except Exception:
                pass

    print("[FidWrite] Done. The database is registered as a user FID file and "
          "will be applied by the Function ID analyzer on subsequent programs "
          "(check Edit > Options > Function ID, or Tools > Function ID > "
          "Choose active FidDbs).")


main()
