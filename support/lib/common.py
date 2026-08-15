"""Shared helpers for the host-side tooling.

Both build_delphi_fidb.py and package_extension.py drive Ghidra headless and
shell out to each other, so the process-spawning and Ghidra-locating logic
lives here rather than being duplicated (and drifting) between them.
"""

import os
import shutil
import subprocess


def run(cmd, cwd=None, dry_run=False, log_prefix="", capture=False):
    """Run a command, echoing it first.

    ALWAYS returns a (returncode, output) tuple, in every mode -- the two
    callers previously disagreed about this (one returned a bare int, the
    other a tuple), which silently broke `rc != 0` checks.

    capture=False  stream the child's output straight to the console as it
                   happens; `output` comes back as "". Right for long steps
                   where watching progress matters (gradle, a headless import).
    capture=True   collect stdout+stderr and return it, printing nothing.
                   Right when the caller must inspect the output -- e.g.
                   scanning a headless run for "[FidWrite] saved".

    dry_run=True   echo the command and return (0, "") without executing.
    """
    printable = " ".join(('"%s"' % c if " " in c else c) for c in cmd)
    print("%s$ %s" % (log_prefix, printable))
    if dry_run:
        return 0, ""

    if not capture:
        return subprocess.call(cmd, cwd=cwd), ""

    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, universal_newlines=True)
    out_lines = []
    for line in proc.stdout:
        out_lines.append(line)
    proc.wait()
    return proc.returncode, "".join(out_lines)


def find_headless(ghidra_dir):
    """Locate pyghidraRun.

    Searches, in order: an explicit install dir, PATH, then common install
    locations (including Homebrew's .../libexec/support layout).
    """
    exe = "pyghidraRun.bat" if os.name == "nt" else "pyghidraRun"

    if ghidra_dir:
        for sub in ("support", "."):
            cand = os.path.join(ghidra_dir, sub, exe)
            if os.path.isfile(cand):
                return cand
        return None

    found = shutil.which(exe)
    if found:
        return found

    for base in ("/opt", "/opt/homebrew/Cellar/ghidra", "/usr/local",
                 os.path.expanduser("~")):
        if not os.path.isdir(base):
            continue
        try:
            for name in sorted(os.listdir(base)):
                for sub in ("support", os.path.join("libexec", "support")):
                    cand = os.path.join(base, name, sub, exe)
                    if os.path.isfile(cand):
                        return cand
        except OSError:
            pass
    return None


def script_path_arg(*dirs):
    """Join directories for Ghidra's -scriptPath, which splits on ';'.

    HeadlessOptions.setScriptDirectories does paths.split(";"), so ';' is the
    separator regardless of host OS -- do NOT use os.pathsep here.
    """
    return ";".join(d for d in dirs if d)
