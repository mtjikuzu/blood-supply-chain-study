#!/usr/bin/env python3
"""Blood consumer evaluation, ported from v1 harness/blood_consumers.py.

Git-tag consumers are identical to v1. Versions marked WORKSPACE_PATH_DEP are consumed
through a workspace .Path dependency instead (v2 Blood E4 and E5), with the same Dep caps policy.
"""
import os, shutil, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))
from spec_v2 import *
ENV = dict(os.environ, BLOOD_PKG_ALLOW_LOCAL="1")

def consumer_manifest(lib, tag, caps=None, allow_ffi=False):
    caps = BASE_AUTH[lib] if caps is None else caps
    dep = 'Dep { name: "%s", source: .Git { url: "file://%s", tag: "%s" }' % (lib, os.path.join(BLOOD_REPOS, lib), tag)
    if caps: dep += ", caps: [%s]" % ", ".join("." + c for c in caps)
    if allow_ffi: dep += ", allow_ffi: true"
    dep += " }"
    return 'Package {\n    name: "app"\n    version: "0.1.0"\n    entry: "app.main"\n    deps: [%s]\n}\n' % dep

def run(cmd, cwd):
    r = subprocess.run(cmd, cwd=cwd, env=ENV, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

def evaluate(lib, tag, outdir, caps=None, allow_ffi=False, main_src=None, workspace=None):
    shutil.rmtree(outdir, ignore_errors=True); os.makedirs(outdir)
    if (is_workspace_version(lib, tag) if workspace is None else workspace):
        src = os.path.join(BLOOD_WS, lib, tag)
        shutil.copytree(src, outdir, dirs_exist_ok=True)
        appdir = os.path.join(outdir, "app")
        lc, lo = run([BLOOD_BIN, "pkg", "lock"], appdir)
        cc, co = run([BLOOD_BIN, "check"], appdir)
        mc, mo = run([BLOOD_BIN, "map", "--sig", "*"], appdir)
        lock = open(os.path.join(appdir, "package.lock")).read() if os.path.exists(os.path.join(appdir, "package.lock")) else ""
        return {"consumer_form": "workspace_path", "lock_exit": lc, "lock_output": lo, "check_exit": cc, "check_output": co, "map_exit": mc, "map_output": mo, "package_lock": lock, "consumer_manifest": open(os.path.join(appdir, "package.blood")).read()}
    open(os.path.join(outdir, "package.blood"), "w").write(consumer_manifest(lib, tag, caps, allow_ffi))
    open(os.path.join(outdir, "main.blood"), "w").write(main_src or 'namespace app\n\npub fn main() -> u8 {\n    0\n}\n')
    lc, lo = run([BLOOD_BIN, "pkg", "lock"], outdir)
    cc, co = run([BLOOD_BIN, "check"], outdir)
    mc, mo = run([BLOOD_BIN, "map", "--sig", "*"], outdir)
    lock = open(os.path.join(outdir, "package.lock")).read() if os.path.exists(os.path.join(outdir, "package.lock")) else ""
    return {"consumer_form": "git_tag", "lock_exit": lc, "lock_output": lo, "check_exit": cc, "check_output": co, "map_exit": mc, "map_output": mo, "package_lock": lock, "consumer_manifest": open(os.path.join(outdir, "package.blood")).read()}
