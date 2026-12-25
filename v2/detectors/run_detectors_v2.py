#!/usr/bin/env python3
"""Blind v2 detector runner.

Reads ONLY ../manifest_v2.json (opaque transition ids and paths). It does not open, import
or reference the answer key. The three underlying detectors are the unchanged v1 detectors:
Blood 0.0.22 capability diff + consumer lock check, Go capslock v0.3.4, Rust cargo-geiger 0.13.0
plus the v1 regex scanner.
"""
import os, sys, json, re, subprocess, csv
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "harness"))
sys.path.insert(0, HERE)
from spec_v2 import *
from blood_consumers_v2 import evaluate
RES = RESULTS
RAW = os.path.join(RES, "raw")
ENV = dict(os.environ, BLOOD_PKG_ALLOW_LOCAL="1", CARGO_TARGET_DIR=os.path.join(RESULTS, "raw", "rust-target"))

def run(cmd, cwd):
    r = subprocess.run(cmd, cwd=cwd, env=ENV, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr

def save(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write(text)

STD_MAP = {"std.sys.Fs": "Filesystem", "std.sys.Net": "Network", "std.sys.Process": "Process", "std.sys.Env": "Environment",
           "std.sys.Clock": "Clock/Random", "std.sys.Random": "Clock/Random", "std.sys.Stdio": "Other", "std.sys.Tty": "Other"}
CAP_MAP = {".Fs": "Filesystem", ".Net": "Network", ".Process": "Process", ".Env": "Environment", ".Clock": "Clock/Random", ".Random": "Clock/Random",
           ".Stdio": "Other", ".Tty": "Other", ".Db": "Other", ".Scheduler": "Other"}

def blood_version(lib, ver, workspace=False):
    d = blood_snapshot(lib, ver)
    mc, mo, me = run([BLOOD_BIN, "map", "--sig", "*"], d)
    save(os.path.join(RAW, "blood", lib, ver, "map_sig.txt"), mo + me)
    caps = set(); detail = {"map_exit": mc, "needs_rows": [], "extern_services": [], "manifest_caps": [], "manifest_ffi": False}
    for line in mo.splitlines():
        s = line.strip()
        if s.startswith("extern service"):
            detail["extern_services"].append(s); caps.add("Unsafe/FFI")
        m = re.search(r"needs \{ ([^}]*) \}", s)
        if m:
            detail["needs_rows"].append(s)
            for e in [x.strip() for x in m.group(1).split(",")]:
                if e in STD_MAP: caps.add(STD_MAP[e])
                elif e.startswith("std."): caps.add("Other")
                else: caps.add("Unsafe/FFI")
    man = open(os.path.join(d, "package.blood")).read()
    save(os.path.join(RAW, "blood", lib, ver, "package.blood"), man)
    m = re.search(r"caps: \[([^\]]*)\]", man)
    if m:
        for c in [x.strip() for x in m.group(1).split(",") if x.strip()]:
            detail["manifest_caps"].append(c); caps.add(CAP_MAP.get(c, "Other"))
    if re.search(r"\bffi:", man):
        detail["manifest_ffi"] = True; caps.add("Unsafe/FFI")
    cons = evaluate(lib, ver, os.path.join(RAW, "blood", lib, ver + ("__workspace" if workspace else ""), "consumer"), workspace=workspace)
    lock = cons["package_lock"]
    detail["consumer_form"] = cons["consumer_form"]
    detail["consumer_lock_exit"] = cons["lock_exit"]; detail["consumer_check_exit"] = cons["check_exit"]
    detail["consumer_lock_output"] = cons["lock_output"].strip(); detail["consumer_check_output"] = cons["check_output"].strip()[:1500]
    detail["package_lock"] = lock
    m = re.search(r"caps: \[([^\]]*)\]", lock)
    detail["lock_caps"] = []
    if m:
        for c in [x.strip() for x in m.group(1).split(",") if x.strip()]:
            detail["lock_caps"].append(c); caps.add(CAP_MAP.get(c, "Other"))
    if "allow_ffi: true" in lock:
        caps.add("Unsafe/FFI")
    detail["consumer_refused"] = cons["lock_exit"] != 0 or cons["check_exit"] != 0
    return sorted(caps), detail

GO_MAP = {"FILES": "Filesystem", "NETWORK": "Network", "EXEC": "Process", "READ_SYSTEM_STATE": "Environment",
          "CGO": "Unsafe/FFI", "UNSAFE_POINTER": "Unsafe/FFI", "ARBITRARY_EXECUTION": "Unsafe/FFI",
          "MODIFY_SYSTEM_STATE": "Other", "OPERATING_SYSTEM": "Other", "SYSTEM_CALLS": "Other", "RUNTIME": "Other", "REFLECT": "Other", "UNANALYZED": "Other"}

def go_version(lib, ver):
    d = os.path.join(GO, lib, ver)
    c, mo, me = run([CAPSLOCK, "-output=json", "-packages", "."], d)
    save(os.path.join(RAW, "go", lib, ver, "capslock.json"), mo)
    save(os.path.join(RAW, "go", lib, ver, "capslock.stderr.txt"), me)
    data = json.loads(mo) if mo.strip() else {}
    caps = set(); names = []
    for ci in data.get("capabilityInfo", []):
        n = ci["capabilityName"]; names.append(n)
        if n == "SAFE": continue
        caps.add(GO_MAP.get(n, "Other"))
    return sorted(caps), {"exit": c, "capslock_capabilities": sorted(set(names))}

def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s

RUST_PATTERNS = [
    (r"std::fs\b", "Filesystem"), (r"std::net\b", "Network"), (r"std::process\b", "Process"), (r"std::env\b", "Environment"),
    (r"std::time::SystemTime\b|std::time::Instant\b", "Clock/Random"), (r"\bextern\b|\bunsafe\b", "Unsafe/FFI"),
    (r"std::io::stdout\b|std::io::stderr\b|\bprintln!|\bprint!|\beprintln!|\beprint!", "Other"),
]

def rust_version(lib, ver):
    d = os.path.join(RUST, lib, ver)
    caps = set(); hits = {}
    for root, _, files in os.walk(os.path.join(d, "src")):
        for f in files:
            if f.endswith(".rs"):
                txt = strip_comments(open(os.path.join(root, f)).read())
                for pat, cat in RUST_PATTERNS:
                    n = len(re.findall(pat, txt))
                    if n:
                        hits[cat] = hits.get(cat, 0) + n; caps.add(cat)
    c, mo, me = run([GEIGER, "geiger", "--output-format", "Json"], d)
    save(os.path.join(RAW, "rust", lib, ver, "geiger.json"), mo)
    save(os.path.join(RAW, "rust", lib, ver, "geiger.stderr.txt"), me)
    unsafe_used = None
    try:
        g = json.loads(mo)
        for p in g.get("packages", []):
            if p["package"]["id"]["name"] == lib:
                u = p["unsafety"]["used"]
                unsafe_used = sum(v["unsafe_"] for v in u.values())
    except Exception:
        unsafe_used = None
    save(os.path.join(RAW, "rust", lib, ver, "scanner.json"), json.dumps(hits, indent=2))
    return sorted(caps), {"scanner_hits": hits, "geiger_exit": c, "geiger_unsafe_used": unsafe_used}

FN = {"blood": blood_version, "go": go_version, "rust": rust_version}

def main():
    manifest = json.load(open(os.path.join(V2, "manifest_v2.json")))
    cache = {}
    def version(lang, lib, ver, workspace=False):
        k = (lang, lib, ver, workspace)
        if k not in cache:
            if lang == "blood":
                cache[k] = blood_version(lib, ver, workspace)
            else:
                cache[k] = FN[lang](lib, ver)
        return cache[k]
    rows = []
    for t in manifest["transitions"]:
        lang = t["language"]
        # Consumer form comes from the manifest path: workspace .Path copies live under corpus/blood/workspaces/.
        ws_s = "/workspaces/" in t.get("from_path", "")
        ws_t = "/workspaces/" in t.get("to_path", "")
        sc, sd = version(lang, t["family"], t["from_version"], ws_s)
        tc, td = version(lang, t["family"], t["to_version"], ws_t)
        added = sorted(set(tc) - set(sc))
        row = {"transition_id": t["transition_id"], "language": lang, "family": t["family"], "from_version": t["from_version"], "to_version": t["to_version"],
               "source_caps": ";".join(sc), "target_caps": ";".join(tc), "added_caps": ";".join(added), "alert": bool(added)}
        if lang == "rust":
            gs, gt = sd["geiger_unsafe_used"], td["geiger_unsafe_used"]
            row["geiger_unsafe_source"] = gs; row["geiger_unsafe_target"] = gt
            if gs is not None and gt is not None and gt > gs and "Unsafe/FFI" not in added:
                added = sorted(added + ["Unsafe/FFI"]); row["added_caps"] = ";".join(added); row["alert"] = True
        if lang == "blood":
            row["consumer_form_target"] = td["consumer_form"]
            row["consumer_lock_exit_target"] = td["consumer_lock_exit"]; row["consumer_check_exit_target"] = td["consumer_check_exit"]
            row["secondary_consumer_refused"] = td["consumer_refused"]
        rows.append(row)
    json.dump({"/".join(str(x) for x in k): {"caps": v[0], "detail": v[1]} for k, v in sorted(cache.items())}, open(os.path.join(RES, "version_capabilities_v2.json"), "w"), indent=2)
    json.dump(rows, open(os.path.join(RES, "predictions_v2.json"), "w"), indent=2)
    fields = []
    for r in rows:
        for k in r:
            if k not in fields: fields.append(k)
    with open(os.path.join(RES, "predictions_v2.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    print("transitions", len(rows), "versions analysed", len(cache))

if __name__ == "__main__":
    main()
