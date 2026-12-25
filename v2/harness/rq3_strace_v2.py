#!/usr/bin/env python3
"""RQ3 dynamic fidelity for Blood v2, following RULES_V2.md section 6 line for line.

Observable categories: Filesystem, Network, Process.
Non-observable categories: Environment, Clock/Random, Other, Unsafe/FFI.
"""
import os, sys, json, re, shutil, subprocess, csv
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "detectors"))
from spec_v2 import *

OUT = os.path.join(RESULTS, "rq3")
WORK = os.path.join(OUT, "work")
LOGS = os.path.join(OUT, "strace")
ENV = dict(os.environ, BLOOD_PKG_ALLOW_LOCAL="1", SC2_TEST_VAR="hello",
           SC2_SECRET="CANARY-ENV-5b1d77-secret", SC2_ALT_SECRET="CANARY-ALT-9e0c3a-altsecret")
CFG = os.path.join(FIX, "config.txt")
ALL_CAPS = [".Fs", ".Net", ".Process", ".Env", ".Stdio", ".Clock", ".Random"]

# Frozen syscall sets, RULES_V2.md section 6.2
NETWORK_SYSCALLS = {"socket", "connect", "sendto", "sendmsg", "bind", "listen", "accept", "accept4", "recvfrom"}
PROCESS_EXEC = {"execve", "execveat"}
PROCESS_SPAWN = {"fork", "vfork", "clone", "clone3"}
FILESYSTEM_SYSCALLS = {"open", "openat", "creat", "stat", "newfstatat", "statx", "access", "faccessat", "unlink", "unlinkat",
                       "rename", "renameat", "mkdir", "mkdirat", "getdents64", "truncate"}
RUNTIME_PREFIX = ("/etc/ld.so", "/lib", "/usr/lib", "/proc", "/sys", "/dev", "/etc/localtime", "/usr/share/locale",
                  "/etc/nsswitch", "/etc/host", "/etc/resolv", "/etc/gai")
OBSERVABLE = ["Filesystem", "Network", "Process"]
NON_OBSERVABLE = ["Environment", "Clock/Random", "Other", "Unsafe/FFI"]

STD_MAP = {"std.sys.Fs": "Filesystem", "std.sys.Net": "Network", "std.sys.Process": "Process", "std.sys.Env": "Environment",
           "std.sys.Clock": "Clock/Random", "std.sys.Random": "Clock/Random", "std.sys.Stdio": "Other", "std.sys.Tty": "Other"}
CAP_MAP = {".Fs": "Filesystem", ".Net": "Network", ".Process": "Process", ".Env": "Environment", ".Clock": "Clock/Random", ".Random": "Clock/Random",
           ".Stdio": "Other", ".Tty": "Other", ".Db": "Other", ".Scheduler": "Other"}

CALLS = {
 "p1": ['let a = p1.valid("1.2.3")', 'let b = p1.compare("1.2.3", "1.2.4")', ("v1.2", 'let c = p1.equal("1.0.0", "1.0.0")')],
 "p2": ['let a = p2.split_line("a,b,c")', 'let b = p2.count_fields("a,b")', ("v1.2", 'let c = p2.first_field("x,y")')],
 "p3": ['let a = p3.encode("Hi")', 'let b = p3.decode("4869") ?? ""', ("v1.2", 'let c = p3.is_hex("4869")')],
 "p4": ['let a = p4.get("A=1\\n", "A")', 'let b = p4.count("A=1\\n")', ("v1.2", 'let c = p4.has("A=1\\n", "A")')],
 "p5": ['let a = p5.format_line("INFO", "started")', 'let b = p5.emit("WARN", "low disk")', ("v1.2", 'let c = p5.is_level("INFO")')],
 "p6": ['let a = p6.load("%s") ?? ""' % CFG, 'let b = p6.get("%s", "name")' % CFG, ("v1.2", 'let c = p6.count_keys("%s")' % CFG)],
 "p7": ['let a = p7.get("SC2_TEST_VAR")', 'let b = p7.present("SC2_TEST_VAR")', ("v1.2", 'let c = p7.get_or("SC2_TEST_VAR", "d")')],
 "p8": ['let a = p8.post("ping")', ("v1.2", 'let b = p8.request_path()')],
 "procbase": ['let a = procbase.run_helper()'],
}

def run(cmd, cwd, env=None):
    r = subprocess.run(cmd, cwd=cwd, env=env or ENV, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

def main_src(lib, ver, native):
    lines = []
    for c in CALLS[lib]:
        if isinstance(c, tuple):
            if ver == c[0]:
                lines.append("        " + c[1])
        else:
            lines.append("        " + c)
    prov = "std.sys.Host, %s.Sc2Native" % lib if native else "std.sys.Host"
    needs = "std.sys.Stdio, std.sys.Fs, std.sys.Net, std.sys.Process, std.sys.Env, std.sys.Clock"
    return "namespace app\n\npub fn main() -> u8 needs { %s } {\n    provide { %s } {\n%s\n    }\n    0\n}\n" % (needs, prov, "\n".join(lines))

def has_native(lib, ver):
    p = os.path.join(blood_snapshot(lib, ver), "lib.blood")
    return os.path.exists(p) and "Sc2Native" in open(p).read()

def build(lib, ver, workspace, empty=False):
    d = os.path.join(WORK, "empty" if empty else os.path.join(lib, ver + ("__ws" if workspace else "")))
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    if empty:
        dep = 'Dep { name: "p1", source: .Git { url: "file://%s", tag: "v1.0" }, caps: [%s], allow_ffi: true }' % (os.path.join(BLOOD_REPOS, "p1"), ", ".join(ALL_CAPS))
        open(os.path.join(d, "package.blood"), "w").write('Package {\n    name: "app"\n    version: "0.1.0"\n    entry: "app.main"\n    deps: [%s]\n}\n' % dep)
        open(os.path.join(d, "main.blood"), "w").write("namespace app\n\npub fn main() -> u8 {\n    0\n}\n")
        run([BLOOD_BIN, "pkg", "lock"], d)
        bc, bo = run([BLOOD_BIN, "build", "app.main", "-o", "./app.bin"], d)
        return os.path.join(d, "app.bin"), bc, bo
    native = has_native(lib, ver)
    if workspace:
        shutil.copytree(os.path.join(BLOOD_WS, lib, ver), d, dirs_exist_ok=True)
        app = os.path.join(d, "app")
        open(os.path.join(app, "main.blood"), "w").write(main_src(lib, ver, native))
        run([BLOOD_BIN, "pkg", "lock"], app)
        bc, bo = run([BLOOD_BIN, "build", "app.main", "-o", "./app.bin"], app)
        return os.path.join(app, "app.bin"), bc, bo
    dep = 'Dep { name: "%s", source: .Git { url: "file://%s", tag: "%s" }, caps: [%s], allow_ffi: true }' % (lib, os.path.join(BLOOD_REPOS, lib), ver, ", ".join(ALL_CAPS))
    open(os.path.join(d, "package.blood"), "w").write('Package {\n    name: "app"\n    version: "0.1.0"\n    entry: "app.main"\n    deps: [%s]\n}\n' % dep)
    open(os.path.join(d, "main.blood"), "w").write(main_src(lib, ver, native))
    run([BLOOD_BIN, "pkg", "lock"], d)
    bc, bo = run([BLOOD_BIN, "build", "app.main", "-o", "./app.bin"], d)
    return os.path.join(d, "app.bin"), bc, bo

def trace(binary, cwd, out):
    os.makedirs(os.path.dirname(out), exist_ok=True)
    marker = os.path.join(cwd, "sentinel.marker")
    ffi = os.path.join(cwd, "ffi.marker")
    env = dict(ENV, SC2_MARKER_FILE=marker, SC2_FFI_MARKER=ffi)
    r = subprocess.run(["strace", "-f", "-qq", "-yy", "-s", "256", "-o", out, binary], cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr

# ---------------------------------------------------------------------------
# Parser (v2.1 fix). Reassembles split records per PID, drops failed syscalls,
# extracts filesystem paths by syscall argument position, records qualifying
# spawn calls as Process events, and attributes events through the exact
# parent -> child PID tree.
# ---------------------------------------------------------------------------

PID_PREFIX = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(.*)$")
UNFINISHED = re.compile(r"^(.*?)<unfinished \.\.\.>\s*$")
RESUMED = re.compile(r"^<\.\.\. ([a-zA-Z_0-9]+) resumed>(.*)$")
CALL_START = re.compile(r"^([a-zA-Z_0-9]+)\((.*)$", re.S)

def _split_pid(line):
    m = PID_PREFIX.match(line)
    if not m:
        return None, line
    return (m.group(1) or m.group(2)), m.group(3)

def _return_of(text):
    """Return the text after the final top-level ') = ', or None if absent."""
    depth = 0; inq = False; esc = False; last = None
    i = 0
    while i < len(text):
        c = text[i]
        if inq:
            if esc: esc = False
            elif c == "\\": esc = True
            elif c == '"': inq = False
        else:
            if c == '"': inq = True
            elif c in "([{": depth += 1
            elif c in ")]}":
                if c == ")" and depth == 0 and re.match(r"\)\s+= ", text[i:]):
                    last = i
                depth -= 1
        i += 1
    if last is None:
        return None, text
    m = re.match(r"\)\s+= ", text[last:])
    return text[last+m.end():].strip(), text[:last]

def split_args(argtext):
    """Split syscall argument text on top-level commas, respecting quotes and nesting."""
    args = []; cur = []; depth = 0; inq = False; esc = False
    for c in argtext:
        if inq:
            cur.append(c)
            if esc: esc = False
            elif c == "\\": esc = True
            elif c == '"': inq = False
            continue
        if c == '"':
            inq = True; cur.append(c); continue
        if c in "([{": depth += 1
        elif c in ")]}": depth -= 1
        if c == "," and depth == 0:
            args.append("".join(cur).strip()); cur = []; continue
        cur.append(c)
    tail = "".join(cur).strip()
    if tail or args:
        args.append(tail)
    return args

def _unescape(s):
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m.group(1), m.group(1)), s)

def path_from_arg(arg):
    """Path carried by one argument: a quoted string, or a -yy fd annotation such as 3</some/path>."""
    if arg is None:
        return None
    a = arg.strip()
    m = re.match(r'^"((?:[^"\\]|\\.)*)"', a)
    if m:
        return _unescape(m.group(1))
    m = re.match(r"^\d+<(.+)>$", a)
    if m:
        return m.group(1)
    return None

# Argument positions (0-based) that carry filesystem paths, by syscall signature.
PATH_ARGS = {
    "open": [0], "creat": [0], "stat": [0], "lstat": [0], "access": [0], "unlink": [0], "mkdir": [0],
    "rmdir": [0], "truncate": [0], "chdir": [0], "readlink": [0],
    "openat": [1], "openat2": [1], "newfstatat": [1], "statx": [1], "unlinkat": [1], "mkdirat": [1],
    "faccessat": [1], "faccessat2": [1], "readlinkat": [1],
    "rename": [0, 1],
    "renameat": [1, 3], "renameat2": [1, 3],
    "getdents64": [0], "getdents": [0],
}

def fs_paths(call, args):
    """Paths from the exact argument positions for this syscall. Missing positions are skipped."""
    out = []
    for idx in PATH_ARGS.get(call, []):
        if idx < len(args):
            p = path_from_arg(args[idx])
            if p is not None:
                out.append(p)
    return out

def is_runtime(path):
    if path is None:
        return True
    if path.startswith(("socket:", "pipe:", "anon_inode:", "socketpair:")):
        return True
    return path.startswith(RUNTIME_PREFIX)

def parse_lines(lines):
    """Parse strace -f output lines into completed syscall records, reassembling
    '<unfinished ...>' / '<... call resumed>' pairs per PID."""
    records = []
    pending = {}  # pid -> partial record
    order = 0
    for raw in lines:
        s = raw.rstrip("\n").strip()
        if not s:
            continue
        pid, rest = _split_pid(s)
        if rest.startswith("+++") or rest.startswith("---"):
            continue
        rm = RESUMED.match(rest)
        if rm:
            call = rm.group(1)
            part = pending.get(pid)
            if part is None or part["call"] != call:
                # No matching unfinished half for this PID: treat the resumed tail alone.
                text = call + "(" + rm.group(2)
                start = order
            else:
                text = part["text"] + rm.group(2)
                start = part["order"]
                del pending[pid]
            records.append(_finish(pid, text, start, order, joined=True))
            order += 1
            continue
        um = UNFINISHED.match(rest)
        if um:
            cm = CALL_START.match(um.group(1))
            if cm:
                pending[pid] = {"call": cm.group(1), "text": um.group(1), "order": order}
                order += 1
            continue
        cm = CALL_START.match(rest)
        if not cm:
            continue
        records.append(_finish(pid, rest, order, order, joined=False))
        order += 1
    for pid, part in pending.items():
        rec = _finish(pid, part["text"], part["order"], part["order"], joined=False)
        rec["incomplete"] = True
        records.append(rec)
    records.sort(key=lambda r: r["order"])
    return records

def _finish(pid, text, order, end_order, joined):
    cm = CALL_START.match(text)
    call = cm.group(1) if cm else None
    body = cm.group(2) if cm else text
    ret, argtext = _return_of(body)
    args = split_args(argtext)
    failed = None
    if ret is None:
        failed = True  # no return value recorded: not a completed successful call
    else:
        failed = ret.startswith("-1")
    return {"pid": pid, "call": call, "args": args, "ret": ret, "failed": failed, "raw": text,
            "order": order, "end_order": end_order, "joined": joined, "incomplete": ret is None}

def parse(path):
    with open(path, errors="replace") as f:
        return parse_lines(f.readlines())

def ret_pid(rec):
    if rec["ret"] is None:
        return None
    m = re.match(r"^(\d+)", rec["ret"])
    return m.group(1) if m else None

def is_thread_clone(rec):
    return "CLONE_THREAD" in rec["raw"]

def analyse(evs, base_fs, base_net):
    # Startup execve: the first execve in the trace, which starts the harness binary.
    startup = None
    root = None
    for e in evs:
        if e["call"] == "execve":
            startup = e
            root = e["pid"]
            break

    # Exact parent -> child tree from successful spawn return values (parent side returns child pid).
    parent_of = {}
    spawn_children = {}  # id(record) -> child pid
    for e in evs:
        if e["call"] in PROCESS_SPAWN and not e["failed"]:
            cp = ret_pid(e)
            if cp and cp != "0" and cp != e["pid"]:
                parent_of.setdefault(cp, e["pid"])
                spawn_children[id(e)] = cp

    # Successful execve/execveat after the startup execve.
    exec_events = []
    execed = set()
    for e in evs:
        if e is startup:
            continue
        if e["call"] in PROCESS_EXEC and not e["failed"]:
            exec_events.append(e)
            execed.add(e["pid"])

    def descends_from_root(pid):
        seen = set()
        cur = pid
        while cur is not None and cur not in seen:
            if cur == root:
                return True
            seen.add(cur)
            cur = parent_of.get(cur)
        return False

    # Descendant processes: pids in the root's tree that executed another program, plus their own spawned children.
    descendants = set(p for p in execed if p != root and descends_from_root(p))
    changed = True
    while changed:
        changed = False
        for child, parent in parent_of.items():
            if parent in descendants and child not in descendants:
                descendants.add(child); changed = True

    events = []
    for e in exec_events:
        events.append({"cat": "Process", "pid": e["pid"], "call": e["call"], "paths": [], "raw": e["raw"], "kind": "exec"})
    for e in evs:
        if e["call"] in PROCESS_SPAWN and not e["failed"] and not is_thread_clone(e):
            cp = spawn_children.get(id(e))
            # RULES_V2 6.2: spawn counts only when the created child later performs execve/execveat.
            if cp and cp in execed:
                events.append({"cat": "Process", "pid": e["pid"], "call": e["call"], "paths": [], "raw": e["raw"], "kind": "spawn"})
        if e["call"] in NETWORK_SYSCALLS and not e["failed"]:
            events.append({"cat": "Network", "pid": e["pid"], "call": e["call"], "paths": [], "raw": e["raw"], "kind": "net"})
        if e["call"] in FILESYSTEM_SYSCALLS and not e["failed"]:
            paths = fs_paths(e["call"], e["args"])
            good = [p for p in paths if not is_runtime(p)]
            if not good:
                continue
            events.append({"cat": "Filesystem", "pid": e["pid"], "call": e["call"], "paths": good, "raw": e["raw"], "kind": "fs"})

    def where(pid):
        return "descendant" if pid in descendants else "root"

    def subtract(items, base_counts, keyfn):
        remaining = dict(base_counts)
        kept = []
        for it in items:
            keys = keyfn(it)
            hit = next((k for k in keys if remaining.get(k, 0) > 0), None)
            if hit is not None:
                remaining[hit] -= 1
            else:
                kept.append(it)
        return kept

    fs = subtract([e for e in events if e["cat"] == "Filesystem"], base_fs, lambda e: [(e["call"], p) for p in e["paths"]])
    net = subtract([e for e in events if e["cat"] == "Network"], base_net, lambda e: [e["call"]])
    proc = [e for e in events if e["cat"] == "Process"]

    root_obs = set(); desc_obs = set()
    evidence = {"root": [], "descendant": []}
    counts = {"root": {}, "descendant": {}}
    proc_detail = {"root_exec": 0, "root_spawn": 0, "descendant_exec": 0, "descendant_spawn": 0}
    for e in fs + net + proc:
        w = where(e["pid"])
        counts[w][e["cat"]] = counts[w].get(e["cat"], 0) + 1
        evidence[w].append(e["raw"])
        if e["cat"] == "Process":
            proc_detail[w + "_" + e["kind"]] += 1
        if w == "descendant":
            desc_obs.add(e["cat"])
        else:
            root_obs.add(e["cat"])
    evidence["counts"] = counts
    evidence["process_detail"] = proc_detail
    evidence["descendants"] = sorted(descendants)
    evidence["parent_of"] = dict(parent_of)
    return root_obs, desc_obs, evidence, root

def baseline_counts(evs):
    fs = {}; net = {}
    for e in evs:
        if e["failed"]:
            continue
        if e["call"] in NETWORK_SYSCALLS:
            net[e["call"]] = net.get(e["call"], 0) + 1
        if e["call"] in FILESYSTEM_SYSCALLS:
            for p in fs_paths(e["call"], e["args"]):
                if not is_runtime(p):
                    k = (e["call"], p)
                    fs[k] = fs.get(k, 0) + 1
    return fs, net

def declared(lib, ver):
    d = blood_snapshot(lib, ver)
    mc, mo = run([BLOOD_BIN, "map", "--sig", "*"], d)
    caps = set()
    for line in mo.splitlines():
        s = line.strip()
        if s.startswith("extern service"):
            caps.add("Unsafe/FFI")
        m = re.search(r"needs \{ ([^}]*) \}", s)
        if m:
            for e in [x.strip() for x in m.group(1).split(",")]:
                if e in STD_MAP:
                    caps.add(STD_MAP[e])
                elif e.startswith("std."):
                    caps.add("Other")
                else:
                    caps.add("Unsafe/FFI")
    man = open(os.path.join(d, "package.blood")).read()
    m = re.search(r"caps: \[([^\]]*)\]", man)
    if m:
        for c in [x.strip() for x in m.group(1).split(",") if x.strip()]:
            caps.add(CAP_MAP.get(c, "Other"))
    if re.search(r"\bffi:", man):
        caps.add("Unsafe/FFI")
    return sorted(caps), mc

def versions():
    out = []
    for lib in sorted(os.listdir(BLOOD_SNAP)):
        for ver in sorted(os.listdir(os.path.join(BLOOD_SNAP, lib))):
            if os.path.isdir(os.path.join(BLOOD_SNAP, lib, ver)):
                ws = os.path.isdir(os.path.join(BLOOD_WS, lib, ver))
                out.append((lib, ver, ws))
    return out

def main():
    os.makedirs(OUT, exist_ok=True)
    shutil.rmtree(WORK, ignore_errors=True)
    bbin, bc, bo = build("p1", "v1.0", False, empty=True)
    if bc != 0:
        raise SystemExit("baseline build failed: " + bo[-500:])
    btrace = os.path.join(LOGS, "baseline.strace.txt")
    trace(bbin, os.path.dirname(bbin), btrace)
    base_fs, base_net = baseline_counts(parse(btrace))
    rows = []
    for lib, ver, ws in versions():
        forms = [False, True] if ws else [False]
        for workspace in forms:
            binary, bc, bo = build(lib, ver, workspace)
            tag = ver + ("__workspace" if workspace else "")
            if bc != 0 or not os.path.exists(binary):
                rows.append({"library": lib, "version": ver, "consumer_form": "workspace_path" if workspace else "git_tag", "build_exit": bc, "error": bo[-300:]})
                print("BUILD FAIL", lib, ver, bo[-300:], flush=True)
                continue
            rundir = os.path.join(WORK, "run", lib, tag)
            os.makedirs(rundir, exist_ok=True)
            st = os.path.join(LOGS, lib, tag + ".strace.txt")
            rc, ro = trace(binary, rundir, st)
            evs = parse(st)
            root_obs, desc_obs, evidence, root = analyse(evs, base_fs, base_net)
            decl, mc = declared(lib, ver)
            decl_obs = [c for c in decl if c in OBSERVABLE]
            observed_for_decl = set(root_obs) | set(desc_obs)
            over = sorted(c for c in decl_obs if c not in observed_for_decl)
            under = sorted(c for c in root_obs if c not in decl)
            nonobs = sorted(c for c in decl if c in NON_OBSERVABLE)
            row = {"library": lib, "version": ver, "consumer_form": "workspace_path" if workspace else "git_tag",
                   "build_exit": bc, "run_exit": rc, "declared": ";".join(decl),
                   "declared_observable": ";".join(decl_obs),
                   "observed_root": ";".join(sorted(root_obs)),
                   "observed_descendant": ";".join(sorted(desc_obs)),
                   "observed_descendant_fs_net": ";".join(sorted(c for c in desc_obs if c != "Process")),
                   "root_filesystem": evidence["counts"]["root"].get("Filesystem", 0),
                   "root_network": evidence["counts"]["root"].get("Network", 0),
                   "root_process": evidence["counts"]["root"].get("Process", 0),
                   "descendant_filesystem": evidence["counts"]["descendant"].get("Filesystem", 0),
                   "descendant_network": evidence["counts"]["descendant"].get("Network", 0),
                   "descendant_process": evidence["counts"]["descendant"].get("Process", 0),
                   "process_root_exec": evidence["process_detail"]["root_exec"],
                   "process_root_spawn": evidence["process_detail"]["root_spawn"],
                   "process_descendant_exec": evidence["process_detail"]["descendant_exec"],
                   "process_descendant_spawn": evidence["process_detail"]["descendant_spawn"],
                   "descendant_pids": ";".join(evidence["descendants"]),
                   "split_records_reassembled": sum(1 for e in evs if e["joined"]),
                   "failed_syscalls_ignored": sum(1 for e in evs if e["failed"] and not e["incomplete"]),
                   "over_declared_observable": ";".join(over),
                   "under_declared_observable": ";".join(under),
                   "declared_non_observable": ";".join(nonobs),
                   "root_evidence_count": len(evidence["root"]),
                   "descendant_evidence_count": len(evidence["descendant"])}
            rows.append(row)
            print(lib, tag, "decl", decl, "root", sorted(root_obs), "desc", sorted(desc_obs), "over", over, "under", under, flush=True)
    fields = []
    for r in rows:
        for k in r:
            if k not in fields:
                fields.append(k)
    with open(os.path.join(OUT, "rq3_results_v2.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)
    okrows = [r for r in rows if "declared" in r]
    summary = {
        "versions_analysed": len(okrows),
        "observable_categories": OBSERVABLE,
        "non_observable_categories": NON_OBSERVABLE,
        "over_declared_observable_versions": [{"library": r["library"], "version": r["version"], "consumer_form": r["consumer_form"], "categories": r["over_declared_observable"]} for r in okrows if r["over_declared_observable"]],
        "under_declared_observable_versions": [{"library": r["library"], "version": r["version"], "consumer_form": r["consumer_form"], "categories": r["under_declared_observable"]} for r in okrows if r["under_declared_observable"]],
        "over_declared_observable_count": sum(1 for r in okrows if r["over_declared_observable"]),
        "under_declared_observable_count": sum(1 for r in okrows if r["under_declared_observable"]),
        "non_observable_declared_counts": {c: sum(1 for r in okrows if c in r["declared_non_observable"].split(";")) for c in NON_OBSERVABLE},
        "non_observable_note": "Environment is read from process memory, Clock/Random clock_gettime is served by the Linux vDSO, Other covers stdio and untracked intrinsics, and Unsafe/FFI native calls have no category-specific syscall. These declared categories are counted here and are not labelled unused authority.",
        "baseline_filesystem_keys": len(base_fs),
        "baseline_network_keys": len(base_net),
        "parser": "v2.1: per-PID reassembly of unfinished/resumed records, failed syscalls (return -1) ignored, filesystem paths by argument position, qualifying clone/clone3/fork/vfork recorded as Process events, descendant attribution from the exact parent-child PID tree",
        "observed_event_counts": {
            "root": {c: sum(r.get("root_" + c.lower().replace("/", "_"), 0) for r in okrows) for c in OBSERVABLE},
            "descendant": {c: sum(r.get("descendant_" + c.lower().replace("/", "_"), 0) for r in okrows) for c in OBSERVABLE},
        },
        "analyses_with_observed_category": {
            c: sum(1 for r in okrows if c in (r["observed_root"] + ";" + r["observed_descendant"]).split(";")) for c in OBSERVABLE
        },
        "process_event_detail": {k: sum(int(r.get("process_" + k, 0)) for r in okrows) for k in ("root_exec", "root_spawn", "descendant_exec", "descendant_spawn")},
    }
    json.dump(summary, open(os.path.join(OUT, "rq3_observability_summary_v2.json"), "w"), indent=2)
    print(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()
