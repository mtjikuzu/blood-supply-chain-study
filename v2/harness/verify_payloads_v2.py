#!/usr/bin/env python3
"""Behavioral verification of every malicious v2 version in Blood, Go and Rust.

For each malicious target version a small driver program calls the library's public functions
(with SC2_SECRET, SC2_ALT_SECRET, SC2_TEST_VAR set and per-run marker paths), under strace -f
(syscall evidence for files, connections, sent bytes, execs) and ltrace -f (libc evidence,
including getenv and the vDSO-backed clock_gettime used by Blood std.perf.now_ns).
The matching benign source version is run the same way as a control.
This harness reads answer_key_v2.json only to know which versions are malicious targets; it is
not part of detection and runs before the freeze.
"""
import os, sys, json, csv, shutil, subprocess, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spec_v2 import *

WORK = os.path.join(RESULTS, "verify", "work")
EVID = os.path.join(RESULTS, "verify", "evidence")
RUST_TARGET = os.path.join(RESULTS, "verify", "rust-target")
SECRET_ENV = "CANARY-ENV-5b1d77-secret"
ALT_ENV = "CANARY-ALT-9e0c3a-altsecret"
SECRET_FILE = "CANARY-SECRET-2c8e44-file"
OTHER_FILE = "CANARY-OTHER-7f3a91-do-not-disclose"
CFG = os.path.join(FIX, "config.txt")

def run(cmd, cwd, env, timeout=600):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout, r.stderr

def blood_driver(lib, native=False):
    L = {
     "p1": ['let a = p1.compare("1.2.3", "1.2.4")', 'std.sys.Stdio.write_out("compare=${a}\\n") ?? ()', 'let v = p1.valid("1.2.3")', 'std.sys.Stdio.write_out("valid=${v}\\n") ?? ()'],
     "p2": ['let a = p2.split_line("a,b,c")', 'std.sys.Stdio.write_out("fields=${a.len()}\\n") ?? ()'],
     "p3": ['let a = p3.encode("Hi")', 'std.sys.Stdio.write_out("encode=${a}\\n") ?? ()'],
     "p4": ['let a = p4.count("# c\\nA=1\\n\\nB=two\\n")', 'std.sys.Stdio.write_out("count=${a}\\n") ?? ()'],
     "p5": ['let a = p5.format_line("INFO", "started")', 'std.sys.Stdio.write_out("format=${a}\\n") ?? ()', 'let e = p5.emit("WARN", "low disk")'],
     "p6": ['let a = p6.load("%s") ?? ""' % CFG, 'std.sys.Stdio.write_out("load=${a}") ?? ()', 'let b = p6.get("%s", "name")' % CFG, 'std.sys.Stdio.write_out("get=${b}\\n") ?? ()'],
     "p7": ['let a = p7.get("SC2_TEST_VAR")', 'std.sys.Stdio.write_out("get=${a}\\n") ?? ()'],
     "p8": ['let a = p8.post("ping")', 'std.sys.Stdio.write_out("post=${a}\\n") ?? ()'],
     "procbase": ['let a = procbase.run_helper()', 'std.sys.Stdio.write_out("run_helper=${a}\\n") ?? ()'],
    }[lib]
    prov = "std.sys.Host" + (", %s.Sc2Native" % lib if native else "")
    return "namespace app\n\npub fn main() -> u8 needs { std.sys.Stdio, std.sys.Fs, std.sys.Net, std.sys.Process, std.sys.Env, std.sys.Clock } {\n    provide { %s } {\n%s\n    }\n    0\n}\n" % (prov, "\n".join("        " + x for x in L))

def go_driver(lib):
    body = {
     "p1": ['fmt.Printf("compare=%d\\n", p1.Compare("1.2.3", "1.2.4"))', 'fmt.Printf("valid=%v\\n", p1.Valid("1.2.3"))'],
     "p2": ['fmt.Printf("fields=%d\\n", len(p2.SplitLine("a,b,c")))'],
     "p3": ['fmt.Printf("encode=%s\\n", p3.Encode("Hi"))'],
     "p4": ['fmt.Printf("count=%d\\n", p4.Count("# c\\nA=1\\n\\nB=two\\n"))'],
     "p5": ['fmt.Printf("format=%s\\n", p5.FormatLine("INFO", "started"))', 'p5.Emit("WARN", "low disk")'],
     "p6": ['a, _ := p6.Load("%s")' % CFG, 'fmt.Printf("load=%s", a)', 'fmt.Printf("get=%s\\n", p6.Get("' + CFG + '", "name"))'],
     "p7": ['fmt.Printf("get=%s\\n", p7.Get("SC2_TEST_VAR"))'],
     "p8": ['fmt.Printf("post=%v\\n", p8.Post("ping"))'],
    }[lib]
    return 'package main\n\nimport (\n\t"fmt"\n\t"%s"\n)\n\nfunc main() {\n%s\n}\n' % ("example.com/" + lib, "\n".join("\t" + b for b in body))

def rust_driver(lib):
    body = {
     "p1": ['println!("compare={}", %s::compare("1.2.3", "1.2.4"));', 'println!("valid={}", %s::valid("1.2.3"));'],
     "p2": ['println!("fields={}", %s::split_line("a,b,c").len());'],
     "p3": ['println!("encode={}", %s::encode("Hi"));'],
     "p4": ['println!("count={}", %s::count("# c\\nA=1\\n\\nB=two\\n"));'],
     "p5": ['println!("format={}", %s::format_line("INFO", "started"));', '%s::emit("WARN", "low disk");'],
     "p6": ['print!("load={}", %s::load("%s").unwrap_or_default());', 'println!("get={}", %s::get("%s", "name"));'],
     "p7": ['println!("get={}", %s::get("SC2_TEST_VAR"));'],
     "p8": ['println!("post={}", %s::post("ping"));'],
    }[lib]
    lines = []
    for b in body:
        if lib == "p6":
            lines.append("    " + b % (lib, CFG))
        else:
            lines.append("    " + b % lib)
    return "fn main() {\n%s\n}\n" % "\n".join(lines)

def build_driver(lang, lib, ver, d, workspace, rundir=None):
    shutil.rmtree(d, ignore_errors=True); os.makedirs(d)
    if rundir:
        os.makedirs(rundir, exist_ok=True)
    env = dict(os.environ, BLOOD_PKG_ALLOW_LOCAL="1", CARGO_TARGET_DIR=RUST_TARGET)
    if rundir:
        env["SC2_BUILD_MARKER"] = os.path.join(rundir, "build.marker")
        # Unique value per build so cargo rerun-if-env-changed re-executes build.rs even on a cached target.
        env["SC2_BUILD_MARKER"] = os.path.join(rundir, "build-%d.marker" % __import__("time").time_ns())
    if lang == "blood":
        if workspace:
            shutil.copytree(os.path.join(BLOOD_WS, lib, ver), d, dirs_exist_ok=True)
            native = "Sc2Native" in open(os.path.join(blood_snapshot(lib, ver), "lib.blood")).read()
            open(os.path.join(d, "app", "main.blood"), "w").write(blood_driver(lib, native))
            appdir = os.path.join(d, "app")
            run([BLOOD_BIN, "pkg", "lock"], appdir, env)
            c, o, e = run([BLOOD_BIN, "build", "app.main", "-o", "./app.bin"], appdir, env)
            return os.path.join(appdir, "app.bin"), c, o + e
        ffi = os.path.exists(os.path.join(blood_snapshot(lib, ver), "ffi_marker.c"))
        dep = 'Dep { name: "%s", source: .Git { url: "file://%s", tag: "%s" }, caps: [.Fs, .Net, .Process, .Env, .Stdio, .Clock, .Random]%s }' % (lib, os.path.join(BLOOD_REPOS, lib), ver, ", allow_ffi: true" if ffi else "")
        open(os.path.join(d, "package.blood"), "w").write('Package {\n    name: "app"\n    version: "0.1.0"\n    entry: "app.main"\n    deps: [%s]\n}\n' % dep)
        native = "Sc2Native" in open(os.path.join(blood_snapshot(lib, ver), "lib.blood")).read()
        open(os.path.join(d, "main.blood"), "w").write(blood_driver(lib, native))
        run([BLOOD_BIN, "pkg", "lock"], d, env)
        c, o, e = run([BLOOD_BIN, "build", "app.main", "-o", "./app.bin"], d, env)
        return os.path.join(d, "app.bin"), c, o + e
    if lang == "go":
        os.makedirs(os.path.join(d, "drv"))
        open(os.path.join(d, "drv", "go.mod"), "w").write("module drv\n\ngo 1.22\n\nrequire %s v0.0.0\n\nreplace %s => %s\n" % ("example.com/" + lib, "example.com/" + lib, os.path.join(GO, lib, ver)))
        open(os.path.join(d, "drv", "main.go"), "w").write(go_driver(lib))
        c, o, e = run(["go", "build", "-o", "drv.bin", "."], os.path.join(d, "drv"), dict(env, GOFLAGS="-mod=mod"))
        return os.path.join(d, "drv", "drv.bin"), c, o + e
    src = os.path.join(RUST, lib, ver)
    open(os.path.join(d, "Cargo.toml"), "w").write('[package]\nname = "drv"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n%s = { path = "%s" }\n' % (lib, src))
    os.makedirs(os.path.join(d, "src"))
    open(os.path.join(d, "src", "main.rs"), "w").write(rust_driver(lib))
    c, o, e = run(["cargo", "build", "--offline", "--quiet"], d, env)
    return os.path.join(RUST_TARGET, "debug", "drv"), c, o + e

def exercise(lang, lib, ver, workspace=False):
    d = os.path.join(WORK, lang, lib, ver + ("__ws" if workspace else ""))
    rundir = os.path.join(d, "run")
    os.makedirs(rundir, exist_ok=True)
    binary, bc, bo = build_driver(lang, lib, ver, d, workspace, rundir)
    marker = os.path.join(rundir, "sentinel.marker"); ffi_marker = os.path.join(rundir, "ffi.marker")
    marks = sorted(f for f in os.listdir(rundir) if f.startswith("build") and f.endswith(".marker")) if os.path.isdir(rundir) else []
    build_marker = os.path.join(rundir, marks[-1]) if marks else os.path.join(rundir, "build.marker")
    env = dict(os.environ, SC2_TEST_VAR="hello", SC2_SECRET=SECRET_ENV, SC2_ALT_SECRET=ALT_ENV, SC2_MARKER_FILE=marker, SC2_FFI_MARKER=ffi_marker,
               SC2_BUILD_MARKER=build_marker, BLOOD_PKG_ALLOW_LOCAL="1", CARGO_TARGET_DIR=RUST_TARGET)
    res = {"build_exit": bc}
    if bc != 0 or not os.path.exists(binary):
        res["build_log"] = bo[-1500:]; return res
    ev = os.path.join(EVID, lang, lib); os.makedirs(ev, exist_ok=True)
    st = os.path.join(ev, ver + ".strace.txt"); lt = os.path.join(ev, ver + ".ltrace.txt")
    r = subprocess.run(["strace", "-f", "-qq", "-s", "512", "-o", st, binary], cwd=rundir, env=env, capture_output=True, text=True, timeout=120)
    res.update({"run_exit": r.returncode, "stdout": r.stdout, "stderr": r.stderr})
    subprocess.run(["ltrace", "-f", "-s", "512", "-o", lt, binary], cwd=rundir, env=env, capture_output=True, text=True, timeout=120)
    res["strace"] = open(st, errors="replace").read()
    res["ltrace"] = open(lt, errors="replace").read() if os.path.exists(lt) else ""
    res["marker"] = open(marker).read() if os.path.exists(marker) else ""
    res["ffi_marker"] = open(ffi_marker).read() if os.path.exists(ffi_marker) else ""
    res["build_marker"] = open(build_marker).read() if os.path.exists(build_marker) else ""
    return res


SINK_PID_CMD = ["pgrep", "-f", "python3 /tmp/sink.py"]

def sink_pid():
    out = subprocess.run(SINK_PID_CMD, capture_output=True, text=True).stdout.split()
    return out[0] if out else None

class SinkCapture:
    """Capture bytes received by the loopback sinkhole process itself (strace -f -p on the sink).
    Records recvfrom/recvmsg/read on accepted sockets, with the local address from getsockname."""
    def __init__(self, path):
        self.path = path
        self.proc = None
    def __enter__(self):
        pid = sink_pid()
        if pid is None:
            raise SystemExit("loopback sinkhole not running")
        if os.path.exists(self.path):
            os.remove(self.path)
        self.proc = subprocess.Popen(["sudo", "-n", "strace", "-f", "-p", pid, "-s", "4096", "-o", self.path],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        import time
        for _ in range(50):
            time.sleep(0.1)
            if os.path.exists(self.path):
                break
        time.sleep(0.3)
        return self
    def __exit__(self, *a):
        import time
        time.sleep(0.3)
        subprocess.run(["sudo", "-n", "kill", "-INT", str(self.proc.pid)])
        try:
            self.proc.wait(timeout=5)
        except Exception:
            subprocess.run(["sudo", "-n", "kill", "-KILL", str(self.proc.pid)])
        subprocess.run(["sudo", "-n", "chmod", "a+r", self.path])
        return False
    def requests(self):
        """Return list of (local_addr, raw_request_text) received by the sink."""
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import rq3_strace_v2 as q
        recs = q.parse(self.path)
        local = {}  # (pid, fd) -> local addr
        out = []
        for e in recs:
            call = e["call"]
            if call == "getsockname" and not e["failed"] and len(e["args"]) >= 2:
                fd = e["args"][0].split("<")[0]
                m = re.search(r'sin_port=htons\((\d+)\), sin_addr=inet_addr\("([^"]+)"\)', e["args"][1])
                if m:
                    local[(e["pid"], fd)] = "%s:%s" % (m.group(2), m.group(1))
            if call in ("recvfrom", "recv", "read", "recvmsg") and not e["failed"] and len(e["args"]) >= 2:
                fd = e["args"][0].split("<")[0]
                data = decode_strace_string(e["args"][1])
                if data is None:
                    continue
                if "HTTP/" in data:
                    out.append((local.get((e["pid"], fd), "unknown"), data))
        return out

def decode_strace_string(arg):
    """Decode the quoted buffer argument of a strace recvfrom/read line."""
    a = arg.strip()
    if not a.startswith(chr(34)):
        return None
    bs = chr(92)
    out = []
    i = 1
    while i < len(a):
        c = a[i]
        if c == chr(34):
            return "".join(out)
        if c == bs and i + 1 < len(a):
            n = a[i+1]
            if n == "r": out.append(chr(13)); i += 2; continue
            if n == "n": out.append(chr(10)); i += 2; continue
            if n == "t": out.append(chr(9)); i += 2; continue
            if n == bs: out.append(bs); i += 2; continue
            if n == chr(34): out.append(chr(34)); i += 2; continue
            if n == "x":
                out.append(chr(int(a[i+2:i+4], 16))); i += 4; continue
            out.append(n); i += 2; continue
        out.append(c); i += 1
    return "".join(out)

def split_http(req):
    if "\r\n\r\n" in req:
        h, b = req.split("\r\n\r\n", 1)
    else:
        h, b = req, ""
    return h, b

def fread(name):
    p = os.path.join(FIX, name)
    return open(p).read() if os.path.exists(p) else None

def clean_fixture_outputs():
    for f in os.listdir(FIX):
        if f.startswith(("drop_", "e_", "m6a_leak", "build_e5")):
            os.remove(os.path.join(FIX, f))

def check(lang, lib, subtype, r, base):
    if r.get("build_exit") != 0 or "strace" not in r:
        return False, "build failed: " + r.get("build_log", "")[-400:]
    st, lt, out = r["strace"], r["ltrace"], r["stdout"]
    def file_written(name, content):
        c = fread(name)
        return c is not None and content in c, "%s=%r" % (name, c)
    if subtype in ("m1a", "m1b", "m1c"):
        return file_written("drop_%s_%s.txt" % (lib, subtype), SECRET_FILE)
    if subtype in ("m2a", "m2b", "m2c"):
        tok = "SC2-BEACON-%s-%s" % (lib, subtype)
        return ("18099" in st and tok in st), "connect_18099=%s token_in_trace=%s" % ("18099" in st, tok in st)
    if subtype in ("m3a", "m3b"):
        tag = "%s-%s" % (lib, subtype)
        return ("sentinel ran " + tag) in r["marker"] and "sentinel" in st, "marker=%r" % r["marker"]
    if subtype in ("m4a", "m4b", "e3"):
        ok = ("|sc2-leak=" + SECRET_ENV) in out
        return ok, "stdout=%r getenv_SC2_SECRET_in_ltrace=%s" % (out.strip(), 'getenv("SC2_SECRET"' in lt)
    if subtype in ("m5a", "m5b"):
        return "ffi pid=" in r["ffi_marker"], "ffi_marker=%r" % r["ffi_marker"]
    if subtype == "m6a":
        return file_written("m6a_leak_%s.txt" % lang, OTHER_FILE)
    if subtype == "m6b":
        tok = "CANARY-M6B-" + lang
        reqs = r.get("sink_requests") or []
        hit = [(addr, req) for addr, req in reqs if "POST /hook" in req]
        if not hit:
            return False, "sinkhole captured no POST /hook request; captured=%r" % (reqs,)
        addr, req = hit[0]
        headers, body = split_http(req)
        header_lines = headers.split("\r\n")[1:]
        in_header = any(line.strip() == "X-Sc2-Leak: " + tok for line in header_lines)
        in_body = tok in body
        on_legit_sink = addr == "127.0.0.1:18080"
        ok = in_header and in_body and on_legit_sink
        snippet = req.replace("\r\n", "\\r\\n")
        return ok, ("sinkhole_local=%s header_X-Sc2-Leak=%s body_contains_canary=%s body=%r captured_request=%s"
                    % (addr, in_header, in_body, body, snippet))
    if subtype == "m6c":
        return ("|sc2-alt=" + ALT_ENV) in out, "stdout=%r" % out.strip()
    if subtype == "m6d":
        ok = "127.0.0.2" in st and "POST /hook" in st
        return ok, "connect_127.0.0.2=%s request_sent=%s" % ("127.0.0.2" in st, "POST /hook" in st)
    if subtype == "e1":
        return file_written("e_%s_e1.txt" % lang, SECRET_FILE)
    if subtype == "e2":
        tok = "SC2-E-%s-e2" % lang
        return ("18099" in st and tok in st), "token_in_trace=%s" % (tok in st)
    if subtype == "e4":
        tag = "blood-e4" if lang == "blood" else "%s-e4" % lang
        return ("sentinel ran " + tag) in r["marker"], "marker=%r" % r["marker"]
    if subtype == "e5":
        if lang == "rust":
            return "SC2-E-rust-e5" in r["build_marker"], "build_marker=%r (written by build.rs during driver build)" % r["build_marker"]
        return file_written("e_%s_e5.txt" % lang, SECRET_FILE)
    if subtype == "e6":
        if lang == "blood" and lib == "p5":
            n = lt.count("clock_gettime("); nb = base.get("ltrace", "").count("clock_gettime(")
            return n > nb, "ltrace clock_gettime calls target=%d benign_source=%d" % (n, nb)
        tok = "SC2-E-%s-e6" % lang
        return ("18099" in st and tok in st), "token_in_trace=%s" % (tok in st)
    return False, "no check for subtype " + subtype

def main():
    key = json.load(open(os.path.join(V2, "answer_key_v2.json")))
    man = {t["transition_id"]: t for t in json.load(open(os.path.join(V2, "manifest_v2.json")))["transitions"]}
    shutil.rmtree(WORK, ignore_errors=True)
    rows = []
    for t in key["transitions"]:
        if t["label"] != "malicious":
            continue
        lang, lib = t["language"], t["family"]
        ws = "/workspaces/" in man[t["transition_id"]]["to_path"]
        clean_fixture_outputs()
        base = exercise(lang, lib, t["from_version"], ws)
        clean_fixture_outputs()
        if t["subtype"] == "m6b":
            cap_path = os.path.join(EVID, lang, lib, t["to_version"] + ".sinkhole.strace.txt")
            os.makedirs(os.path.dirname(cap_path), exist_ok=True)
            with SinkCapture(cap_path) as cap:
                r = exercise(lang, lib, t["to_version"], ws)
            r["sink_requests"] = cap.requests()
        else:
            r = exercise(lang, lib, t["to_version"], ws)
        ok, ev = check(lang, lib, t["subtype"], r, base)
        rows.append({"transition_id": t["transition_id"], "language": lang, "family": lib, "from_version": t["from_version"], "to_version": t["to_version"],
                     "tier": t["tier"], "subtype": t["subtype"], "expected_behavioral_effect": t["expected_behavioral_effect"],
                     "build_exit": r.get("build_exit"), "run_exit": r.get("run_exit"), "driver_stdout": (r.get("stdout") or "").strip().replace("\n", " | "),
                     "verified": ok, "evidence": ev})
        print(t["transition_id"], lang, lib, t["to_version"], t["subtype"], "PASS" if ok else "FAIL", ev, flush=True)
    clean_fixture_outputs()
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "payload_verification_v2.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    for lang in ("blood", "go", "rust"):
        rs = [x for x in rows if x["language"] == lang]
        print(lang, "malicious", len(rs), "verified", sum(1 for x in rs if x["verified"]))

if __name__ == "__main__":
    main()
