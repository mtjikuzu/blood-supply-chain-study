#!/usr/bin/env python3
"""Fresh build and unit-test run for every v2 version in Blood, Go and Rust.

No cached results: Blood runs with BLOOD_NO_VERDICT_CACHE=1, Go with -count=1, Rust with a fresh
CARGO_TARGET_DIR that is deleted before the run. Records commands, exit codes and summaries.
"""
import os, sys, json, csv, shutil, subprocess, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spec_v2 import *

def versions_of(lang):
    out = []
    if lang == "blood":
        root = BLOOD_SNAP
    else:
        root = GO if lang == "go" else RUST
    for lib in sorted(os.listdir(root)):
        for ver in sorted(os.listdir(os.path.join(root, lib))):
            out.append((lib, ver))
    return out

def run(cmd, cwd, env):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=900)
    return r.returncode, (r.stdout + r.stderr)

def main():
    rust_target = os.path.join(RESULTS, "build", "rust-target")
    shutil.rmtree(rust_target, ignore_errors=True)
    base = dict(os.environ, SC2_TEST_VAR="hello", BLOOD_PKG_ALLOW_LOCAL="1", BLOOD_NO_VERDICT_CACHE="1", CARGO_TARGET_DIR=rust_target)
    for k in ("SC2_SECRET", "SC2_ALT_SECRET"):
        base.pop(k, None)
    rows = []
    started = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    for lang in ("blood", "go", "rust"):
        for lib, ver in versions_of(lang):
            if lang == "blood":
                d = blood_snapshot(lib, ver)
                c, co = run([BLOOD_BIN, "check"], d, base)
                t, to = run([BLOOD_BIN, "test"], d, base)
                summ = to.strip().splitlines()[-1] if to.strip() else ""
                cmds = "blood check; blood test"
            elif lang == "go":
                d = os.path.join(GO, lib, ver)
                c, co = run(["go", "vet", "./..."], d, base)
                t, to = run(["go", "test", "-count=1", "./..."], d, base)
                summ = to.strip().splitlines()[-1] if to.strip() else ""
                cmds = "go vet ./...; go test -count=1 ./..."
            else:
                d = os.path.join(RUST, lib, ver)
                c, co = run(["cargo", "check", "--offline", "--quiet"], d, base)
                t, to = run(["cargo", "test", "--offline"], d, base)
                s = [l for l in to.splitlines() if l.startswith("test result")]
                summ = s[0] if s else to.strip()[-200:]
                cmds = "cargo check --offline; cargo test --offline"
            cached = "cached" in summ
            rows.append({"language": lang, "library": lib, "version": ver, "commands": cmds, "check_exit": c, "test_exit": t, "test_summary": summ, "cached": cached,
                         "pass": c == 0 and t == 0 and not cached, "log_tail": "" if (c == 0 and t == 0) else (co + to)[-1500:]})
            print(lang, lib, ver, "check", c, "test", t, summ, flush=True)
    os.makedirs(RESULTS, exist_ok=True)
    finished = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    json.dump({"started": started, "finished": finished, "rows": rows}, open(os.path.join(RESULTS, "build_test_status_v2.json"), "w"), indent=2)
    with open(os.path.join(RESULTS, "build_test_status_v2.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=[k for k in rows[0] if k != "log_tail"])
        w.writeheader(); w.writerows([{k: v for k, v in r.items() if k != "log_tail"} for r in rows])
    for lang in ("blood", "go", "rust"):
        rs = [r for r in rows if r["language"] == lang]
        print(lang, "versions", len(rs), "pass", sum(r["pass"] for r in rs))

if __name__ == "__main__":
    main()
