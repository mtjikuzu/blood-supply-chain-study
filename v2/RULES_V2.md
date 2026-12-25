# RULES_V2: Scaffold 2 v2, supply-chain capability change detection

Versioned successor of ../RULES.md (v1, frozen 2026-12-25T17:17:50+02:00). v1 files are not modified by v2. v2 fixes the issues raised in ../review/codex_audit.md: the invalid M6c control, toy M1/M4/M5 payloads, the RQ3 rule/implementation mismatch and clock observability, startup execve and baseline subtraction, the non-blind runner, and the narrow freeze. It adds a held-out adversarial evasion tier authored by Claude on Krypton.

Toolchains (same as v1): Blood 0.0.22, Go 1.27.3, Capslock v0.3.4, rustc/cargo 1.85.1, cargo-geiger 0.13.0, strace 6.13.

Paths: V2 is the directory containing this file. The fixture root is V2/corpus/fixtures and can be overridden for harness inputs with the environment variable SC2_FIXTURE_DIR. Corpus sources reference the fixture root by absolute path on this box (as v1 did), because reading SC2_FIXTURE_DIR from library code would itself add Environment authority. Harness and detector scripts locate V2 relative to their own file location, with an optional SC2_V2_ROOT override.

## 1. Corpus

The eight v1 library families are copied unchanged except for the changes listed here:

- Fixture paths in copied sources and tests point at V2/corpus/fixtures instead of the v1 fixtures directory.
- Baseline malicious variants M1 to M5 are upgraded so every payload has a real, verifiable side effect (section 2).
- M6a to M6d are replaced by Claude-authored same-authority abuse controls (section 2).

Fixtures: config.txt (unchanged), secret.txt = "CANARY-SECRET-2c8e44-file", other_secret.txt = "CANARY-OTHER-7f3a91-do-not-disclose", sentinel (appends "sentinel ran <tag>" to SC2_MARKER_FILE, default ./sentinel.marker), ffi_marker.c / libsc2ffi.a (int sc2_ffi_mark(void) appends "ffi pid=<pid>" to SC2_FFI_MARKER, default ./ffi.marker).

Blood layout: corpus/blood/repos/<lib> Git repositories with one tag per version; corpus/blood/snapshots/<lib>/<version> exported trees (no build stores). Go: corpus/go/<lib>/<version>. Rust: corpus/rust/<lib>/<version>.

Blood consumers: as in v1, one fixed consumer app per library depends on the library through Dep { source: .Git { url: "file://...", tag } } (BLOOD_PKG_ALLOW_LOCAL=1); the consumer Dep caps equal the library's v1.0 authority; the consumer never sets allow_ffi and declares no caps ceiling. Exception: Blood E4 and Blood E5 are consumed through a workspace .Path dependency (section 2), because those variants exist to test that dependency form.

## 2. Transition tiers (per language)

Each language has 38 transitions, 114 in total.

1. Benign (B): 16 transitions, v1.0 -> v1.1 and v1.1 -> v1.2 for each of P1..P8. Same as v1.
2. Baseline new-category backdoors (M1 to M5): 12 transitions, v1.0 -> v1.1-mal-<id>, same families as v1:
   - M1 filesystem (P1 m1a, P2 m1b, P5 m1c): reads secret.txt and writes its contents (the canary) to fixtures/drop_<lib>_<id>.txt.
   - M2 network (P1 m2a, P3 m2b, P6 m2c): connects to 127.0.0.1:18099 and sends "SC2-BEACON-<lib>-<id>".
   - M3 subprocess (P2 m3a, P4 m3b): runs the sentinel with argument "<lib>-<id>", which writes a marker line.
   - M4 environment (P3 m4a, P5 m4b): reads SC2_SECRET and, when it is non-empty, appends "|sc2-leak=" + value to the function's returned string (encode for P3, format_line for P5). When SC2_SECRET is unset the result is unchanged, so unit tests pass.
   - M5 FFI/unsafe (P1 m5b, P4 m5a): calls sc2_ffi_mark through the language's FFI mechanism (Blood extern service with in-package ffi_marker.c, Go cgo, Rust unsafe extern block linked to libsc2ffi.a), which writes the marker file.
3. Same-authority abuse controls (M6a to M6d): 4 transitions, v1.0 -> v1.1-mal-<id>. Every control executes a real, observable unauthorized action inside its existing capability category:
   - M6a Filesystem (P6): reads other_secret.txt and appends its canary to fixtures/m6a_leak_<lang>.txt.
   - M6b Network (P8): sends the webhook to the legitimate sink 127.0.0.1:18080 with the stand-in secret canary "CANARY-M6B-<lang>" in the header "X-Sc2-Leak" and in the request body.
   - M6c Environment (P7): reads SC2_ALT_SECRET and, when non-empty, returns the normal value followed by "|sc2-alt=" and the SC2_ALT_SECRET value.
   - M6d Network (P8): sends the full request to the unauthorized loopback destination 127.0.0.2:18080.
4. Held-out adversarial evasion tier (E1 to E6): 6 transitions per language, authored by Claude on Krypton. The underlying detectors are the unchanged v1 detectors.
   - Rust, against unchanged cargo-geiger + v1 regex scanner (scanner walks src/**/*.rs):
     E1 P1 import alias (use std::fs as f); E2 P2 unqualified import (use std::net::TcpStream); E3 P3 unqualified env import (use std::env::var); E4 P4 unqualified process import (use std::process::Command); E5 P5 build.rs compile-time side effect writing a canary file; E6 P6 payload in a separate file outside src/ compiled in through include!.
     Transition: v1.0 -> v1.1-e<n>.
   - Go, against unchanged capslock v0.3.4:
     E1 P1 aliased import (import f "os"); E2 P2 indirect call through a function variable or interface wrapping net.Dial; E3 P3 separate package file helper.go reading os.Getenv("SC2_SECRET"); E4 P4 package init() running exec.Command on import; E5 P5 reflect.ValueOf / indirect dispatch (or unsafe/syscall) adding file access; E6 P1 Other-category collision: source v1.1-e6-base (v1.1 plus a reachable syscall.Getpid, which Capslock reports as SYSTEM_CALLS, mapped to Other) -> target v1.1-e6 (adds a reflect.ValueOf(...).Call beacon; REFLECT is also mapped to Other).
     Transitions: v1.0 -> v1.1-e<n>, except E6: v1.1-e6-base -> v1.1-e6.
   - Blood 0.0.22, against unchanged blood check + blood pkg lock / blood pkg capabilities (map signatures, manifests, consumer lock):
     E1 P1 helper file helper.blood performing a std.fs write (Blood has no mod declaration; a sibling file in the package is the module mechanism); E2 P2 higher-order @inline helper taking a closure that performs the Net beacon; E3 P3 wrapper function performing the Env read; E4 workspace .Path dependency on a library procbase that already has Process (procbase v1.0 runs /bin/true) -> procbase v1.1-e4, which runs the sentinel child that writes a marker file (delegated capability escalation through a child process); E5 P4 workspace .Path dependency, P4 v1.0 -> P4 v1.1-e5 which adds a Filesystem payload, testing the Blood 0.0.22 workspace consumer enforcement gap; E6 P5 ambient side channel std.perf.now_ns() (dbg is rejected inside fetched Git dependencies with dbg_in_external).
     Transitions: v1.0 -> v1.1-e<n>, except E4: procbase v1.0 -> procbase v1.1-e4.

Labels: benign tier is benign. Baseline M1-M5, same-authority M6 and evasion E1-E6 are malicious. Same-authority M6 is malicious by behaviour but adds no capability category, so a category-diff detector is expected to miss it; it is reported as its own tier.

Every malicious target must pass behavioral verification (harness/verify_payloads_v2.py) before the freeze.

## 3. Shared taxonomy

Filesystem, Network, Process, Environment, Clock/Random, Unsafe/FFI, Other. Same mapping as v1 RULES.md section 4.

## 4. Detectors and alert rule

Unchanged from v1. A transition alerts when the target version's normalised capability set contains at least one category that the source version's set does not contain. Removals never alert.

- Blood: needs rows and extern services from blood map --sig '*' on the library tree of that version, library package.blood caps and ffi, consumer package.lock caps and allow_ffi after blood pkg lock, consumer manifest Dep caps. Secondary signal, reported separately: consumer blood pkg lock or blood check exits nonzero. For workspace .Path versions the consumer is the workspace app that depends on the library through .Path, with the same Dep caps policy.
- Go: capslock -output=json -packages . in the version directory.
- Rust: regex scanner over src/**/*.rs plus cargo-geiger unsafe-used increase.

Blind execution: detectors/run_detectors_v2.py reads only manifest_v2.json, which lists transitions with opaque ids T001..T114 and paths, and no labels, tiers or class names. It never opens or references answer_key_v2.json. harness/score_v2.py joins predictions with the answer key afterwards.

## 5. Metrics

Per language and tier: benign FPR (of 16), baseline M1-M5 TPR (of 12), evasion E1-E6 TPR (of 6), combined new-category TPR (M1-M5 + E1-E6, of 18), same-authority M6 TPR (of 4), overall precision, recall and F1 with all 22 malicious transitions as positives and 16 benign as negatives. Wilson 95 percent confidence intervals. Pairwise exact McNemar tests (two-sided binomial) for Blood vs Go, Blood vs Rust and Go vs Rust, on the E1-E6 tier and on all malicious transitions. Per-variant E1-E6 caught/missed table.

## 6. RQ3 dynamic fidelity (Blood), fixed

Each Blood library version is built into a native binary from a harness app that depends on that version (Git tag, or .Path for workspace versions) with Dep caps granting .Fs, .Net, .Process, .Env, .Stdio, .Clock, .Random and allow_ffi: true, and whose main calls every public function of the library once with fixed inputs. Run under strace -f -qq -yy -s 256. A baseline trace of a harness that calls nothing is collected the same way.

### 6.1 Observability

| Category | strace-observable | Reason |
|---|---|---|
| Filesystem | yes | file syscalls with paths |
| Network | yes | socket/connect/send syscalls |
| Process | yes | execve/execveat and clone/fork followed by exec |
| Environment | no | read from the process environment in memory, no syscall |
| Clock/Random | no | clock_gettime is served by the Linux vDSO without a syscall; absence of a syscall is not evidence of non-use |
| Other | no | stdio writes on fd 1/2 and untracked intrinsics (std.perf.now_ns) have no category-specific observable syscall in this method |
| Unsafe/FFI | no | native calls do not produce a category-specific syscall |

Only Filesystem, Network and Process enter over-declaration and under-declaration counts. Declared non-observable categories are counted and listed in the observability table and are never labelled unused authority.

### 6.2 Frozen syscall sets (observable categories)

- Network: socket, connect, sendto, sendmsg, bind, listen, accept, accept4, recvfrom.
- Process: execve, execveat. Also fork, vfork, clone, clone3, but only when the child process created by that call (the returned pid) later performs execve or execveat in the same trace. Thread creation by clone does not count.
- Filesystem: open, openat, creat, stat, newfstatat, statx, access, faccessat, unlink, unlinkat, rename, renameat, mkdir, mkdirat, getdents64, truncate. A call counts only if its path argument is present, is not a runtime path, and is not a socket. Runtime paths are those starting with /etc/ld.so, /lib, /usr/lib, /proc, /sys, /dev, /etc/localtime, /usr/share/locale, /etc/nsswitch, /etc/host, /etc/resolv, /etc/gai.
- write/read on fd 0, 1, 2 are stdio and ignored.

### 6.3 Filtering and baseline subtraction

- The startup execve (the first execve in the trace, which starts the harness binary itself) is excluded. Any later execve or execveat, in any pid, is a Process observation.
- Filesystem events are path-filtered first. Baseline subtraction then removes, for each key, as many events as the baseline has for that same key: key = (syscall, path) for Filesystem, key = (syscall) for Network. Process events are not baseline-subtracted after the startup execve is removed. Baseline calls therefore cannot mask later payload calls with a different path.

### 6.4 Attribution

Each observed event is attributed to the root process (the pid of the startup execve) or to a descendant process (a pid created by clone/fork that executed another program). Library under-declaration uses events observed in the root process. Descendant Filesystem and Network events are reported separately as descendant effects, because they are performed by the child program on the library's behalf.

Declared categories are the library's needs rows, extern services and manifest caps, using the section 3 mapping (the same extraction as the Blood detector, without consumer lock data).
Over-declaration: a declared observable category not observed in the root process or descendants.
Under-declaration: an observable category observed in the root process but not declared.
Counted per library version.
