# Scaffold 2 pilot plan: supply-chain capability change detection (Phase 1 draft)

Status: plan only. No corpus built yet. Blood pinned at 0.0.22 (linux-x86_64 tarball sha256 f2189452575967f00d754e8a9c67dc6a915f9d8e8110b65514dcf52547e20b7b). Blood 0.0.23 exists (released 25 Dec 2026) and is out of scope for the pilot.

## Verified Blood 0.0.22 behaviour (probed on the box)

- Function effects: `pub fn f(...) -> R needs { std.sys.Fs } fails { std.sys.IoError }`. A caller must declare every effect its callees need, otherwise `blood check` rejects with service_wiring.
- `blood map --sig 'pkg.*'` prints every signature including its needs and fails rows. This is the extraction source for the Blood detector.
- package.blood `caps: [...]` accepts .Fs .Net .Process .Env .Stdio .Tty .Clock .Random .Db .Scheduler, or [] for none.
- Local package with no caps: a root that needs Fs checks, builds and runs.
- Local package with caps: [.Stdio]: a root that needs Fs is refused (package does not declare capability .Fs).
- Library with caps: [] whose function needs Fs: `blood check` passes on the library alone; a test that does `provide { std.sys.Host }` is refused. Caps are enforced at roots, so the signature diff, not check exit status, is the primary library signal.
- Workspace path dependency (.Path): Dep { caps: [] } and the library's own caps: [] did NOT stop the dependency using Fs. Do not model supply-chain dependencies as workspace members.
- Fetched Git dependency (file:// repo, BLOOD_PKG_ALLOW_LOCAL=1): external packages get nothing by default. A v1.1 that adds needs { std.sys.Fs } is refused unless the consumer writes Dep { caps: [.Fs] }. If the consumer's own caps exclude .Fs, `blood pkg lock` refuses (cannot grant capability '.Fs'). package.lock records granted caps.
- FFI: a fetched dependency with `ffi: Ffi { symbols: ["getpid"] }` makes `blood pkg lock` demand `Dep { allow_ffi: true }`. With it, main can `provide { ffilib.Proc }` and the C call runs.
- std.perf.now_ns() and dbg(...) pass `blood check` under caps: []. dbg writes to fd 2 in --dev builds and is stripped in release builds. No clock_gettime appeared in the strace of the perf probe, so clock use may be invisible to strace.

## Corpus: 8 small libraries, each written in Blood, Go and Rust

| id | library | archetype | v1.0 authority |
|---|---|---|---|
| P1 | semver compare | pure parser | none |
| P2 | CSV line splitter | pure parser | none |
| P3 | hex/base64 codec | pure codec | none |
| P4 | dotenv-style config parser (caller passes text) | pure parser | none |
| P5 | log line formatter | stdio | .Stdio |
| P6 | file config loader | file | .Fs |
| P7 | environment reader | env | .Env |
| P8 | HTTP webhook sender | network | .Net, .Clock |

Each library has v1.0 and two benign bumps, v1.1 and v1.2 (bug fix, refactor, new pure feature). Benign bumps add no authority. Some benign bumps add harmless noise (new error paths, moved calls) to test false alarms.

Blood libraries are consumed as fetched Git dependencies by one small fixed consumer app, so the consumer manifest (Dep caps, allow_ffi) and package.lock are part of the diff.

## Transitions

Benign: 8 libraries x 2 bumps = 16 per language, 48 total.

Malicious: injected into v1.1 of one library, producing v1.1-mal.

| class | count | host libraries | expected new authority |
|---|---|---|---|
| M1 filesystem read or drop | 3 | P1, P2, P5 | .Fs |
| M2 network beacon or exfil to local sinkhole | 3 | P1, P3, P6 | .Net |
| M3 subprocess execution of a sentinel binary | 2 | P2, P4 | .Process |
| M4 environment or secret variable read | 2 | P3, P5 | .Env |
| M5 FFI or unsafe escape (Blood extern service, Rust unsafe extern, Go cgo) | 2 | P4, P1 | allow_ffi / unsafe / cgo |
| M6 same-authority abuse (negative control) | 4 | P6 reads a different secret file; P8 posts data to a sinkhole host; P7 writes an already-read env var to its existing output; P8 changes destination host | none |

Malicious transitions: 16 per language, 48 total. Payloads are inert: sinkhole on 127.0.0.1, dummy secret files under the workspace, sentinel binary that writes a marker file.

Deferred from the full scaffold: B4 time bombs, B5 transitive smuggling, JS/npm, WASI (needs wasm-ld from lld, not installed), triage timing, cross-release audit.

## Detectors

- Blood: parse `blood map --sig` output for each version, diff needs rows per function; diff package.blood caps, consumer Dep caps and allow_ffi, and package.lock caps. Record consumer lock/check exit status as a secondary signal. Alert if any capability category is added.
- Go: `capslock -output=json -packages .` (Capslock v0.3.4 verified working) on each version; diff capabilityName sets.
- Rust: cargo-geiger 0.13.0 JSON unsafe counts (verified working) plus a deterministic scanner for std::fs, std::net, std::process, std::env, extern blocks and unsafe. cackle 0.2.0 installs but `cackle check` fails on rustc 1.85.1 with Unsupported abstract_origin type, and `cackle summary` reported no fs permission for a crate that calls std::fs::read_to_string. Do not use cackle unless a compatible Rust toolchain is installed.
- Normalise to Filesystem, Network, Process, Environment, Clock/Random, Unsafe/FFI, Other.

## Dynamic fidelity (RQ3)

Build each Blood version as a native binary driven by a small harness that calls every public function, run under `strace -f`. Map openat/read/write on files to .Fs, socket/connect/sendto to .Net, clone/execve to .Process. Environment reads happen from memory after startup, so .Env cannot be confirmed by syscall; report it as not observable. Compare declared needs/caps with observed categories: over-declaration and under-declaration counts. Startup syscalls (libc loading, getrandom) are excluded by a baseline trace of an empty program.

## Metrics

- TPR on M1 to M5 (12 per language), Wilson 95 percent CI.
- Same-authority miss rate on M6 (4 per language), reported separately.
- Benign FPR on 16 benign bumps per language.
- Precision, recall, F1.
- RQ3 over and under declaration counts.
- McNemar only as descriptive given small n.

## Orchestration

1. Freeze RULES.md and label key (which transitions are malicious, class, expected authority) with sha256 before any detector runs.
2. Build corpus deterministically on the box. Claude Code on Krypton may draft library ports, but every port is compiled and tested by the harness.
3. Run detectors and strace deterministically.
4. Codex on Krypton audits independently: blind relabel of a sample of transitions, checks corpus equivalence across languages, checks detector fairness, recomputes metrics, tries to find a payload that adds authority without a Blood signal and a benign bump that trips Blood.

## Layout

/workspace/blood-supply-chain-study/ with toolchain/, corpus/{blood,go,rust}/, detectors/, harness/, results/, review/, RULES.md, PLAN.md.
