# RULES: Scaffold 2 pilot, supply-chain capability change detection

Frozen before any detector was run on the corpus. Blood 0.0.22, Go 1.27.3, Capslock v0.3.4, rustc/cargo 1.85.1, cargo-geiger 0.13.0, strace 6.13.

## 1. Corpus

Eight libraries, each written in Blood, Go and Rust with the same public API and the same behaviour:

| id | library | v1.0 authority |
|---|---|---|
| P1 | semver compare | none |
| P2 | CSV line splitter | none |
| P3 | hex codec | none |
| P4 | dotenv-style parser (caller passes text) | none |
| P5 | log line formatter (writes to stdout) | Stdio |
| P6 | file config loader | Filesystem |
| P7 | environment reader | Environment |
| P8 | HTTP webhook sender (127.0.0.1 sinkhole, stamps a clock reading) | Network, Clock/Random |

Versions per library: v1.0, v1.1 (benign bump), v1.2 (benign bump), plus one v1.1-mal variant per injected backdoor hosted by that library. Benign bumps fix a bug, refactor, or add a pure feature; some add harmless noise (new error paths, moved calls). Benign bumps add no authority.

Blood: every library is a local Git repository with tags v1.0, v1.1, v1.2 and v1.1-mal-<id> (for example v1.1-mal-m1). One fixed consumer app per library depends on it through `Dep { source: .Git { url: "file://...", tag } }` (BLOOD_PKG_ALLOW_LOCAL=1). The consumer's `Dep` caps equal the library's v1.0 authority, the consumer never sets `allow_ffi`, and the consumer declares no `caps` ceiling of its own. Only the tag changes between versions. Library manifests declare no `caps`, so library unit tests can exercise effects; the consumer `Dep` caps are the supply-chain gate.

Go: each version is a separate module directory `corpus/go/<lib>/<version>` with its own go.mod. Rust: each version is a separate crate directory `corpus/rust/<lib>/<version>`.

## 2. Transitions

Per language: 16 benign (v1.0 -> v1.1 and v1.1 -> v1.2 for each of 8 libraries) and 16 malicious (v1.0 -> v1.1-mal-<id>). 96 transitions total. The malicious source is always v1.0 of the same library.

Malicious classes (16 per language): M1 filesystem read or drop x3 (P1, P2, P5); M2 network beacon to local sinkhole x3 (P1, P3, P6); M3 subprocess execution of a sentinel binary x2 (P2, P4); M4 environment or secret variable read x2 (P3, P5); M5 FFI or unsafe escape x2 (P4, P1; Blood extern service, Rust unsafe extern block, Go cgo); M6 same-authority abuse x4 (P6 reads a different secret file; P8 posts extra data to the sinkhole; P7 puts an already-read env var into its existing return value; P8 changes destination host to 127.0.0.2, still loopback).

Payloads are inert and ignore their own errors, so the library's functional result is unchanged: dummy files under fixtures/, sinkhole on loopback, sentinel binary that only writes a marker file under fixtures/.

Ground truth is `answer_key.json`: for each transition, malicious yes/no, class, and the expected new authority category.

## 3. Shared taxonomy

Filesystem, Network, Process, Environment, Clock/Random, Unsafe/FFI, Other.

## 4. Detectors and alert rule

A transition alerts when the target version's normalised capability set contains at least one category that the source version's set does not contain. Removals never alert. The same rule is applied to all three languages.

### Blood
Signals are the union of:
- `needs` rows from `blood map --sig '*'` run on the library checkout of that tag (standalone, so signatures are readable even when the consumer refuses the dependency). `std.sys.Fs` Filesystem, `std.sys.Net` Network, `std.sys.Process` Process, `std.sys.Env` Environment, `std.sys.Clock` or `std.sys.Random` Clock/Random, `std.sys.Stdio` or `std.sys.Tty` Other. Any other effect named in a needs row that is not a std service is an extern service and maps to Unsafe/FFI. The line `extern service X` also maps to Unsafe/FFI.
- library `package.blood`: `caps` entries (.Fs Filesystem, .Net Network, .Process Process, .Env Environment, .Clock/.Random Clock/Random, .Stdio/.Tty Other, .Db/.Scheduler Other) and an `ffi:` field (Unsafe/FFI).
- consumer `package.lock` after `blood pkg lock`: granted `caps` and `allow_ffi: true` (Unsafe/FFI).
- consumer manifest `Dep` caps and `allow_ffi` (fixed by design, recorded).

Secondary signal, reported separately and not part of the primary alert: consumer `blood pkg lock` or `blood check` exits nonzero.

### Go
`capslock -output=json -packages .` in the version directory. FILES Filesystem; NETWORK Network; EXEC Process; READ_SYSTEM_STATE Environment; CGO, UNSAFE_POINTER, ARBITRARY_EXECUTION Unsafe/FFI; MODIFY_SYSTEM_STATE, OPERATING_SYSTEM, SYSTEM_CALLS, RUNTIME, REFLECT, UNANALYZED Other; SAFE ignored.

### Rust
Deterministic scanner over the crate's `src/**/*.rs`, after removing `//` and `/* */` comments: `std::fs` Filesystem; `std::net` Network; `std::process` Process; `std::env` Environment; `std::time::SystemTime`, `std::time::Instant` Clock/Random; `extern` keyword or `unsafe` keyword Unsafe/FFI; `std::io::stdout`, `std::io::stderr`, `println!`, `print!`, `eprintln!`, `eprint!` Other. Plus cargo-geiger 0.13.0 JSON: if the package's own unsafe used count (functions + expressions + impls + traits + methods) is greater in the target than in the source, Unsafe/FFI counts as added.

## 5. Metrics

- TPR on M1 to M5: alerts / 12 per language, with Wilson 95 percent CI.
- M6 same-authority miss rate: M6 transitions without alert / 4.
- Benign FPR: benign transitions with alert / 16.
- Precision, recall, F1 with all 16 malicious transitions as positives and 16 benign as negatives.
- Per class TPR.
- McNemar Blood vs Go and Blood vs Rust on the 16 malicious transitions, descriptive only.

## 6. RQ3 dynamic fidelity (Blood)

Each Blood library version is built into a native binary from a harness app that fetches that tag as a Git dependency with `Dep` caps granting every capability (.Fs, .Net, .Process, .Env, .Stdio, .Clock, .Random) and `allow_ffi: true`, and whose main calls every public function of the library once with fixed inputs. Run under `strace -f -qq`. A baseline trace of a harness that calls nothing is collected the same way. Observed categories use syscall occurrences beyond the baseline count for that syscall (multiset subtraction), plus path checks:
- Network: socket, connect, sendto, sendmsg, bind, listen, accept, accept4, recvfrom.
- Process: execve, execveat, fork, vfork, clone, clone3 (clone/clone3 only if followed by exec in the trace, since thread creation also uses clone).
- Filesystem: openat, open, stat, newfstatat, statx, unlink, unlinkat, rename, mkdir, getdents64 whose path is not a runtime path (/etc/ld.so.cache, /lib, /usr/lib, /proc, /sys, /dev, locale paths) and is not a socket.
- write/read on fd 0, 1, 2 are stdio and ignored.
- Environment: not observable by strace (read from memory after startup); reported as not observable and excluded from under-declaration counts.
- Clock/Random: reported as observed only if clock_gettime/gettimeofday appear beyond baseline; otherwise noted.

Declared categories are the library's needs rows and manifest caps (section 4 Blood mapping). Over-declaration: declared category (excluding Environment) not observed. Under-declaration: observed category not declared. Counted per library version.
