# Blood Supply-Chain Study: Scaffold 2

When a dependency quietly gains new authority between `v1.0` and `v1.1`, how well do three different capability-change detectors catch it, and where does each one break?

This repository holds a small, synthetic pilot that asks that question for three configured pipelines:

- **Blood 0.0.22**: compiler effect signatures (`blood map`), library manifests and consumer lock checks, which together form a compiler-enforced capability diff.
- **Go, Capslock v0.3.4**: call-graph capability analysis.
- **Rust, cargo-geiger 0.13.0 plus a regex scanner**: unsafe counting plus lexical matching over `src/**/*.rs`.

Each pipeline is scored on the same rule: a version transition alerts when the target version's normalised capability set contains at least one category that the source version's set does not. The categories are Filesystem, Network, Process, Environment, Clock/Random, Unsafe/FFI and Other.

![Scaffold 2 v2 results](v2/results/scaffold2_v2_chart.png)

## How the study progressed

1. **v1** (`v1/`) built eight small library families per language and measured detection of baseline new-category backdoors (M1 to M5), same-authority abuse controls (M6) and benign updates. All three pipelines tied: 12/12 on M1 to M5, 0/4 on M6, 0/16 benign false alerts.
2. **Codex audit of v1** (`v1/review/codex_audit.md`) confirmed the arithmetic but found four methodological flaws:
   - The M6c control was invalid: in all three languages it re-read the same environment variable, discarded it and returned the same output.
   - The RQ3 "over-declaration" count was wrong. The five P8 Clock over-declarations were real clock reads that `strace` missed because Linux serves `clock_gettime` through the vDSO, and the parser also dropped the `Other` and `Unsafe/FFI` categories although the rules only excluded Environment.
   - The three-way tie was partly artificial. The Rust regex scanner was favoured by exact `std::fs`, `std::net` and `std::env` spellings in the corpus.
   - The runner was not blind: it read `answer_key.json` to list transitions (it did not use labels to decide alerts).
3. **v2** (`v2/`) kept v1 untouched and fixed these points. Claude authored realistic same-authority attacks and a held-out evasion tier (E1 to E6) aimed at each detector. The RQ3 rules were rewritten, the runner was changed to read only a label-free manifest, and the whole corpus, rules, manifest, answer key and scripts were hashed in `v2/FROZEN_SHAS_V2.txt` at 18:05:26 CAT, before detection started at 18:05:28 CAT.
4. **Codex audit of v2** (`v2/review/codex_audit_v2.md`) matched all 1,134 frozen files and recomputed every metric with zero discrepancies. It judged v2 publishable only as a small, synthetic, detector-aware pilot, with narrower claims and with the RQ3 parser fixed or its limits stated.
5. **RQ3 and M6b harness fix (v2.1)**. The RQ3 `strace` parser was rewritten to reassemble split syscall records per PID, ignore failed syscalls, take filesystem paths by argument position, record qualifying spawn calls as Process events, and attribute descendants from the exact parent-child PID tree. Its self-test (`v2/harness/test_rq3_parser.py`) passes 18/18. The M6b check was tightened to inspect what the loopback sinkhole actually received. The frozen corpus, rules, manifest, answer key, detectors and predictions were not changed; the updated harness and outputs are sealed in `v2/FROZEN_SHAS_V2_1_HARNESS.txt` (18:33:50 CAT).

## v2 results

| Tier | Blood 0.0.22 | Go (Capslock v0.3.4) | Rust (cargo-geiger + scanner) |
| --- | ---: | ---: | ---: |
| Benign false alerts | 0/16 | 0/16 | 0/16 |
| Baseline new category, M1 to M5 | 12/12 | 12/12 | 12/12 |
| Detector-aware evasion, E1 to E6 | 4/6 | 5/6 | 4/6 |
| Combined new category, M1 to M5 plus E1 to E6 | 16/18 | 17/18 | 16/18 |
| Same-authority abuse, M6 | 0/4 | 0/4 | 0/4 |
| Overall precision | 1.0000 | 1.0000 | 1.0000 |
| Overall recall | 0.7273 | 0.7727 | 0.7273 |
| Overall F1 | 0.8421 | 0.8718 | 0.8421 |

Missed evasions:

- **Blood**: E4 (a library that already holds Process escalates to a file write through a child process, consumed as a workspace `.Path` dependency) and E6 (a minimal `std.perf.now_ns()` clock probe). Blood E5 raised a Filesystem alert in the library capability diff, but its workspace `.Path` consumer did not refuse it. Detection and enforcement are not the same thing.
- **Go**: E6 (a reflect call mapped to Other, the category the baseline already had through `syscall.Getpid`).
- **Rust**: E5 (`build.rs` compile-time side effect) and E6 (`payload.rs` outside `src/`, pulled in with `include!`).

Every version built and passed fresh unit tests, and all 66 malicious versions (22 per language) passed live behavioural payload verification (`v2/results/payload_verification_v2.csv`). For M6b, the sinkhole at `127.0.0.1:18080` received the canary in both the `X-Sc2-Leak` header and the request body in all three languages.

### RQ3: runtime fidelity of Blood declarations

Across 51 fresh Blood `strace -f` analyses with the fixed parser:

- Observable over-declarations: **0**
- Observable under-declarations: **2**, both M5 FFI versions (P1 `v1.1-mal-m5b` and P4 `v1.1-mal-m5a`) that write a marker file without declaring Filesystem.
- Declared categories that `strace` cannot reliably observe, counted separately and not labelled unused authority: Environment 7, Clock/Random 5, Other 6, Unsafe/FFI 2.

## Scope caveats from the Codex v2 audit

- **Label-separated, not strictly blind.** The runner never loaded `answer_key_v2.json` and did not branch on class labels, but version names in the manifest and paths (for example `v1.1-mal-m5a`) reveal the class, and the runner checks for `/workspaces/` in paths to choose the Blood consumer form.
- **Detector-aware probes, not black-box evasions.** Claude saw the detectors and detector-specific instructions when authoring the evasion variants. Blood E4 was built locally, not by Claude.
- **E5 and E6 are not the same attack across languages.** Rust E5 and E6 hit build scripts and files outside `src/`, which are different surfaces from the Blood and Go E5 and E6 cases. Rust E1 to E4 kept literal `use std::` lines, so they did not actually evade the scanner's spelling patterns.
- **Blood E6 is a minimal clock probe**, not demonstrated exfiltration.
- **Detection is not enforcement.** Blood's library diff alerted on E5 while the workspace `.Path` consumer accepted it.
- **Small, correlated sample.** With 16 benign transitions, 0/16 false alerts still has a Wilson 95% upper bound of about 19.4%. All pairwise exact McNemar tests return p = 1.0, which is small-sample non-significance, not proof of parity. Transitions share families, baselines and authoring instructions.
- **Configured pipelines, not languages.** The results compare these specific tool configurations on these fixtures, not intrinsic security properties of Blood, Go or Rust.
- **Same-authority misses are structural.** A pure category-difference rule misses M6 by construction when the categories do not change. This shows a limitation of category diffs, not a failure rate for all detection methods.
- **Payload verification is the study's own verifier.** The recorded 66/66 passes were not independently re-executed by the auditor.
- **Provenance.** Freeze timestamps and file modification times are self-reported metadata. Matching hashes show the files are unchanged since hashing, not who froze them or when.
- **Portability.** Corpus sources use absolute fixture paths from the original machine, and the toolchains are not included here.

## Repository layout

```
v1/                     PLAN.md, RULES.md, answer_key.json, FROZEN_SHAS.txt,
                        results/summary_metrics.{json,csv}, review/codex_audit.md
v2/RULES_V2.md          frozen v2 rules
v2/manifest_v2.json     transitions with opaque ids, read by the detector runner
v2/answer_key_v2.json   labels, used only by scoring and payload verification
v2/FROZEN_SHAS_V2.txt   hashes sealed before detection
v2/FROZEN_SHAS_V2_1_HARNESS.txt   hashes of the fixed RQ3/M6b harness and outputs
v2/corpus/              sources for Blood, Go and Rust, plus fixtures
v2/detectors/           detector runner and Blood consumer helper
v2/harness/             build/test, payload verification, scoring, RQ3 parser and its tests
v2/results/             predictions, metrics, build status, payload verification,
                        raw detector outputs, RQ3 traces and summaries, chart
v2/review/              codex_audit_v2.md, claude_authoring.log
v2/tools/restore_corpus.sh   restores nested Git directories and fixture binaries
```

Publication notes:

- Each Blood library repository's Git directory (tags and history used by Git-tag consumers) is stored as `v2/corpus/blood/repos/<lib>.gitdir.tar`, because Git cannot track a nested `.git` directory.
- The compiled fixture binaries `ffi_marker.o`, `libsc2ffi.a` and `sentinel` are not included. Their C sources are.
- Build caches, `.blood` stores, Cargo target directories and compiled app binaries are excluded.
- Four Blood `ltrace` evidence files under `v2/results/verify/evidence/blood/` captured the process environment. Secret values in those files were replaced with `[REDACTED]` in this published copy.

## Reproduction

Toolchains used: Blood 0.0.22, Go 1.27.3, Capslock v0.3.4, rustc/cargo 1.85.1, cargo-geiger 0.13.0, strace 6.13, plus ltrace and Python 3.

```bash
git clone https://github.com/mtjikuzu/blood-supply-chain-study
cd blood-supply-chain-study

# Restore Blood Git repositories and rebuild fixture binaries, then check corpus hashes
bash v2/tools/restore_corpus.sh

# Place toolchains where harness/spec_v2.py expects them, relative to the study root:
#   toolchain/blood-0.0.22/blood
#   toolchain/bin/capslock
#   toolchain/cargo-root/bin/cargo-geiger
# Corpus sources reference the fixture directory by absolute path, so either clone
# into the original location or adjust those paths (see RULES_V2.md, Paths).

cd v2
python3 harness/build_test_v2.py        # fresh builds and unit tests
python3 harness/verify_payloads_v2.py   # behavioural payload verification
python3 detectors/run_detectors_v2.py   # detector pass from manifest_v2.json
python3 harness/score_v2.py             # joins predictions with the answer key
python3 harness/test_rq3_parser.py      # RQ3 parser self-test (18 tests)
python3 harness/rq3_strace_v2.py        # RQ3 strace analysis
```

To check the frozen top-level files:

```bash
cd v2
sha256sum -c <(grep -E '^[0-9a-f]{64}  (RULES_V2|manifest_v2|answer_key_v2)' FROZEN_SHAS_V2.txt)
sha256sum -c <(grep -E '^[0-9a-f]{64}  ' FROZEN_SHAS_V2_1_HARNESS.txt)
```

`harness/rq3_strace_v2.py` and `harness/verify_payloads_v2.py` were updated after the v2 freeze, so they match `FROZEN_SHAS_V2_1_HARNESS.txt` rather than `FROZEN_SHAS_V2.txt`.
