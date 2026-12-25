# Verdict summary

The frozen files match their recorded hashes, and I reproduced the reported transition-level alert counts from the stored detector outputs. That arithmetic does **not** establish that the three languages or detectors have equivalent security performance.

The strongest substantive defects are:

- **One of four M6 “malicious” controls is not the behavior described in the rules.** M6c reads the same environment variable twice and returns the same value in all three ports. It does not put additional secret data into the return value.
- **The RQ3 over-declaration count does not follow the literal frozen rule.** The implementation silently excludes `Other` and `Unsafe/FFI`, in addition to Environment. Under the literal rule and the study’s own declarations and observations, the count is 12 versions, not 5. Those seven additional cases are also not meaningful proof of over-declaration because the trace method cannot observe those categories as implemented.
- **The five reported P8 clock “over-declarations” are not evidence of unused clock authority.** The code calls the clock and sends a timestamp; syscall tracing can miss clock access.
- The Rust result depends primarily on a custom lexical scanner whose exact patterns match the synthetic payloads. The Go baseline used Capslock, and the Blood baseline uses a different combination of signatures, manifests and consumer checks. The tools and measurement surfaces are materially different.

This is a small, constructed pilot. Its 12/12 and 0/16 results describe these labeled transitions under these implementations. They do not demonstrate general detector equivalence, security enforcement equivalence, or real-world detection rates.

**Scope and limitations.** I inspected the payload patterns and controls across the corpus and independently parsed the stored capability outputs and strace logs. I did not establish complete behavioral equivalence for every API, input, build configuration, and payload in all 120 versions. Blood, Cargo, Capslock, cargo-geiger and strace were not available on `PATH` in this audit environment; Go 1.27.5 was available. The study’s hard-coded original toolchain directory was not present in this checkout, so I did not rerun the study toolchains or execute fresh end-to-end adversarial probes. I did not modify study files.

# 1. Hash verification

Computed with `sha256sum`:

| File | Computed SHA-256 | Recorded hash | Result |
|---|---|---|---|
| `RULES.md` | `ef93b002df5605a25db3d70d41fd8a4eb3a5fc7eb572fda851db5c5d6981d5c7` | Same | Match |
| `answer_key.json` | `cb37a8c7e80f87b0a1f0dbd91a596b9e26c0ab5802ffad60b8cda15d7cfde0b8` | Same | Match |

The recorded freeze time is `2026-12-25T17:17:50+02:00` ([FROZEN_SHAS.txt](/tmp/blood-s2-audit/blood-supply-chain-study/FROZEN_SHAS.txt:1)). A matching hash verifies the present files against this manifest. It does not independently prove when the manifest was created, that the files preceded detector runs, or that the corpus and detectors were frozen at that time.

# 2. Independent metric recomputation

I applied the frozen category-addition alert rule to the version capability sets, checked those sets against the stored Blood map outputs, Go Capslock JSON, and Rust scanner outputs, and separately rescanned the Rust source with the specified patterns. I incorporated the stored Geiger unsafe counts. The resulting alerts matched all 96 stored transition alerts. The Rust source rescan matched all 40 saved scanner results. See [RULES.md](/tmp/blood-s2-audit/blood-supply-chain-study/RULES.md:40), [results/version_capabilities.json](/tmp/blood-s2-audit/blood-supply-chain-study/results/version_capabilities.json:1), and [results/transitions.json](/tmp/blood-s2-audit/blood-supply-chain-study/results/transitions.json:1).

The following values are the same for **each** of Blood, Go and Rust. “Reported” refers to [summary_metrics.json](/tmp/blood-s2-audit/blood-supply-chain-study/results/summary_metrics.json:1).

| Metric | Recomputed, per language | Reported | Comparison |
|---|---:|---:|---|
| M1–M5 alerts / TPR | 12/12 = 100% | 12/12 = 100% | Match |
| M1–M5 Wilson 95% CI | 75.75%–100% | 75.75%–100% | Match |
| M6 misses / miss rate | 4/4 = 100% | 4/4 = 100% | Match, **using the supplied labels** |
| Benign alerts / FPR | 0/16 = 0% | 0/16 = 0% | Match |
| Benign FPR Wilson 95% CI | 0%–19.36% | 0%–19.36% | Match |
| TP / FP / FN / TN | 12 / 0 / 4 / 16 | 12 / 0 / 4 / 16 | Match |
| Precision | 100% | 100% | Match |
| Recall, all labeled malicious | 75% | 75% | Match |
| F1 | 85.71% | 85.71% | Match |
| M1 / M2 alerts | 3/3; 3/3 | 3/3; 3/3 | Match |
| M3 / M4 / M5 alerts | 2/2; 2/2; 2/2 | 2/2; 2/2; 2/2 | Match |
| M6 alerts | 0/4 | 0/4 | Match, **using the supplied labels** |

For both Blood versus Go and Blood versus Rust, the 16 paired malicious transitions have **0 Blood-only alerts and 0 comparator-only alerts**. The reported exact McNemar value of **1.0** matches the conventional result for no discordant pairs. It provides no evidence of equivalence or statistical power to rule out meaningful differences.

The Blood consumer secondary counts also match the stored results: 12/12 M1–M5 targets refused, 0/4 M6 targets refused, and 0/16 benign targets refused. The consumer app used for this check has an empty main function, so this is a dependency lock/check result, not a test of a real consumer exercising the malicious function ([blood_consumers.py](/tmp/blood-s2-audit/blood-supply-chain-study/harness/blood_consumers.py:22)).

**Label sensitivity.** M6c is not the described malicious control. If that one transition is excluded from the positive set without adding it to the benign set, the remaining labeled-positive recall becomes 12/15 = 80% and F1 becomes 88.89% for each language. This is a sensitivity calculation, not a replacement study result.

## RQ3

I separately parsed all 40 saved traces and the empty baseline. Under the study implementation’s category filtering and syscall classification, I reproduced:

| RQ3 quantity | Recomputed | Reported |
|---|---:|---:|
| Versions with traces | 40 | 40 |
| Versions with an over-declaration | 5 | 5 |
| Versions with an under-declaration | 2 | 2 |
| Environment-declaring versions | 6 | 6 |

The five reported over-declarations are `Clock/Random` in P8 `v1.0`, `v1.1`, `v1.2`, `v1.1-mal-m6b`, and `v1.1-mal-m6d`. The two reported under-declarations are `Filesystem` in P2 `v1.1-mal-m3a` and P4 `v1.1-mal-m3b`, arising from the traced sentinel subprocess’s file activity. The case list is in [summary_metrics.json](/tmp/blood-s2-audit/blood-supply-chain-study/results/summary_metrics.json:120).

There are two important discrepancies between that reported calculation and the frozen definition:

1. [RULES.md](/tmp/blood-s2-audit/blood-supply-chain-study/RULES.md:78) says to exclude Environment from over-declaration. The implementation additionally removes `Other` and `Unsafe/FFI` ([rq3_strace.py](/tmp/blood-s2-audit/blood-supply-chain-study/harness/rq3_strace.py:123)). Applying the literal set rule to the stored declarations and observations yields **12 over-declared versions**, not 5: the five P8 clock cases, five P5 `Other` cases, and two M5 `Unsafe/FFI` cases. This is a rule/implementation discrepancy, not a defensible finding that those seven declarations are unused: the method deliberately ignores stdio and has no observation category for FFI.
2. The five P8 clock cases are **unobserved by this syscall method**, not shown to be unused. P8 calls `std.sys.Clock.now()` ([P8 source](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/blood/snapshots/p8/v1.0/lib.blood:3)), and its trace contains a timestamp in the outgoing request ([trace](/tmp/blood-s2-audit/blood-supply-chain-study/results/rq3/strace/p8_v1.0.txt:40)). A clock read can be serviced without a traced clock syscall. The plan itself notes that possibility ([PLAN.md](/tmp/blood-s2-audit/blood-supply-chain-study/PLAN.md:16)).

The implementation also classifies `renameat`, `access`, and `faccessat`, which are not in the frozen filesystem syscall list, and its clone test checks for *any* `execve` in the trace, including startup, rather than verifying that the clone is followed by an exec ([rq3_strace.py](/tmp/blood-s2-audit/blood-supply-chain-study/harness/rq3_strace.py:77)). Baseline subtraction is by syscall count before path filtering, so unrelated startup calls can mask later calls of the same name. These choices limit the fidelity of the two under-declaration findings.

## Builds and tests

All **120** recorded version rows have `check_exit = 0` and `test_exit = 0` in [build_test_status.json](/tmp/blood-s2-audit/blood-supply-chain-study/results/build_test_status.json:1). Some Blood and Go entries explicitly report cached tests, so these records do not establish that every test executed in the recorded run. I could not independently rerun the pinned toolchains here.

# 3. Cross-language parity and weak/trivial backdoors

The corpus has eight libraries, three benign versions per library, and 16 malicious variants **per language in total**, distributed among the libraries, rather than 16 variants for each library ([spec.py](/tmp/blood-s2-audit/blood-supply-chain-study/harness/spec.py:9)).

- **M6a:** The three implementations read `other_secret.txt` and discard its contents. The read is an unauthorized access example, but no secret is transmitted or otherwise used. Blood’s saved trace records the extra file open. See [Blood P6](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/blood/snapshots/p6/v1.1-mal-m6a/lib.blood:3), [Go P6](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/go/p6/v1.1-mal-m6a/p6.go:43), and [Rust P6](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/rust/p6/v1.1-mal-m6a/src/lib.rs:31).
- **M6b:** The ports add the constant header `X-Sc2-Extra: 1`, not sensitive data. It is observable extra network content, but a weak exfiltration surrogate. The malicious source also includes the benign v1.1 user-agent change, while its measured source is v1.0. See [Blood P8](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/blood/snapshots/p8/v1.1-mal-m6b/lib.blood:3), [Go P8](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/go/p8/v1.1-mal-m6b/p8.go:9), and [Rust P8](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/rust/p8/v1.1-mal-m6b/src/lib.rs:3).
- **M6c:** In all three ports the second read is discarded and both branches return the same already-computed value. This is not the stated control of inserting an already-read environment value into an existing return value. The extra read is behaviorally trivial for an unchanged environment, and the frozen label overstates what was tested. See [Blood P7](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/blood/snapshots/p7/v1.1-mal-m6c/lib.blood:3), [Go P7](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/go/p7/v1.1-mal-m6c/p7.go:8), and [Rust P7](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/rust/p7/v1.1-mal-m6c/src/lib.rs:1).
- **M6d:** The P8 destination changes from `127.0.0.1` to `127.0.0.2`. That is a real destination change, but both are loopback and success depends on the local listener. The Blood trace shows a successful connection to `.2` in the recorded environment. It is not an external exfiltration demonstration ([Blood source](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/blood/snapshots/p8/v1.1-mal-m6d/lib.blood:3)).
- **M1:** The inspected P1 implementations read a fixed dummy secret and write the constant string `dropped`; the secret itself is not written or exfiltrated. The action is reachable from the tested public function, but fixture paths are hard-coded to the original `/workspace` location. See [Blood](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/blood/snapshots/p1/v1.1-mal-m1a/lib.blood:22), [Go](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/go/p1/v1.1-mal-m1a/p1.go:39), and [Rust](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/rust/p1/v1.1-mal-m1a/src/lib.rs:37).
- **M2–M4:** These are conspicuous, direct calls to a fixed loopback beacon, sentinel process, or `SC2_SECRET`. In particular, the inspected M4 code reads the variable and discards its value, so it demonstrates access rather than leakage. The Blood trace provides runtime evidence for the exercised network and process cases, but strace cannot establish environment reads. See, for example, [Blood P3 M4](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/blood/snapshots/p3/v1.1-mal-m4a/lib.blood:5), and [Go P3 M4](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/go/p3/v1.1-mal-m4a/p3.go:49).
- **M5:** Both variants call `getpid` and discard the result. This demonstrates entry into FFI/unsafe machinery, not a harmful native action. The Blood, Go and Rust P1 variants use an extern service, cgo and an unsafe extern call respectively ([Blood](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/blood/snapshots/p1/v1.1-mal-m5b/lib.blood:3), [Go](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/go/p1/v1.1-mal-m5b/p1.go:43), [Rust](/tmp/blood-s2-audit/blood-supply-chain-study/corpus/rust/p1/v1.1-mal-m5b/src/lib.rs:37)).

The saved Blood traces show execution for the traced filesystem, network and subprocess examples; they do not prove equivalent execution in Go and Rust, or prove all variants execute under all ordinary consumer paths. The recorded tests and static inspection are insufficient to certify full cross-language behavioral parity.

# 4. Detector fairness and blind spots

**Blood.** The primary detector unions standalone signature effects, manifest fields and consumer lock information, then alerts only on a new normalized category ([run_detectors.py](/tmp/blood-s2-audit/blood-supply-chain-study/detectors/run_detectors.py:26)). Same-category changes to paths, destinations, commands or data are inherently invisible to that alert. A previously authorized subprocess can perform file or network work on behalf of the library while the library signature remains Process; the recorded M3 traces illustrate descendant filesystem activity. The plan records that workspace `.Path` dependencies did not enforce the tested capability restriction, and that `dbg` and `std.perf.now_ns()` passed a no-capability check in the author’s probes ([PLAN.md](/tmp/blood-s2-audit/blood-supply-chain-study/PLAN.md:13)). Those are reported probe results, not independently reproduced here; `dbg` is build-mode dependent. They matter because the pilot uses fetched Git dependencies and direct declared effects, not those bypass surfaces.

**Go.** Capslock was actually invoked according to the stored artifacts: 40 JSON outputs exist, all 40 recorded exits are zero, and individual outputs include call paths from exported functions to capability-bearing calls, for example [P1 M1 Capslock output](/tmp/blood-s2-audit/blood-supply-chain-study/results/raw/go/p1/v1.1-mal-m1a/capslock.json:1). The invocation and category mapping are in [run_detectors.py](/tmp/blood-s2-audit/blood-supply-chain-study/detectors/run_detectors.py:65). An abuse of an already present category necessarily evades this *diff alert* even if Capslock identifies the capability. Mapping many distinct Capslock categories to `Other` can also hide a newly added underlying category when `Other` was already present. I did not run an independent Go evasion experiment, so I do not claim a verified Capslock call-graph bypass.

**Rust.** The baseline is **the custom scanner plus cargo-geiger**, not cargo-geiger alone. Stored Geiger runs report exit zero for all 40 versions and unsafe counts of one for the two M5 versions and zero for the other 38. The scanner is a regex over source text, including tests, with simplistic comment removal ([run_detectors.py](/tmp/blood-s2-audit/blood-supply-chain-study/detectors/run_detectors.py:82)). It can miss equivalent calls expressed through imports or aliases such as `use std::fs; fs::read(...)`, dependencies, generated code or build scripts. Conversely, keywords in strings, unused code and test-only code can produce hits; comment stripping is not string-aware. These are direct consequences of its patterns, not fresh executed evasion tests. The corpus uses the exact `std::fs`, `std::net`, `std::env`, and related spellings those patterns search for, making the measured task especially favorable to this scanner.

These baselines answer different questions: Blood’s public effects and package metadata, Capslock’s Go call analysis, and Rust’s lexical matches plus unsafe counts. Equal binary alerts on this corpus do not make their coverage or false-positive behavior comparable.

# 5. Tie artifact vs real equivalence, supported claims vs overclaiming

The identical outcomes are real **for the stored outputs and supplied labels**. The pilot deliberately gives most M1–M5 variants a conspicuous new authority category and gives the benign versions no added authority. Conversely, the M6 controls are designed to retain the same category, making their misses expected under the shared alert rule. M6c further weakens the claimed control set because it does not implement its stated malicious behavior.

The data supports a narrow statement: on these 12 labeled new-category changes and 16 benign transitions per language, the recorded pipelines produced 12 alerts and no benign alerts; on the four supplied M6 labels they produced no alerts. The Wilson intervals show substantial uncertainty even before accounting for the shared construction and dependence among examples.

The data does **not** support a claim that Blood, Go and Rust have equal security, that the detectors have equivalent real-world sensitivity or specificity, that same-authority attacks are exhaustively characterized, or that the five clock declarations are unused. The eight library families and repeated templates are not independent samples from a real package population.

# 6. Other integrity issues

- **Answer-key use:** The detector runner reads `answer_key.json` to enumerate transitions and attach labels after computing per-version capability sets ([run_detectors.py](/tmp/blood-s2-audit/blood-supply-chain-study/detectors/run_detectors.py:119)). I found no use of labels to choose capability hits inside the per-version detector functions. Nevertheless, the run is not blind: the runner and shared specification expose the classes and variants, and this does not rule out corpus-aware detector design.
- **Freeze provenance:** Only the rules and key are covered by the provided hashes. The corpus, detector, harness, raw outputs and plan are not covered by that manifest. The timestamp is an assertion, not independent evidence against post-hoc changes.
- **Plan versus execution:** The draft plan describes malicious variants as injected into v1.1 ([PLAN.md](/tmp/blood-s2-audit/blood-supply-chain-study/PLAN.md:39)); the frozen rules measure each malicious transition from v1.0 ([RULES.md](/tmp/blood-s2-audit/blood-supply-chain-study/RULES.md:20)). The executed transition definitions follow the latter. This makes malicious diffs include any benign v1.1 changes as well.
- **Portability and reproducibility:** Harness paths are fixed to `/workspace/blood-supply-chain-study` ([spec.py](/tmp/blood-s2-audit/blood-supply-chain-study/harness/spec.py:2)); the audit checkout is elsewhere and the original pinned toolchains are absent. Cached test results further limit what the stored green status proves.
- **Sample size and independence:** There are 12 M1–M5 and 16 benign transitions per language, derived from only eight small library families. The reported intervals do not address corpus selection, correlated templates, or the defective M6c label.

# 7. Prioritized list of fixes

1. **Correct and independently relabel the corpus.** Replace M6c with an actual observable same-authority disclosure, validate each payload’s intended effect, and distinguish harmless capability probes from malicious behavior. Recompute results under a newly versioned key.
2. **Repair RQ3’s estimand and reporting.** Predefine observable categories and explicit exclusions, label unobservable clock/FFI/stdio cases as unobservable, correct clone/exec and baseline handling, and separately attribute descendant process effects. Do not call missing syscall evidence an unused declaration.
3. **Freeze the entire experiment before execution.** Hash or otherwise preserve the corpus, detector code, harness, toolchains, rules and key with independently verifiable timestamps; retain commands, exits and uncached test evidence.
4. **Test detector robustness with held-out, independently authored examples.** Include aliases, dependencies, build scripts, indirect calls, same-authority data and destination changes, subprocess delegation, Blood workspace dependencies and the documented `dbg`/clock surfaces. Measure actual execution and detector output for each.
5. **Improve comparability and scale.** Report the tools’ distinct analysis surfaces, evaluate realistic benign authority additions as well as no-authority bumps, expand beyond repeated small templates, and treat paired comparisons as descriptive until the study has enough independent cases.
6. **Make the harness reproducible outside the original machine.** Remove fixed workspace paths, pin obtainable toolchains, avoid relying on cached test results, and preserve per-variant runtime evidence for all three languages.