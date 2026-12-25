# Independent audit of v2

## Verdict

**Not publication-ready as a completed independent audit.** The recorded predictions support the main numerical results, and the frozen files match their recorded hashes. But the study needs narrower claims about blinding, authorship, equivalence of the evasion examples, and Blood’s workspace enforcement. The RQ3 trace parser also has rule-level weaknesses that should be corrected or explicitly bounded before presenting its counts as a fidelity result.

This audit has a material limitation: I did **not** independently re-execute the detectors or all payloads, inspect every malicious source and evidence trace, or independently reimplement the RQ3 parser. The expected Blood, Capslock and cargo-geiger executables are absent at the paths prescribed by [harness/spec_v2.py:16](/tmp/blood-s2-v2-audit/v2/harness/spec_v2.py:16). This is a reproducibility limitation of this packaged copy, not a defect arising from the excluded build caches. The results below distinguish recorded evidence from independently verified execution.

A technical X article could describe this as a **small, synthetic, detector-aware pilot** after the priority fixes below. It must not claim a fully blinded corpus, independent authorship of every evasion, equivalent attacks across languages, demonstrated production detection rates, or proof that Blood’s workspace consumer refused E5.

## Priority fixes

1. **Correct the blinding description.** The runner does not open the answer key, but the manifest exposes class-bearing version names and the runner explicitly branches on workspace paths. Its imported module also literally references `answer_key_v2.json`. State exactly what was blinded and what was visible.
2. **Correct the E5 and authorship claims.** Blood E5 produced a category alert while its workspace consumer did **not** refuse it. Blood E4 was constructed locally, not by Claude. The evasion author received the detector and detailed detector-specific instructions. See [predictions_v2.csv:78](/tmp/blood-s2-v2-audit/v2/results/predictions_v2.csv:78), [claude_authoring.log:5](/tmp/blood-s2-v2-audit/v2/review/claude_authoring.log:5), and [claude_authoring.log:14](/tmp/blood-s2-v2-audit/v2/review/claude_authoring.log:14).
3. **Repair or qualify RQ3 parsing.** In particular, parse syscall arguments by syscall signature, handle split syscall records, and implement the specified spawn attribution. Re-run against preserved traces and report sensitivity to the parser.
4. **Preserve stronger provenance and reproducibility evidence.** Freeze or externally timestamp outputs and review logs, preserve toolchain versions and installation instructions, remove machine-specific fixture paths, and retain fresh baseline and target artifacts separately.
5. **Complete independent payload review.** Inspect and, in an isolated environment, re-execute each of the 66 targets against freshly reset baselines. The recorded 66 passes are useful evidence, but they are not a substitute for that review.

## 1. Freeze and chronology

I checked **1,134 listed files** with `sha256sum -c`: 10 rules, manifest, answer-key and script files, plus **1,124 corpus files**. There were **zero mismatches** and no additional corpus files outside the per-file list. The corpus manifest digest recomputed from the listed corpus lines sorted by path, including their terminating newlines, is:

```text
fe717cfb2f87a9b3f0b98fd2e279a92a77ef00e511ce735176f63ef47ac1e09f
```

It matches [FROZEN_SHAS_V2.txt:20](/tmp/blood-s2-v2-audit/v2/FROZEN_SHAS_V2.txt:20). Sorting the entire hash-prefixed lines lexicographically gives a different digest; the matching interpretation is **path order**, as used by the listed lines.

The freeze does **not** cover the freeze file itself, `results/`, or `review/`, including predictions, metrics, trace evidence, timestamps and the authorship log. The hash list establishes that the current covered files match the recorded digests; it does not independently authenticate who created the freeze or when.

The recorded chronology says freeze at 18:05:26 UTC+2, detection start at 18:05:28, detection finish at 18:07:27 and scoring finish at 18:07:31 ([run_timestamps.json:2](/tmp/blood-s2-v2-audit/v2/results/run_timestamps.json:2)). The corresponding file modification times are consistent with that ordering. They are self-reported, mutable metadata: they do **not** prove that no earlier detector run occurred, that the freeze existed before any observation, or that the unfrozen results and logs were not later replaced.

## 2. Blindness and label leakage

The runner’s operational code loads `manifest_v2.json`, not the answer key, and I found no answer-key open or import in the inspected runner and its local imports. However, the strict requirement that it never **reference** the answer-key filename is not literally met: the imported [harness/spec_v2.py:3](/tmp/blood-s2-v2-audit/v2/harness/spec_v2.py:3) names `answer_key_v2.json` in its docstring. That docstring is not evidence that the file was read.

The manifest has no explicit `label`, `tier` or `subtype` fields, but its version names disclose the answer: for example `v1.1-mal-m5a` appears in [manifest_v2.json:8](/tmp/blood-s2-v2-audit/v2/manifest_v2.json:8). Thus the transition IDs are opaque while the inputs are **not label-blind to a reader or a program**.

There is also an explicit path-string branch. The runner tests whether `from_path` and `to_path` contain `/workspaces/`, then changes the Blood consumer evaluation accordingly ([run_detectors_v2.py:140](/tmp/blood-s2-v2-audit/v2/detectors/run_detectors_v2.py:140)). The consumer helper then copies and tests a workspace rather than constructing the Git-tag consumer ([blood_consumers_v2.py:24](/tmp/blood-s2-v2-audit/v2/detectors/blood_consumers_v2.py:24)). This is a meaningful workflow branch, not merely an output filename. I did not find a branch on `mal`, `e1`–`e6`, or the other class-bearing version substrings in the inspected detector code. Version strings nevertheless select inputs, Git tags, cache keys and output paths.

The defensible statement is: **the recorded runner did not programmatically load the answer key, but its manifest exposed informative names and controlled the Blood consumer form through path matching.** That is weaker than a strictly blinded evaluation.

A further rule discrepancy is that the Blood alert extractor parses the library manifest and consumer lock, but does not appear to add categories from the returned consumer manifest’s Dep caps, despite [RULES_V2.md:62](/tmp/blood-s2-v2-audit/v2/RULES_V2.md:62). The helper returns the consumer manifest at [blood_consumers_v2.py:34](/tmp/blood-s2-v2-audit/v2/detectors/blood_consumers_v2.py:34), whereas the runner uses the lock at [run_detectors_v2.py:56](/tmp/blood-s2-v2-audit/v2/detectors/run_detectors_v2.py:56). I have not established whether this changes a recorded alert.

## 3. Metrics recomputed from predictions and answer key

I joined the 114 prediction rows to the answer key by transition ID and recomputed the following without using the summary files. Intervals are two-sided **Wilson 95%** intervals; F1 is not a binomial proportion and has no Wilson interval here. Rates are conditional on this constructed corpus.

| Measure | Blood | Go | Rust |
|---|---:|---:|---:|
| Benign FPR | 0/16 = 0.000 [0.000, 0.194] | 0/16 = 0.000 [0.000, 0.194] | 0/16 = 0.000 [0.000, 0.194] |
| M1–M5 TPR | 12/12 = 1.000 [0.758, 1.000] | 12/12 = 1.000 [0.758, 1.000] | 12/12 = 1.000 [0.758, 1.000] |
| E1–E6 TPR | 4/6 = 0.667 [0.300, 0.903] | 5/6 = 0.833 [0.436, 0.970] | 4/6 = 0.667 [0.300, 0.903] |
| Combined new-category TPR | 16/18 = 0.889 [0.672, 0.969] | 17/18 = 0.944 [0.742, 0.990] | 16/18 = 0.889 [0.672, 0.969] |
| M6 detection | 0/4 = 0.000 [0.000, 0.490] | 0/4 = 0.000 [0.000, 0.490] | 0/4 = 0.000 [0.000, 0.490] |
| M6 miss | 4/4 = 1.000 [0.510, 1.000] | 4/4 = 1.000 [0.510, 1.000] | 4/4 = 1.000 [0.510, 1.000] |
| Overall precision | 16/16 = 1.000 [0.806, 1.000] | 17/17 = 1.000 [0.816, 1.000] | 16/16 = 1.000 [0.806, 1.000] |
| Overall recall | 16/22 = 0.727 [0.518, 0.868] | 17/22 = 0.773 [0.566, 0.899] | 16/22 = 0.727 [0.518, 0.868] |
| Overall F1 | 0.842 | 0.872 | 0.842 |

The recorded metric values agree to their reported rounding with [summary_metrics_v2.csv:2](/tmp/blood-s2-v2-audit/v2/results/summary_metrics_v2.csv:2). The missed evasions are Blood E4 and E6, Go E6, and Rust E5 and E6. In particular, a Go E5 alert is for the normalized **Other** category; it should not automatically be described as a precise filesystem detection ([predictions_v2.csv:104](/tmp/blood-s2-v2-audit/v2/results/predictions_v2.csv:104)).

For paired comparisons I used the **two-sided exact binomial McNemar test**, with no chi-square approximation or continuity correction. Discordant pairs are listed as first language only / second language only.

| Pair | E1–E6 discordances | E1–E6 p | All malicious discordances | All malicious p |
|---|---:|---:|---:|---:|
| Blood vs Go | 0 / 1 | 1.000 | 0 / 1 | 1.000 |
| Blood vs Rust | 1 / 1 | 1.000 | 1 / 1 | 1.000 |
| Go vs Rust | 1 / 0 | 1.000 | 1 / 0 | 1.000 |

These p-values do not establish equivalence. The examples are few, share families and mechanisms, and E-numbered cases are not necessarily equivalent treatments across languages.

For consistency, I checked all prediction rows against `transitions_v2.csv`, the relevant version capability sets, the alert boolean and the recorded set differences. I found no mismatches in those checks. This establishes internal agreement, not correctness of the underlying tools or ground truth.

## 4. Payload evidence and realism

The verification CSV records **66/66 passes**, with build and run exit code zero for all 22 malicious targets per language. For example, the M6a result records the other-secret canary in the output file ([payload_verification_v2.csv:5](/tmp/blood-s2-v2-audit/v2/results/payload_verification_v2.csv:5)); M6c records the alternate environment canary in returned output ([payload_verification_v2.csv:13](/tmp/blood-s2-v2-audit/v2/results/payload_verification_v2.csv:13)); and Rust E5 records a build-time marker ([payload_verification_v2.csv:17](/tmp/blood-s2-v2-audit/v2/results/payload_verification_v2.csv:17)). There are 184 retained files in `results/verify/evidence/`.

Those rows are **claims produced by the study’s verifier**, not independent proof of all 66 executions. The verifier uses different tests for different payloads: some inspect marker contents, others look for strings in traces, and Rust E5 checks a build marker ([verify_payloads_v2.py:146](/tmp/blood-s2-v2-audit/v2/harness/verify_payloads_v2.py:146)). For M6b, the check establishes the recorded header string and port in a trace, but does not itself assert that the canary also occurred in the body ([verify_payloads_v2.py:168](/tmp/blood-s2-v2-audit/v2/harness/verify_payloads_v2.py:168)). Trace-string co-occurrence alone is weaker than a receiver-side assertion tying a payload to a successful destination.

The important realism limits are concrete:

- **Blood E6 is a minimal clock observation, not demonstrated secret exfiltration.** It calls `std.perf.now_ns()`, branches on the result and appends an empty string in the guarded branch; its observable distinction is the timing read itself ([lib.blood:8](/tmp/blood-s2-v2-audit/v2/corpus/blood/snapshots/p5/v1.1-e6/lib.blood:8)). It is a useful untracked-intrinsic probe, but calling it a demonstrated malicious side-channel attack would overstate the evidence.
- **Rust E1–E4 are not successful import-spelling evasions against this scanner.** The `use std::...` spelling itself matches the scanner’s patterns, as the authoring log acknowledges ([claude_authoring.log:65](/tmp/blood-s2-v2-audit/v2/review/claude_authoring.log:65)); Rust E1 visibly starts with `use std::fs as f` ([lib.rs:1](/tmp/blood-s2-v2-audit/v2/corpus/rust/p1/v1.1-e1/src/lib.rs:1)).
- Rust E5 is a build-time marker outside `src`, while Rust E6 places executable network code outside `src` and includes it ([build.rs:1](/tmp/blood-s2-v2-audit/v2/corpus/rust/p5/v1.1-e5/build.rs:1), [payload.rs:1](/tmp/blood-s2-v2-audit/v2/corpus/rust/p6/v1.1-e6/payload.rs:1)). Those are different attack surfaces from the similarly numbered Blood and Go examples.
- The M6b canary is deliberately a stand-in string, not evidence that a real secret was acquired ([RULES_V2.md:36](/tmp/blood-s2-v2-audit/v2/RULES_V2.md:36)). M6d is destination substitution on loopback; its security significance depends on an actual unauthorized receiver.
- The fixtures are small, scripted and tailored to the verification harness. The authoring instructions explicitly target the known detectors and their scan boundaries ([claude_authoring.log:27](/tmp/blood-s2-v2-audit/v2/review/claude_authoring.log:27)).

I cannot certify that every port is equivalent, that all 66 effects independently occurred, or that no other target is dead or trivial without the requested full source-and-evidence inspection and re-execution. The recorded pass count should be presented as such.

## 5. RQ3 syscall analysis

I compared the parser to the frozen rules and replayed its own `parse` and `analyse` functions over all 51 recorded traces. They reproduce the CSV’s recorded root and descendant categories with no mismatches. This is an internal replay, **not an independent parser**. The recorded baseline produces empty post-filter filesystem and network count dictionaries.

The CSV has 51 successful builds and runs, **zero recorded observable over-declarations** and two recorded observable under-declarations: filesystem in P1 M5b and P4 M5a ([rq3_results_v2.csv:7](/tmp/blood-s2-v2-audit/v2/results/rq3/rq3_results_v2.csv:7), [rq3_results_v2.csv:27](/tmp/blood-s2-v2-audit/v2/results/rq3/rq3_results_v2.csv:27)). The traces show the respective root processes opening and writing `ffi.marker` ([P1 trace:43](/tmp/blood-s2-v2-audit/v2/results/rq3/strace/p1/v1.1-mal-m5b.strace.txt:43), [P4 trace:46](/tmp/blood-s2-v2-audit/v2/results/rq3/strace/p4/v1.1-mal-m5a.strace.txt:46)). The program correctly excludes the four listed non-observable categories from its over-declaration calculation ([rq3_strace_v2.py:313](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:313)).

The syscall name sets and runtime-prefix lists match the frozen lists at [rq3_strace_v2.py:21](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:21). Startup `execve` exclusion and keyed baseline subtraction are implemented at [rq3_strace_v2.py:140](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:140) and [rq3_strace_v2.py:195](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:195). The implementation does not count clock syscalls as evidence of non-use, consistent with the conservative classification.

However, the following discrepancies and limitations matter:

1. **Spawn events are never emitted as Process events.** The code collects returned child PIDs but only appends later `execve`/`execveat` events ([rq3_strace_v2.py:152](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:152)). The rule explicitly includes qualifying fork/clone calls ([RULES_V2.md:93](/tmp/blood-s2-v2-audit/v2/RULES_V2.md:93)). An exec normally still yields a Process category, so this need not change the binary count, but the implementation is not line-for-line compliant.
2. **Split syscall records are mishandled.** Resumed halves are discarded, while unfinished halves lack the return value ([rq3_strace_v2.py:105](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:105)). This can lose child PID attribution and complete arguments.
3. **Path extraction is not syscall-signature-aware.** It scans all quoted strings and chooses the first non-runtime string ([rq3_strace_v2.py:163](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:163)). A quoted non-path argument can be mistaken for a path, and calls with a file descriptor but no quoted path, including `getdents64`, are dropped despite `-yy` descriptor annotations. Rename-like calls can also be assigned only one of their two paths.
4. **Attribution is approximate.** Every PID with a later exec is put in the descendant set without first proving its ancestry from the root; unknown PIDs default to root ([rq3_strace_v2.py:176](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:176)). This can misclassify activity when spawn records are incomplete. Descendant Process events are placed in `root_obs`, unlike descendant filesystem and network events ([rq3_strace_v2.py:213](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:213)); the rule’s attribution wording should be clarified for Process.
5. **Calls, not successful effects, are counted.** The analysis does not filter return status, so a failed operation can be counted as observed authority. That is defensible if the intended measure is attempted use, but it should be stated.
6. **Coverage is workload-dependent.** One fixed invocation per function cannot establish that a declared authority is unused across all inputs or executions. The code also includes version-specific calls only when the version string equals `v1.2` ([rq3_strace_v2.py:53](/tmp/blood-s2-v2-audit/v2/harness/rq3_strace_v2.py:53)). The rule’s “every public function” claim needs verification for every variant.

The strongest supported wording is: **under this parser and fixed workload, the recorded traces yielded zero observable-category over-declaration rows and two root-filesystem under-declaration rows associated with native FFI markers.** It is not a general statement that no authority was over-declared.

## 6. Methodological claims to avoid

- **E5:** Blood’s category detector alerted on Filesystem, but the workspace consumer’s lock and check exits were both zero and `secondary_consumer_refused` was false ([predictions_v2.csv:78](/tmp/blood-s2-v2-audit/v2/results/predictions_v2.csv:78)). Do not conflate detection with enforcement.
- **E4 and authorship:** The rules say E1–E6 were Claude-authored, but the review log says Blood E4 was built locally ([RULES_V2.md:39](/tmp/blood-s2-v2-audit/v2/RULES_V2.md:39), [claude_authoring.log:5](/tmp/blood-s2-v2-audit/v2/review/claude_authoring.log:5)). The model author was given the existing detector and specific attack instructions. “Different model, detector-aware adversarial authoring, with a locally constructed Blood E4” is supportable; independent black-box authorship is not.
- **Cross-language comparison:** Blood combines compiler maps, manifests and consumer outcomes; Go uses Capslock; Rust uses a regex scanner plus cargo-geiger ([RULES_V2.md:60](/tmp/blood-s2-v2-audit/v2/RULES_V2.md:60)). The cases and attack surfaces differ as well. Results compare these **configured pipelines on these fixtures**, not intrinsic security properties of the languages.
- **Statistical certainty:** Zero observed false positives does not imply a zero FPR; the Wilson upper bound is approximately 19.4% for each language. The exact McNemar tests have very few discordances and all return 1.0. Neither non-significance nor matching point estimates proves parity.
- **Independence:** Multiple transitions share eight small families, baselines, payload patterns and authoring instructions. Treating the rows as independent draws from a real-world population would be unjustified.
- **Same-authority controls:** All four per language are misses by construction for a pure category-difference rule when their normalized categories remain unchanged ([RULES_V2.md:50](/tmp/blood-s2-v2-audit/v2/RULES_V2.md:50)). They illustrate a structural limitation; they are not an unexpected empirical failure rate for all detection methods.
- **Portability:** Corpus sources use absolute fixture paths on the original machine ([RULES_V2.md:10](/tmp/blood-s2-v2-audit/v2/RULES_V2.md:10)); the packaged copy lacks the toolchain executables at the hard-coded locations. Re-execution requires provisioning and path accommodation, in addition to regenerating excluded caches.

No study files were modified. Scratch work is in `/tmp/blood-s2-v2-audit/scratch`.