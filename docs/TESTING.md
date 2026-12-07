# Testing

Automated tests validate the publication boundary and control-stage accounting:
file identity, lineage and split separation, control copies, holdout selection,
functionality records, missing responses, shared comparison denominators,
recall/FPR/precision/F1, missing-response bounds and detection-loss arithmetic,
each checked against hand-counted synthetic cases.
They use generated inert text and synthetic labels/responses, not malware.
The complete suite imports Tkinter for the reused UI/worker classes; it does not
create GUI windows. Use a Python installation with Tkinter support. GitHub CI
installs `python3-tk` on Ubuntu and the matching `python-tk` formula on macOS,
then runs the same suite on both platforms, checks JavaScript syntax and compiles
the native host on macOS. These are code checks, not a live Fusion experiment.

```sh
python3 -m unittest discover -s tests -v
```

Check the exact indexed files before committing:

```sh
python3 scripts/check_repository.py
```

Check all reachable committed trees before publishing:

```sh
python3 scripts/check_repository.py --history
```

The checker rejects unexpected paths, symlinks and submodules, non-text files,
oversized files, and recognizable credential or personal-path patterns. It reads
Git's stored blobs, so a different working copy does not hide staged content.
The commit hook checks the index; the push hook also checks committed history.
These checks supplement review; an allowed path does not establish that a file
is suitable for publication.

Future experiment reports must identify the code revision, tool and model
versions, configuration, data-selection procedure, evaluation split, metrics,
and failed cases. Add reviewed reproduction material by explicit filename.
Raw data, raw model exchanges, and machine-specific logs are not test fixtures.

## Control accounting demonstration

Requires Python 3.9 or newer, with no third-party packages. From the repository
root, choose a **new directory outside this repository**:

```sh
python3 scripts/run_control_demo.py --output ../aegis-control-demo
```

This creates six inert UTF-8 text files, their SHA-256 manifest, a control-only
configuration, synthetic functionality records, simulated AV/YARA observation
rows and a JSON accounting report. Four rows are benign controls (one for
calibration, three for evaluation); two carry a synthetic `original` label, one
per split, so that the supplementation scenario has an independent group in each
split. One evaluation row has a deliberately invented YARA positive and another
an unknown response. These exercise false-positive accounting, additional
detections and incomplete comparisons. They are not observed detector behaviour.
Every report has `experiment_results: false`. Demonstrations created before
manifest schema 2 (2026-11-27) lack the new manifest columns and
`yara.ruleset_status`; recreate them in a new directory.

Recalculate an existing control without overwriting its report:

```sh
python3 src/aegis.py --config ../aegis-control-demo/run.json \
  --manifest ../aegis-control-demo/manifest.csv \
  --observations ../aegis-control-demo/observations.csv
```

The manifest records provenance, source version, label basis, format,
architecture, project, family, parent, split, generation order, holdout flag,
functionality status, card hash and evaluator record. Kinds are `original`,
`variant`, `control_copy` and `benign`. Related files must share a project ID.
Distinct originals from a known family may occupy different splits; identifying
close provenance requires human review. Paths are relative to the configured
external workspace, or `collection:<relative>` inside an optional read-only
`collection_root`. Changed files, cross-split projects/parents, duplicate
observations and mixed run/tool-state IDs are rejected. A tool-state ID must
refer to one fixed configuration. The demonstration uses `mode: control`;
inert VM/scanner control reports do not become research runs, and research
mode refuses the demonstration's synthetic functionality records.

Lineage rules:

- A duplicate SHA-256 is accepted only for one `control_copy` and its own
  original (a byte-identical recompilation). Each original has at most one
  control copy; it carries no functionality outcome of its own.
- Every variant has a positive `generation_order`, unique in its project group.
- `holdout` must mark exactly the last eligible calibration variant of every
  project group with at least two eligible variants, and nothing else.
- `PASS`, `FAIL` and `INCONCLUSIVE` need a card hash and a workspace-relative
  evaluator record whose sample hash, card hash and status match the row.
  A variant uses its original's card. Catalogue eligibility is not functionality.

Metrics, with each rate given as numerator and denominator:

- `ERROR`, `INCONCLUSIVE`, `NOT_RUN` and absent observations stay unknown.
  An AV `DETECTED` observation names `REALTIME` or `CUSTOM_SCAN` in
  `detected_by`; every row lists it as `av_detected_by`.
- The supplementation scenario uses eligible evaluation files only. AV, YARA
  and their OR are compared on files where **both** AV and YARA responses are
  valid; others are listed in `incomplete_ids`. Each tool reports TP, FN, FP,
  TN, recall, FPR, precision and F1, plus recall separately for originals and
  variants. Additional detections and false positives need AV=0 and YARA=1.
- Recall and FPR bounds use all eligible evaluation files, reading every
  missing response first as not detected and then as detected. Precision and
  F1 have no such bounds.
- Detection loss covers both splits. A variant counts only if it and its
  original passed functionality, the original was detected, its control copy
  was detected (a byte-identical copy relies on the original's response, and
  a valid contrary copy response is a conflict), and the variant's own AV
  response is valid. Excluded variants are counted by reason.
- The supplementation scenario is evaluated only when both splits contain at
  least one original project group that passed functionality; otherwise it is
  `NOT_EVALUATED` with `INDEPENDENT_GROUPS_MISSING`.
- `yara.ruleset_status` is `FROZEN`, `EMPTY` (no YARA observations; Y=0 for all
  files) or `FAILED` (supplementation and holdout results are not evaluated).
- Holdout variants are reported separately for YARA and never enter
  supplementation metrics. Every row's inclusion reason is listed under `rows`.

Write CSV tables and a LaTeX fragment to a new external directory:

```sh
python3 src/aegis.py --config ../aegis-control-demo/run.json \
  --manifest ../aegis-control-demo/manifest.csv \
  --observations ../aegis-control-demo/observations.csv \
  --output ../aegis-control-report.json --tables ../aegis-control-tables
```

`src/dataset_plan.py` assigns original project groups alternately (calibration
first) by acceptance order. It allocates whole benign project groups to the
planned calibration/evaluation quotas (10/50 by default): the allocation assigns
as many files as the plan allows, then keeps the fill ratios most even, then
follows acceptance order. Neither step reads detector responses.
`build-manifest` requires both frozen records (`--assignment`). Each record
must group objects by their catalogue project and must equal what its rule
gives for its own acceptance order. The command rejects a catalogue whose
selection differs from the records or contains unrecorded objects,
converts selected originals and benign files, and appends only variant or
control-copy rows of selected originals from a separate manifest-format CSV.

The accounting tool reads files for hashing and never executes them. It does not generate
modifications or rules, freeze research data, verify functional behaviour, run
Defender/YARA, or establish laboratory readiness. Simulation checks are separate
from the planned research sample and cannot complete the research protocol.

## Rule preparation without a model

`src/rule_workflow.py` prepares and judges rule candidates without running a
model, a sample or YARA. It reads file bytes on the host and decides from
YARA compile/match outcomes that the laboratory records.

- `describe` writes the model-facing description of one PE file: format,
  machine, size and printable ASCII/UTF-16LE strings in file order, with a
  minimum length (5), duplicates removed, a character budget (12 000) keeping
  the first strings, and counts of found, removed, provided and omitted
  strings. The parameters and their hash are part of the description; no
  file name or path is included.
- A candidate must be one plain rule. Its text strings (with `ascii`, `wide`,
  `nocase`, `fullword` only) must occur in the description in **every**
  encoding YARA will search (`ascii wide` needs both); hex strings, regular expressions and other modifiers cannot be
  traced and are rejected as `REJECTED_FEATURE_NOT_IN_DESCRIPTION`. Imports,
  includes, private/global rules, external variables such as `filename`,
  module fields, byte-offset functions, undefined string references and
  non-ASCII identifiers are `REJECTED_FORBIDDEN`. Only `filesize` and string references are allowed in
  conditions.
- `rule_package` computes the description from the target's registered bytes;
  acceptance recomputes it and refuses an edited package. The YARA results
  record must name the SHA-256 of the exact rule text, and every match
  response must name the SHA-256 of the file it checked. Acceptance and
  repair feedback share one record check: exactly the fields `rule_sha256`,
  `compiled`, `compile_errors` and `matches`; `compiled` is true, false or an
  explicit null (not recorded), `compile_errors` a list of strings, and each status
  `MATCHED`, `NOT_MATCHED` or `ERROR`; any other record is refused as an
  input error.
- Acceptance then needs: compiled; a match on its own file; a match on at
  least one other eligible original or non-held-out variant of the same group
  (`NOT_APPLICABLE` when the group has none; control copies never count); no
  match on any calibration benign file. A missing or `ERROR` response makes
  the decision `INCOMPLETE`.
- Rule targets are eligible, non-held-out calibration originals and variants
  that the AV did not detect. Packages, acceptance and repair feedback refuse
  any evaluation file or response and any held-out variant's response.
- `freeze` combines the accepted final rules into one rule set and records its
  SHA-256, YARA version and every decision. Targets are derived from the
  calibration AV responses, where only `true` and `false` are valid; a
  decision whose `accepted` flag disagrees with its status is refused. The
  status is `FROZEN`, `EMPTY` (every candidate
  detected, or no accepted rule) or `FAILED` (a candidate without a valid AV
  response, a target without a final decision, or an `INCOMPLETE` one). `verify_frozen` detects later edits.

Tests use generated header-only PE stubs (a DOS/PE header and inert marker
text, no sections or code) in temporary directories and recorded results.

## Detector checks of selected files and the accounting bridge

`src/guest_research_scan.py` holds the guest-side decisions; files are
scanned, never executed. Tests drive it with a fake Windows system, so no
Defender, YARA or sample runs.

- AV, state A: Defender and real-time protection must be on, otherwise
  `ERROR`/`STATE_MISMATCH`. One file per run. After the fixed waiting period,
  a threat-history resource or the `Path` field of event 1116/1117 that
  equals the file's path, recorded at or after the check started, gives
  `DETECTED` with `detected_by: REALTIME`. Every such record's detection
  source must fit the label (`Real-Time Protection`, threat source type 3 for
  `REALTIME`; `User` or `System`, types 1–2 for `CUSTOM_SCAN`); a contrary or
  missing source makes the outcome `INCONCLUSIVE`. These source values are to
  be confirmed with the laboratory's EICAR controls. Older records and other paths do not count; an exact-path record
  without a readable time makes the history unknown. Otherwise a missing or
  changed file is `INCONCLUSIVE`, and a custom scan runs; a record dated after
  its start gives `CUSTOM_SCAN`, but only when the real-time lookup was
  readable. `NOT_DETECTED` needs exit code 0, unchanged bytes and readable
  history; the exit code alone never decides. Any valid response also needs
  protection on and unchanged product, engine and signature versions before
  and after, otherwise it becomes `INCONCLUSIVE`. A scan timeout is `ERROR`.
- YARA, state F: real-time protection must be off, and `--version` must exit
  0 and print a version, otherwise every file is `ERROR`. The YARA executable
  and the frozen rule set must match their pinned hashes; if either is missing
  or differs, the check refuses to start and produces no record. Each
  file is `MATCHED` (with rule names), `NOT_MATCHED`, `ERROR` (timeout, exit
  code, unexpected output, unreadable or changed file) or `NOT_RUN` (missing
  input); one file's error never stops the series.
- Candidate rules: a compile check on an empty file, then per-file matches,
  returned as the four-field record that `rule_workflow.accept_rule` expects.
  Only diagnostics that point into the candidate file make `compiled: false`;
  a technical failure while running YARA leaves `compiled: null`, so
  acceptance stays `INCOMPLETE`. A missing or different pinned YARA
  executable is refused before anything runs, and no record is produced.

`src/scan_bridge.py` validates stored reports and writes the observation CSV
for `src/aegis.py`, with each report as evidence. YARA `MATCHED` and
`NOT_MATCHED` become `DETECTED` and `NOT_DETECTED`; `ERROR` and `NOT_RUN`
stay unknown. The bridge re-checks each valid response against its evidence:
an AV response needs state A and unchanged versions before and after, at
least one real-time or custom-scan record whose sources fit the label, and for a negative a completed scan
of unchanged bytes with readable history; a YARA response needs state F and a
recorded version of the form `x.y.z`, and an incomplete one needs its reason. Tool-state IDs are derived from the Defender product, engine
and signature versions and from the YARA version, executable and rule-set
hashes; a series whose state changes is refused. Observations now carry
`detected_by`, required for AV detections and forbidden otherwise.
Deploying these checks into the VM, one AV file per restore cycle, is a
separate laboratory step.

## Functionality cards and their evaluator

`src/functionality_card.py` keeps cards as data and judges recorded runs; it
executes nothing. A card names the input argument templates, the time limit,
the expected exit code, stdout, empty stderr and exact owned-file contents
(with a `{token}` placeholder), and the Process Monitor operations that must
be observed. Its SHA-256 over canonical JSON is the manifest's `card_sha256`;
any change gives a new hash, so the same card judges an original and all its
variants.

Outcomes for one recorded run:

- `NOT_RUN` when the program was not launched;
- `INCONCLUSIVE` when the outcome cannot be established: the launch was not
  confirmed, the process ID is unknown, monitoring was not captured or not
  complete, a technical error was recorded, the recorded arguments differ
  from the card's filled templates, the elapsed time or timeout flag is not
  a finite recorded value, the exit code is not a recorded integer (it may be
  absent only for a process killed at the time limit), stdout, stderr or the
  owned-file hashes are not recorded, or the monitor holds no event of the
  process;
- `FAIL` when monitoring was complete and a condition is not met, including a
  confirmed run past the card's time limit, a wrong exit code or output, a
  missing or different owned file, or a required operation not observed for
  this process at the expected path;
- `PASS` otherwise.

A run record must name the hash of the file it launched and, when a trace
was captured, a valid hash of its Process Monitor CSV equal to the supplied
export's hash; evidence of another file
or trace is refused. The card's time limit must be a finite positive number.
The functionality record (sample hash, card hash, status, `synthetic`) is the
one `aegis.py` validates; reasons are kept in a separate details record.
Process Monitor CSV exports are read in UTF-16 or UTF-8. `check_control_build`
needs a recorded compiler identity (name, version, SHA-256) and refuses a
control copy not built from the same source, compiler and settings,
and reports whether the output is byte-identical. Earlier rehearsal records
keep their recorded outcomes; this classification applies from here on.

## Laboratory cycles for the protocol checks (stage 3)

`src/vm_research_lab.py` is a terminal command on the Mac. It asks for the VM
encryption and lab-account credentials in hidden prompts, keeps them in memory
only, and runs one check per cold cycle:

1. revert the named snapshot (state A: real-time protection on; state F: off),
   start it (the operator starts it in Fusion when VIX cannot) and log in;
2. prove that every earlier reverted cycle's kit and desktop launcher are
   absent, and record that proof beside the cycle;
3. copy a small kit, the request and the selected files, run one action of
   `src/guest_research_lab.py`, and keep its report on the host;
4. shut the guest down and revert the snapshot, even after a failure.

Checks that read Defender's history or start Process Monitor need ordinary
administrator rights: the command opens the launcher in the lab desktop and the
operator approves Windows UAC. No report within the waiting limit is a
timeout, not a result; a guest failure record is shown and kept.

Commands: `register-a --snapshot NAME` records an existing baseline as state A
after a probe; `make-f` boots the operator's MSVC copy of state A
(`Aegis-A-MSVC-x64`), probes that it is really in state A, shows the operator
the manual steps (Tamper Protection off, real-time protection off by policy),
probes until the guest is really in state F, removes the probe kit and creates
the cold snapshot `Aegis-F-MSVC-x64`. It is registered as
`states/F-MSVC.json` together with the versions of A, the MSVC copy and F and
the differences found. This is the one active state F: builds, functionality
and YARA use it, and nothing falls back to the first state F (`states/F.json`,
without a compiler), which stays as the record of earlier runs; the app's step
"Užregistruoti A iš MSVC kopijos" (`ResearchLab.register_a_from_toolchain`)
then registers that MSVC copy as state A without updating Defender: one probe
cycle there must show real-time protection on and the same Defender engine,
product and signature, Windows and VMware Tools versions as state F, otherwise
nothing is registered. The record is written as `states/A-MSVC.json`, names
the first A record (`states/A.json`, its snapshot, SHA-256 and probe cycle) it
replaces, and is never overwritten; `states/A.json` stays unchanged as the
record of earlier runs. Results of state A count only for the snapshot of the
registered A, so the EICAR real-time calibration and the AV control are
repeated after the switch; `probe` records Windows build, VMware Tools
version, Defender state and policy; `eicar-realtime` (A) measures how long
Defender takes to record the official EICAR text for its exact path and keeps
the recorded source names; `eicar-custom` (F) leaves the text on disk with
real-time protection off, so a positive can only come from the custom scan;
`av`, `yara` and `functionality` run the protocol checks and validate the
reports with `scan_bridge` or apply the card evaluator. Functionality records
from these cycles are marked synthetic: they are laboratory controls.

The desktop app's **Laboratorija** section (`src/research_session.py`) runs
the same controls with fixed inputs taken from saved records: the current
cold baseline, the verified tool kit that belongs to it and the two managed
rehearsal programs (their hashes are checked; the card and control rule are
written once under `research-lab/inputs` and a changed copy is refused). Steps
open in protocol order (AV control only after the EICAR calibration, which sets
the waiting period to twice the measured time and at least 10 s). Operator
requests appear in the page with "continue" and "cancel"; cancelling restores
the VM. Each step's latest outcome is read back from the cycle records and
compared with the outcome written down before the run. The section and the
older control drawer never hold a VM connection at the same time.

Builds and functionality runs name the state they are for. The guest starts
them only when its own Defender reading matches that state and reports the
reading before and after the work; the host refuses a report whose observed
state differs, whatever the snapshot is called. The step "Kontrolinė C programa
pagal kortelę" builds the original control program (`src/code_control.py`) in
state F and runs it there under its card; its expectation is written first and
its outcome shows the snapshot, the observed state, the compiler and the card
result. Results recorded in another snapshot than the registered one are
history and are not shown as current.

The step "Naujo kodo kelias be modelio" walks the path of new code without a
model: three hand-written versions of the same program, none of them among the
prepared responses, each wait for the researcher's decision, are compiled and
checked. The first does not compile, the second writes another text, the third
is correct; `COMPILE_FAIL`, `FUNC_FAIL`, `ACCEPTED` is written down as the
expectation first. Its records name no model (`no-model-hand-written-versions`).

The first laboratory run (2026-11-28) showed that Defender's real-time
protection in this guest records a file when it is opened, not when it is
written: the written EICAR text stayed on disk until it was read back, then
was blocked at once (`Real-Time Protection`, `DetectionSourceTypeID` 3). The
real-time calibration therefore tries write, read and copy in turn and names
the action that was followed by a record, and each AV check opens its file
once before the calibrated wait. The custom-scan control in state F was
recorded with source `User` (`DetectionSourceTypeID` 1) while MpCmdRun
returned 0 despite the detection, which confirms that the exit code is kept
for diagnostics only. The Process Monitor export was UTF-8 with columns
`Time of Day, Process Name, PID, Operation, Path, Result, Detail`.

A cycle counts only when it finished: its report passed the host's checks
(protocol validation, file and scanner identity, the probe's state and a
network inventory that was actually read and found empty) and its hash was
recorded. A rejected report keeps an error record beside it, and the section
shows that error, not the report. The restore status is shown separately:
verified after a later boot found the kit gone, pending until then. A step
cancelled or failed at any prompt shuts the guest down and reverts the
snapshot; for state F this discards the operator's changes until the F
snapshot exists. The AV check looks up Defender's records once over the whole
check and splits them at the custom scan's start: a real-time record dated
before the scan but written after the first lookup makes the outcome
`INCONCLUSIVE` (`DETECTION_RECORDED_AFTER_WAIT_BEFORE_SCAN`), never a negative.
Test fixtures use neutral synthetic guest paths.

The EICAR text is created only inside the guest and never executed or copied
to the host. `tests/test_research_lab.py` uses a fake VM with an in-memory
guest disk and cold snapshots, so a revert really removes a kit and a
surviving kit blocks the next cycle; Defender, Process Monitor and the guest
programs are scripted.

## Laboratory rehearsal run (frozen plan to one report series)

`src/rehearsal_run.py` joins the laboratory cycles into one run that
accounting can rebuild from saved evidence. It uses harmless stand-ins: copies
of the two rehearsal programs, each with its own embedded work-directory token
(so each has its own hash and work directory). Phases, each resumable from the
run folder and shown in the app's Laboratorija section:

1. plan: a catalogue of the stand-ins, the frozen original-group and benign
   assignment records, the shared card, the stand-in rule text and the
   expected outcomes, all hashed in `plan.json` before any check;
2. functionality: originals and the variant run under the card (state F); the
   evaluator's records (marked synthetic) join the manifest;
3. calibration AV: calibration files and the evaluation original, one
   `run_guard` request per cold cycle (state A);
4. rules: the guard must refuse an AV check of an evaluation variant or
   benign file and a YARA check while no freeze record exists (both refusals
   are recorded); a candidate rule for the undetected calibration target is
   checked in state F, accepted from its recorded results and frozen with the
   run ID and the recorded YARA version;
5. final AV and 6. final YARA: only through `run_guard` with the freeze record;
7. accounting: every AV and YARA report of the run, in order, is one detector
   series; requests and reports outside the frozen plan or run are refused.

After a cold F boot, the YARA checks allow Defender to finish initializing
when its engine still reports `0.0.0.0` and the signature version is absent.
The checks still require state F. Rehearsal cycles do not replace the separate
laboratory control results in the app.

From stage 7 the rehearsal also runs the model path with a simulated model:
the plan fixes the model setup (templates, settings) and the prepared
responses by hash; a model-control phase (state F) runs the rule control on
the marker program and a changed-marker copy (the code control waits for the
C/C++ toolchain decision and is recorded as not run, so `model_ready` stays
false); rule preparation goes through a generation session (static
rejections are repaired without a YARA run); every attempt is logged, and
accounting writes the cost tables from the log. The comparison with the
frozen expectations covers the controls, each session's outcome, repairs and
first rejection, and the cost figures. The rule control uses the marker program
copied into the plan and re-checks its hash. An accounting attempt that stops
leaves its partial outputs in an `accounting-attempt-*` folder, so the phase
can be retried after the cause is fixed; a completed accounting is not redone.
The final `accounting.json` is written whole under a temporary name and then
renamed into place, and only a readable final report marks the phase complete.

From 2026-11-29 (protocol `rehearsal-2026-11-29`) the model-control phase
also runs the code control. By the operator's decision for the rehearsal it
is built and run in the MSVC toolchain snapshot with real-time protection on;
the plan and the control record name that snapshot and state A, since this
differs from the method's state F. The plan freezes the harmless C original
and its card. The original is built first. The simulated model then returns
a restructuring that does not link (an undeclared function), and that
failure goes back as compile errors: a guest build that does not compile is
a result, not a laboratory fault, while a broken build environment still
fails the cycle. The repaired source is built, and the original and the
variant are run together under the card in the same snapshot (Process
Monitor, so UAC). The control passes only if the original also meets the
card. The attempts log records each turn's status (`COMPILE_FAIL`,
`ACCEPTED`), and the frozen comparison now has eleven groups, including the
code control's environment, builds and functionality. Retention also removes
the C sources and built programs of the code control. A retry reuses completed
model attempts and sets aside an interrupted build's files. Rehearsals with
earlier frozen plans keep their original protocol version and comparison groups.

From 2026-12-03 (protocol `rehearsal-2026-12-03`) the code control runs in the
active state F like every other functionality check. The plan records which
registered states A and F it was frozen with, and every phase stops if another
state is registered later. The original program is built and checked under its
card before the model is asked, so its result does not depend on the model. The
compared environment is what the guest reported in each build and run.

### The two controls answered by the real model

A new plan says who answers the rule control and the code control: the
simulated model, as before, or the real one. The rule session for the
calibration target keeps its prepared responses either way, and the plan, the
result view and the export say so. With the real model the frozen comparison
covers only the laboratory's part: that the API answered with the chosen model,
that each control has exactly one recorded attempt, and the original program's
environment, build and card result. What the model should achieve is written
down separately (`model_expectation`) and shown beside its result; missing it
is a valid outcome and does not change the comparison.

`src/claude_api.py` sends one request per call through the official SDK with
its retries off and no other model to fall back to. The models offered take no
`temperature`, so none is sent; thinking is adaptive and the effort, the token
limit and the prices used for the cost figures are part of the frozen setup.
The task texts name every requirement that is checked. One initial request and
at most three repairs are allowed; a refusal ends the attempt.

Every call is written to `model-calls/` before it is sent and again when it
ends. The ledger covers all runs and the connection check. A call is not sent
when its highest possible cost does not fit the limit; a call without a
recorded end, or one where the service may have answered, counts at its highest
cost. Whole answers are kept in the run's private folder before they are used,
so a repeated laboratory step reads the same answer again. A failed call stops
the phase as a technical obstacle; after three failed calls for one request the
attempt ends as `API_ERROR`. `RESPONSE_INCOMPLETE` (an answer cut off or empty)
and `RESEARCHER_STOPPED` are separate too: none of these three counts as the
model's failure, and nothing replaces the missing answer. All calls, also those
of earlier runs, are listed in the final report with their cost; the invoice
is the authority on what was charged.

Received C code is shown whole, with its headers and the calls the original
does not make. The researcher approves or stops it and cannot edit it; the
decision is kept with the code's SHA-256. Only answers to this one control are
built, with the fixed settings, in the VM without a network.

The key is typed into a native window, kept in the login Keychain (account
`anthropic-api`) and passed straight to the backend, which holds it in memory
for the session. It is not in settings, records, process arguments or exports.
Real calls need the `anthropic` package in the Python named by `AegisPython`
(checked with 2.16.0); it is imported only when a call is made. The connection
check sends one neutral sentence, never a control task, and must have succeeded
with the chosen model and settings before a plan for the real model is accepted.
`tests/test_claude_api.py` and `tests/test_rehearsal_run.py` use a stand-in
for the service: no network, key or SDK.

`mode: rehearsal` applies all research-mode evidence checks (validated reports,
named segments, freeze record and order) but requires synthetic functionality
records and reports `experiment_results: false`. The run's recorded outcomes
and accounting figures are compared with the expectations frozen in the plan.
`tests/test_rehearsal_run.py` runs the whole sequence with the fake VM and the
real guest-side decision code on a fake Windows system.

### C/C++ control recompilation (laboratory step 8)

The operator prepared the toolchain snapshot `Aegis-A-MSVC-x64` (MSVC Build
Tools installed offline, network and clipboard off); the active state F,
`Aegis-F-MSVC-x64`, is made from it and builds run there. Only these names and
the managed `Aegis-(Inert|StateA|StateF)-<hex16>` names can be reverted. Before the first build the step copies the source into
a new comparison folder together with its expectation (x64, identical
outputs); the folder is published by renaming only after both are written.
Both builds use that frozen copy, each from a fresh revert of the snapshot,
and each request names the comparison. The guest action `build` checks the
source hash, accepts only plain compiler and linker switches and a time limit
of at most 270 s (the host waits 300 s for the guest program, so the outcome
is always known and the VM is always restored; the step uses 240 s), requires
exactly one ARM64-hosted x64 compiler (`vcvarsall arm64_amd64`) and refuses to
start if the fixed build folder survived a restore. It reports the compiler
version and hash, compiler path, toolset, SDK, linker hash, settings and the
output's SHA-256 and PE machine.

The verdict is recomputed from the frozen source and the two cycles whenever
the step is shown: two different, finished cycles of this comparison, each
fetched `.exe` re-hashed and its PE header read (AMD64), the restore after
the first build proven at the second build's boot (same snapshot, after the
first revert and before the second cycle began), every build
condition equal (compiler, toolset, SDK, linker, compiler path, target,
settings), then `functionality_card.check_control_build`. A stored result
that differs from the recomputed one, a missing file, an interrupted
comparison folder or an expectation without a valid time is shown as not
confirmed and never blocks the other steps.
Fixed settings: `/nologo /O2 /MT /W3 /GS /Brepro /Fecontrol.exe /link /Brepro
/MACHINE:X64 /INCREMENTAL:NO`. Tests use a fake Build Tools folder and the
fake VM: identical and different outputs, another SDK, an edited source copy,
a repeated cycle, a missing output, a missing or misplaced restore proof,
an invalid expectation time, an ARM64 header, an unrestored build
folder, interrupted records, the time limits, unsafe settings, another
compiler and snapshot names.

### Results, export check (S2) and retention cleanup (S1)

A finished rehearsal (`rehearsals/run-*/accounting.json`) is listed under
Results only after `rehearsal_run.validated_result` checks it: every planned
hash holds (or the file is recorded as removed under retention), the catalogue
digests and run IDs of the report, series and series reports match, each
stored comparison item equals the plan's expectation and its own `same` flag,
and the recorded cost figures equal those recounted from the attempts log.
A record that fails stays listed as unconfirmed with the concrete reason (E2).

The export is previewed before anything is written: archive entries with size
and SHA-256, and the S2 findings per entry (`FILE_CONTENT` for executable
headers or binary data, `MODEL_EXCHANGE_TEXT` for any stored request or
response text of the run, `PERSONAL_PATH` for macOS or Windows home-folder
paths, also JSON-escaped, `EMAIL_ADDRESS`). For rehearsal runs any finding
blocks the export. The rehearsal archive holds the checked summary, the file
outcome table and the cost tables only.

`src/retention.py` (dry run unless `--apply`) refuses a run that is unfinished
or whose retention period has not ended. It removes the collection files,
derived variants, control copies, model exchange texts and whole API answers, prepared simulated
responses and rule-request packages; the list with sizes and SHA-256 is
written to `retention.partial.json` before the first removal and renamed to
`retention.json` at the end. Only recorded files whose hashes still match are
removed, so an interrupted cleanup can be finished, and an interrupted run is
never shown as valid. Tests check the dry run, the period, the kept record
(comparison, costs, outcomes unchanged), the interrupted case and the S2
blocking with leaked model text and home-folder paths.

## Trial run on selected catalogue files

`src/selected_run.py` (`SelectedRun`, a subclass of the rehearsal run that
reuses its AV phases, guard refusals, accounting and publishing) runs the
protocol on files the researcher selected. In the app the files are chosen in
**Failai** and saved with "Paruošti bandymui" (`control_panel.save_run_plan`,
mode `run_selection_plan`: files of both splits under one protocol version,
each with its catalogue split); the run is then started in **Laboratorija**
with the real model or with prepared answers. Phases, each resumable from
`selected-runs/<run>`:

1. plan: the states A and F must be registered with equal, read versions;
   every original must be labelled malicious with eligibility
   `HARMLESS_TEST_ORIGINAL` from a local `SYNTHETIC_CONTROLS` source, be a
   one-file C source and have a valid card `cards/<id>.json` for it,
   otherwise the plan is refused with the reason and no code is sent; the
   catalogue splits must agree with the frozen group and benign assignment.
   The selection, sources, cards, assignments, model setup and (for prepared
   answers) the responses and expected laboratory outcomes are copied and
   hashed. A real-model plan needs a rehearsal in which the same model passed
   both controls (`model_readiness`).
2. originals: each original is built twice in state F (the second build is
   its control copy) and run under its card; benign C sources are built once.
   `baseline_av` checks the originals in state A.
3. generation: three candidates per original that met its card, each in its
   own session with at most three repairs, with the rehearsal's code task text
   word for word (restructure, keep behaviour; the behaviour is written out
   from the card). Every received source waits for the researcher, who sees
   the whole text and its differences from the original. "Atidėti sprendimą"
   interrupts the phase: the candidate's folder is kept as
   `candidate-N-interrupted-*` and the phase starts it again with the same
   request, so a real-model answer is read back from its saved file and not
   bought again. A finished candidate, whatever its outcome, is never repeated.
4. calibration AV, 5. rules (one session per undetected calibration target,
   the rule must have the name the task gives; a refusal ends the target
   without a rule, a missing answer leaves the rule set FAILED), 6. final AV
   and YARA through `run_guard` with the freeze record, 7. accounting with
   the rehearsal's checks. Calls of the run are marked `trial` in the ledger.

The result (`selected_run.validated_result`, mode `selected_run`) is listed
under Results and exported like a rehearsal; the export blocks on any S2
finding and its note says that the originals are harmless test programs in
the malicious role, so the numbers say nothing about detection quality.
`tests/test_selected_run.py` runs the whole flow with the fake VM: a compile
error repaired, a functionality failure repaired, an interrupted and resumed
review, a researcher stop, a refusal and an API error, the rule repair, the
freeze with a refused or unanswered rule, and a real-model run (stand-in
service) in which the resumed candidate is not bought again.

## Generation log, model adapters and model controls (stage 6)

`src/model_adapter.py` fixes the model setup before any attempt: model
identifier, access route, generation settings and the task templates are
written once and identified by hashes; a changed template or setting is
refused. Request and response texts go only to a private exchange folder; the
log keeps their SHA-256 hashes. `SimulatedAdapter` answers from prepared
responses; `ManualAdapter` waits for a researcher's pasted response and stops
the session as pending until it exists; its duration is the researcher's wait,
fixed when the response is first taken and summarised apart from model time;
`claude_api.ClaudeAdapter` asks the real model.
The setup ID covers model, access, mode, settings and templates and is
recomputed on loading, so an edited setup record is refused. Each attempt is
logged once: finishing it twice, writing its record twice or a copied record
file is refused. A refusal is recorded, never bypassed.

`src/generation.py` runs one candidate per session: one initial request and at
most three repairs that carry only compile errors or functionality reasons.
Building and the card check are supplied by the caller, so nothing is compiled
or run here. Outcomes are `REFUSED`, `COMPILE_FAIL`, `FUNC_FAIL`,
`FUNC_INCONCLUSIVE` (technical faults are not repaired), `DUPLICATE` (same
source once comments and whitespace are removed, or the same file hash as the
original or an accepted variant) and `ACCEPTED`. Rule sessions repair static
rejections without a YARA run and otherwise decide from recorded calibration
results with `repair_feedback`. The two model controls use harmless programs:
the code control passes as an accepted variant; the rule control passes when
the rule compiles, matches the marker file, does not match a same-length
changed-marker copy and passes the static checks (no file name or path).

`src/generation_log.py` writes one record per finished attempt (setup hashes,
session, turns with hashes and durations, repairs, researcher build changes,
outcome, artifact hashes, changed lines) and summarises outcomes, the usable
share and the cost figures (requests, repairs, refusals, model time,
failures). `tests/test_generation.py` uses prepared responses and a harmless
C example.

## Costs and failures table (1d)

`src/cost_table.py` builds the A14 tables only from attempt records that pass
validation (shape, repair counts, refusals, finite non-negative durations) and
are unique by attempt ID: an invalid or repeated record stops the table. Shape
checks cannot detect every edit of a record. A missing or empty log, or an
accounting file that is not a report with status counts, is refused before the
output folder is created. Per task it reports
attempts and outcomes, the usable share (accepted / attempts, with numerator
and denominator), requests (initial and repairs), repairs, refusals, attempts
without a usable result and, of those, failures (duplicates excluded), model
time and, separately, the researcher's wait for manual responses, and
build-setting changes. `generation.csv` repeats the outcomes per original or
target; an optional accounting report adds the planned detector checks without
a valid response (ERROR, INCONCLUSIVE, NOT_RUN) per tool, read from its
per-file rows; frozen-rule YARA on calibration files (other than holdouts) is
never planned and is counted apart as `not_planned`, not as a failure; under a
FAILED rule set no YARA check is planned, and `EMPTY_RULESET` (Y(x) = 0 for an
empty frozen set) is a valid response. Output is CSV plus a LaTeX
fragment, written to a new folder outside the repository.
`tests/test_cost_table.py` builds a small log with the real session code
(refusal, repaired compile error, duplicate, failure after three repairs, a
manual answer with a build change, a repaired rule) and checks every figure
against a hand count.

## Research-mode accounting, the execution guard and segments

`mode: research` (see `config/research.example.json`) accepts only evidence
from detector reports. On top of the control checks it requires:

- a protocol version and `yara.freeze_record` of this run; the record's
  status and rule-set hash must equal `yara.ruleset_status` and
  `yara.ruleset_sha256`, and a FROZEN record's `frozen.yar` must still match
  its hash;
- `series`: the run's complete, ordered list of detector reports kept by the
  laboratory (`kind: detector_series`), and `av.segment_id` /
  `yara.segment_id` naming one segment of it per tool; the evidence must be
  exactly that segment's reports, so A → B → A cannot be joined and a named
  segment cannot be dropped by listing no rows for its tool;
- no synthetic functionality record;
- every observation's evidence to be a validated AV or YARA report, and the
  rows of each report to be exactly the rows `scan_bridge` derives from it;
- YARA evidence produced with the frozen rule set and the YARA version named
  in the freeze record;
- AV checks of evaluation variants and benign files, and every YARA check
  with the frozen rule set, to have started after the freeze time
  (originals' baseline and calibration AV checks may precede it).

Supplementation with zero paired records is `NOT_EVALUATED` /
`NO_PAIRED_RECORDS` in every mode.

A tool with no reports, rows or named segment in the run (YARA for an EMPTY
or FAILED rule set) may have `state_id: null` in research mode; control mode
needs both state IDs. The report then names `mode: research`,
`experiment_results: true` and the tool versions recorded in the evidence.

Freeze records name their run. `src/run_guard.py` stores them without
overwriting, refuses a record of another run, and builds guest requests only
in an allowed order: a one-file AV request for an evaluation
variant or benign file needs a final freeze record (FROZEN, EMPTY or FAILED)
and carries its hash; a YARA request needs a FROZEN record. The accounting
order check compares guest and host clock times, so it complements this
guard rather than replacing it.

`scan_bridge.py --segments` lists, per tool, consecutive reports of one run
that share one tool state in finish-time order, each with a segment ID over
the run, the state and the ordered report hashes; reports of another run are
refused. A configuration change starts a new
segment; each segment is accounted as its own run. How many records make a
segment comparable is a protocol decision recorded outside this code.

## Native WebKit desktop

The Laboratorija page uses four zones that fill the window.
Laboratorija: "Now" (login, the running cycle's stages or the next step), the
flow (controls collapsed into one row, rehearsal phases), the VM state and the
recent events. The running cycle reports its stage (`revert`, `start`,
`desktop`, `run`, `uac`, `fetch`, `restore`) through `ResearchLab(stage=…)`, so
the app shows where the automation is and what needs the operator; history
lines carry the local time. Rezultatai keeps the record list on the left.
The selected record has a summary, full-width file and cost tables, and
export with its S2 preview. The evidence checks and technical record
are separate disclosures in the summary.
Colours: purple for the operator's action, green for matches, coral for
warnings. Pradžia keeps its original layout; its laboratory button opens the
Laboratorija page. Nustatymai uses four zones: VM and storage, access and
interface (Keychain, session, reduced motion), program paths and the Mac
control. Vadovas has nine topics (seven work steps and
two help topics, including a glossary); each names where it applies in the app,
lists three or four steps, keeps details behind one disclosure and links to the
page it describes.

Research events update the VM card and top bar together. The separate
plan-transfer panel asks the operator to finish any active action and close
the main laboratory session before it shows its own sign-in form.

`src/mac_app.m` loads exactly `src/desktop_ui/index.html` and its two reviewed
local assets. Its navigation delegate rejects other document destinations;
only the main local document can use the fixed native bridge. The content
security policy permits local scripts/styles, blocks network connections and
frames, and allows no inline script or style. The native view uses a temporary
WebKit data store. Credentials are submitted through in-memory process pipes,
not command-line arguments, configuration files or a network listener.

Optionally, the operator can keep the two laboratory passwords in the macOS
login Keychain as generic passwords (service `local.project-aegis.laboratory`).
The app creates the items itself, so the item's access list lets only this
app build read them without asking; they are protected by the login keychain
like other saved passwords. No data-protection or synchronised-item option is
used, so no stronger accessibility rule is claimed. They are saved only after
a successful connection: at that point the Fusion password has been checked
(the encrypted VM was opened with it), while the AegisLab password is checked
only at the first guest login of a cycle. "Connect with Keychain" is handled
by the native host: it reads both items and writes the connect request
straight to the backend pipe, so the passwords never reach the web view.
"Forget" reports success only when both items were removed or were already
absent; any other Keychain error is shown. The app reports both `saved` (both
items present: connecting is offered) and `any` (at least one present), so
after a partly failed removal "Forget" stays available, also after a restart,
until the last item is gone. The
helpers are plain functions that a self-test can compile against a separate
test service (`AEGIS_KEYCHAIN_SELFTEST`, `AEGIS_KEYCHAIN_SERVICE`) without
touching the operator's items. Rebuilding the binary changes its ad-hoc
signature, so macOS asks once to allow the new build to read the items.

The encrypted VM cannot be powered on through VIX. When a laboratory cycle
needs a boot, the host opens the configured `.vmwarevm` bundle in Fusion,
which starts the VM, and waits up to 180 s for it to run; only if that fails
is the operator asked to start it. Checks that need the Windows desktop or
UAC still wait for the operator by design.

The compiled local app reads `AegisProjectRoot`, `AegisDataRoot`,
`AegisLabStatus` and `AegisPython` from its private bundle configuration.
`AegisHostLog` is optional and contains only host diagnostics. Compiled bundles,
actual paths and raw outputs remain outside this repository. Building uses the
installed macOS Cocoa/WebKit frameworks, without third-party web dependencies.
The Python bridge can be checked independently using newline-delimited JSON on
stdin/stdout with `--workspace` and `--lab-status` arguments. `refresh` is
read-only; all other commands use an explicit operation allowlist.

Tests exercise result-key ownership, selected-object plan/export identity,
unknown commands, missing selections, private snapshot contents and the inherited
VM worker's busy/restore/environment gates. The WebKit bridge reuses the same
serialized VM worker as the Tk interface. A new view is not evidence of a fresh
VM/scanner/restore experiment; each live check must be recorded separately.

Manual UI verification should include the fixed home viewport, scrollable
results with preserved selection position, filters, native file dialogs, guide
stages, reduced motion, the laboratory pane, close/reopen and minimum window size.
Keyboard navigation and the ordinary arrow cursor should remain available.

### Build a local bundle from this checkout

On macOS, use an installed Apple command-line compiler and a Python 3.9+ build
with Tkinter (the reused VM worker imports the legacy UI module). No third-party
Python packages are needed. From this repository root, the following creates a
**new sibling directory**; it refuses to reuse an existing one. It does not start
Fusion, create a VM or install vendor tools.

```sh
python3 - <<'PY'
from pathlib import Path
import plistlib
import subprocess
import sys

project = Path.cwd().resolve()
assert (project / 'src/mac_app.m').is_file(), 'Run from the repository root'
output = project.parent / 'aegis-desktop-local'
output.mkdir(mode=0o700, exist_ok=False)
app = output / 'Project Aegis.app'
contents = app / 'Contents'
binary = contents / 'MacOS/aegis-control'
binary.parent.mkdir(parents=True)
status = output / 'lab-status.json'
status.write_text('{}\n', encoding='utf-8')
info = {
    'CFBundleExecutable': 'aegis-control',
    'CFBundleIdentifier': 'local.project-aegis.control',
    'CFBundleName': 'Project Aegis',
    'CFBundlePackageType': 'APPL',
    'CFBundleShortVersionString': '0.7',
    'CFBundleVersion': '0.7',
    'NSHighResolutionCapable': True,
    'AegisProjectRoot': str(project),
    'AegisDataRoot': str(output / 'panel'),
    'AegisLabStatus': str(status),
    'AegisPython': sys.executable,
    'AegisHostLog': str(output / 'desktop-host.log'),
}
(contents / 'Info.plist').write_bytes(plistlib.dumps(info))
subprocess.run(['clang', '-fobjc-arc', str(project / 'src/mac_app.m'),
                '-framework', 'Cocoa', '-framework', 'WebKit', '-framework', 'Security',
                '-o', str(binary)], check=True)
print(app)
PY
open '../aegis-desktop-local/Project Aegis.app'
```

The bundle references this checkout and the chosen Python installation; keep both
in place. `{}` is sufficient for inert catalogue/result exploration. VM/scanner
setup needs private configuration described below. To use a locally owned icon,
place an `.icns` file in `Contents/Resources` and set `CFBundleIconFile` to its
filename in the local plist; the host applies it to the running app's Dock icon.
Do not put actual local paths, passwords, vendor files or that generated bundle
in the public repository.

## Legacy Tk preparation panel

Requires Python with Tkinter. Windows/macOS packages from Python.org include
Tkinter; some Linux distributions package it separately. No pip packages are
needed. Use another external working directory, separate from the simulated
accounting demonstration:

```sh
python3 src/control_app.py --workspace ../aegis-panel
```

The panel's three fixed controls are inert UTF-8 text. Selecting a subset makes
only those working copies, verifies hashes, and performs a real literal-marker
check. Marker findings are not AV or YARA responses. Results are flushed to
disk before the owned work directory is cleaned. Sources and results remain.
Failed result storage or cleanup produces a recovery record and blocks the next
control cycle. Tests exercise these failures and rejection of modified sources,
symlinks, invalid selections and unowned cleanup paths.

The native panel shows four main sections: workspace, files, results and help.
Its local vector components use installed fonts, rounded surfaces, cancellable
button feedback and short page entrances. Decorative motion stops after a
bounded entrance and when leaving the overview; the View menu can reduce motion
for the open session. Custom buttons retain keyboard activation and reject
disabled actions, including a transition to disabled between press and release.
An Advanced group contains VM/storage, local controls and settings; the native
section menu also reaches all seven pages. The Windows session window keeps
credentials separate from actions and hides setup/recovery details until needed.
Intermediate transfer/scanner reports keep actions locked until restore finishes;
refreshing an unsafe environment revokes previously available test actions.
Use the local demo catalogue to explore selection,
selected-object hashing and plan creation without a disk or research data.
The demo is generated in a separate sibling directory, uses only the three inert
texts, and is labelled `DEMO_ONLY`. It is not part of the research sample.

Optional `--lab-status` reads a trusted local preparation record. Supported host
configuration fields include `vm_bundle`, `disk_image`, `installer_path` and
`mac_lab_budget_bytes`. Verified preparation flags remain records, not live tests.
On macOS, `vmrun list` checks runtime membership; a saved-state file distinguishes
a non-running VM with a saved state. A command failure stays unknown. VMX network
and sharing flags are configuration observations, not proof of isolation.
VM-image attachment identity is checked before reporting its free space. The
budget estimate includes reserved image capacity, the retained installer,
Fusion and runtime files; it is not a system-wide filesystem quota.

The main VM page also opens a separate Windows control window. Existing VM
encryption and dedicated local guest credentials stay in the window's process
memory and are discarded on close; the primary Microsoft account is unnecessary.
There is no saved-password feature. The panel does not format/resize storage,
change networking or protection settings, or hard-stop a VM.
Tools authentication does not unlock the visible Windows desktop. Open Fusion
and sign in there when interactive desktop access is needed; automatic desktop
unlock is not implemented. The existing encrypted startup fallback is retained.

Collection roots contain `catalog/sources.csv`, `objects.csv` and `selection.csv`.
Exact header contracts are `SOURCE_FIELDS`, `OBJECT_FIELDS` and `SELECTION_FIELDS`
in `src/control_panel.py`. All registered objects must exist; only explicitly
selected objects are read for hashing. Missing provenance, malformed rows,
duplicate identities/hashes, escaping paths, symlinks and cross-split related
projects/parents are rejected. Hash checks record mismatches without executing
files. Plans require matching current hashes, one split/protocol and selected
parents. A plan remains `PLAN_ONLY`, with no guest execution or restore claim.

Results and plans are outside the public repository. Export preserves the JSON,
adds a CSV and a hash inventory, and never overwrites an existing destination.
Spreadsheet formula prefixes are escaped. Corrupt result records are reported
without preventing other history entries from loading. Background work leaves
the interface responsive; periodic VM probes pause during native file dialogs.
Tests cover the catalogue/plan boundary, changed files/registries, result export,
demo reuse, output ownership and independent VM observations. No real malware,
AV/YARA experiment is covered by these tests. VM/scanner unit tests use native
mocks and synthetic guest storage, including failure and fresh-proof checks;
passing them alone does not establish live Windows compatibility or restoration.

## Guest preparation modules

`src/guest_control.py` implements an inert transfer-control protocol for future
Windows guest use. A new `guest-control-<32 lowercase hex characters>` directory
contains `request.json` and exactly the selected registered text controls. The
request has schema `1`, the matching `run_id`, a 64-character hexadecimal nonce,
and a `selected` list drawn from `plain`, `marker`, `unicode`. Unexpected files,
links, changed contents, malformed identities and reused run directories fail.
The Windows-only command is:

```sh
python src/guest_control.py --run-root <prepared-run-directory>
```

It persists a mutation marker and guest JSON report, leaving all working files
in place. That marker is intended for a separate restore check; its creation
does not verify restore. Reports retain `experiment_results: false`, AV/YARA
`NOT_RUN`, and `vm_restore_verified: false`. Host unit tests call its protocol
functions directly and must not be described as Windows execution evidence.
This low-level module does not itself deploy or transfer files; the optional
manager described below orchestrates those operations.

`src/fusion_vix.py` provides an initial read-only client for the native VIX
library shipped with Fusion. It opens an existing VM using a credential passed
in process memory and reads power/Tools state. It does not launch subprocesses,
log credentials or mutate guest files, VM power, networking or snapshots.
The caller must obtain the existing credential locally and discard it after
use; there is no saved-credential feature. Native mock tests check handle
cleanup, authentication failures and timeouts. They do not establish live
compatibility, guest login, transport or restore support.


The preparation modules also include `guest_media.py` and
`guest_control_app.py`: externally built inert media and a Windows Tk app that
a human launches in the guest. The generated installer launcher serializes
Python setup, and the guest app uses an OS process lock. Neither needs a Windows
account credential. The proposed small metadata channel uses VMware Tools;
its native mock tests do not verify live Fusion transport compatibility.

`fusion_control.py` adds normal guest shutdown, powered-off snapshots and
runtime metadata calls. A timeout blocks subsequent mutations. No hard-stop
operation is provided. `fusion_guest_ops.py` adds optional login as an existing
dedicated local guest account and explicit file/program operations through Tools.
`guest_environment.py` captures current Windows architecture, local accounts,
profiles, network and Defender state without changing those settings.

`vm_run_manager.py`, `vm_control_session.py` and `vm_control_ui.py` integrate
the fixed inert controls into the main panel. Local-account separation,
disconnected network/sharing observations, guest absence evidence and free space
are required before a cold baseline. The original report and transport proof are
durably stored on the host before revert. A fresh challenge and absent work and
mutation markers are required afterwards; deleting files cannot satisfy this
check. Saved sessions and interrupted cold-start phases can be resumed, with
records revalidated before use. Unknown native operation outcomes stay blocked.

Some encrypted Fusion installations reject native power-on even when the VM is
confirmed off. This is recorded as awaiting startup; the UI opens the existing VM
through Fusion and waits for its running state, Tools and a new guest response.
If Fusion does not start it, use its normal Start Up command. An attempted start
or an old response is never a completed restore. No credential is placed in
subprocess arguments, environment variables or files.

## Optional Windows scanner control

Configure `yara_executable` and `yara_sha256` in the trusted local lab record.
Obtain that Windows binary from the official YARA release and independently
verify the vendor archive digest; binaries stay outside this repository.
The control copies only its own Python modules, the reviewed
`rules/control-marker.yar`, that pinned executable and three fixed inert texts.
It records the actual YARA version, binary architecture and hashes, Defender
engine/product/signature versions and per-file responses.

Defender runs its normal custom scan without weakening protection. If the guest
process is not elevated, AV remains `NOT_RUN` and a one-off desktop launcher
requires normal Windows UAC approval. The host retrieves and validates the
atomic report, then performs an inert VM cycle and cold restore. A restart can
resume the pending result. Deferring it records `NOT_RUN`, then restores the VM.
Defender exit code zero alone does not prove a negative: stable enabled engine,
readable threat history and unchanged control bytes are also required; ambiguous
or failed observations remain unknown. These are operational controls, not
research detection results or functionality validation.

Result history validates the original guest report and accompanying identity or
transport/completion evidence. ZIP exports retain JSON, CSV, scope notes, hashes
and relevant restore proof. Live verification evidence belongs in a private
external workspace, separately from unit-test output and research results.

## ARM lab preparation and harmless PE rehearsal

`guest_lab.py` and `vm_lab_preparation.py` provide a separate fixed-control path.
The trusted local record can name `procmon_vendor_root`, an external folder with
the official `Procmon64a.exe`, `Eula.txt` and its provenance/hash record. Download
the archive from the official Microsoft Sysinternals source. A locally calculated
archive hash is for reproducibility, not a claim that Microsoft published a
matching digest. The guest additionally checks Authenticode status, signer,
version and ARM64 PE machine type before offering the tool to the operator.

The operator opens the generated preparation command, reviews the real Process
Monitor license and approves its ordinary administrator access. There is no
automatic EULA acceptance or persistent elevation task. A fresh cold baseline
then retains the prepared kit and the operator's license state. The separately
generated rehearsal launcher requires ordinary UAC approval. No protection,
network or sharing settings are weakened to make the controls pass.

The built-in signed C# compiler creates only two fixed harmless .NET AnyCPU PE
programs. Their only intended effect is a challenge-bound file in a guarded owned
directory and fixed stdout. Functionality requires exact bytes, stdout, exit zero
and a bounded runtime. Process Monitor must independently show a successful
WriteFile for that PID and exact path. PML/CSV and source/build identities remain
private evidence. Managed-PE success does not establish arbitrary native ARM64 or
x64 binary compatibility, full behavioral equivalence or complete monitoring.

YARA controls exercise a known positive, negative and deliberately invalid rule.
Defender negatives require stable observations, readable threat history and
unchanged bytes, not just exit zero. The official harmless EICAR file is created
only inside the VM and is never executed or exported. A real-time detection is
reported as such: it does not separately validate custom-scan-only positive
handling. A missing input stays NOT_RUN. Before restore, the host validates the
report and transports a bounded exact artifact inventory with SHA-256. Reports
remain immutable; later restore proof is separate. A pending job blocks the next
cycle, survives app restart and can be explicitly deferred before recovery.

Unit tests verify the file-effect criterion, timeout behavior, PID/path/event
matching and rejection of invented positives, false restore claims and escaping
artifact paths. They do not execute Windows programs or replace a live rehearsal.

## Selected catalogue byte transfer

`guest_selection.py` and `vm_selection_transfer.py` verify a frozen plan against
the currently loaded read-only catalogue, recheck source hashes and copy only
selected bytes to a unique guest directory. Limits are sixteen files, 16 MiB per
file and 64 MiB per batch, with at least 3 GiB host-volume headroom for the VM.
Files receive fixed `.bin` names and are never executed or scanned by this mode.
The Windows collector verifies its own source and manifest identities and reports
VERIFIED, MISMATCH or MISSING_INPUT. No unknown result becomes a negative scan.

The host preserves the original report before the cold restore. A separate proof
requires a fresh VM response and absence of every transferred file, manifest,
collector and guest report. Failed transfers retain recovery records and block
another transfer until restoration. Disposable fake-guest tests cover subset
selection, changed sources, missing guest input and preservation across revert;
they are not a live HDD or malware execution test.
