# Integration Decision Record

Decisions taken while building this audit pack, with the alternatives
considered and what was deliberately not done. Pinned postfiatd
commit: `0085a1ff885d6a446369cf73a4430f75af22be55`.

## D-01 — Pinned-commit choice

Decision: audit exactly one pinned commit
(`0085a1ff885d6a446369cf73a4430f75af22be55`, "Merge pull request #50
from postfiatorg/hotfix/upstream-hardening-1.0.9", 2026-10-10),
verified with `git rev-parse HEAD` on the local checkout before any
work. (Re-pinned from `24c5487d` on 2026-12-10; see D-12.)

Rationale: the commit is the newest FETCHABLE one carrying the
audited source — the threshold arithmetic, the ratios, and every
finding cite a file:line from this commit, and the rule harness
re-asserts those lines on every run. The re-pin changed no audited
source file (see D-12); the only evidence change is the pinned
unit-test boundary expectations, which still encode the upstream
boundary at this pin.

Alternative considered: auditing upstream rippled `develop` instead.
Rejected: the audit's subject is the fork, whose threshold (67/100)
and Batch posture (unsupported) differ from upstream; upstream is
used only as a comparison baseline (§7 of the report, with the live
`SystemParameters.h:124` value fetched 2026-12-10).

## D-02 — Model-level fuzzing instead of building the server

Decision: fuzz transliterated Python models of the three input
paths, not a built `rippled` binary.

Rationale: building the server requires a full C++ toolchain, CMake
configuration, and a multi-minute build, and driving it needs a
running node with crafted peer traffic. The models capture the
validation RULES (the branching logic that decides accept/drop and
the counting arithmetic) in a form that runs in seconds with the
standard library only, deterministically, on any machine. Every
model behaviour is cross-checked by the rule harness, which asserts
the same source patterns the models transliterate — so a drift that
contradicts an asserted pattern fails the harness. That is not a
proof of model equivalence: the harness checks source patterns, not
the models, and a drift in behaviour no check asserts would pass
silently.

What this costs: the models cannot prove a crash in the real binary,
cannot measure real CPU time or memory, and cannot observe behaviour
that lives outside the transliterated rules (e.g. protobuf parsing
edge cases, allocator behaviour under a 64 MB message). Findings are
therefore stated as source-level defects with model-level
reproductions, never as observed live exploits. The one place the
model and the source were found to disagree in wording (the K2
accepted-envelope label) was fixed in the model and is recorded
under D-05.

## D-03 — Harness fixes made during this run (two, both minimal)

Two genuine defects were found in the supplied fuzz script while
running it; both were fixed with a one-line change each and the
suite was re-run to verify. Neither fix changes any model rule or
any pass/fail outcome; both change only what the log prints.

1. **J1 example cap never engaged** (`fuzz_models.py`, model 2).
   The cap filtered on `v[0] == "J1"`, but violation names are
   `"J1 signer skipped by early return"`, so the comparison was
   never true and all 1,202 early-exit observations were printed
   (first run: 1,228-line log). Fixed to `v[0].startswith("J1")`;
   the log now carries the first 3 examples, matching the I1 cap's
   intent. The observation count (1,202) is unchanged.
2. **Accepted-envelope maximum mislabelled** (`fuzz_models.py`,
   model 3). `max_alloc` was updated for every message, but printed
   as "seen in an accepted message". Oversized envelopes are dropped
   by `peer_gate`, so the printed 67,108,864 bytes was never an
   accepted message. Fixed to track accepted messages only; the
   value is now 0, because the model generates envelopes only at 0
   bytes or exactly the 64 MB cap (see O-2 in the report). The K2
   invariant itself (no accepted message at or over the cap) is
   unchanged: 0 violations in 20,000 iterations.

No other harness code was modified. The rule harness and the
threshold battery ran unmodified.

## D-04 — Severity assignments

Severity follows reachability in the pinned code, the privilege the
attacker needs, and blast radius — not the size of the code change.
F-01 is rated High despite being latent (the `Batch` amendment is
unsupported), because the failure mode is an authorization check
that silently passes and the February 2026 upstream disclosure shows the
same defect class was critical in rippled 3.1.0. F-03 is rated
Medium despite being a null dereference in consensus, because the
null path requires `compare()` and `find()` to disagree on the same
maps, which the normal path does not do; the finding is a hardening
gap, and the report says so. F-07 is Low because both behaviours
are deliberate, commented, and fee-throttled.

## D-05 — Corpus: seed cases are documentation, not direct model inputs

Decision: ship `scripts/corpus/amendment_votes.json` (4 cases,
including the minimised F-02 repro) and load it in the fuzz run,
which prints `seed corpus: 4 cases`.

Limitation recorded, not hidden: the model reads the corpus and
counts its cases but generates its inputs from the seeded RNG; the
corpus cases are not fed into the model as direct inputs. Wiring
them in would change the fuzz output and was out of scope for this
pack; the corpus stands as documented seed inputs with stated
expected outcomes, and the F-02 minimised repro is additionally
printed by the model itself on every run
(`fuzz_models.log:5`).

Related limitation: the peer-message model generates wire envelopes
only at 0 bytes or exactly the 64 MB cap, so it never measures an
accepted envelope just under the cap (report observation O-2). The
K2 invariant is still exercised (every at-cap envelope dropped).

## D-06 — What was NOT done, and why

- **No live node, no built binary.** See D-02. A built-binary
  reproduction would strengthen F-03 (crash) and F-05 (CPU cost)
  from source-level to observed, and is the natural follow-up.
- **No upstream diff for the March 2026 fixes.** Whether the
  rippled 3.0.0 Common Prefix fixes are present in the fork's
  dispute path was not verified by diffing; §7.2 of the report is
  a comparison case, and the claim is listed not-verified in
  `claim-evidence-index.md` §3.
- **No fee-balance measurement for F-07.** Whether the resource
  manager translates repeated oversize/malformed fees into
  disconnection quickly enough depends on operator configuration
  and was not measured.
- **No majority-time-window model.** The 2-week majority hold and
  the 24-hour vote expiry were not simulated against duplicate
  inflation; the fuzz model does not simulate the majority-time
  window.
- **No exploit against a running server.** No amendment was
  activated anywhere; no crafted peer traffic was sent to a live
  node.
- **No repository publication in this run.** The pack is delivered
  as files; publication (repo creation, commit, Pages) is a
  separate step performed outside this run.

## D-07 — Log handling and digest verification

Logs in `scripts/outputs/` are reference outputs from the last full
run, regenerated fresh by every `run_all.sh` invocation. Do not
hand-edit a log: re-run. `scripts/outputs/SHA256SUMS` records the
full SHA-256 of the three per-harness logs; `sh run_all.sh
--verify-digests` re-checks them after a run (CI uses this flag).
The reference hashes were produced with the default `--source`
path (`~/workspace/postfiatd-0085a1f`); the rule
harness logs that path home-relative (`~/...`), so a run with a
different source path changes the header line of
`rule_harness.log` and digest verification is only meaningful with
the default layout — `run_all.sh` documents this, and
`fresh-clone-repro.md` instructs the reproducer to use exactly that
layout.

## D-08 — External sources: verified, not assumed

Every external claim in the report was checked against its primary
source on 2026-12-10 (fetched, not recalled): the XRPL February
2026 Batch disclosure, the XRPL March 2026 transaction-set-handling
disclosure, the XRPL November 2024 crash disclosure, the Bitcoin
Core CVE-2018-17144 disclosure, and the upstream 80/100 threshold
in XRPLF/rippled `develop` `SystemParameters.h:124`. URLs are in
`claim-evidence-index.md` §2. Anything that could not be verified
is in the not-verified section there, not in the report body.

## D-09 — Fix round after the Hermes pre-submit review (2026-12-10)

The Hermes review (`HERMES-REVIEW.md`, verdict NEEDS-FIXES) found
six blockers and three should-fix items. Every claim was
re-verified against the pinned checkout with `grep -n` before any
change; all six blockers and all three should-fix items were real.

1. **B1 (F-01):** the "forged signature" language was wrong.
   `STTx::checkBatchSign` (`STTx.cpp:314-325`) verifies every
   signer's cryptographic signature in preflight
   (`Batch.cpp:478`), which runs before preclaim
   (`Transactor.h:434`; `Transactor.cpp:1218`), so a forged
   signature never reaches the early return. What
   `Transactor.cpp:820` skips is later signers' account/key
   authorization (`checkSingleSign`, `Transactor.cpp:833-895`:
   master-key-disabled / regular-key binding). Report, fuzz model
   (`single_sig_valid` renamed `key_authorized`, minimised repro
   reworded), and index rewritten to the authorization framing.
   The defect stays High: an unauthorized key can still execute an
   inner transaction for a victim account if `Batch` is re-enabled.
2. **B2 (F-08):** the comment is not implemented backwards — the
   code disables the check exactly for non-validators
   (`PeerImp.cpp:1421-1428`), consistent with it. TRUSTED is set
   only for non-deferred messages (`PeerImp.cpp:1415-1419`), and
   relay is conditional (`NetworkOPs.cpp:1685-1705`), not proven by
   `processTransaction` (`PeerImp.cpp:3116-3118`). Report and index
   keep only the supported finding (checkValidity skipped +
   forceValidity Valid); new rule check T13 asserts the branch.
3. **B3 (F-05):** transaction-type `TMGetObjectByHash` requests
   use `reduce_relay::MAX_TX_QUEUE_SIZE` (10,000), not 4096
   (`ObjectByHashLimits.h:21-27`; `ReduceRelayCommon.h:59`). The
   comparison and the cap recommendation are now 10,000 in the
   report, the fuzz model, and the index; new rule check P17
   asserts the 10,000 constant. Also fixed: the fuzz model's
   minimised F-05 repro cited `PeerImp.cpp:2760` (the log line) —
   the loop is at 2765.
4. **B4 (fuzz exit contract):** the suite could exit 0 despite
   model violations (`ok3` ignored; models 1/2 returned only
   "finding seen"). Expected finding observations (I1, J1) are now
   printed as FINDING; unexpected invariant failures (I3, I4, J2,
   J3, J4, K1, K2) are VIOLATION and fail the run. Exit 0 now
   requires both known findings reproduced AND zero unexpected
   violations. Proven by fault injection: forcing an I4 or a K2
   violation in a scratch copy exits 1.
5. **B5 (CI digest):** the rule-harness log header embedded the
   absolute checkout path (`/home/hatch/...`), so a different
   runner home changed the log hash. The header now logs the path
   home-relative (`~/workspace/postfiatd-0085a1f`),
   identical on any machine with the default layout. Verified by
   re-running with a different `$HOME` against a symlinked
   checkout: the log hash matches the shipped hash.
6. **B6 (N=35 upstream):** the "upstream needs 29" figure was not
   supported by the cited log lines (they cover N=10 only). The
   threshold battery now computes the N=35 upstream comparison
   locally (threshold 28, need 29) from the single stated
   assumption (upstream 80/100, fetched 2026-12-10); the report
   cites the new battery lines.
7. **Should-fix 1:** new rule checks assert the behaviours the
   scope statement claimed — T13 (F-08 cluster branch), P18
   (F-07 endpoints fee-and-accept), P19 (F-07 manifest oversize
   fee). Rule checks 53 → 58; threshold assertions 15 → 17.
   (Strengthened further in D-10 after the second review showed
   the first versions were match-only anchors.)
8. **Should-fix 2:** `index.html` F-07 now states the 512 KiB
   bound alongside the 101–500 entries.
9. **Should-fix 3:** the F-04 wording is narrowed with build
   evidence — the build system confirms CMake release builds
   define `NDEBUG` (`cmake/RippledCompiler.cmake:19-20`, new rule
   check C10), but whether the production deployment runs a
   release build was not verified, so the report no longer claims
   the assert "guards nothing in production" — it states the
   release-build consequence only, and lists the production
   build type as not verified.

All logs were regenerated from the fixed scripts; `SHA256SUMS`,
the claim-evidence-index hashes and line anchors, and every
count in the report/README/HTML/repro doc were updated to the new
run. No finding was dropped and no severity changed.

## D-10: Second-review fix round (HERMES-REVIEW-2.md, 2026-12-10)

The second pre-submit review confirmed B1–B6 substantively fixed
and the scripts byte-reproducible, but returned NEEDS-FIXES on four
new points (N1–N4). All four were verified against the pinned
source with `grep -n` before fixing; no reviewer claim was taken
on trust.

1. **N1/S1 — coverage guarantee exceeded the new checks:** the
   first T13/P18/P19 were match-only anchors. Mutation tests
   (scratch copies of the source, never the pinned checkout)
   confirmed each passed despite a wrong branch: reversing the
   validator condition still passed T13, replacing endpoint
   import with `return` still passed P18, flipping the fee
   guard to `s <= 100` still passed P19. The checks are now
   strengthened to assert the guards/actions in order:
   T13 asserts `cluster()` AND `!app_.getValidationPublicKey()`
   AND `checkSignature = false` (`PeerImp.cpp:1411-1428`);
   P18 asserts the comment, the fee charge, and the import in
   order (`PeerImp.cpp:1312-1321`); P19 asserts the
   `s > 100` guard, the oversize fee, and continued processing
   via the manifest job (`PeerImp.cpp:1149-1152`); new P20
   asserts the manifest rejection gate
   (`manifestBatchWithinLimits`, `PeerImp.cpp:1144-1148`).
   The same six mutation tests now fail the target check. The
   D-02 model-drift sentence was narrowed: the harness checks
   source patterns, it does not prove model equivalence, and a
   drift in behaviour no check asserts would pass silently.
   Rule checks 58 → 59.
2. **N2 — multisign aside repeated the authorization/signature
   confusion:** the fix-round edit said `Transactor::checkMultiSign`
   "does verify signatures". It does not — `Transactor.cpp:894-1063`
   checks signer-list membership, account/key binding, weights,
   and quorum (no cryptographic verification call). Cryptographic
   multisign verification is preflight work in
   `STTx::checkBatchMultiSign` (`STTx.cpp:555-577`, via
   `multiSignHelper`'s `verify()` call), dispatched from
   `STTx::checkBatchSign` (`STTx.cpp:318-320`). The fuzz model
   predicate was renamed `multi_sig_valid` →
   `multi_sig_authorized` and the comment corrected. The rename
   does not change generated cases (the field is never drawn by
   the generator; it defaults to True), so fuzz counts are
   unchanged: 15,119 duplicate observations, 1,202 early-exit
   observations.
3. **N3 — stale threshold-log citation:** the report cited
   `threshold_battery.log:13,40` for the N=35 result; line 40
   now describes N=10 after the battery expansion. Corrected
   to `:13,42` (line 42 is the N=35 duplicate-inflation line).
4. **N4 — two inherited harness/source-location mismatches:**
   T09 matched the first `signers.size() > maxBatchTxCount`
   expression at `Batch.cpp:120`, which is fee calculation
   (returns `XRPAmount{INITIAL_XRP}` at :124), not the
   rejecting cap. T09 now anchors on the preflight comment
   and asserts the cap at `Batch.cpp:436-440`. T03 matched the
   first `passesLocalChecks` call at `apply.cpp:70`, which is
   the inner-batch branch before ordinary signature
   verification. T03 now asserts the ordinary ordering:
   `checkSign` at :93 before `passesLocalChecks` at :115.
   The report §6 gates row and the claim-evidence-index T09
   row were updated from `Batch.cpp:120` to `Batch.cpp:436`.

All logs were regenerated from the fixed scripts; `SHA256SUMS`,
the claim-evidence-index hashes and line anchors, and every
count in the report/README/HTML/repro doc were updated to the new
run. No finding was dropped and no severity changed.

## D-11: Third-review fix round (HERMES-REVIEW-3.md, 2026-12-10)

The third pre-submit review confirmed N1–N4 fixed and the scripts
byte-reproducible, but returned NEEDS-FIXES on three remaining
points (R1–R3) plus two non-blocking precision notes. All were
verified against the pinned source with `grep -n` before fixing.

1. **R1 — HTML headline total stale:** `index.html` showed
   `75 + 3 models` after P20 took the rule checks to 59; the
   correct aggregate is `76 + 3 models` (59 + 17). Corrected.
   No log regeneration is needed for this display fix — but the
   D-10 closing claim that "every count ... were updated" was
   wrong for this one total, which is why it was missed.
2. **R2 — T09 detected its comment/condition, not rejection:**
   the strengthened T09 pattern ended after the `if` condition.
   The review proved it: replacing only `return
   temARRAY_TOO_LARGE;` at `Batch.cpp:440` with `return
   tesSUCCESS;` still passed all 59 checks. The pattern now
   extends through the log message and the rejecting return
   (`Batch.cpp:435-440`), so the cap's action — not just its
   guard — is asserted. Verified by re-running that mutation
   on a scratch copy: T09 now FAILs.
3. **R3 — decision-record P18 range excluded its import:**
   D-10 cited `PeerImp.cpp:1312-1320`; the import is at 1321
   (`if (!endpoints.empty())` is 1320). Corrected to
   `1312-1321`.
4. **Precision note (endpoints 1024):** `PeerImp.cpp:1277`
   rejects `>= 1024`, so the largest accepted array is 1023.
   The "capped at 1024 entries" wording was changed to
   "rejected at 1024+ entries (largest accepted: 1023)" in the
   P09 harness claim, the report §6 gates row and F-07
   analysis, and the claim-evidence-index. The model and the
   regex already used the correct `>=` comparison.
5. **Precision note (F-04 ENABLE_VOIDSTAR):** the plain-`assert`
   definitions are in the `#else` branch
   (`instrumentation.h:30-39`); with `ENABLE_VOIDSTAR`,
   `NDEBUG` is a compile error (`instrumentation.h:25-30`).
   The F-04 wording is now qualified as "the ordinary build
   (without `ENABLE_VOIDSTAR`)" in the report heading, summary
   row, and analysis, the C05 harness claim, and the index row.

All logs were regenerated from the fixed scripts; `SHA256SUMS`,
the claim-evidence-index hashes and line anchors, and every
count in the report/README/HTML/repro doc were updated to the new
run. No finding was dropped and no severity changed.

## D-12: Re-pin from 24c5487d to 0085a1f (2026-12-10)

The published pack's CI run #1 failed: the pinned commit
`24c5487d9bfc99171380960e4eeb1543a724cfae` is not served by GitHub
(API: "No commit found"; remote HEAD is
`0085a1ff885d6a446369cf73a4430f75af22be55`), so the workflow's
clone+checkout step fails with "fatal: unable to read tree". The
re-pin was verified with `git diff 0085a1f..24c5487d` on the local
checkout: only two files differ — `.github/workflows/pr-check.yml`
(+4 lines) and `src/test/app/AmendmentTable_test.cpp` (+435/-13,
test file only). No audited source file differs; the 67/100 ratio
(`SystemParameters.h:85`) and every finding's root-cause line are
identical at both commits.

One piece of evidence DID change substance: the pinned unit-test
boundary expectations. At `24c5487d` the tests state the 67/100
boundary ("Under postfiatd's 67/100 rule 6 yes-votes do not exceed
the threshold of 6", `AmendmentTable_test.cpp:1178-1179`); at
`0085a1f` they still state the upstream boundary ("10 validators
with 2 voting against won't get majority", i.e. 8 yes-votes,
`:1007`; the 11-validator case gains majority at `:1053`). Under
the fork's 67/100 rule 8 > 6, so the pinned test's first
expectation contradicts the fork's own source — the test suite
lagged the threshold change, and the boundary tests were updated
only in the unfetchable `24c5487d`. The later commit's own message
corroborates the lag: it says the three tests "encode the 80%
boundary and fail in the fix-ON run", naming testChangedUNL ("with
10 validators, 8 yes-votes are already a majority"). The pack now states this
plainly instead of claiming the pinned tests encode the 67/100
boundary:

- Rule-harness checks A15/A16 were reworked to assert the
  `0085a1f` reality (upstream-boundary comment at `:1007`,
  11-validator case at `:1053`).
- The threshold battery gained one assertion (18 total): 8
  yes-votes of 10 DO pass under 67/100 — machine-checking the
  contradiction with the pinned test's expectation. Aggregate
  headline is now `77 + 3 models` (59 + 18).
- The report (§2, §5, F-06), the claim-evidence-index, and the
  battery docstring were rewritten to describe the test-suite lag;
  no finding was dropped and no severity changed.

Two inherited review-4 precision limits were fixed in the same
pass, now that the logs regenerated anyway: the prose shorthand
`floor(N*67/100)` now reads `max(1, floor(N*67/100))` (report §1,
§5, README, HTML), and the P03 / §6 gates wording "no
decompression bomb" now reads "declared uncompressed size capped
below 64 MB before allocation (a small wire payload may still
expand to nearly 64 MB)" — the gate caps the peer-declared size
before allocation (`ProtocolMessage.h:372-373`, allocation at
`:281` sized to the declared value); it does not bound
decompression work or rule out near-cap expansion.

The pinned checkout moved to a separate git worktree,
`~/workspace/postfiatd-0085a1f` (detached HEAD at `0085a1f`); the
original checkout was left untouched on its branch. The harness
default `--source`, the CI clone path, the README/repro commands,
and the reference-log header all now use that path, so
`sh run_all.sh --verify-digests` reproduces the shipped logs
byte-for-byte in CI and locally. All logs were regenerated from
the re-pinned scripts; `SHA256SUMS`, the claim-evidence-index
hashes and line anchors, and every count in the report/README/
HTML/repro doc were updated to the new run.

## D-13: Round-5 review fixes (HERMES-REVIEW-5.md, 2026-12-10)

The round-5 re-review returned NEEDS-FIXES on two re-pin
corrections, plus three inherited evidence weaknesses. All five
were verified against the files before fixing; no finding was
dropped and no severity changed. No log hash changed in this round
(all four shipped logs reproduce byte-for-byte; the fuzz log is
unchanged by the A2 marker).

1. **R5-01 — wrong message attribution:** the report
   (§2, F-06) and the evidence index attributed the quotation
   "postfiatd's post-fix majority threshold is 67/100, not upstream
   rippled 2.5.0's 80/100" to the pinned commit's own message. The
   pinned commit `0085a1f` is the PR #50 merge about the
   payment-engine overflow backport; the quotation is in the later
   local commit `24c5487d`'s message. All four attributions now
   name the later local commit explicitly. The later commit's
   message also corroborates the test-suite lag (it says the three
   tests "encode the 80% boundary and fail in the fix-ON run") and
   is now cited as such in the report and here in D-12.
2. **R5-02 — wrong diff insertion count:** D-12 overstated the
   test-file additions: it quoted the total changed-line count as
   the addition count; `git diff --numstat` is `435/13`.
   Corrected to `+435/-13`.
3. **A1 — observations mislabeled as iterations:** the report
   summary and the evidence index presented the 15,119 observation
   count as a count of affected iterations, but
   the counter increments once per validator with duplicates, so
   15,119 is an observation count across the iterations, not an
   affected-iteration count. Both wordings now read
   "duplicate-count observations across 20,000 iterations". (The
   F-01 figure "in 1,202 of 20,000 iterations" is correct: the
   early-exit counter increments at most once per iteration.)
4. **A2 — vacuous I3 invariant:** the fuzz model's untrusted
   validation carried only generated `A*` amendment IDs, while I3
   checked for `UNTRUSTED-AMENDMENT`, a marker never generated —
   so I3 could never fire. The untrusted validation now carries
   the unique `UNTRUSTED-AMENDMENT` marker. Proven by mutation:
   in a scratch copy, removing the trust gate in `record_votes`
   produced 3,994 I3 violations and exit 1; the unmutated suite
   still exits 0 with an unchanged fuzz log.
5. **A3 — corpus denominators:** `scripts/corpus/amendment_votes.json`
   configured N=35/N=10 trust sets but supplied only 1/3 validation
   records, so the available-vote denominators (and the declared
   outcome for `small-duplicate-does-not-flip`) were wrong when the
   cases were fed to the model. The missing validators now submit
   empty validations, so available equals configured N in every
   case; all four cases were fed to the unchanged model and hold
   their declared outcomes (minimised: available 35, A0=24,
   passes; clean: available 10, 10 votes each; untrusted: A9=0;
   small-duplicate: available 10, A0=4, does not pass). The runner
   loads the corpus and reports its size but does not replay the
   cases; the corrected cases are exercised seeds, as disclosed in
   the evidence index.
