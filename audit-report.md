# Consensus Input-Validation Audit

Audit of amendment votes, transaction admission, and peer-message parsing
in postfiatd at pinned commit
`0085a1ff885d6a446369cf73a4430f75af22be55`
("Merge pull request #50 from postfiatorg/hotfix/upstream-hardening-1.0.9",
2026-10-10). Every finding below is grounded in a pinned source line
verified by `grep -n` on the local checkout, and reproduced or bounded by
a runnable harness in `scripts/` with unedited logs in
`scripts/outputs/`.

Every substantive claim carries one label: [FAKTA] (verified, with a
source and evidence), [ESTIMASI] (a modelled or reported number, never
stated as measured fact), [ANALISIS] (interpretation, never presented as
fact).

## 1. Executive summary

[FAKTA] Three runnable harnesses produce 59 rule checks, 18 threshold
assertions, and 60,000 model-level fuzz iterations (20,000 per model,
seed 20261210), all passing with exit 0. Exit 0 means the two known
findings were reproduced AND no unexpected invariant violation
occurred in any model. Two findings are reproduced by the fuzz
models (F-01, F-02); the remaining six are source-level defects or
divergences confirmed by source-pattern checks in the rule harness,
which asserts the exact pinned line for each defect's root cause
and, where the behaviour is a branch or fee outcome rather than a
single line, the branch or fee pattern itself (F-07 fee branches,
F-08 cluster branch).

| # | Result |
|---|---|
| 1 | 59/59 rule-harness checks pass (`scripts/outputs/rule_harness.log`), each naming the pinned file:line that grounds a claim. |
| 2 | 18/18 threshold-battery assertions pass (`scripts/outputs/threshold_battery.log`): the post-fix rule is max(1, floor(N*67/100)) with strict `>`, except a single validator, which keeps `>=`; at N=10 the fork needs 7 yes-votes where upstream needs 9, and at N=35 the fork needs 24 where upstream needs 29. |
| 3 | Fuzz model 1 records 15,119 duplicate-count observations across 20,000 iterations: duplicate amendment IDs inside one trusted validation are counted once per entry. |
| 4 | Fuzz model 2 reproduces F-01 in 1,202 of 20,000 iterations: a new account with a self-matching key returns success from inside the signer loop, skipping later signers' account/key authorization checks. |
| 5 | Fuzz model 3 finds no peer-message gate violation in 20,000 iterations, and measures the one unbounded loop (F-05): a single `TMHaveTransactions` iterates up to 100,000 hashes in the fuzz corpus with no count cap in the source. |
| 6 | 8 findings, severity-ranked: 2 High (F-01, F-02), 5 Medium (F-03, F-04, F-05, F-06, F-08), 1 Low (F-07). |
| 7 | The peer-message gates that held are inventoried in §6: 64 MB wire cap, declared uncompressed-size cap, unknown-field discard, validation/proposal field checks, endpoint/manifest/object caps, inner-batch relay drop, pseudo-transaction rejection, signature-first admission ordering. |

## 2. Scope and method

Pinned checkout: the local postfiatd checkout at
`0085a1ff885d6a446369cf73a4430f75af22be55`, inspected read-only.
(The pin was moved from `24c5487d` to `0085a1f` on 2026-12-10
because the newer commit is not served by GitHub; see
`integration-decision-record.md`, D-12. No audited source file
differs between the two commits.)
Upstream reference: XRPLF/rippled `develop`,
`include/xrpl/protocol/SystemParameters.h:124`
(`constexpr std::ratio<80, 100> kAmendmentMajorityCalcThreshold;`,
fetched 2026-12-10), and the later local commit `24c5487d`
("Update AmendmentTable boundary tests for the 67% majority
threshold", 2026-11-13), whose message states the fork's post-fix
threshold is 67/100 "not upstream rippled 2.5.0's 80/100". (That
later commit is not served by GitHub; it exists only in the local
checkout. The pinned commit's own message is the PR #50 merge
about the payment-engine overflow backport — see D-12.)

Method: three scripts, standard library only, deterministic (fixed
seed, exact counts, no timing gates).

- `scripts/rule_harness.py` — 59 checks, each a regex over the pinned
  source text. A PASS prints the exact file:line; a FAIL names the
  claim that did not hold. Exit 0 only when every check passes.
- `scripts/threshold_battery.py` — a transliteration of
  `AmendmentSet::computeThreshold` and `AmendmentSet::passes`
  (`AmendmentTable.cpp:326-380`) plus the ratios in
  `SystemParameters.h:83,85`, cross-checked against the boundary
  expectations in the pinned unit tests — at this pin the tests
  still encode the UPSTREAM boundary (`testChangedUNL`:
  "10 validators with 2 voting against won't get majority", i.e.
  8 yes-votes, `AmendmentTable_test.cpp:1007`; the 11-validator
  case gains majority at `:1053`). The battery shows 8 yes-votes
  DO pass under the fork's 67/100 rule, so the pinned test's first
  expectation contradicts the fork's own source: the test suite
  lagged the threshold change (the boundary tests were updated
  only in the later postfiatd commit `24c5487d`, which GitHub does
  not serve). The upstream comparison at
  N=35 is computed locally from the single assumption that upstream
  uses 80/100 (the value fetched from XRPLF/rippled `develop`
  `SystemParameters.h:124` on 2026-12-10).
- `scripts/fuzz_models.py` — three transliterated models (amendment
  votes, transaction admission, peer-message parsing), 20,000 seeded
  iterations each, with a 4-case seed corpus in `scripts/corpus/`.
  The models fuzz the validation RULES as specified in the source;
  they are not a build of the server (see
  `integration-decision-record.md`, decision D-02). Every finding a
  model reports is cross-checked by the rule harness, which asserts
  the same behaviour directly against the C++ source text. Exit 0
  requires the two known findings reproduced AND zero unexpected
  invariant violations: expected finding observations (I1, J1) are
  printed as FINDING; unexpected invariant failures are printed as
  VIOLATION and fail the run.

What was NOT done: no live node was run, no exploit was executed
against a running server, and no amendment was activated anywhere.
Findings are source-level defects and model-level reproductions, not
observed live exploits. See §10 and `claim-evidence-index.md` for the
not-verified list.

## 3. Findings summary

Severity is judged by reachability in the pinned code, the privilege
the attacker needs, and the blast radius if triggered. Latent means
the defective code cannot execute today because the feature that
reaches it is unsupported, but the defect is real in the code that
would run if the feature were re-enabled.

| ID | Severity | Path | Pinned evidence | One-line description |
|---|---|---|---|---|
| F-02 | High | Amendment votes | `AmendmentTable.cpp:281`, `STVector256.cpp:50` | One trusted validator's repeated amendment ID counts once per entry; a single compromised validator can pass an amendment alone. |
| F-01 | High (latent) | Transaction admission | `Transactor.cpp:820` | `checkBatchSign` returns success from inside the signer loop; later signers' account/key authorization is never checked (their cryptographic signatures were already verified in preflight). Latent while `Batch` is unsupported. |
| F-05 | Medium | Peer-message parsing | `PeerImp.cpp:2765` | `TMHaveTransactions` iterates `hashes_size()` with no count cap; one message can force ~1.9M cache lookups. |
| F-08 | Medium | Transaction admission | `PeerImp.cpp:1421-1428, 3096-3098` | Cluster-sourced transactions on a non-validator node skip `checkValidity` and are force-marked Valid (TRUSTED only when the message is not deferred; relay is conditional). |
| F-06 | Medium | Amendment votes | `SystemParameters.h:85` | Post-fix threshold is 67/100 where upstream is 80/100; amendments activate at 7/10 instead of 9/10. |
| F-03 | Medium (latent) | Consensus disputes | `Consensus.h:1866-1867` | `createDisputes` dereferences a `find()` result with no null check; the only guard is an assert that is a no-op when `NDEBUG` is defined. |
| F-04 | Medium | Cross-cutting | `instrumentation.h:35,41` | In the ordinary build (without `ENABLE_VOIDSTAR`), `XRPL_ASSERT` is plain C `assert`: a no-op in any build that defines `NDEBUG` (CMake release builds do); whether the production deployment uses such a build was not verified. |
| F-07 | Low | Peer-message parsing | `PeerImp.cpp:1138-1152, 1286-1321` | Oversize manifest batches (101-500) and messages with malformed endpoints are accepted and only charged a resource fee. |

## 4. Findings

### F-02 — Duplicate amendment IDs in one validation count multiple times (High)

[FAKTA] `TrustedVotes::getVotes`
(`src/xrpld/app/misc/detail/AmendmentTable.cpp:267-285`) counts one
vote per VECTOR ENTRY:

```cpp
for (uint256 const& amendment : validatorVotes.second.upVotes)
{
    ret[amendment] += 1;   // line 281
}
```

[FAKTA] The list it iterates is stored verbatim by `recordVotes`
(line 190: `iter->second.upVotes.assign(choices.begin(),
choices.end());`), where `choices` is the `sfAmendments` field of the
validation. [FAKTA] Deserialisation of that field
(`src/libxrpl/protocol/STVector256.cpp:50`) appends every entry in
order (`mValue.emplace_back(...)`) and the file contains no
sort/unique/dedup step (rule harness A11: pattern `sort|unique|dedup`
absent). [FAKTA] The canonical-order check at the object level
(`src/libxrpl/protocol/STObject.cpp:280,283`) compares FIELD codes
only, not entries inside a vector field, so a repeated amendment ID
inside `sfAmendments` passes canonical-order validation.

[FAKTA] Reproduction: fuzz model 1, 20,000 seeded iterations,
15,119 duplicate-count observations; minimised repro at N=35
(threshold 23, needs 24): one validator listing one amendment 24x
produces votes=24, passes=True
(`scripts/outputs/fuzz_models.log:4-5`). The threshold battery
confirms the arithmetic independently: at N=35 the post-fix rule
needs 24 votes (`scripts/outputs/threshold_battery.log:14,43`).

[ANALISIS] Severity High: the attacker needs one compromised trusted
validator — the same privilege the amendment system already assumes
can be abused for one vote — but the defect amplifies that one vote
by up to 24x at N=35 (7x at N=10, 11x at N=16). Without it, passing
an amendment requires compromising 24 of 35 validators; with it, one
suffices. The 24-hour vote expiry (`AmendmentTable.cpp:172`) does not
mitigate it: the inflated count is recorded from a single fresh
validation.

Remediation: deduplicate per validator before counting — either reject
a validation whose `sfAmendments` contains a repeated ID, or count
each (validator, amendment) pair at most once in `getVotes`
(e.g. count over a per-validator set). Add a unit test with a
validation listing one amendment 24x at N=35 asserting the amendment
does not pass. External comparison: CVE-2018-17144 (Bitcoin Core),
where duplicate inputs inside one transaction were first a
crash-only assert failure and then, after the assert was weakened,
an inflation vector — the same shape (a repeated entry inside one
signed container counted more than once) and the same lesson
(§7).

### F-01 — `checkBatchSign` returns success inside the signer loop (High, latent)

[FAKTA] `Transactor::checkBatchSign`
(`src/xrpld/app/tx/detail/Transactor.cpp:787-830`) iterates the batch
signers and, for a signer whose account does not exist yet and whose
key matches the account, returns success immediately:

```cpp
if (!sleAccount)
{
    if (idAccount != idSigner)
        return tefBAD_AUTH;

    return tesSUCCESS;   // line 820, inside the for loop
}
```

[FAKTA] Every signer after that one is never examined by this
function — its account/key authorization is skipped:
`checkSingleSign` (`Transactor.cpp:833-895`) only asks whether the
signer's key is the account's master key (and not disabled) or its
regular key; it performs no cryptographic signature verification.
[FAKTA] This function does not itself verify signatures at all:
every batch signer's cryptographic signature is verified earlier,
in preflight, by `STTx::checkBatchSign`
(`src/libxrpl/protocol/STTx.cpp:314-325`), which iterates every
signer and fails on any invalid signature, called from
`Batch::preflightSigValidated` (`Batch.cpp:478`). Preflight runs
before preclaim (`Transactor.h:434` dispatches
`preflightSigValidated` at the end of preflight;
`Transactor.cpp:1218` orders the steps "preflight, preclaim, and
doApply"; `Batch::checkSign` at `Batch.cpp:522` is the preclaim
step that calls `Transactor::checkBatchSign`). A cryptographically
forged signature is therefore rejected in preflight and never
reaches the early return. What the early return skips is the
authorization binding: a later signer may present a
cryptographically valid signature under a key that is neither the
account's master key nor its regular key, and `checkBatchSign`
will never notice. [FAKTA] Reproduction: fuzz model 2, 20,000
seeded iterations, 1,202 early-exit observations; minimised
repro: signers `[new account ACC0 with self-matching key, ACC1
existing with a key NOT AUTHORIZED for that account]` returns
SUCCESS (`scripts/outputs/fuzz_models.log:13-14`). The correct loop
shape exists in the same codebase for contrast:
`Batch::preflightSigValidated` (`Batch.cpp:406-498`) requires every
signer to erase one required account and has no early success.

[ANALISIS] Severity High, latent: [FAKTA] the `Batch` amendment is
`Supported::no` (`include/xrpl/protocol/detail/features.macro:51`)
and `fixBatchInnerSigs` is `Supported::no` (line 35), so this code
cannot execute on the pinned build. The defect is nevertheless rated
High rather than Low because the failure mode is an authorization
check that silently passes: if `Batch` is ever re-enabled (the corrected
replacement amendment is under review upstream), the vulnerable code
is the code that runs, and a batch could execute an inner transaction
for a victim account signed with a key the victim never authorized
— the same consequence the February 2026 upstream disclosure
describes ("execute inner transactions on behalf of arbitrary victim
accounts without their private keys").

Remediation: remove the early `return tesSUCCESS` at line 820;
`continue` to the next signer instead (the new-account self-match
authorises only that signer), and return success only after the loop
completes. Add a unit test with a valid first signer followed by a
second signer whose key is not authorized for its account (valid
signature, wrong key) asserting failure. External comparison: the
February 2026 XRPL Batch disclosure (reported 19 Feb 2026, published
26 Feb 2026) describes the same defect class in upstream rippled
3.1.0 — "a loop error in the function that validates batch signers"
— and states the full fix as "removing the early-exit, adding
additional authorization guards, and tightening the scope of the
signing check" (§7). The fork's current containment (marking `Batch`
and `fixBatchInnerSigs` unsupported) matches the upstream emergency
containment in rippled 3.1.1; it is containment, not a fix, and must
not be mistaken for one if the feature is re-enabled.

### F-05 — `TMHaveTransactions` iterates an unbounded hash list (Medium)

[FAKTA] `PeerImp::handleHaveTransactions`
(`src/xrpld/overlay/detail/PeerImp.cpp:2755-2802`) loops over the
whole list with no count cap:

```cpp
for (std::uint32_t i = 0; i < m->hashes_size(); i++)   // line 2765
{
    if (!stringIsUint256Sized(m->hashes(i))) { ... return; }
    uint256 hash(m->hashes(i));
    auto txn = app_.getMasterTransaction().fetch_from_cache(hash);
    ...
    auto obj = tmBH.add_objects();   // one reply object per miss
```

[FAKTA] Each iteration does a cache lookup and, on a miss, allocates
a reply object; the reply is sent if non-empty (line 2800-2801).
[FAKTA] The only size bound is the 64 MB wire cap
(`src/xrpld/overlay/Message.h:34`). [ESTIMASI] A 64 MB message
carries ~1.9M 32-byte hashes (one protobuf bytes field is ~34 bytes:
tag + length + 32 payload bytes), so one message can force on the
order of two million cache lookups plus a reply object per miss.
[FAKTA] The adjacent request path IS capped: `TMGetObjectByHash`
requests are limited to 10,000 objects for transaction-type
requests (`reduce_relay::MAX_TX_QUEUE_SIZE`,
`src/xrpld/overlay/ReduceRelayCommon.h:59`, applied at
`src/xrpld/overlay/detail/ObjectByHashLimits.h:21-27`) and 4,096
for other types (`ObjectByHashLimits.h:15`), with replies capped at
8 MB (`ObjectByHashLimits.h:16`), so this handler is the outlier.
[FAKTA] Measurement: fuzz model 3, 20,000 iterations, largest
single-message hash count 100,000
(`scripts/outputs/fuzz_models.log:23`); the model caps its generated
lists at 100,000, the source caps them at nothing.

[ANALISIS] Severity Medium: any peer can send the message (no trust
needed), the work is per-message and repeatable, and the handler runs
on the job queue, so the cost is CPU/cache pressure and reply
construction rather than a crash. It is a resource-exhaustion vector,
not a correctness bug.

Remediation: cap `hashes_size()` at 10,000
(`reduce_relay::MAX_TX_QUEUE_SIZE`), the cap the adjacent
`TMGetObjectByHash` transaction path already uses (or a documented
multiple of it) and charge `feeMalformedRequest` above the cap,
before the loop. Add a unit test sending a 100,000-hash message
and asserting early rejection.

### F-08 — Cluster-sourced transactions force-marked Valid without a signature check (Medium)

[FAKTA] In `PeerImp::handleTransaction`
(`src/xrpld/overlay/detail/PeerImp.cpp:1411-1428`), a transaction
arriving from a cluster peer on a node with no validation public key
(a non-validator) takes this branch:

```cpp
bool checkSignature = true;
if (cluster())
{
    if (!m->has_deferred() || !m->deferred())
        flags |= HashRouterFlags::TRUSTED;
    // for non-validator nodes only ...
    if (!app_.getValidationPublicKey())
    {
        // For now, be paranoid and have each validator
        // check each transaction, regardless of source
        checkSignature = false;
    }
}
```

[FAKTA] `checkTransaction` (`PeerImp.cpp:3068-3098`) then skips
`checkValidity` entirely on that path:

```cpp
if (checkSignature) { ... checkValidity(...) ... }
else
{
    forceValidity(
        app_.getHashRouter(), stx->getTransactionID(), Validity::Valid);
}
```

[FAKTA] The transaction is then processed
(`PeerImp.cpp:3116-3118`, `processTransaction`); whether it is
relayed is conditional on the outcome and the relay gate in
`NetworkOPs.cpp:1685-1705` (`shouldRelay`, plus applied / queued /
local conditions), so processing here does not by itself prove
relay. [FAKTA] The TRUSTED flag is set only when the message is
not deferred (`PeerImp.cpp:1415-1419`); a deferred cluster
transaction takes the same signature-skip branch without the flag.
[FAKTA] The comment is not implemented backwards: it says
validators should check each transaction, and the code disables
the check exactly for non-validators (`PeerImp.cpp:1421-1428`,
"for non-validator nodes only -- localPublicKey is set for
validators only"). The finding is that non-validator nodes trust
cluster peers' transactions without verification — a
trust-boundary observation, not a contradiction of the comment.

[ANALISIS] Severity Medium: the attacker needs a compromised (or
malicious) cluster peer — cluster membership is operator-configured,
so this is a trust-boundary observation, not an unauthenticated
remote bug. But the consequence inside that boundary is total: an
unsigned or invalidly-signed transaction is admitted and marked
Valid, and may then be relayed subject to the `NetworkOPs` relay
gate, as if verified. The admission path's normal ordering —
signature first, then local checks (`apply.cpp:93,115`) — is bypassed
 wholesale on this branch.

Remediation: verify the signature on the cluster path too, at least
for non-validator nodes (the cost is one verification per
cluster-sourced transaction); or restrict the skip to transactions
already present in the validated ledger. Document the cluster trust
assumption explicitly: a cluster peer is trusted to the same degree
as the node's own signing key.

### F-06 — Post-fix amendment threshold 67/100 vs upstream 80/100 (Medium)

[FAKTA] The fork's post-fix ratio is 67/100
(`include/xrpl/protocol/SystemParameters.h:85`); upstream rippled
`develop` uses 80/100
(`SystemParameters.h:124`, fetched 2026-12-10), and the later
local commit `24c5487d` states the divergence explicitly in its
message ("postfiatd's post-fix majority threshold is 67/100, not
upstream rippled 2.5.0's 80/100"). [FAKTA] The threshold battery measures the consequence:
at N=10 the fork needs 7 yes-votes where upstream needs 9; at N=35
the fork needs 24 where upstream needs 29
(`scripts/outputs/threshold_battery.log:15-18`). The N=35 upstream
figure is computed locally in the battery from the single
assumption that upstream uses 80/100 (same strict `>` rule), not
quoted from the log's N=10 comparison. The pinned unit tests do
NOT encode the 67/100 boundary: at this pin they still state the
upstream boundary — 8 yes-votes of 10 "won't get majority"
(`AmendmentTable_test.cpp:1007`) — but under the fork's 67/100 rule
8 > 6, so that expectation contradicts the fork's own source
(test-suite lag; the boundary tests were updated only in the later
postfiatd commit `24c5487d`, which GitHub does not serve). The
6-of-10 boundary is verified by the threshold battery, not by the
pinned tests: the battery asserts 6 of 10 does not pass, 7 of 10
passes, and 8 of 10 passes — the last of the three being exactly
what the pinned test at `:1007` denies. The later commit's own
message corroborates this: it says the three tests "encode the 80%
boundary and fail in the fix-ON run", naming testChangedUNL
("with 10 validators, 8 yes-votes are already a majority").

[ANALISIS] Severity Medium: this is a deliberate fork choice, not a
coding error, and it is documented in the later commit's message
(`24c5487d`) — but it
lowers the bar for every amendment activation and it compounds F-02:
the duplicate-inflation amplifier needs 24 fabricated votes at N=35
under 67/100, but 29 under 80/100. A lower threshold also narrows
the margin for the 2-week majority hold
(`defaultAmendmentMajorityTime`). No rationale for 67/100 over 80/100
is recorded in the source; the choice should be justified in writing
or reverted to 80/100.

Remediation: either restore 80/100, or record a written rationale
for 67/100 that addresses the F-02 interaction (a single compromised
validator needs fewer fabricated votes at the lower threshold).

### F-03 — `createDisputes` dereferences a `find()` result with no null check (Medium, latent)

[FAKTA] `Consensus::createDisputes`
(`src/xrpld/consensus/Consensus.h:1828-1895`) builds disputed
transactions from set differences:

```cpp
XRPL_ASSERT(
    (inThisSet && result_->txns.find(txId) && !o.find(txId)) ||
        (!inThisSet && !result_->txns.find(txId) && o.find(txId)),
    "ripple::Consensus::createDisputes : has disputed transactions");

Tx_t tx = inThisSet ? result_->txns.find(txId) : o.find(txId);  // 1866
auto txID = tx.id();                                             // 1867
```

[FAKTA] `find` returns a `boost::intrusive_ptr<SHAMapItem const>`
(`src/xrpld/app/consensus/RCLCxTx.h:145-149`), and
`SHAMap::peekItem` returns null (`no_item`) when the key is not
found (`src/xrpld/shamap/detail/SHAMap.cpp:622-623`). [FAKTA]
`RCLCxTx::id()` dereferences the pointer unconditionally
(`RCLCxTx.h:48-51`: `return tx_->key();`). [FAKTA] The only guard
between the lookup and the dereference is the `XRPL_ASSERT` at
1861-1864 — which, per F-04, is a no-op in any build that defines
`NDEBUG` (CMake release builds do). The
type's own documentation prescribes the opposite pattern:
"Since find may not succeed, this returns a `std::shared_ptr<const
SHAMapItem>` rather than a Tx... The generic consensus code uses
the shared_ptr semantics to know whether the find was successful"
(`RCLCxTx.h:139-143`) — but `createDisputes` does not check it.

[ANALISIS] Severity Medium, latent: in the normal path the
differences come from `compare()` on the same two maps, so `find`
should succeed and the null path should be unreachable — which is
why this is a hardening gap, not a demonstrated crash. The risk is
that any disagreement between `compare()` and `find()` (a future
refactor, a mutated set, a corrupted SHAMap node) turns into a null
dereference inside consensus, the most sensitive path in the node.
The March 2026 disclosure (§7) shows this exact class — a disputed
transaction looked up by an ID that is not where claimed — crashing
validators in upstream rippled. This report does NOT claim the pinned
code contains that disclosed bug; it claims the pinned code has the
same unguarded lookup-then-dereference shape, with no runtime check.

Remediation: check the `find()` result for null before constructing
the `Tx` (skip the entry, or log and return), and replace the
assert-only guard with a runtime check. Add a unit test that feeds
`createDisputes` a difference set whose ID is absent from both maps
and asserts no crash.

### F-04 — `XRPL_ASSERT` is plain C `assert` in the ordinary build: a no-op in release builds (Medium, cross-cutting)

[FAKTA] `include/xrpl/beast/utility/instrumentation.h:35,41`:

```cpp
#define ALWAYS_OR_UNREACHABLE(cond, message) assert((message) && (cond))
#define XRPL_ASSERT ALWAYS_OR_UNREACHABLE
```

[FAKTA] This is the ordinary build: the plain-`assert` definitions
are in the `#else` branch (`instrumentation.h:30-39`); with
`ENABLE_VOIDSTAR` defined, `NDEBUG` is a compile error
(`instrumentation.h:25-30`, "Antithesis instrumentation requires
Debug build").

[FAKTA] The header itself documents the semantics (lines 59-64):
"XRPL_ASSERT has similar semantics as C `assert` macro" and "during
fuzzing, the program will continue execution past failed
XRPL_ASSERT". [FAKTA] C `assert` compiles to nothing when `NDEBUG`
is defined. [FAKTA] The build system confirms CMake release builds
define `NDEBUG` (`cmake/RippledCompiler.cmake:19-20`: "CMAKE release
builds already have NDEBUG defined"). Whether the production
deployment runs a release build was not verified in this audit, so
"guards nothing in production" is not claimed as a verified
deployment fact — it is the consequence for any release build.
[FAKTA] The macro is the sole guard in at least three places this
audit examined: `Consensus.h:1861-1864` (F-03),
`AmendmentTable.cpp:273-276` (`getVotes` assumes a timed-out record
has no votes), and `PeerImp.cpp:1336-1338` (`handleTransaction`
input validation).

[ANALISIS] Severity Medium, cross-cutting: every finding whose only
guard is an assert (notably F-03) is unguarded in a release build.
The macro is also the reason the F-02/F-05 classes are silent: no
assert anywhere in the vote-counting or hash-iteration paths fires
on the bad input, because the code never states the invariant.

Remediation: for invariants whose violation can crash the node or
corrupt consensus state, use a runtime check with a defined failure
action (log + drop/return) instead of, or in addition to,
`XRPL_ASSERT`. Audit the remaining `XRPL_ASSERT` uses on consensus
and admission paths for the same pattern; at minimum, F-03's assert
must gain a runtime null check.

### F-07 — Oversize / malformed peer input accepted with only a resource fee (Low)

[FAKTA] Two handlers accept input that a stricter reader would drop,
charging a fee instead:

- Manifests: batches of 101-500 entries pass the limit check
  (`manifestBatchWithinLimits`: count <= 500 and bytes <= 512 KiB,
  `ManifestMessages.h:19-20,29-30`) and are then accepted with
  `feeModerateBurdenPeer` ("oversize") — `PeerImp.cpp:1138-1152`.
  Only batches over 500 / 512 KiB are rejected
  (`feeInvalidData`, "manifest batch limit", lines 1144-1148).
- Endpoints: entries that fail to parse are skipped and counted, the
  peer is charged `feeInvalidData * malformed`, and the valid
  endpoints in the same message are still imported —
  `PeerImp.cpp:1286-1321`, with the explicit comment "Charge the
  peer for each malformed endpoint. As there still may be multiple
  valid endpoints we don't return early." (lines 1311-1312).

[ANALISIS] Severity Low: both behaviours are deliberate, commented,
and fee-throttled — the fee is the rate limiter, and the caps (500
manifests, endpoints rejected at 1024+) bound the per-message work. The residual
risk is that a peer can repeatedly send maximum-size batches at the
cost of a fee, which the resource manager may or may not translate
into disconnection quickly enough; that depends on fee-balance
configuration, which this audit did not measure.

Remediation: none required for correctness. Optional hardening: drop
(rather than fee-and-accept) manifest batches over 100 entries when
the sender's fee balance is already elevated, and drop a
`TMEndpoints` message wholesale when malformed entries exceed a
fixed share of the message. Either change should be measured against
the fee-balance behaviour before adoption.

## 5. Threshold arithmetic

[FAKTA] Transliteration of `AmendmentSet::computeThreshold` /
`passes` (`AmendmentTable.cpp:326-380`), post-fix rule, strict `>`:

| N (trusted) | threshold max(1, floor(N*67/100)) | min passing votes | min passing % |
|---|---|---|---|
| 1 | 1 | 1 | 100.0% |
| 2 | 1 | 2 | 100.0% |
| 3 | 2 | 3 | 100.0% |
| 4 | 2 | 3 | 75.0% |
| 5 | 3 | 4 | 80.0% |
| 6 | 4 | 5 | 83.3% |
| 7 | 4 | 5 | 71.4% |
| 8 | 5 | 6 | 75.0% |
| 9 | 6 | 7 | 77.8% |
| 10 | 6 | 7 | 70.0% |
| 11 | 7 | 8 | 72.7% |
| 16 | 10 | 11 | 68.8% |
| 20 | 13 | 14 | 70.0% |
| 25 | 16 | 17 | 68.0% |
| 35 | 23 | 24 | 68.6% |
| 50 | 33 | 34 | 68.0% |
| 64 | 42 | 43 | 67.2% |

Source: `scripts/outputs/threshold_battery.log:21-37`; assertions
`[PASS]` at lines 1-18, including the pinned-test boundaries (6 of
10 does not pass, 7 of 10 passes) and the test-suite-lag check (8 of
10 passes under 67/100, contradicting the pinned test's expectation
at `AmendmentTable_test.cpp:1007`), and the upstream comparisons (fork
needs 7/10, upstream needs 9/10; fork needs 24/35, upstream needs
29/35).

[ANALISIS] Two properties deserve attention. First, the strict `>`
makes small validator sets unanimous: at N=2 and N=3 every trusted
validator must vote yes (see observation O-1). Second, the
single-validator exception (`passes` keeps `>=` when
`trustedValidations_ == 1`, `AmendmentTable.cpp:372-374`) means a
one-validator network activates any amendment its sole validator
votes for — by design, per the code comment ("One validator is an
exception, otherwise it is not possible to gain majority"), but a
deployment with N=1 has no quorum at all.

## 6. Peer-message gates that held

[FAKTA] The following checks were verified present by the rule
harness and exercised clean by fuzz model 3 (0 gate violations in
20,000 iterations). They are listed so the audit's negative results
are as checkable as its findings.

| Gate | Pinned evidence |
|---|---|
| Wire message cap 64 MB | `Message.h:34` |
| Declared uncompressed size capped below 64 MB before allocation (a small wire payload may still expand to nearly 64 MB) | `ProtocolMessage.h:372-373` |
| Unknown protobuf fields discarded, not relayed | `ProtocolMessage.h:299` |
| `TMValidation` rejected below 50 bytes | `PeerImp.cpp:2439` |
| Peer validations require canonical field order | `PeerImp.cpp:2466` |
| `TMProposeSet` DER signature clamped to 64-72 bytes | `PeerImp.cpp:1793` |
| `TMProposeSet` hashes must be exactly 32 bytes | `PeerImp.cpp:1803` |
| `TMEndpoints` rejected at 1024+ entries (largest accepted: 1023) | `PeerImp.cpp:1277` |
| Manifest batch capped at 500 entries / 512 KiB | `ManifestMessages.h:19-20` |
| `TMGetObjectByHash` capped at 10,000 transaction objects (4,096 other types), replies at 8 MB | `ObjectByHashLimits.h:15,21-27`, `ReduceRelayCommon.h:59` |
| Relay drops transactions carrying `tfInnerBatchTxn` | `PeerImp.cpp:1376` |
| `checkValidity` verifies the signature before local checks | `apply.cpp:93,115` |
| Pseudo-transactions rejected by local checks | `STTx.cpp:842` |
| Inner batch transactions special-cased in `checkValidity` | `apply.cpp:54` |
| Batch signer array size-capped in preflight | `Batch.cpp:436` |
| Disputed-transaction re-apply path is exception-guarded | `RCLConsensus.cpp:652` |
| Transaction-set comparison work bounded at 65536 differences | `RCLCxTx.h:173` |

## 7. External comparison cases

Each case below was verified against its primary source (fetched
2026-12-10) and is used only as a comparison for the defect class,
not as proof that the same bug is present here. Full citations are in
`claim-evidence-index.md`.

### 7.1 February 2026 — XRPL Batch amendment, early-exit in the signer loop

[FAKTA] XRPL Labs disclosure, published 26 Feb 2026 (reported 19 Feb
2026): a critical logic flaw in the signature-validation logic of
the `Batch` amendment in rippled 3.1.0 "allowed an attacker to
execute inner transactions on behalf of arbitrary victim accounts
without their private keys". Root cause: "a loop error in the
function that validates batch signers". The emergency release
rippled 3.1.1 "marks both `Batch` and `fixBatchInnerSigs` as
unsupported, preventing activation", and "[t]he full logic fix
removing the early-exit, adding additional authorization guards, and
tightening the scope of the signing check has been implemented and
is currently under review" as `BatchV1_1`.
Source: https://xrpl.org/blog/2026/vulnerabilitydisclosurereport-bug-feb2026

[ANALISIS] This is the same defect as F-01, in the same function
family, disclosed for upstream rippled. It confirms both the severity
(a loop early-exit in signer validation is critical, not cosmetic)
and the remediation shape (remove the early exit; do not rely on
marking the amendment unsupported as the fix).

### 7.2 March 2026 — XRPL transaction-set handling, disputed-transaction lookup crashes

[FAKTA] XRPL Foundation disclosure, published 23 Mar 2026 (reported
9 Jun 2025, Common Prefix): two liveness vulnerabilities in how
transaction-set disputes are handled, fixed in rippled 3.0.0.
Vulnerability 1: "a compromised validator was able to claim that a
certain transaction could be found in a node in the SHAMap where it
actually was not located. Any validator who received the malicious
transaction set would then crash the moment it tried to look up the
transaction ID using the invalid node ID." Vulnerability 2: a
compromised validator sends a transaction set whose transaction data
is an arbitrary hash; "when a validator would try to perform this
inspection, the invalid data in the transaction set would cause it to
crash" while relaying the disputed transaction. Both required one
compromised UNL validator; crashes could be triggered repeatedly
until the validator was removed from the UNL.
Source: https://xrpl.org/blog/2026/vulnerabilitydisclosurereport-bug-mar2026

[ANALISIS] This is the same code shape as F-03: a disputed
transaction is looked up by ID and then used without a runtime
validity check. It confirms that the dispute path is the right place
to demand a runtime check, and that the threat model (one
compromised validator) is the one upstream treats as realistic. It
does not prove the pinned code contains the disclosed bug: the
disclosed bugs were fixed in rippled 3.0.0, and this audit did not
diff the fork against that fix — see §10.

### 7.3 November 2024 — XRPL node crashes from an unexpected ledger-object type

[FAKTA] XRPL disclosure (reported 25 Nov 2024, rippled 2.0.1-2.2.x):
several nodes crashed and restarted at similar times (13:39 UTC)
after transactions referenced a ledger object of an unexpected type
(e.g. a `PaymentChannelClaim` referencing a trust-line object);
"the network temporarily stopped processing transactions for
approximately 10 minutes"; no funds were lost. Root cause: a January
2024 cache refactor "moved a type check to later in the code", so
"data returned by the caching layer was inconsistent, and could
cause a server to crash if the object type didn't match what was
expected."
Source: https://www.xrpl.build/blog/2025/vulnerabilitydisclosurereport-bug-nov2024

[ANALISIS] Comparison for F-03/F-04: a lookup returning something
other than what the caller assumed, with the check deferred or
absent, crashed nodes network-wide. The November 2024 case turned
on a moved check; F-03 turns on a check that exists only as a
release-disabled assert.

### 7.4 CVE-2018-17144 — Bitcoin Core duplicate inputs

[FAKTA] Bitcoin Core disclosure, 20 Sep 2018: CVE-2018-17144, fixed
in 0.16.3 / 0.17.0rc4, had a denial-of-service component and a
critical inflation vulnerability with the same root cause. In 0.14,
an optimisation skipped the check "that multiple inputs within a
single transaction did not spend the same input twice"; the UTXO
logic "only did so in a sanity check assertion and not with full
error handling", so a duplicate input caused "an assertion failure
and a crash". In 0.15 the assertion was rewritten to check only that
the output exists, so a duplicate input of a previously-created
output no longer crashed — it could "allow a miner to inflate the
supply". The bug was never exploited on mainnet.
Source: https://bitcoincore.org/en/2018/09/20/notice/

[ANALISIS] Comparison for F-02 and F-04 together: a repeated entry
inside one signed container, counted more than once, with an assert
as the only guard. In Bitcoin's case the assert's weakening turned a
crash into silent inflation; in F-02 there is no guard at all on the
count, so the duplicate is silently accepted from the start.

## 8. Observations (not findings)

- **O-1 — Small-N unanimity and the N==1 exception.** The strict
  `>` rule makes N=2 and N=3 require 100% agreement, and N==1
  activates on a single vote (`AmendmentTable.cpp:372-374`,
  threshold battery lines 6-9). Both are documented by-design
  behaviour, not defects; they are recorded here because a test or
  single-validator deployment has no effective quorum.
- **O-2 — Envelope-size fuzz coverage.** The peer-message model
  generates wire envelopes only at 0 bytes or exactly the 64 MB cap,
  so the largest accepted envelope it ever measures is 0 bytes
  (`fuzz_models.log:22`); the K2 invariant (no accepted message at
  or over the cap) is still exercised — every at-cap envelope was
  dropped, 0 violations — but the model does not measure accepted
  sizes just under the cap. See decision D-05.

## 9. Remediation priority

1. **F-02** — deduplicate per-validator amendment votes (or reject
   repeated IDs). Highest priority: reachable now, one compromised
   validator suffices, and it interacts with F-06.
2. **F-01** — remove the early success return in `checkBatchSign`.
   Do this before any re-enablement of `Batch`; the unsupported
   marking is containment, not a fix.
3. **F-05** — cap `TMHaveTransactions` hashes at 10,000, matching the
   adjacent transaction-request cap.
4. **F-03 + F-04** — add a runtime null check in `createDisputes`
   and audit assert-only guards on consensus/admission paths.
5. **F-08** — verify signatures on the cluster path for
   non-validator nodes, or document the cluster trust assumption.
6. **F-06** — justify 67/100 in writing or restore 80/100.
7. **F-07** — optional fee-policy tightening; measure first.

## 10. Limitations and not-verified items

- No live node was run and no exploit was executed against a running
  server. All findings are source-level defects and model-level
  reproductions.
- Whether the March 2026 Common Prefix fixes (rippled 3.0.0) are
  present in the pinned fork's dispute path was not verified by
  diffing; §7.2 is a comparison case, not a claim that the disclosed
  bug is present.
- The ~1.9M-hash capacity of a 64 MB `TMHaveTransactions` is an
  arithmetic estimate (~34 bytes per protobuf bytes entry), not a
  measurement against a live node.
- The 2-week majority hold and the 24-hour vote expiry were not
  modelled against duplicate inflation; the fuzz model does not
  simulate the majority-time window.
- The fee-balance behaviour that bounds F-07 in practice was not
  measured; it depends on operator configuration.
- Whether the production deployment runs a release build (and
  therefore whether `XRPL_ASSERT` guards anything there) was not
  verified; the build system only establishes that CMake release
  builds define `NDEBUG` (`cmake/RippledCompiler.cmake:19-20`).
- The full not-verified list, with one row per unsupported assertion,
  is in `claim-evidence-index.md` §3.
