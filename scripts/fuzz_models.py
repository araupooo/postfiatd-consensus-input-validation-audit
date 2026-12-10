#!/usr/bin/env python3
"""Model-level fuzz harnesses for the three consensus input paths.

Each model is a transliteration of the pinned C++ code (commit
0085a1ff885d6a446369cf73a4430f75af22be55) into pure Python, with the
source line cited at every rule. The models fuzz the VALIDATION RULES
as specified in the source; they are NOT a build of rippled (see
integration-decision-record.md, decision D-02). Every finding the
fuzzers report is therefore cross-checked by the rule harness
(rule_harness.py), which asserts the same behaviour directly against
the C++ source text.

Fuzzers are seeded (deterministic): same seed, same output.
Exit code 0: run completed, the two known findings (F-01, F-02)
were reproduced by the models, AND no unexpected invariant
violation occurred. Non-zero: a model crashed, a known finding was
NOT reproduced (model drift), or an unexpected invariant violation
occurred. Expected finding observations (I1 duplicate-count, J1
early-exit) are printed as FINDING, not VIOLATION; only unexpected
invariant failures are VIOLATION, and any of them fails the run.

Usage: python3 fuzz_models.py [--iterations N] [--seed S]
       [--corpus <dir>]
"""

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path

# --------------------------------------------------------------------------
# Shared constants (pinned source)
# --------------------------------------------------------------------------
POST_NUM, POST_DEN = 67, 100          # SystemParameters.h:85
VOTE_EXPIRY_HOURS = 24                # AmendmentTable.cpp:172
MAX_MESSAGE_BYTES = 64 * 1024 * 1024  # Message.h:34 maximiumMessageSize
MAX_MANIFEST_BATCH = 500              # ManifestMessages.h:19
MAX_MANIFEST_BATCH_BYTES = 512 * 1024  # ManifestMessages.h:20
MAX_ENDPOINTS = 1024                  # PeerImp.cpp:1277
MAX_OBJECT_BY_HASH = 4096             # ObjectByHashLimits.h:15
MAX_REPLY_BYTES = 8 * 1024 * 1024     # ObjectByHashLimits.h:16
MIN_VALIDATION_BYTES = 50             # PeerImp.cpp:2439


def threshold(n_trusted: int) -> int:
    # AmendmentTable.cpp:326-342 (post-fix branch)
    return max(1, (n_trusted * POST_NUM) // POST_DEN)


def amendment_passes(votes: int, n_trusted: int) -> bool:
    # AmendmentTable.cpp:360-380 (post-fix: strict >, N==1 keeps >=)
    t = threshold(n_trusted)
    return votes >= t if n_trusted == 1 else votes > t


# --------------------------------------------------------------------------
# Model 1: amendment votes (AmendmentTable.cpp)
# --------------------------------------------------------------------------
class AmendmentVoteModel:
    """Transliteration of TrustedVotes + AmendmentSet (post-fix rules)."""

    def __init__(self, trusted):
        self.trusted = set(trusted)
        # validator -> (upVotes list, timeout hour or None)
        self.state = {v: ([], None) for v in self.trusted}

    def record_votes(self, validations, close_hour):
        # TrustedVotes::recordVotes, AmendmentTable.cpp:153-260
        new_timeout = close_hour + VOTE_EXPIRY_HOURS
        for val in validations:
            signer = val["signer"]
            if signer not in self.state:
                continue  # untrusted: ignored (line ~216)
            self.state[signer] = (list(val["amendments"]), new_timeout)

    def get_votes(self, close_hour):
        # TrustedVotes::getVotes, AmendmentTable.cpp:267-290.
        # NOTE the faithful bug: `ret[amendment] += 1` per VECTOR ENTRY,
        # so duplicates inside one validator's list count multiple times.
        counts = Counter()
        available = 0
        for _v, (up_votes, timeout) in self.state.items():
            if timeout is None:
                continue
            if close_hour > timeout:
                continue  # expired: cleared (lines 243-251)
            available += 1
            for amendment in up_votes:
                counts[amendment] += 1
        return available, counts


def fuzz_amendments(rng, iterations, corpus):
    print("== MODEL 1: amendment votes ==")
    # findings: EXPECTED observations of the known finding (F-02).
    # violations: UNEXPECTED invariant failures (I3, I4) — any of these
    # fails the run (see main()).
    findings = []
    violations = []
    cases = list(corpus.get("amendment_votes", []))
    print(f"seed corpus: {len(cases)} cases")
    n_dup_found = 0
    for it in range(iterations):
        n_validators = rng.choice([1, 2, 3, 4, 5, 10, 16, 35])
        validators = [f"V{i}" for i in range(n_validators)]
        amendments = [f"A{j}" for j in range(rng.randint(1, 4))]
        model = AmendmentVoteModel(validators)
        validations = []
        for v in validators:
            if rng.random() < 0.15:
                continue  # validator silent this round
            # Build an amendment list: usually unique, sometimes duplicated
            lst = []
            for a in amendments:
                if rng.random() < 0.5:
                    lst.append(a)
                    if rng.random() < 0.08:
                        # duplicate injection (the F-02 shape)
                        lst.extend([a] * rng.randint(1, 25))
            validations.append({"signer": v, "amendments": lst})
        # Occasionally an untrusted validator tries to vote. It carries
        # the unique UNTRUSTED-AMENDMENT marker (besides the generated
        # A* ids) so invariant I3 below genuinely tests that untrusted
        # votes are never counted: any counting of untrusted votes
        # would put the marker in `counts`.
        if rng.random() < 0.2:
            validations.append(
                {"signer": "UNTRUSTED",
                 "amendments": amendments + ["UNTRUSTED-AMENDMENT"]})
        model.record_votes(validations, close_hour=100)
        available, counts = model.get_votes(close_hour=100)
        # Invariant I1: one validator contributes at most 1 vote per amendment.
        # I1 is the EXPECTED F-02 observation (duplicate-count), not an
        # unexpected failure: it goes to `findings`, never to `violations`.
        for v in validators:
            up = dict(model.state)[v][0]
            per = Counter(up)
            for a, c in per.items():
                if c > 1 and counts[a] > 0:
                    n_dup_found += 1
                    if len(findings) < 3:
                        findings.append(
                            ("I1 duplicate-count", {
                                "validators": n_validators,
                                "validator": v,
                                "amendment": a,
                                "copies_in_one_validation": c,
                                "counted_votes": counts[a],
                                "available": available,
                                "threshold": threshold(available),
                                "passes": amendment_passes(
                                    counts[a], available),
                            }))
                    break
        # Invariant I3: untrusted never counted. The untrusted
        # validation carries the unique UNTRUSTED-AMENDMENT marker, so
        # this check fires if untrusted votes are ever counted.
        if counts.get("UNTRUSTED-AMENDMENT", 0) != 0:
            violations.append(("I3 untrusted counted", {}))
        # Invariant I4: expiry — re-check at hour 100+25 (past 24h)
        _av2, counts2 = model.get_votes(close_hour=125)
        if counts2:
            violations.append(("I4 expired votes kept", dict(counts2)))
    print(f"iterations: {iterations}")
    print(f"duplicate-count observations: {n_dup_found}")
    # Minimised repro for F-02: smallest duplicate count that flips an
    # outcome for N=35 (needs 24 votes; one validator alone).
    need = 24
    print(f"minimised F-02 repro: N=35, threshold={threshold(35)}, "
          f"one validator listing one amendment {need}x -> "
          f"votes={need}, passes={amendment_passes(need, 35)} "
          f"(a single compromised trusted validator passes it alone)")
    for name, detail in findings:
        print(f"FINDING {name}: {json.dumps(detail, sort_keys=True)}")
    for name, detail in violations:
        print(f"VIOLATION {name}: {json.dumps(detail, sort_keys=True)}")
    print(f"MODEL 1: {'F-02 REPRODUCED' if n_dup_found else 'F-02 NOT FOUND'}"
          f"; unexpected violations: {len(violations)}")
    return n_dup_found > 0, len(violations)


# --------------------------------------------------------------------------
# Model 2: transaction admission (apply.cpp / STTx.cpp / Transactor.cpp)
# --------------------------------------------------------------------------
def passes_local_checks(tx):
    # STTx.cpp:829-855 (passesLocalChecks): memo, account field,
    # pseudo-tx, MPT amount, raw-transaction checks.
    if not tx.get("memo_ok", True):
        return False, "memo"
    if not tx.get("account_ok", True):
        return False, "account field"
    if tx.get("is_pseudo", False):
        return False, "pseudo transaction"
    if tx.get("has_mpt_amount", False):
        return False, "MPT amount"
    if not tx.get("raw_tx_ok", True):
        return False, "raw transaction"
    return True, ""


def check_validity(tx):
    # apply.cpp:44-120 (checkValidity), simplified to the decision shape:
    # inner-batch txs have their own branch; otherwise signature first,
    # then local checks. Returns (Validity, reason).
    if tx.get("is_inner_batch", False):
        if tx.get("has_signature_fields", False):
            return "SigBad", "inner batch tx carries signature fields"
        ok, reason = passes_local_checks(tx)
        return ("Valid", "") if ok else ("SigGoodOnly", reason)
    if not tx.get("sig_valid", False):
        return "SigBad", "bad signature"
    ok, reason = passes_local_checks(tx)
    return ("Valid", "") if ok else ("SigGoodOnly", reason)


def check_batch_sign(signers, ledger):
    # Transactor::checkBatchSign, Transactor.cpp:787-830 — FAITHFUL,
    # including the early `return tesSUCCESS` at line 820.
    #
    # NOTE (finding F-01, corrected): this function checks key
    # AUTHORIZATION, not cryptographic signatures. `checkSingleSign`
    # (Transactor.cpp:833-895) only asks whether the signer's key is
    # the account's master key (and not disabled) or its regular key;
    # it performs no signature verification. Every signer's
    # cryptographic signature is verified earlier, in preflight, by
    # STTx::checkBatchSign (STTx.cpp:314-325), called from
    # Batch::preflightSigValidated (Batch.cpp:478), which runs before
    # preclaim (Transactor.h:434; Transactor.cpp:1218). The early
    # return therefore skips later signers' AUTHORIZATION, not their
    # signature verification: a later signer may present a
    # cryptographically valid signature under a key that is neither
    # the account's master nor regular key, and this function never
    # notices. The model field is therefore `key_authorized`, not
    # "signature valid". The multi-sign path (no signing pubkey)
    # keeps `multi_sig_authorized`: Transactor::checkMultiSign
    # (Transactor.cpp:894-1063) checks signer-list membership,
    # account/key binding, weights, and quorum — authorization
    # and quorum, not cryptographic verification. Cryptographic
    # multisign verification is preflight work, in
    # STTx::checkBatchMultiSign (STTx.cpp:555-577, via
    # multiSignHelper's verify() call) dispatched from
    # STTx::checkBatchSign (STTx.cpp:318-320).
    for signer in signers:
        account = signer["account"]
        if not signer.get("has_signing_pubkey", True):
            # multi-sign path: authorization/quorum checked, fail fast
            if not signer.get("multi_sig_authorized", True):
                return "BAD_AUTH"
            continue
        id_signer = signer["key_account"]
        sle = ledger.get(account)  # None => account does not exist yet
        if sle is None:
            if account != id_signer:
                return "BAD_AUTH"
            return "SUCCESS"  # <-- F-01: exits the loop, skips later signers
        if not signer.get("key_authorized", True):
            return "BAD_AUTH"
    return "SUCCESS"


def preflight_sig_validated(signers, required):
    # Batch::preflightSigValidated, Batch.cpp:406-498 — the CORRECT loop:
    # every signer must erase one required account; no early success.
    remaining = set(required)
    seen = set()
    for signer in signers:
        account = signer["account"]
        if account in seen:
            return "REDUNDANT"
        seen.add(account)
        if account not in remaining:
            return "BAD_SIGNER"
        remaining.discard(account)
    return "SUCCESS" if not remaining else "BAD_SIGNER"


def fuzz_tx_admission(rng, iterations, corpus):
    print("== MODEL 2: transaction admission ==")
    # findings: EXPECTED observations of the known finding (F-01).
    # violations: UNEXPECTED invariant failures (J2, J3, J4) — any of
    # these fails the run (see main()).
    findings = []
    violations = []
    n_early_exit = 0
    for it in range(iterations):
        # --- random single-tx validity ---
        tx = {
            "sig_valid": rng.random() < 0.8,
            "memo_ok": rng.random() < 0.95,
            "account_ok": rng.random() < 0.95,
            "is_pseudo": rng.random() < 0.05,
            "has_mpt_amount": rng.random() < 0.03,
            "raw_tx_ok": rng.random() < 0.97,
            "is_inner_batch": rng.random() < 0.1,
            "has_signature_fields": rng.random() < 0.2,
        }
        validity, _reason = check_validity(tx)
        # Invariant J2: inner-batch txs are never Valid via relay path
        if tx["is_inner_batch"] and validity == "Valid" and \
                tx["has_signature_fields"]:
            violations.append(("J2 inner-batch with sig fields valid", tx))
        # Invariant J3: pseudo-txs never Valid
        if tx["is_pseudo"] and validity == "Valid":
            violations.append(("J3 pseudo-tx valid", tx))
        # Invariant J4: bad signature never Valid
        if not tx["sig_valid"] and not tx["is_inner_batch"] \
                and validity == "Valid":
            violations.append(("J4 bad signature valid", tx))

        # --- random batch signer arrays ---
        n_signers = rng.randint(0, 4)
        signers = []
        ledger = {}
        for i in range(n_signers):
            account = f"ACC{i}"
            exists = rng.random() < 0.6
            if exists:
                ledger[account] = {"exists": True}
            signers.append({
                "account": account,
                "has_signing_pubkey": True,
                "key_account": account if rng.random() < 0.8
                else f"OTHER{i}",
                # key_authorized: is this key the account's master key
                # (not disabled) or its regular key (checkSingleSign)?
                # A cryptographically valid signature under an
                # unauthorized key is exactly the F-01 shape.
                "key_authorized": rng.random() < 0.85,
            })
        verdict = check_batch_sign(signers, ledger)
        # Invariant J1: a later signer whose key is NOT AUTHORIZED for
        # its account must never yield SUCCESS. Detect the early-exit
        # shape: signer[0] is a new account with a self-matching key,
        # and some later signer is unauthorized. J1 is the EXPECTED
        # F-01 observation: it goes to `findings`, never to
        # `violations`.
        if verdict == "SUCCESS" and n_signers >= 2:
            first = signers[0]
            first_is_new_self = (
                first["account"] not in ledger
                and first["key_account"] == first["account"])
            later_invalid = any(
                (s["account"] in ledger
                 and not s.get("key_authorized", True))
                or (s["account"] not in ledger
                    and s["key_account"] != s["account"])
                for s in signers[1:])
            if first_is_new_self and later_invalid:
                n_early_exit += 1
                if len([v for v in findings
                        if v[0].startswith("J1")]) < 3:
                    findings.append(("J1 signer skipped by early return", {
                        "signers": signers,
                        "ledger_accounts": sorted(ledger),
                        "verdict": verdict,
                    }))
    print(f"iterations: {iterations}")
    print(f"early-exit observations: {n_early_exit}")
    print("minimised F-01 repro: signers=[new account ACC0 with "
          "self-matching key, ACC1 existing with a key NOT AUTHORIZED "
          "for that account (neither master nor regular key)] -> "
          "check_batch_sign returns SUCCESS; the later signer's "
          "authorization is never checked (Transactor.cpp:820 returns "
          "inside the loop; the cryptographic signature was already "
          "verified in preflight by STTx::checkBatchSign)")
    for name, detail in findings:
        print(f"FINDING {name}: {json.dumps(detail, sort_keys=True)}")
    for name, detail in violations:
        print(f"VIOLATION {name}: {json.dumps(detail, sort_keys=True)}")
    print(f"MODEL 2: {'F-01 REPRODUCED' if n_early_exit else 'F-01 NOT FOUND'}"
          f"; unexpected violations: {len(violations)}")
    return n_early_exit > 0, len(violations)


# --------------------------------------------------------------------------
# Model 3: peer-message parsing (PeerImp.cpp / ProtocolMessage.h)
# --------------------------------------------------------------------------
def peer_gate(msg):
    """Returns (verdict, fee_reason). verdict in {accept, drop}.

    Transliteration of the onMessage gates in PeerImp.cpp and the
    size gates in ProtocolMessage.h (invokeProtocolMessage).
    """
    mtype = msg["type"]
    if msg.get("wire_bytes", 0) >= MAX_MESSAGE_BYTES or \
            msg.get("uncompressed_bytes", 0) >= MAX_MESSAGE_BYTES:
        return "drop", "message_size"
    if mtype == "MANIFESTS":
        n = msg.get("count", 0)
        if n == 0:
            return "drop", "empty"
        if n > MAX_MANIFEST_BATCH or \
                msg.get("bytes", 0) > MAX_MANIFEST_BATCH_BYTES:
            return "drop", "manifest batch limit"
        if n > 100:
            return "accept", "oversize fee"
        return "accept", ""
    if mtype == "ENDPOINTS":
        if not msg.get("tracking_converged", True) or \
                msg.get("version", 2) != 2:
            return "drop", "not converged / version"
        if msg.get("count", 0) >= MAX_ENDPOINTS:
            return "drop", "endpoints too large"
        malformed = msg.get("malformed", 0)
        if malformed:
            return "accept", f"{malformed} malformed endpoints"
        return "accept", ""
    if mtype == "TRANSACTION":
        if msg.get("raw_empty", False) or msg.get("raw_garbage", False):
            return "drop", "tx invalid"
        if msg.get("inner_batch_flag", False):
            return "drop", "inner batch txn"
        if msg.get("known_tx", False):
            return "drop", "known bad/duplicate"
        if msg.get("expired", False):
            return "drop", "expired tx"
        return "accept", ""
    if mtype == "PROPOSE":
        sig = msg.get("sig_len", 68)
        if not (64 <= sig <= 72) or not msg.get("key_secp256k1", True):
            return "drop", "signature can't be longer than 72 bytes"
        if not msg.get("hashes_32_bytes", True):
            return "drop", "bad hashes"
        if not msg.get("trusted", True) and \
                msg.get("relay_untrusted", 0) == -1:
            return "drop", "untrusted proposal"
        if msg.get("duplicate", False):
            return "drop", "duplicate"
        return "accept", ""
    if mtype == "VALIDATION":
        if msg.get("bytes", 100) < MIN_VALIDATION_BYTES:
            return "drop", "too small"
        if not msg.get("canonical_order", True):
            return "drop", "not canonical order"
        if not msg.get("current", True):
            return "drop", "not current"
        if msg.get("duplicate", False):
            return "drop", "duplicate"
        return "accept", ""
    if mtype == "GET_OBJECTS":
        limit = (10000 if msg.get("obj_type") == "TRANSACTIONS"
                 else MAX_OBJECT_BY_HASH)
        if msg.get("objects", 0) > limit:
            return "drop", "object limit"
        return "accept", ""
    if mtype == "HAVE_TRANSACTIONS":
        # PeerImp.cpp:2736-2804: NO count cap on hashes_size(); the loop
        # below is the faithful shape (finding F-05).
        bad = 0
        for h in msg.get("hashes", []):
            if h != 32:
                return "drop", "hash size"
            bad += 1
        return "accept", f"hashes iterated: {bad}"
    if mtype == "TRANSACTIONS":
        for _ in msg.get("transactions", []):
            pass
        return "accept", ""
    return "drop", "unknown type"


def fuzz_peer_messages(rng, iterations, corpus):
    print("== MODEL 3: peer-message parsing ==")
    violations = []
    max_hash_iter = 0
    max_alloc = 0
    for it in range(iterations):
        mtype = rng.choice([
            "MANIFESTS", "ENDPOINTS", "TRANSACTION", "PROPOSE",
            "VALIDATION", "GET_OBJECTS", "HAVE_TRANSACTIONS", "TRANSACTIONS",
        ])
        msg = {"type": mtype}
        if mtype == "MANIFESTS":
            msg["count"] = rng.choice(
                [0, 1, 50, 100, 101, 499, 500, 501, 2000])
            msg["bytes"] = rng.choice(
                [0, 1024, 512 * 1024, 512 * 1024 + 1, 2 * 1024 * 1024])
        elif mtype == "ENDPOINTS":
            msg["count"] = rng.choice([0, 10, 1023, 1024, 5000])
            msg["version"] = rng.choice([1, 2, 2, 2])
            msg["tracking_converged"] = rng.random() < 0.9
            msg["malformed"] = rng.choice([0, 0, 1, 5])
        elif mtype == "TRANSACTION":
            msg["raw_garbage"] = rng.random() < 0.2
            msg["inner_batch_flag"] = rng.random() < 0.1
            msg["known_tx"] = rng.random() < 0.2
            msg["expired"] = rng.random() < 0.1
        elif mtype == "PROPOSE":
            msg["sig_len"] = rng.choice([0, 63, 64, 68, 72, 73, 200])
            msg["key_secp256k1"] = rng.random() < 0.9
            msg["hashes_32_bytes"] = rng.random() < 0.9
            msg["trusted"] = rng.random() < 0.5
            msg["relay_untrusted"] = rng.choice([-1, 0, 1])
            msg["duplicate"] = rng.random() < 0.2
        elif mtype == "VALIDATION":
            msg["bytes"] = rng.choice([0, 10, 49, 50, 51, 1000])
            msg["canonical_order"] = rng.random() < 0.9
            msg["current"] = rng.random() < 0.9
            msg["duplicate"] = rng.random() < 0.2
        elif mtype == "GET_OBJECTS":
            msg["obj_type"] = rng.choice(["TRANSACTIONS", "LEDGER"])
            msg["objects"] = rng.choice([0, 100, 4096, 4097, 20000])
        elif mtype == "HAVE_TRANSACTIONS":
            n = rng.choice([0, 1, 100, 4096, 100000])
            msg["hashes"] = [32] * n
            if rng.random() < 0.1 and n:
                msg["hashes"][rng.randrange(n)] = 31
        elif mtype == "TRANSACTIONS":
            msg["transactions"] = [None] * rng.choice([0, 1, 10, 500])
        # Occasionally wrap in an oversized wire envelope
        if rng.random() < 0.05:
            msg["wire_bytes"] = MAX_MESSAGE_BYTES
        if rng.random() < 0.05:
            msg["uncompressed_bytes"] = MAX_MESSAGE_BYTES

        verdict, fee = peer_gate(msg)
        # Invariant K1: malformed inputs are never accepted.
        malformed = (
            msg.get("wire_bytes", 0) >= MAX_MESSAGE_BYTES
            or msg.get("uncompressed_bytes", 0) >= MAX_MESSAGE_BYTES
            or (mtype == "MANIFESTS" and (
                msg.get("count", 0) == 0
                or msg.get("count", 0) > MAX_MANIFEST_BATCH
                or msg.get("bytes", 0) > MAX_MANIFEST_BATCH_BYTES))
            or (mtype == "ENDPOINTS" and (
                msg.get("count", 0) >= MAX_ENDPOINTS
                or msg.get("version", 2) != 2))
            or (mtype == "TRANSACTION" and (
                msg.get("raw_garbage", False)
                or msg.get("inner_batch_flag", False)))
            or (mtype == "PROPOSE" and (
                not (64 <= msg.get("sig_len", 68) <= 72)
                or not msg.get("hashes_32_bytes", True)))
            or (mtype == "VALIDATION" and (
                msg.get("bytes", 100) < MIN_VALIDATION_BYTES
                or not msg.get("canonical_order", True)))
            or (mtype == "GET_OBJECTS" and (
                msg.get("objects", 0) > MAX_OBJECT_BY_HASH
                and msg.get("obj_type") != "TRANSACTIONS"))
            or (mtype == "HAVE_TRANSACTIONS" and any(
                h != 32 for h in msg.get("hashes", [])))
        )
        if malformed and verdict == "accept":
            violations.append(("K1 malformed accepted", msg))
        # Invariant K2: allocation bounded by the 64 MB cap.
        # max_alloc tracks ACCEPTED messages only, matching the label
        # printed below; oversized messages are dropped by peer_gate.
        alloc = max(msg.get("wire_bytes", 0),
                    msg.get("uncompressed_bytes", 0))
        if verdict == "accept":
            max_alloc = max(max_alloc, alloc)
        if verdict == "accept" and alloc >= MAX_MESSAGE_BYTES:
            violations.append(("K2 oversized accepted", msg))
        # Invariant K4 (measurement): HAVE_TRANSACTIONS hash loop is
        # unbounded in the source; record the largest iteration count.
        if mtype == "HAVE_TRANSACTIONS":
            max_hash_iter = max(max_hash_iter, len(msg.get("hashes", [])))
    print(f"iterations: {iterations}")
    print(f"max wire/uncompressed bytes seen in an accepted message: "
          f"{max_alloc} (cap {MAX_MESSAGE_BYTES})")
    print(f"max HAVE_TRANSACTIONS hash iterations in one message: "
          f"{max_hash_iter} (no count cap in source; cf. 10000 cap on "
          f"TMGetObjectByHash transaction requests, 4096 for other types)")
    print("minimised F-05 repro: one TMHaveTransactions with 100000 "
          "hashes -> the handler iterates all of them (PeerImp.cpp:2765) "
          "before replying; a 64 MB message carries ~2M hashes")
    for name, detail in violations:
        print(f"VIOLATION {name}: {json.dumps(detail, sort_keys=True)}")
    print(f"MODEL 3: {'no gate violations' if not violations else 'VIOLATIONS FOUND'}"
          f"; unexpected violations: {len(violations)}")
    return not violations, len(violations)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=20261210)
    ap.add_argument("--corpus", default="corpus")
    args = ap.parse_args()
    corpus = {}
    cdir = Path(args.corpus)
    if cdir.is_dir():
        for f in sorted(cdir.glob("*.json")):
            try:
                corpus[f.stem] = json.loads(f.read_text())
            except Exception as e:  # noqa: BLE001 - report and continue
                print(f"corpus: could not load {f}: {e}")
    else:
        print(f"corpus: directory {cdir} not found, continuing with "
              f"generated inputs only")
    rng = random.Random(args.seed)
    ok1, u1 = fuzz_amendments(rng, args.iterations, corpus)
    print()
    ok2, u2 = fuzz_tx_admission(rng, args.iterations, corpus)
    print()
    ok3, u3 = fuzz_peer_messages(rng, args.iterations, corpus)
    print()
    print(f"FUZZ: model1(F-02)={'REPRODUCED' if ok1 else 'NOT FOUND'} "
          f"model2(F-01)={'REPRODUCED' if ok2 else 'NOT FOUND'} "
          f"model3(gates)={'CLEAN' if ok3 else 'VIOLATIONS'} "
          f"unexpected-violations={u1 + u2 + u3}")
    # Exit 0 requires ALL of: each known finding reproduced, model 3
    # clean, and zero unexpected invariant violations in any model.
    # The expected finding observations (I1, J1) are FINDING lines and
    # do not fail the run; only unexpected VIOLATION lines do.
    if not (ok1 and ok2 and ok3 and u1 == 0 and u2 == 0 and u3 == 0):
        print("FUZZ: FAILED - a known finding was not reproduced "
              "(model drift) or an unexpected invariant violation occurred")
        return 1
    print("FUZZ: completed, known findings reproduced, no unexpected violations")
    return 0


if __name__ == "__main__":
    sys.exit(main())
