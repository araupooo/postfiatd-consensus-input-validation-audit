#!/usr/bin/env python3
"""Rule harness: machine-check every source-level claim of the audit
against the pinned postfiatd checkout.

Usage: python3 rule_harness.py [--source <path-to-postfiatd-checkout>]

Each check names a file (relative to the checkout), a regular
expression, and whether the pattern must be present or absent. A PASS
prints the exact file:line that grounds the claim; a FAIL prints the
claim that did not hold. Exit code 0 only when every check passes.

Pinned commit: 0085a1ff885d6a446369cf73a4430f75af22be55.
"""

import argparse
import re
import sys
from pathlib import Path

# (check id, relative path, regex, must_be_present, claim)
CHECKS = [
    # --- Amendment-vote path: threshold arithmetic -----------------------
    ("A01", "include/xrpl/protocol/SystemParameters.h",
     r"preFixAmendmentMajorityCalcThreshold;\s*$", True,
     "pre-fix ratio declared (204/256 on the preceding line)"),
    ("A02", "include/xrpl/protocol/SystemParameters.h",
     r"constexpr std::ratio<204, 256> preFixAmendmentMajorityCalcThreshold;",
     True, "pre-fix ratio is 204/256"),
    ("A03", "include/xrpl/protocol/SystemParameters.h",
     r"constexpr std::ratio<67, 100> postFixAmendmentMajorityCalcThreshold;",
     True, "post-fix ratio is 67/100 (fork diverges from upstream 80/100)"),
    ("A04", "src/xrpld/app/misc/detail/AmendmentTable.cpp",
     r"return it->second > threshold_;", True,
     "passes() uses STRICT > under the post-fix rule"),
    ("A05", "src/xrpld/app/misc/detail/AmendmentTable.cpp",
     r"return it->second >= threshold_;", True,
     "passes() uses >= pre-fix / single-validator"),
    ("A06", "src/xrpld/app/misc/detail/AmendmentTable.cpp",
     r"static constexpr NetClock::duration expiresAfter = 24h;", True,
     "trusted-vote records expire after 24h"),
    ("A07", "src/xrpld/app/misc/detail/AmendmentTable.cpp",
     r"ret\[amendment\] \+= 1;", True,
     "getVotes() counts ONE per vector entry (no per-validator dedup)"),
    ("A08", "src/xrpld/app/misc/detail/AmendmentTable.cpp",
     r"iter->second\.upVotes\.assign\(choices\.begin\(\), choices\.end\(\)\);",
     True, "recordVotes() stores the raw amendment list verbatim"),
    ("A09", "src/xrpld/app/misc/detail/AmendmentTable.cpp",
     r"recordVotes: Ignoring validation from untrusted", True,
     "only trusted validators' votes are recorded"),
    ("A10", "src/libxrpl/protocol/STVector256.cpp",
     r"mValue\.emplace_back\(slice\.substr", True,
     "STVector256 deserialisation keeps every entry in order"),
    ("A11", "src/libxrpl/protocol/STVector256.cpp",
     r"sort|unique|dedup", False,
     "STVector256 has NO sort/unique/dedup step (finding F-02 root cause)"),
    ("A12", "src/libxrpl/protocol/STObject.cpp",
     r"Fields in object are not in canonical order", True,
     "canonical-order check exists at the OBJECT level"),
    ("A13", "src/libxrpl/protocol/STObject.cpp",
     r"fn\.fieldCode <= \*prevFieldCode", True,
     "canonical-order check compares FIELD codes only, not vector entries"),
    ("A14", "include/xrpl/protocol/detail/features.macro",
     r"XRPL_FIX\s+\(AmendmentMajorityCalc,\s+Supported::yes,"
     r"\s+VoteBehavior::DefaultYes\)", True,
     "fixAmendmentMajorityCalc is supported and votes DefaultYes"),
    ("A15", "src/test/app/AmendmentTable_test.cpp",
     r"10 validators with 2 voting against won't get majority", True,
     "pinned tests still state the upstream boundary (2 dissenters, "
     "8 yes-votes) — the test suite predates the 67/100 update"),
    ("A16", "src/test/app/AmendmentTable_test.cpp",
     r"11 validators with 2 voting against gains majority", True,
     "pinned tests' 11-validator case gains majority (9 yes-votes; "
     "passes under both 67/100 and 80/100)"),

    # --- Transaction-admission path --------------------------------------
    ("T01", "src/xrpld/app/tx/detail/apply.cpp",
     r"std::pair<Validity, std::string>\s*\ncheckValidity\(", True,
     "checkValidity() entry point exists"),
    ("T02", "src/xrpld/app/tx/detail/apply.cpp",
     r"auto const sigVerify = tx\.checkSign\(requireCanonicalSig, rules\);",
     True, "signature verified (fully-canonical gated on amendment)"),
    ("T03", "src/xrpld/app/tx/detail/apply.cpp",
     r"auto const sigVerify = tx\.checkSign\(requireCanonicalSig, rules\);"
     r"[\s\S]*?if \(!passesLocalChecks\(tx, reason\)\)", True,
     "checkValidity() verifies the signature (checkSign) BEFORE local "
     "checks on the ordinary path (the first passesLocalChecks match "
     "is the inner-batch branch, not this ordering)"),
    ("T04", "src/libxrpl/protocol/STTx.cpp",
     r"passesLocalChecks\(STObject const& st, std::string& reason\)", True,
     "passesLocalChecks() defined (memo/account/pseudo/MPT/raw-tx)"),
    ("T05", "src/libxrpl/protocol/STTx.cpp",
     r"reason = \"Cannot submit pseudo transactions\.\";", True,
     "pseudo-transactions rejected by local checks"),
    ("T06", "src/xrpld/app/tx/detail/Transactor.cpp",
     r"return tesSUCCESS;\s*\n            \}\s*\n\s*\n            if \(ret = checkSingleSign",
     True, "checkBatchSign() early success return inside the signer loop "
           "(finding F-01, Transactor.cpp:820)"),
    ("T07", "include/xrpl/protocol/detail/features.macro",
     r"XRPL_FEATURE\(Batch,\s+Supported::no,", True,
     "Batch amendment is NOT supported in this fork (F-01 is latent)"),
    ("T08", "include/xrpl/protocol/detail/features.macro",
     r"XRPL_FIX\s+\(BatchInnerSigs,\s+Supported::no,", True,
     "fixBatchInnerSigs is NOT supported in this fork"),
    ("T09", "src/xrpld/app/tx/detail/Batch.cpp",
     r"// Check that the batch signers array is not too large\.\s*\n"
     r"\s*if \(signers\.size\(\) > maxBatchTxCount\)"
     r"[\s\S]*?signers array exceeds 8 entries\.[\s\S]*?"
     r"return temARRAY_TOO_LARGE;", True,
     "batch signer array has a REJECTING size cap in "
     "preflightSigValidated() (Batch.cpp:435-440; asserts the guard, "
     "the log, AND the temARRAY_TOO_LARGE return; the same-shaped "
     "expression at :120 is fee calculation, not the cap)"),
    ("T10", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"if \(stx->isFlag\(tfInnerBatchTxn\)\)", True,
     "relay path drops transactions carrying tfInnerBatchTxn"),
    ("T11", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"forceValidity\(\s*\n?\s*app_\.getHashRouter\(\), "
     r"stx->getTransactionID\(\), Validity::Valid\);", True,
     "cluster-sourced txs can be force-marked Valid without a signature "
     "check (trust boundary, finding F-08)"),
    ("T12", "src/xrpld/app/tx/detail/apply.cpp",
     r"if \(tx\.isFlag\(tfInnerBatchTxn\) && rules\.enabled\(featureBatch\)\)",
     True, "checkValidity() special-cases inner batch transactions"),
    ("T13", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"bool checkSignature = true;\s*\n\s*if \(cluster\(\)\)"
     r"[\s\S]*?if \(!app_\.getValidationPublicKey\(\)\)"
     r"[\s\S]*?checkSignature = false;", True,
     "cluster-sourced txs on a non-validator node skip the signature "
     "check (finding F-08 branch, PeerImp.cpp:1411-1428; asserts "
     "cluster() AND the non-validator condition AND the skip)"),

    # --- Peer-message path -----------------------------------------------
    ("P01", "src/xrpld/overlay/Message.h",
     r"constexpr std::size_t maximiumMessageSize = megabytes\(64\);", True,
     "wire message size cap is 64 MB"),
    ("P02", "src/xrpld/overlay/detail/ProtocolMessage.h",
     r"header->payload_wire_size >= maximiumMessageSize \|\|",
     True, "compressed size capped before allocation"),
    ("P03", "src/xrpld/overlay/detail/ProtocolMessage.h",
     r"header->uncompressed_size >= maximiumMessageSize", True,
     "declared uncompressed size capped before allocation "
     "(declared size < 64 MB; a small wire payload may still expand "
     "to nearly 64 MB)"),
    ("P04", "src/xrpld/overlay/detail/ProtocolMessage.h",
     r"m->DiscardUnknownFields\(\);", True,
     "unknown protobuf fields are discarded, not relayed"),
    ("P05", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"if \(m->validation\(\)\.size\(\) < 50\)", True,
     "TMValidation rejected below 50 bytes"),
    ("P06", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"requireCanonicalOrder = true", True,
     "peer validations must be in canonical field order"),
    ("P07", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"std::clamp<std::size_t>\(sig\.size\(\), 64, 72\) != sig\.size\(\)",
     True, "TMProposeSet DER signature clamped to 64..72 bytes"),
    ("P08", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"!stringIsUint256Sized\(set\.currenttxhash\(\)\)", True,
     "TMProposeSet hashes must be exactly 32 bytes"),
    ("P09", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"if \(m->endpoints_v2\(\)\.size\(\) >= 1024\)", True,
     "TMEndpoints rejected at 1024+ entries (largest accepted: 1023)"),
    ("P10", "src/xrpld/overlay/detail/ManifestMessages.h",
     r"inline constexpr std::size_t maxManifestBatchCount = 500;", True,
     "manifest batch capped at 500 entries"),
    ("P11", "src/xrpld/overlay/detail/ManifestMessages.h",
     r"inline constexpr std::size_t maxManifestBatchBytes = 512 \* 1024;",
     True, "manifest batch capped at 512 KiB"),
    ("P12", "src/xrpld/overlay/detail/ObjectByHashLimits.h",
     r"inline constexpr int maxObjectByHashRequestObjects = 4096;", True,
     "non-transaction TMGetObjectByHash requests capped at 4096 objects "
     "(transaction requests: 10,000, see P17)"),
    ("P13", "src/xrpld/overlay/detail/ObjectByHashLimits.h",
     r"inline constexpr std::size_t maxObjectByHashReplyBytes = "
     r"8 \* 1024 \* 1024;", True, "object-by-hash replies capped at 8 MB"),
    ("P14", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"for \(std::uint32_t i = 0; i < m->hashes_size\(\); i\+\+\)", True,
     "TMHaveTransactions iterates hashes_size() with no count cap "
     "(finding F-05)"),
    ("P15", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"if \(!stringIsUint256Sized\(m->hashes\(i\)\)\)", True,
     "TMHaveTransactions validates each hash is 32 bytes"),
    ("P16", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"constexpr std::chrono::seconds tx_interval = 10s;", True,
     "transaction relay dedup window is 10 s (HashRouter)"),
    ("P17", "src/xrpld/overlay/ReduceRelayCommon.h",
     r"static constexpr std::size_t MAX_TX_QUEUE_SIZE = 10000;", True,
     "transaction-type TMGetObjectByHash requests capped at 10,000 "
     "(finding F-05 comparison)"),
    ("P18", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"we don't return early\.[\s\S]{0,300}"
     r"feeInvalidData \* malformed[\s\S]{0,300}"
     r"on_endpoints\(slot_, endpoints\)", True,
     "malformed endpoints are fee-charged AND valid endpoints in the "
     "same message are still imported (finding F-07; asserts comment, "
     "fee charge, and import in order)"),
    ("P19", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"if \(s > 100\)\s*\n\s*fee_\.update\(Resource::feeModerateBurdenPeer, "
     r"\"oversize\"\);\s*\n\s*\n\s*app_\.getJobQueue\(\)\.addJob\(", True,
     "manifest batches of 101-500 entries are accepted with an "
     "oversize fee (finding F-07; asserts the s > 100 guard, the fee, "
     "and continued processing via the manifest job)"),
    ("P20", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"if \(!manifestBatchWithinLimits\(\*m\)\)\s*\n\s*\{\s*\n\s*"
     r"fee_\.update\(Resource::feeInvalidData, \"manifest batch limit\"\);"
     r"\s*\n\s*return;", True,
     "manifest batches over the count/byte limits are rejected with "
     "feeInvalidData (finding F-07 rejection gate)"),

    # --- Consensus dispute path (Mar 2026 disclosure class) --------------
    ("C01", "src/xrpld/consensus/Consensus.h",
     r"Tx_t tx = inThisSet \? result_->txns\.find\(txId\) : o\.find\(txId\);",
     True, "createDisputes() takes the find() result straight into a Tx"),
    ("C02", "src/xrpld/consensus/Consensus.h",
     r"auto txID = tx\.id\(\);", True,
     "createDisputes() dereferences the find() result with no null check "
     "(finding F-03)"),
    ("C03", "src/xrpld/shamap/detail/SHAMap.cpp",
     r"if \(!leaf\)\s*\n\s*return no_item;", True,
     "peekItem() returns null when the key is not found"),
    ("C04", "include/xrpl/beast/utility/instrumentation.h",
     r"#define XRPL_ASSERT ALWAYS_OR_UNREACHABLE", True,
     "XRPL_ASSERT is defined via the instrumentation macros"),
    ("C05", "include/xrpl/beast/utility/instrumentation.h",
     r"#define ALWAYS_OR_UNREACHABLE\(cond, message\) "
     r"assert\(\(message\) && \(cond\)\)", True,
     "XRPL_ASSERT is plain C assert in the ordinary build (without "
     "ENABLE_VOIDSTAR): a no-op in release builds"),
    ("C06", "src/xrpld/app/consensus/RCLConsensus.cpp",
     r"catch \(SHAMapMissingNode const& mn\)", True,
     "gotTxSet() catches SHAMapMissingNode and rethrows"),
    ("C07", "src/xrpld/app/consensus/RCLConsensus.cpp",
     r"if \(isPseudoTx\(\*txn\)\)", True,
     "disputed-tx re-apply path inspects pseudo-transactions"),
    ("C08", "src/xrpld/app/consensus/RCLConsensus.cpp",
     r"catch \(std::exception const& ex\)\s*\n\s*\{"
     r"\s*\n\s*JLOG\(j_\.debug\(\)\)", True,
     "disputed-tx re-apply path is exception-guarded "
     "(Mar 2026 vuln-2 fix pattern present)"),
    ("C09", "src/xrpld/app/consensus/RCLCxTx.h",
     r"map_->compare\(\*\(j\.map_\), delta, 65536\);", True,
     "tx-set comparison work is bounded at 65536 differences"),
    ("C10", "cmake/RippledCompiler.cmake",
     r"CMAKE release builds already have NDEBUG", True,
     "build system: CMake release builds define NDEBUG "
     "(finding F-04 scope)"),
]


def run_checks(root: Path):
    passed, failed = 0, []
    for check_id, rel, pattern, must, claim in CHECKS:
        path = root / rel
        found = None
        if path.is_file():
            text = path.read_text(errors="replace")
            m = re.search(pattern, text, re.MULTILINE)
            if m:
                lineno = text.count("\n", 0, m.start()) + 1
                found = (lineno, text.splitlines()[lineno - 1].strip())
        ok = (found is not None) if must else (found is None)
        status = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        else:
            failed.append(check_id)
        if must:
            loc = f"{rel}:{found[0]}" if found else f"{rel}:<not found>"
            snippet = f" | {found[1][:110]}" if found else ""
        else:
            loc = f"{rel}:<absent>" if found is None else f"{rel}:{found[0]}"
            snippet = f" | {found[1][:110]}" if found else ""
        print(f"[{status}] {check_id} {loc} :: {claim}{snippet}")
    return passed, failed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--source",
        default=str(Path.home() / "workspace/postfiatd-0085a1f"),
        help="path to the pinned postfiatd checkout",
    )
    args = ap.parse_args()
    root = Path(args.source)
    if not root.is_dir():
        print(f"RULE HARNESS: source checkout not found: {root}")
        return 2
    # Log the source path HOME-RELATIVE (~/...) when it lives under
    # the user's home, so the log header — and therefore the log's
    # SHA-256 — is identical on every machine with the default
    # checkout layout (~/workspace/postfiatd-0085a1f), whatever the
    # username/home directory is. Do NOT resolve() the path first:
    # resolving would follow symlinks out from under $HOME and defeat
    # the relativisation. A source outside the home is logged as the
    # absolute path; digest verification is only meaningful with the
    # default layout (see run_all.sh).
    try:
        display = "~/" + root.relative_to(Path.home()).as_posix()
    except ValueError:
        display = str(root)
    print(f"RULE HARNESS: source={display}")
    passed, failed = run_checks(root)
    print()
    print(f"RULE HARNESS: {passed}/{len(CHECKS)} checks passed")
    if failed:
        print(f"RULE HARNESS: FAILED checks: {', '.join(failed)}")
        return 1
    print("RULE HARNESS: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
