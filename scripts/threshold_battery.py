#!/usr/bin/env python3
"""Threshold-arithmetic battery for the postfiatd amendment-majority rule.

Transliterates, with no other logic added:

* ``AmendmentSet::computeThreshold`` and ``AmendmentSet::passes`` in
  src/xrpld/app/misc/detail/AmendmentTable.cpp (pinned commit
  0085a1ff885d6a446369cf73a4430f75af22be55, lines 326-380).
* The ratios in include/xrpl/protocol/SystemParameters.h:83 (pre-fix
  204/256) and :85 (post-fix 67/100).

Also cross-checks the boundary expectations stated in the pinned unit
tests, src/test/app/AmendmentTable_test.cpp — at this pin the tests
still encode the UPSTREAM boundary (testChangedUNL: "10 validators
with 2 voting against won't get majority", i.e. 8 yes-votes, at
:1007; the 11-validator case gains majority at :1053). The battery
shows 8 yes-votes DO pass under the fork's 67/100 rule, so the
pinned test's first expectation contradicts the fork's own source:
the test suite lagged the threshold change (the boundary tests were
updated only in the later postfiatd commit 24c5487d, which GitHub
does not serve).

Deterministic: no randomness, no I/O beyond stdout. Exit code 0 only
when every asserted expectation holds.
"""

import sys

PRE_NUM, PRE_DEN = 204, 256
POST_NUM, POST_DEN = 67, 100


def threshold(n_trusted: int, post_fix: bool) -> int:
    """floor(n * num / den), floored at 1. AmendmentTable.cpp:326-342."""
    num, den = (POST_NUM, POST_DEN) if post_fix else (PRE_NUM, PRE_DEN)
    return max(1, (n_trusted * num) // den)


def passes(votes: int, n_trusted: int, post_fix: bool) -> bool:
    """AmendmentTable.cpp:360-380.

    Pre-fix (or the single-validator special case): votes >= threshold.
    Post-fix: votes > threshold (strict).
    """
    t = threshold(n_trusted, post_fix)
    if (not post_fix) or n_trusted == 1:
        return votes >= t
    return votes > t


def min_passing_votes(n_trusted: int, post_fix: bool) -> int:
    t = threshold(n_trusted, post_fix)
    if (not post_fix) or n_trusted == 1:
        return t
    return t + 1


def main() -> int:
    failures = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")
        if not cond:
            failures.append(name)

    # --- Pinned-test boundary expectations (AmendmentTable_test.cpp) ---
    check(
        "N=10 post-fix: threshold is 6",
        threshold(10, True) == 6,
        f"got {threshold(10, True)}",
    )
    check(
        "N=10 post-fix: 6 yes-votes do NOT pass",
        passes(6, 10, True) is False,
    )
    check(
        "N=10 post-fix: 7 yes-votes pass",
        passes(7, 10, True) is True,
    )
    check(
        "N=10 post-fix: 8 yes-votes DO pass (pinned test :1007 expects no majority)",
        passes(8, 10, True) is True,
    )
    check(
        "N=10 pre-fix: threshold is 7 (floor(10*204/256))",
        threshold(10, False) == 7,
        f"got {threshold(10, False)}",
    )
    check(
        "N=10 pre-fix: 7 yes-votes pass (>=)",
        passes(7, 10, False) is True,
    )

    # --- Single-validator special case (AmendmentTable.cpp:372-374) ---
    check(
        "N=1 post-fix: threshold is 1",
        threshold(1, True) == 1,
    )
    check(
        "N=1 post-fix: 1 vote passes (>= exception)",
        passes(1, 1, True) is True,
    )

    # --- Small-N boundary table (strict > makes small UNLs unanimous) ---
    check("N=2 post-fix: threshold 1, need 2 (100%)",
          (threshold(2, True), min_passing_votes(2, True)) == (1, 2))
    check("N=3 post-fix: threshold 2, need 3 (100%)",
          (threshold(3, True), min_passing_votes(3, True)) == (2, 3))
    check("N=4 post-fix: threshold 2, need 3 (75%)",
          (threshold(4, True), min_passing_votes(4, True)) == (2, 3))
    check("N=5 post-fix: threshold 3, need 4 (80%)",
          (threshold(5, True), min_passing_votes(5, True)) == (3, 4))

    # --- Realistic UNL sizes ---
    check("N=16 post-fix: threshold 10, need 11",
          (threshold(16, True), min_passing_votes(16, True)) == (10, 11))
    check("N=35 post-fix: threshold 23, need 24",
          (threshold(35, True), min_passing_votes(35, True)) == (23, 24))

    # --- Fork divergence vs upstream (upstream rippled develop,
    # include/xrpl/protocol/SystemParameters.h:124: 80/100) ---
    upstream_threshold_10 = max(1, (10 * 80) // 100)
    check(
        "fork 67/100 is strictly weaker than upstream 80/100 at N=10",
        threshold(10, True) < upstream_threshold_10,
        f"fork {threshold(10, True)} vs upstream {upstream_threshold_10}",
    )
    check(
        "fork needs 7/10 where upstream needs 9/10 (strict > on 80/100)",
        min_passing_votes(10, True) == 7
        and (upstream_threshold_10 + 1) == 9,
    )

    # --- Fork divergence vs upstream at N=35 (finding F-06) ---
    # The upstream 80/100 ratio is the single assumption, taken from
    # the value fetched from XRPLF/rippled `develop`
    # SystemParameters.h:124 on 2026-12-10; the arithmetic below is
    # local and reproducible from that assumption alone (same strict
    # `>` rule as the fork: min passing = threshold + 1).
    upstream_threshold_35 = max(1, (35 * 80) // 100)
    check(
        "N=35 upstream: threshold 28, need 29 (80/100, strict >)",
        (upstream_threshold_35, upstream_threshold_35 + 1) == (28, 29),
        f"got threshold {upstream_threshold_35}, "
        f"need {upstream_threshold_35 + 1}",
    )
    check(
        "fork needs 24/35 where upstream needs 29/35",
        min_passing_votes(35, True) == 24
        and (upstream_threshold_35 + 1) == 29,
    )

    # --- Monotonicity + floor invariants over N=1..64 ---
    for n in range(1, 65):
        t = threshold(n, True)
        if not (1 <= t <= n):
            failures.append(f"threshold out of range at N={n}: {t}")
        if not passes(min_passing_votes(n, True), n, True):
            failures.append(f"min passing votes do not pass at N={n}")
        if passes(min_passing_votes(n, True) - 1, n, True):
            failures.append(f"one fewer vote passes at N={n}")

    print()
    print("N   threshold  min-passing  min-passing%  (post-fix 67/100, strict >)")
    for n in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 20, 25, 35, 50, 64]:
        t = threshold(n, True)
        m = min_passing_votes(n, True)
        print(f"{n:<4}{t:<11}{m:<13}{100.0 * m / n:>6.1f}%")

    print()
    print("Duplicate-inflation (finding F-02): votes ONE trusted validator")
    print("can fabricate by repeating one amendment ID in sfAmendments:")
    for n in [10, 16, 35]:
        need = min_passing_votes(n, True)
        print(f"  N={n:<3} needs {need} votes; one validator listing the "
              f"amendment {need}x reaches it alone")

    print()
    if failures:
        print(f"THRESHOLD BATTERY: {len(failures)} FAILURE(S)")
        return 1
    print("THRESHOLD BATTERY: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
