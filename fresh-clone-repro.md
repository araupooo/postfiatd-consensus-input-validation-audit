# Fresh-Clone Reproduction

Reproduce every result in this repository from a clean checkout, with
no credentials. Check OUTCOMES are deterministic (fixed seed, exact
counts, no timing gates); the VALUES that vary run to run are listed
in §5.

## 1. Environment

- Ubuntu 24.04 (the CI runner) with Python 3.12. Other Linux/macOS
  machines with Python 3.12 work.
- The harnesses use only the Python standard library: no `pip`
  installs are needed.
- Network access IS needed once, to clone the postfiatd checkout
  (§2). After that, no network is needed.
- No credentials, no accounts, no announcements.

## 2. Exact commands

```sh
git clone <repo-url>
cd <repo-dir>
mkdir -p ~/workspace/postfiatd-amendment
git clone https://github.com/postfiatorg/postfiatd.git ~/workspace/postfiatd-amendment/postfiatd
git -C ~/workspace/postfiatd-amendment/postfiatd checkout 24c5487d9bfc99171380960e4eeb1543a724cfae
git -C ~/workspace/postfiatd-amendment/postfiatd rev-parse HEAD
cd scripts
sh run_all.sh 2>&1 | tee outputs/run_all.log
```

The `rev-parse HEAD` line must print
`24c5487d9bfc99171380960e4eeb1543a724cfae`. If it prints anything
else, stop: the findings cite lines from that commit, and a
different checkout invalidates them.

Expected output (tail):

```
run_all: rule_harness PASS
run_all: threshold_battery PASS
run_all: fuzz_models PASS
run_all: 3 passed, 0 failed
```

Expected per-section counts (from the shipped logs):

| Script | Checks passed | Checks failed |
|---|---|---|
| `rule_harness.py` | 59 | 0 |
| `threshold_battery.py` | 17 | 0 |
| `fuzz_models.py` (20,000 iterations per model, seed 20261210) | F-02 reproduced (15,119 duplicate-count observations); F-01 reproduced (1,202 early-exit observations); model 3 clean | 0 |

## 3. Digest check

After the run, the three per-harness logs must match the shipped
reference hashes exactly (the run uses the default `--source` path,
so the `rule_harness.log` header line is identical to the reference
run's):

```sh
cd scripts/outputs && sha256sum -c SHA256SUMS
```

Expected:

```
rule_harness.log: OK
threshold_battery.log: OK
fuzz_models.log: OK
```

Or run the suite with digest verification in one step (this is what
CI does):

```sh
cd scripts
sh run_all.sh --verify-digests 2>&1 | tee outputs/run_all.log
```

Reference hashes (also in `scripts/outputs/SHA256SUMS` and
`claim-evidence-index.md`):

| Log | SHA-256 |
|---|---|
| `rule_harness.log` | 66b7c5a035a4692216be6cc78be6ca23a5e77e418f3b62e39662baa075396d6e |
| `threshold_battery.log` | bad8a85d79f19c806e55e16c143aa560c85cd353f80d351cbbc9611a60c8a5d4 |
| `fuzz_models.log` | e4395c73e1cc569a0d933645e758d55439b8d928de1587413e33cf9b33a482be |

## 4. If the postfiatd checkout lives elsewhere

Pass its path to the rule harness (and to `run_all.sh`):

```sh
cd scripts
sh run_all.sh --source /path/to/postfiatd 2>&1 | tee outputs/run_all.log
```

The counts still match, but `rule_harness.log` will NOT match its
reference hash: the log's first line records the checkout path, so
a different path changes the file. In that case verify by counts
(59/59, 17/17, F-01/F-02 reproduced, model 3 clean) instead of by
hash, or re-clone to the default path in §2 and re-run. Do NOT use
`--verify-digests` with a non-default `--source` path: it will fail
on the header line, by design.

## 5. What varies run to run (and what does not)

- Deterministic: all check counts, all violation counts (15,119 /
  1,202), all threshold values, all log line contents. The fuzz
  models are seeded (`--seed 20261210`); the same seed gives the
  same output.
- The `run_all.log` combined capture changes with the flags used
  (`--verify-digests` appends the digest check); its hash pins the
  `sh run_all.sh --verify-digests` run only.
- Nothing in the suite depends on wall-clock time, machine load, or
  network after the clone.

## 6. Verifying the source citations independently

Every pinned-source line in `audit-report.md` can be checked with
`grep -n` on the §2 checkout, for example:

```sh
cd ~/workspace/postfiatd-amendment/postfiatd
git rev-parse HEAD   # must print 24c5487d9bfc99171380960e4eeb1543a724cfae
grep -n "return tesSUCCESS" src/xrpld/app/tx/detail/Transactor.cpp | grep 820
grep -n "ret\[amendment\] += 1" src/xrpld/app/misc/detail/AmendmentTable.cpp
grep -n "postFixAmendmentMajorityCalcThreshold" include/xrpl/protocol/SystemParameters.h
grep -n "hashes_size" src/xrpld/overlay/detail/PeerImp.cpp | grep 2765
grep -n "Tx_t tx = inThisSet" src/xrpld/consensus/Consensus.h
```

## 7. Troubleshooting

- `RULE HARNESS: source checkout not found` (exit 2): the
  postfiatd checkout is missing or at the wrong path. Re-do §2 or
  pass `--source`. The run fails loudly rather than passing
  silently — by design.
- `corpus: directory corpus not found, continuing with generated
  inputs only`: the run was started from the wrong directory. `cd`
  into `scripts/` first; the corpus lives at `scripts/corpus/`.
- `sh: run_all.sh: Permission denied` or `Permission denied` on
  `./run_all.sh`: invoke with `sh run_all.sh`, never `./run_all.sh`
  — snapshot pushes do not preserve the +x bit.
- A digest mismatch on `rule_harness.log` only: see §4 — the
  checkout path differs from the reference run's. Re-clone to the
  default path and re-run.
