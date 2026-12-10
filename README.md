# Consensus Input-Validation Audit

Amendment votes, transaction admission, and peer-message parsing in
postfiatd — measured against the pinned checkout
(`24c5487d9bfc99171380960e4eeb1543a724cfae`).

## Headline results

- **59/59 rule checks, 0 failures** — `sh scripts/run_all.sh`
- **17/17 threshold assertions, 0 failures** — post-fix rule is
  floor(N*67/100) with strict `>`, except a single validator, which
  keeps `>=`; at N=10 the fork needs 7 yes-votes where upstream
  needs 9, and at N=35 the fork needs 24 where upstream needs 29.
- **Fuzz model 1 (amendment votes, 20,000 iterations, seed
  20261210):** duplicate-count observations **15,119** — one trusted
  validator listing one amendment 24x passes it alone at N=35
  (finding F-02, reproduced).
- **Fuzz model 2 (transaction admission, 20,000 iterations):**
  early-exit observations **1,202** — a new account with a
  self-matching key returns success from inside the signer loop,
  skipping later signers' account/key authorization checks (finding
  F-01, reproduced; latent while the `Batch` amendment is
  unsupported). Exit 0 requires the two known findings reproduced
  AND zero unexpected invariant violations in any model.
- **Fuzz model 3 (peer-message parsing, 20,000 iterations):** no
  gate violations; largest single-message hash count **100,000**
  with no count cap in the source (finding F-05).
- **8 findings:** 2 High (F-01, F-02), 5 Medium (F-03, F-04, F-05,
  F-06, F-08), 1 Low (F-07). Full severity-ranked write-ups with
  remediation in `audit-report.md`.

## Contents

- `audit-report.md` — the full audit (findings F-01..F-08 with
  remediation, threshold arithmetic, gates that held, external
  comparison cases, limitations).
- `integration-decision-record.md` — decisions (pinned-commit
  choice, model-level fuzzing instead of building the server, the
  two harness fixes made during this run, severity assignments,
  what was not done and why).
- `claim-evidence-index.md` — every claim mapped to a script +
  unedited log line (or pinned primary source), with one direct
  permalink per row, and a separate not-verified section.
- `fresh-clone-repro.md` — exact commands to reproduce all results
  from a clean checkout, no credentials.
- `scripts/` — `rule_harness.py` (59 source-level checks),
  `threshold_battery.py` (17 threshold assertions),
  `fuzz_models.py` (three models, 20,000 seeded iterations each),
  `corpus/amendment_votes.json` (4 seed cases),
  `run_all.sh`, and unedited logs in `scripts/outputs/` (the
  per-script logs are regenerated fresh by every `run_all.sh` run;
  the shipped copies are reference outputs from the last full run,
  with full SHA-256 in `scripts/outputs/SHA256SUMS`).
- `.github/workflows/ci.yml` — assess job (clones the pinned
  postfiatd checkout, runs the suite with digest verification,
  uploads the logs) + Pages job.
- `index.html` — the headline numbers as a static page.

## Reproduce

```sh
mkdir -p ~/workspace/postfiatd-amendment
git clone https://github.com/postfiatorg/postfiatd.git ~/workspace/postfiatd-amendment/postfiatd
git -C ~/workspace/postfiatd-amendment/postfiatd checkout 24c5487d9bfc99171380960e4eeb1543a724cfae
cd scripts
sh run_all.sh --verify-digests 2>&1 | tee outputs/run_all.log
```

The harnesses use only the Python standard library — no `pip`
installs. No live node, no credentials, no network after the clone.
See `fresh-clone-repro.md` for the full steps, the expected counts,
and troubleshooting.
