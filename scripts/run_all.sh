#!/bin/sh
# Run the three consensus-audit harnesses in order and report a
# per-section PASS/FAIL line.
# Usage: cd scripts && sh run_all.sh [--verify-digests] [--source <path>]
#   --verify-digests  after a successful run, check each fresh log's
#                     SHA-256 against scripts/outputs/SHA256SUMS and
#                     fail the run on any mismatch. The shipped reference
#                     hashes were produced with the DEFAULT --source path
#                     (~/workspace/postfiatd-amendment/postfiatd); the
#                     rule harness logs that path home-relative (~/...),
#                     so the header — and the digest — is identical on
#                     any machine with the default layout. A run with a
#                     different --source path changes the header line of
#                     rule_harness.log, so use --verify-digests only
#                     with the default source layout (CI does this).
#   --source <path>   passed through to rule_harness.py only.
# Invoke this file with `sh run_all.sh`, never `./run_all.sh`: snapshot
# pushes do not preserve the +x bit, and a direct exec fails with
# "Permission denied" (exit 126).
# Each section's stdout is captured FRESH into outputs/<name>.log (and
# printed to stdout, so the combined log still holds everything). The
# individual logs shipped in the repo are REFERENCE outputs from the
# last full run; re-running regenerates them -- counts are deterministic,
# the rule-harness header carries the source checkout path home-relative
# (~/workspace/postfiatd-amendment/postfiatd). Do not
# hand-edit a log: re-run.
# Exit 0 iff every section exits 0 (and, with --verify-digests, every
# digest matches). All output is printed unedited; pipe through tee to
# capture the combined log.
set -u
cd "$(dirname "$0")"
pass=0
fail=0
verify_digests=0
source_arg=""
while [ $# -gt 0 ]; do
    case "$1" in
        --verify-digests)
            verify_digests=1
            shift
            ;;
        --source)
            source_arg="$2"
            shift 2
            ;;
        *)
            echo "run_all: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done
run_section() {
    # $1 = section name, $2... = command
    name="$1"
    shift
    echo "===== $name ====="
    mkdir -p outputs
    "$@" > "outputs/$name.log" 2>&1
    rc=$?
    cat "outputs/$name.log"
    if [ $rc -eq 0 ]; then
        echo "run_all: $name PASS"
        pass=$((pass + 1))
    else
        echo "run_all: $name FAIL (exit $rc)"
        fail=$((fail + 1))
    fi
}
if [ -n "$source_arg" ]; then
    run_section rule_harness python3 rule_harness.py --source "$source_arg"
else
    run_section rule_harness python3 rule_harness.py
fi
run_section threshold_battery python3 threshold_battery.py
run_section fuzz_models python3 fuzz_models.py --iterations 20000 --seed 20261210
echo "run_all: $pass passed, $fail failed"
if [ "$fail" -ne 0 ]; then
    exit 1
fi
if [ "$verify_digests" -eq 1 ]; then
    if [ ! -f outputs/SHA256SUMS ]; then
        echo "run_all: --verify-digests requested but outputs/SHA256SUMS is missing"
        exit 1
    fi
    (cd outputs && sha256sum -c SHA256SUMS)
    rc=$?
    if [ $rc -ne 0 ]; then
        echo "run_all: DIGEST MISMATCH (see above)"
        exit 1
    fi
    echo "run_all: all digests match SHA256SUMS"
fi
exit 0
