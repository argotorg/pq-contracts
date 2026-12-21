#!/usr/bin/env bash
# Case network/frametx-lean: the spamoor frametx-lean scenario sends one
# leanSPHINCS frame transaction from a fresh account on the network.
#
# What spamoor does at the pinned commit (cmd/spamoor, scenarios/frametx-lean,
# scenario/txscenario.go):
#  - The private key is read only from --privkey (-p). The command line has no
#    environment variable for it.
#  - The process exits 0 when transactions fail: RunTransactionScenario returns an
#    error only when the scenario cannot start, and a failed transaction is
#    logged. Failures that stop the scenario before it starts are panics with a
#    nonzero exit.
#  - When at least one transaction was confirmed with frame receipts, the scenario
#    logs "frame receipt check: N transactions verified, M mismatched, K without
#    frame receipts". That line is absent when no transaction was confirmed with
#    receipts.
# So this script requires the receipt-check line with N >= 1, M = 0 and K = 0 and
# fails on the warning lines for a send failure and a status mismatch.
set -euo pipefail

: "${PQAI_SPAMOOR_BIN:?}" "${PQAI_RPC:?}"
if [[ -z ${FUNDER_KEY:-} ]]; then
  echo "fail: FUNDER_KEY is not set" >&2
  exit 1
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT

# --privkey is the only way to give spamoor the key, so it appears in this
# process's arguments. That is acceptable only on an ephemeral CI runner, where
# GitHub also masks the secret in logs. Do not run this case on a shared machine.
status=0
"$PQAI_SPAMOOR_BIN" frametx-lean --privkey "$FUNDER_KEY" --rpchost "$PQAI_RPC" \
  --count 1 --max-wallets 1 --account-fund 0.05 --timeout 15m 2>&1 | tee "$log" || status=$?

if ((status != 0)); then
  echo "fail: spamoor exited with status $status"
  exit 1
fi
if grep -q -e 'could not send frame transaction' -e 'frame receipt mismatch' -e 'frame body revert mismatch' "$log"; then
  echo "fail: spamoor logged a send failure or a frame receipt mismatch"
  exit 1
fi
if grep -q -E 'frame receipt check: [1-9][0-9]* transactions verified, 0 mismatched, 0 without frame receipts' "$log"; then
  echo "pass: one frame transaction confirmed with the expected frame receipts"
  exit 0
fi
echo "fail: no confirmed frame transaction with verified frame receipts in the log"
exit 1
