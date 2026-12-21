#!/usr/bin/env bash
# Case network/account-deploy: one committed account build is deployed on the
# network and the code at the new address must equal the committed runtime code.
# PQAI_PARAM_BUILD is the path of the build without the .creation.hex or
# .runtime.hex suffix, relative to the repository root.
#
# The funding key comes from FUNDER_KEY. cast reads a raw private key only from
# --private-key, so the key is an argument of that one command, as it is for
# spamoor in frametx-lean.sh. It is never printed. On a GitHub runner the VM is
# used once and no other user can list its processes.
set -euo pipefail

die() {
  echo "fail: $*" >&2
  exit "${DIE_STATUS:-1}"
}

[[ -n ${FUNDER_KEY:-} ]] || die "FUNDER_KEY is not set"
command -v cast >/dev/null || die "cast (foundry) is not on PATH"
command -v jq >/dev/null || die "jq is not on PATH"
: "${PQAI_ROOT:?}" "${PQAI_RPC:?}" "${PQAI_PARAM_BUILD:?}"

# Lowercase hex without 0x or whitespace.
norm() { tr -d ' \t\r\n' | sed 's/^0x//' | tr 'A-F' 'a-f'; }

build=$PQAI_ROOT/$PQAI_PARAM_BUILD
creation=$(norm < "$build.creation.hex")
runtime=$(norm < "$build.runtime.hex")

# Every account constructor takes one 32-byte key word.
key_word=$(cast keccak "pqai smoke account key")
init="0x$creation${key_word#0x}"

# Prints the JSON receipt of a contract creation with the given initcode.
send_create() {
  cast send --json --rpc-url "$PQAI_RPC" --private-key "$FUNDER_KEY" --create "$1"
}

receipt=$(send_create "$init")
tx=$(jq -r '.transactionHash' <<<"$receipt")
status=$(jq -r '.status' <<<"$receipt")
address=$(jq -r '.contractAddress' <<<"$receipt")
gas=$(jq -r '.gasUsed' <<<"$receipt")

# cast prints status as 1, 0x1 or "success", depending on the version.
case $status in
  1 | 0x1 | success) ;;
  *) die "transaction $tx has status $status" ;;
esac
[[ $address != null ]] || die "transaction $tx created no contract"

code=$(cast code --rpc-url "$PQAI_RPC" "$address" | norm)
if [[ $code == "$runtime" ]]; then
  echo "pass: tx $tx address $address gas used $((gas)) runtime code matches ($((${#code} / 2)) bytes)"
else
  echo "fail: tx $tx address $address gas used $((gas)) code is $((${#code} / 2)) bytes, expected $((${#runtime} / 2)) bytes"
  exit 1
fi
