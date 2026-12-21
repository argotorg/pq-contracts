#!/usr/bin/env bash
# Case compile/account-fe: Fe compiles account/fe/lean_account.fe to the runtime
# bytecode committed in account/fe/build/. The committed file is never changed.
set -euo pipefail

: "${PQAI_ROOT:?}" "${PQAI_FE_BIN:?}" "${PQAI_SELECT_FE:?}"

source_file=$PQAI_ROOT/account/fe/lean_account.fe
expected_file=$PQAI_ROOT/account/fe/build/lean_account.sonatina-o2.runtime.hex
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# PQAI_SELECT_FE holds several words (flags), so it is expanded unquoted.
# shellcheck disable=SC2086
"$PQAI_FE_BIN" build $PQAI_SELECT_FE --optimize 2 --emit bytecode,runtime-bytecode \
  --contract LeanAccount --out-dir "$out" "$source_file"

# Lowercase hex without 0x or whitespace.
norm() { tr -d ' \t\r\n' | sed 's/^0x//' | tr 'A-F' 'a-f'; }

actual=$(norm < "$out/LeanAccount.runtime.bin")
expected=$(norm < "$expected_file")

if [[ $actual == "$expected" ]]; then
  echo "pass: runtime bytecode is identical, $((${#actual} / 2)) bytes"
  exit 0
fi

# First differing hex digit, 1-based, from cmp; none when one is a prefix of the other.
pos=$(cmp -l <(printf '%s' "$actual") <(printf '%s' "$expected") 2>/dev/null | awk 'NR == 1 { print $1 }' || true)
if [[ -z $pos ]]; then
  offset=$((${#actual} < ${#expected} ? ${#actual} / 2 : ${#expected} / 2))
else
  offset=$(((pos - 1) / 2))
fi
echo "fail: compiled $((${#actual} / 2)) bytes, committed $((${#expected} / 2)) bytes, first differing byte at offset $offset"
exit 1
