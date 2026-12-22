#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

usage() {
    printf 'Usage: %s SOLCORE STD_ROOT SOLC SONATINA OUTPUT_DIR [--optimize-runs RUNS] [CONTRACT ...]\n' "$0" >&2
    exit 2
}

if (( $# < 5 )); then
    usage
fi
solcore=$1 std_root=$2 solc=$3 sonatina=$4 output=$5
shift 5
optimize_runs=
if [[ ${1:-} == --optimize-runs ]]; then
    if [[ -z ${2:-} || $2 == --* ]]; then
        usage
    fi
    optimize_runs=$2
    shift 2
fi
if (( $# == 0 )); then
    set -- LeanXmss LeanXmss144 LeanSphincsV1 LeanSphincsV2 LeanSphincsEip8141 LeanSphincs160 LeanSphincs160Eip8141 PrimitiveChecks
fi
source_dir=$(cd -- "$(dirname -- "$0")/src" && pwd)
mkdir -p -- "$output/yul" "$output/sonatina"
output=$(cd -- "$output" && pwd)

for contract in "$@"; do
    yul="$output/yul/$contract.yul"
    ir="$output/sonatina/$contract.sntn"
    "$solcore" "$source_dir/$contract.sol" --std-root "$std_root" --evm-version osaka \
        --emit-yul="$yul" --emit-sonatina="$ir"

    "$solc" --strict-assembly --optimize --optimize-runs 1000000 --bin "$yul" |
        awk '/^Binary representation:/ {
            if (getline == 1 && /^[0-9a-fA-F]+$/) {
                printf "0x%s", $0
                found++
            }
        } END { if (found != 1) exit 1 }' > "$output/yul/$contract.hex"

    flags=(-O 2)
    if [[ ($contract == LeanSphincsEip8141 || $contract == LeanSphincs160Eip8141) && -n ${SPHINCS_OPTIMIZE_RUNS:-} ]]; then
        flags+=(--optimize-runs "$SPHINCS_OPTIMIZE_RUNS")
    fi
    if [[ -n $optimize_runs ]]; then
        flags=(-O 2 --optimize-runs "$optimize_runs")
    fi
    "$sonatina" build "${flags[@]}" "$ir"
    { printf '0x'; od -An -tx1 -v "$output/sonatina/$contract.evm.bin" | tr -d ' \n'; } \
        > "$output/sonatina/$contract.hex"
done
