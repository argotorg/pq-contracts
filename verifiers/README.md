# Signature verifiers

The multi-scheme verifiers share Keccak, WOTS+C, and Merkle path code across the five schemes. The published EIP-8141 leanSPHINCS design (`ethereum/lean-sphincs` at `e03316d`: 18-byte nodes, 36-byte public keys and messages, 5,646-byte signatures; `sphincs_v2` in Fe, `LeanSphincsV2` in Solidity and Core Solidity) is exposed both through the `verify(bytes,bytes,bytes)` comparison ABI and through the raw 5,746-byte EIP-8141 protocol verifier interface (`LeanSphincsEip8141`: `key || msg || pk || signature`, checking `key == keccak256(pk)`, signing `msg || 0x00000000`, returning empty on accept, reverting on reject). Alongside it, the upstream `sphincs-160` design (`ethereum/lean-sphincs` at `b8baf1b`, PR #90: 20-byte nodes, 40-byte public keys and messages, 6,772-byte signatures, FORS 17×10, layers 5+5+20, WOTS+C 40 chains / target sum 375; `sphincs_160` / `LeanSphincs160` and the proposed 6,876-byte `LeanSphincs160Eip8141` protocol verifier adaptation signing `msg || 0x0000000000000000`) is implemented in all three languages. The earlier pre-2026-12-11 leanSPHINCS design (16-byte nodes, 32-byte key and message, 7,740-byte signature; `sphincs_v1` / `LeanSphincsV1`) and both 128-bit and 144-bit EIP-8483 leanXMSS profiles are kept alongside them for benchmark comparison.

Every implementation passes the reference vectors and mutation sets, including the `ethereum/lean-sphincs@e03316d` Solidity and Lean vectors, `leanEthereum/leanVM@bindings-v0.23.0-beta.3` known answers, `tests-hegota-devnet@v0.1.0` protocol-verifier fixtures, and the `ethereum/lean-sphincs@b8baf1b` (`sphincs-160`) Solidity (37 Python), Lean (4 Spec), and 9 EIP-8141 32-byte-message protocol fixtures. Gas and size per scheme and compiler are in [Benchmarks](../BENCHMARKS.md#signature-verifiers).

Foundry replays the [Fe vectors](fe/src/) and their mutations, and measures one accepting warm call per build on Osaka. The upstream reference uses its fixed-width key and message ABI; the variable-length verifiers also check short keys and messages, and the two protocol verifiers check their respective 5,746-byte and 6,876-byte frames.

The Fe verifier sources use the core byte, cursor and scratch-buffer helpers from [Fe #2188](https://github.com/argotorg/fe/pull/2188). To reproduce the gas figures, use the Sonatina pin from [Fe #2179](https://github.com/argotorg/fe/pull/2179). [Sonatina #698](https://github.com/fe-lang/sonatina/pull/698) preserves the four-bit bound on WOTS digits loaded from enum fields so the compiler can generate jump tables.
The Fe build requires `ref` bindings in `recv` and `CalldataBytesView.start()` from [Fe #2174](https://github.com/argotorg/fe/pull/2174). The ABI messages use ordinary `Bytes` fields. Receivers borrow their payloads directly from calldata.

The Fe `LeanSphincs160BytesVerifier` follows the [Geas ABI at 5e06f77](https://github.com/ethereum/lean-sphincs/blob/5e06f7733a30297d91e93a66f4e3086dc6cde1e3/evm/README.md#abi-and-staticcall-usage). Use `abi.encodeCall` for `verify(bytes,bytes,bytes)`. For 40-byte keys, 40-byte messages and 6,772-byte signatures it requires exactly 7,108 bytes, offsets `(0x60, 0xc0, 0x120)` and zero padding. Any other layout with those lengths reverts. Malformed ABI data also reverts. Decodable arguments of the wrong lengths and invalid signatures return `false`. This rule applies only to this contract. The fixed ABI, raw protocol and 144-bit verifiers keep their own input formats.

Fe also provides [LeanSphincs160Standalone](fe/src/sphincs_160_standalone.fe), a dedicated calldata verifier matching [Geas at 8cc0d76](https://github.com/ethereum/lean-sphincs/blob/8cc0d76056d9a102bb08fd245d96bb08e77b3e0a/evm/README.md#abi-and-staticcall-usage). It accepts only the canonical 7,108-byte encoding above. **Wrong argument lengths also revert**, including empty arguments. A correctly encoded call returns `false` for a failed WOTS+C sum or a root mismatch. The verifier walks the signature in wire order, from the randomizer through 17 FORS openings and three WOTS+C proofs with authentication paths of 5, 5 and 20 nodes.

Run from the repository root with `solc 0.8.39` (required by the unmodified `reference/sphincs-160/LeanSphincs.sol` pragma). For Core Solidity, set `SOLCORE_STD` to the compiler's standard-library directory.

```sh
forge test --root verifiers/solidity --use "$(command -v solc)" -vv
fe build -O 2 --emit bytecode --out-dir verifiers/core-solidity/out/fe verifiers/fe
mkdir -p verifiers/core-solidity/out/bytecode/fe
for f in verifiers/core-solidity/out/fe/*.bin; do cp "$f" "verifiers/core-solidity/out/bytecode/fe/$(basename "$f" .bin).hex"; done
verifiers/core-solidity/compile.sh solcore "$SOLCORE_STD" solc sonatina verifiers/core-solidity/out/bytecode
forge test --root verifiers/core-solidity --use "$(command -v solc)" -vv
```

To favor execution gas over deployment size, rebuild both Core Solidity protocol verifiers with a Sonatina compiler that supports `--optimize-runs`.

```sh
SPHINCS_OPTIMIZE_RUNS=max verifiers/core-solidity/compile.sh solcore "$SOLCORE_STD" solc sonatina verifiers/core-solidity/out/bytecode LeanSphincsEip8141 LeanSphincs160Eip8141
forge test --root verifiers/core-solidity --use "$(command -v solc)" --match-contract 'SonatinaSphincs(160)?Eip8141Test' -vv
```

The default is `-O 2`. Both protocol gas tests measure a warm call on the first valid fixture. The 144-bit test also reports the most expensive of its four valid fixtures. A frame transaction also pays for the rest of verification.

The Fe builds run in the same Foundry harness as the others, through `verify(bytes,bytes,bytes)`, the fixed-width ABIs, and the raw 5,746-byte `LeanSphincsEip8141` and 6,876-byte `LeanSphincs160Eip8141` fallbacks. The Fe and Core Solidity (Sonatina) builds share a backend.

Run the native Fe tests in groups. Linking every fixture into one optimized test program can exceed the 16-bit jump table offset limit.

```sh
for group in xmss_ sphincs_v1 sphincs_v2 sphincs_eip8141 sphincs_160 hashsig_; do
    fe test -O 2 --filter "$group" verifiers/fe || exit 1
done
```

A differential fuzz suite feeds the same inputs to every build of each scheme (including both protocol verifiers) and requires identical results. After building the bytecode above:

```sh
forge test --root verifiers/core-solidity --use "$(command -v solc)" --match-contract DifferentialFuzzTest --fuzz-runs 20000 --fuzz-seed 0x20261209 -vv
```

See [public devnet admission](../BENCHMARKS.md#public-devnet-admission) for the separate frame transaction results. Foundry measures ordinary calls and does not submit transactions to the devnet.
