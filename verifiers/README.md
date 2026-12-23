# Signature verifiers

Active Core Solidity and Classic Solidity targets focus on the upstream 160-bit parameter sets (20-byte nodes, 40-byte public keys, and 40-byte messages). Superseded 128-bit and 144-bit Core Solidity and Classic Solidity verifiers, the 144-bit Solidity reference, and their vector harnesses have been moved to [deprecated/](deprecated/) so they remain readable for reference while active builds stay clean.

The multi-scheme Fe verifiers in `verifiers/fe/` share Keccak, WOTS+C, and Merkle path code across the five schemes (including `sphincs_v2`, `sphincs_160`, `sphincs_v1`, and both 128-bit and 144-bit EIP-8483 leanXMSS profiles).

## Comparable standalone vs EIP-8141 protocol interfaces

For `leanSPHINCS-160` (`ethereum/lean-sphincs`: FORS 17×10, layers 5+5+20, WOTS+C 40 chains, target sum 375, 6,772-byte signatures), two distinct interfaces are kept because they serve different callers:

- **Standalone verifiers (compare directly against upstream):** `LeanSphincs160` (Core Solidity and Classic Solidity, `verify(bytes,bytes,bytes) -> bool`), `LeanSphincs160BytesVerifier` (Fe, `verify(bytes,bytes,bytes) -> bool`), and `LeanSphincs160Verifier` (Fe, fixed-width ABI matching the upstream Solidity reference). Use these for apples-to-apples comparisons against the upstream standalone Geas verifier in `ethereum/lean-sphincs`.
- **EIP-8141 `PROOF`-frame wrappers (do not mix into standalone comparisons):** `LeanSphincs160Eip8141` (all three languages). Accepts raw packed calldata `key (32 B) || msg (32 B) || pk (40 B) || signature (6,772 B)` (6,876 bytes total), checks `key == keccak256(pk)`, pads `msg` with eight trailing zero bytes to 40 bytes, returns empty data on accept, and reverts on reject. It is slightly smaller and cheaper than the standalone ABI because it skips dynamic ABI decoding and always zero-pads the final eight message bytes.

For `leanXMSS-160` (`ethereum/lean-xmss`, `ethereum/sys-asm` #62), only the upstream standalone Geas verifier exists so far; Core Solidity and Classic Solidity implementations have not been added yet.

Every implementation passes the reference vectors and mutation sets, including the `ethereum/lean-sphincs@e03316d` Solidity and Lean vectors, `leanEthereum/leanVM@bindings-v0.23.0-beta.3` known answers, `tests-hegota-devnet@v0.1.0` protocol-verifier fixtures, and the `ethereum/lean-sphincs@b8baf1b` (`sphincs-160`) Solidity (37 Python), Lean (4 Spec), and 9 EIP-8141 32-byte-message protocol fixtures. Gas and size per scheme and compiler are in [Benchmarks](../BENCHMARKS.md#signature-verifiers).

Foundry replays the [Fe vectors](fe/src/) and their mutations, and measures one accepting warm call per build on Osaka. The upstream reference uses its fixed-width key and message ABI; the variable-length verifiers also check short keys and messages, and the two protocol verifiers check their respective 5,746-byte and 6,876-byte frames.

The Fe build requires `ref` bindings in `recv` and `CalldataBytesView.start()` from [Fe #2174](https://github.com/argotorg/fe/pull/2174). The ABI messages use ordinary `Bytes` fields. Receivers borrow their payloads directly from calldata.

The Fe `LeanSphincs160BytesVerifier` follows the [Geas ABI at 5e06f77](https://github.com/ethereum/lean-sphincs/blob/5e06f7733a30297d91e93a66f4e3086dc6cde1e3/evm/README.md#abi-and-staticcall-usage). Use `abi.encodeCall` for `verify(bytes,bytes,bytes)`. For 40-byte keys, 40-byte messages and 6,772-byte signatures it requires exactly 7,108 bytes, offsets `(0x60, 0xc0, 0x120)` and zero padding. Any other layout with those lengths reverts. Malformed ABI data also reverts. Decodable arguments of the wrong lengths and invalid signatures return `false`. This rule applies only to this contract. The fixed ABI, raw protocol and 144-bit verifiers keep their own input formats.

Fe also provides [LeanSphincs160Standalone](fe/src/contracts.fe), a canonical calldata verifier backed by [sphincs_160::verify_canonical](fe/src/sphincs_160.fe) matching [Geas at 8cc0d76](https://github.com/ethereum/lean-sphincs/blob/8cc0d76056d9a102bb08fd245d96bb08e77b3e0a/evm/README.md#abi-and-staticcall-usage). It accepts only the canonical 7,108-byte encoding above. **Wrong argument lengths also revert**, including empty arguments. A correctly encoded call returns `false` for a failed WOTS+C sum or a root mismatch. The verifier walks the signature in wire order, from the randomizer through 17 FORS openings and three WOTS+C proofs with authentication paths of 5, 5 and 20 nodes.

Run from the repository root with `solc 0.8.39` (required by the unmodified `reference/sphincs-160/LeanSphincs.sol` pragma). For Core Solidity, set `SOLCORE_STD` to the compiler's standard-library directory.

```sh
forge test --root verifiers/solidity --use "$(command -v solc)" -vv
fe build -O 2 --emit bytecode --out-dir verifiers/core-solidity/out/fe verifiers/fe
mkdir -p verifiers/core-solidity/out/bytecode/fe
for f in verifiers/core-solidity/out/fe/*.bin; do cp "$f" "verifiers/core-solidity/out/bytecode/fe/$(basename "$f" .bin).hex"; done
verifiers/core-solidity/compile.sh solcore "$SOLCORE_STD" solc sonatina verifiers/core-solidity/out/bytecode
forge test --root verifiers/core-solidity --use "$(command -v solc)" -vv
```

Pass `--optimize-runs RUNS` immediately after the output directory to set the
expected execution count for all selected Sonatina builds. The compiler accepts
a count or `max`. This option takes precedence over `SPHINCS_OPTIMIZE_RUNS` and
leaves the Yul build at 1,000,000 runs.

To favor execution gas over deployment size, rebuild both Core Solidity protocol verifiers with a Sonatina compiler that supports `--optimize-runs`.

```sh
SPHINCS_OPTIMIZE_RUNS=max verifiers/core-solidity/compile.sh solcore "$SOLCORE_STD" solc sonatina verifiers/core-solidity/out/bytecode LeanSphincs160Eip8141
forge test --root verifiers/core-solidity --use "$(command -v solc)" --match-contract 'SonatinaSphincs160Eip8141Test' -vv
```

The default is `-O 2`. The protocol gas test measures a warm call on the first valid fixture. A frame transaction also pays for the rest of verification.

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
