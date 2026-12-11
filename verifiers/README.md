# Signature verifiers

Each implementation shares its Keccak, WOTS+C, and Merkle path code across the four schemes. The two leanSPHINCS designs use the same verifier with different parameter sets, and the 144-bit EIP-8483 leanXMSS profile sits alongside the 128-bit leanXMSS profile.

Every implementation passes the reference vectors and the mutation sets. Gas and size per scheme and compiler are in [Benchmarks](../BENCHMARKS.md#signature-verifiers).

Foundry replays the [Fe vectors](fe/src/) and their mutations, and measures one accepting warm call per build on Osaka. The reference uses its fixed-width key and message ABI. The variable-length verifiers also check short keys and messages.

Run from the repository root with solc 0.8.33. For Core Solidity, set `SOLCORE_STD` to the compiler's standard-library directory.

```sh
forge test --root verifiers/solidity --use "$(command -v solc)" -vv
fe build -O 2 --emit bytecode --out-dir verifiers/core-solidity/out/fe verifiers/fe
mkdir -p verifiers/core-solidity/out/bytecode/fe
for f in verifiers/core-solidity/out/fe/*.bin; do cp "$f" "verifiers/core-solidity/out/bytecode/fe/$(basename "$f" .bin).hex"; done
verifiers/core-solidity/compile.sh solcore "$SOLCORE_STD" solc sonatina verifiers/core-solidity/out/bytecode
forge test --root verifiers/core-solidity --use "$(command -v solc)" -vv
```

The Fe builds run in the same Foundry harness as the others, through the same `verify(bytes,bytes,bytes)` interface. The Fe and Core Solidity (Sonatina) builds share a backend. Both were built with Sonatina at `eeaf2fddca`, Fe at `897b3418a7`.

A differential fuzz suite feeds the same inputs to every build of each scheme and requires identical results. After building the bytecode above:

```sh
forge test --root verifiers/core-solidity --use "$(command -v solc)" --match-contract DifferentialFuzzTest --fuzz-runs 20000 --fuzz-seed 0x20261209 -vv
```
