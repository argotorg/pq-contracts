# Signature verifiers

Each implementation shares its Keccak, WOTS+C, and Merkle path code across the three schemes. The two leanSPHINCS designs use the same verifier with different parameter sets.

Every implementation passes the reference vectors and the mutation sets.

Gas for one accepting verification:

| Scheme | [Fe](fe/) | [Core Solidity](core-solidity/) (Sonatina) | Core Solidity (Yul) | [Classic Solidity](solidity/) | Classic Solidity (SSA-CFG) | [Upstream reference](solidity/reference/) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 27,367 | 28,422 | 42,083 | 43,218 | 65,123 | |
| leanSPHINCS (EIP-8141) | 110,229 | 116,946 | 142,691 | 201,583 | 264,355 | |
| leanSPHINCS (newer design) | 128,948 | 130,398 | 153,440 | 206,362 | 305,429 | 81,950 |

Runtime bytes:

| Scheme | Fe | Core Solidity (Sonatina) | Core Solidity (Yul) | Classic Solidity | Classic Solidity (SSA-CFG) | Upstream reference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 707 | 1,019 | 1,684 | 1,502 | 2,154 | |
| leanSPHINCS (EIP-8141) | 996 | 1,313 | 2,078 | 2,113 | 2,769 | |
| leanSPHINCS (newer design) | 1,082 | 1,418 | 2,098 | 2,548 | 2,960 | 11,582 |

The SSA-CFG column is the same Solidity source compiled with `--experimental --via-ssa-cfg --optimize` by a development build of solc (0.9.1-develop), which is the only place that code generator exists. That build's ordinary IR pipeline gives 42,871, 202,684 and 200,611 gas.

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
