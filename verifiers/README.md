# Signature verifiers

Each implementation shares its Keccak, WOTS+C, and Merkle path code across the four schemes. The two leanSPHINCS designs use the same verifier with different parameter sets, and the 144-bit EIP-8483 leanXMSS profile sits alongside the 128-bit leanXMSS profile.

Every implementation passes the reference vectors and the mutation sets.

Gas for one accepting verification:

| Scheme | [Fe](fe/) | [Core Solidity](core-solidity/) (Sonatina) | Core Solidity (Yul) | [Classic Solidity](solidity/) | Classic Solidity (SSA-CFG) | [Upstream reference](solidity/reference/) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 24,347 | 28,422 | 42,083 | 43,218 | 65,123 | |
| leanXMSS (144-bit, EIP-8483) | 23,769 | 27,410 | 41,087 | 42,218 | | |
| leanSPHINCS (EIP-8141) | 102,055 | 116,946 | 142,691 | 201,583 | 264,355 | |
| leanSPHINCS (newer design) | 115,296 | 130,398 | 153,440 | 206,362 | 305,429 | 81,950 |

Runtime bytes:

| Scheme | Fe | Core Solidity (Sonatina) | Core Solidity (Yul) | Classic Solidity | Classic Solidity (SSA-CFG) | Upstream reference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 810 | 1,019 | 1,684 | 1,502 | 2,154 | |
| leanXMSS (144-bit, EIP-8483) | 732 | 1,035 | 1,723 | 1,514 | | |
| leanSPHINCS (EIP-8141) | 989 | 1,313 | 2,078 | 2,113 | 2,769 | |
| leanSPHINCS (newer design) | 1,043 | 1,418 | 2,098 | 2,548 | 2,960 | 11,582 |

The SSA-CFG column is the same Solidity source compiled with `--experimental --via-ssa-cfg --optimize` by a development build of solc (0.9.1-develop), which is the only place that code generator exists. That build's ordinary IR pipeline gives 42,871, 202,684 and 200,611 gas. Both classic Solidity columns use `--optimize-runs 1000000`; `999999999` produces the same code. At solc's default of 200 that compiler gives 42,040, 208,338 and 202,617 gas through the IR pipeline and 65,633, 264,958 and 307,837 with SSA-CFG, in 1,244, 1,764 and 1,854 bytes and 1,789, 2,299 and 2,379 bytes. The 144-bit leanXMSS profile was not built with the 0.9.1-develop SSA-CFG compiler; its upstream unrolled library (`ethereum/leanxmss-evm-verifier` at `b7378cb`) targets solc 0.8.38 and is not compiled in this solc 0.8.33 tree.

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
