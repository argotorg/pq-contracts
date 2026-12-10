# Signature verifiers

Each implementation shares its Keccak, WOTS+C, and Merkle path code across the three schemes. The two leanSPHINCS designs use the same verifier with different parameter sets.

| Scheme | [Fe](fe/) | [Core Solidity](core-solidity/) | [Classic Solidity](solidity/) | [Upstream reference](solidity/reference/) |
| --- | --- | --- | --- | --- |
| leanXMSS | vectors pass (101,831 gas) | vectors pass (Sonatina 42,672 gas, Yul 90,661 gas) | vectors pass (149,001 gas) | |
| leanSPHINCS (EIP-8141) | vectors pass (495,153 gas) | vectors pass (Sonatina 154,907 gas, Yul 277,270 gas) | vectors pass (698,977 gas) | |
| leanSPHINCS (newer design) | vectors pass (530,754 gas) | vectors pass (Sonatina 179,476 gas, Yul 272,555 gas) | vectors pass (757,460 gas) | vectors pass (81,950 gas) |

The Fe figures are measured on fevm from the receipt of a call to the compiled wrapper, so they are not exactly comparable with the others. Foundry replays the [Fe vectors](fe/src/) and their mutations, and measures one accepting warm call per build on Osaka. The reference uses its fixed-width key and message ABI. The variable-length verifiers also check short keys and messages.

Run from the repository root with solc 0.8.33. For Core Solidity, set `SOLCORE_STD` to the compiler's standard-library directory.

```sh
forge test --root verifiers/solidity --use "$(command -v solc)" -vv
verifiers/core-solidity/compile.sh solcore "$SOLCORE_STD" solc sonatina verifiers/core-solidity/out/bytecode
forge test --root verifiers/core-solidity --use "$(command -v solc)" -vv
```
