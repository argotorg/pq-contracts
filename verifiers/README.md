# Signature verifiers

Each implementation shares its Keccak, WOTS+C, and Merkle path code across the three schemes. The two leanSPHINCS designs use the same verifier with different parameter sets.

| Scheme | [Fe](fe/) | [Core Solidity](core-solidity/) | [Classic Solidity](solidity/) | [Upstream reference](solidity/reference/) |
| --- | --- | --- | --- | --- |
| leanXMSS | vectors pass (27,885 gas) | vectors pass (Sonatina 42,672 gas, Yul 90,661 gas) | vectors pass (149,001 gas) | |
| leanSPHINCS (EIP-8141) | vectors pass (112,582 gas) | vectors pass (Sonatina 154,907 gas, Yul 277,270 gas) | vectors pass (698,977 gas) | |
| leanSPHINCS (newer design) | vectors pass (131,240 gas) | vectors pass (Sonatina 179,476 gas, Yul 272,555 gas) | vectors pass (757,460 gas) | vectors pass (81,950 gas) |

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

The Fe builds run in the same Foundry harness as the others, through the same `verify(bytes,bytes,bytes)` interface. The Fe and Core Solidity (Sonatina) builds share a backend.
