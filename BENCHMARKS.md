# Benchmarks

Size and gas of the contracts and verifiers in this repository, per compiler. The figures are from the compiler revisions named below and will move as the compilers and proposals do. Corrections and reruns are welcome: see [Feedback](README.md#feedback).

## Account, migrator and paymaster

Runtime bytes / gas, measured on fevm. Gas is the account's VERIFY frame, the migration transaction, and the paymaster's payment frame.

| Build | Account | Migrator | Paymaster |
| --- | ---: | ---: | ---: |
| Hand-written geas | 48 / 2,293 | 26 / 134,806 | none exists |
| Fe | 49 / 2,298 | 33 / 134,846 | 738 / 5,280 |
| Core Solidity (Sonatina) | 63 / 2,337 | 41 / 134,865 | 1,244 / 7,399 |
| Classic Solidity (via IR, optimized) | 74 / 2,344 | 35 / 134,848 | 967 / 5,270 |
| Classic Solidity (SSA-CFG, optimized) | 63 / 2,331 | 32 / 134,844 | 913 / 5,255 |
| Classic Solidity (via IR, `--optimize-runs 999999999`) | 74 / 2,344 | 47 / 134,832 | 1,580 / 5,246 |
| Classic Solidity (SSA-CFG, `--optimize-runs 999999999`) | 63 / 2,331 | 47 / 134,832 | 1,611 / 5,244 |
| Core Solidity (Yul) | 116 / 2,457 | 76 / 134,944 | 1,268 / 7,728 |

The SSA-CFG rows are the classic Solidity source built with `--via-ssa-cfg` in place of `--via-ir`. The rows without a runs setting use solc's default of 200. All migrator gas figures are measured on the same signed migration transaction.

The build commands are in [Getting started](docs/getting-started.md#3-compile); the compiled bytecode behind each row is in the contract's `build/` folder. Gas was measured on [fevm](https://github.com/fe-lang/fevm/pull/35).

## Signature verifiers

The tables below record the baseline before specializing the Core Solidity verifier. With the same protocol fixture, the updated Core Solidity code and Sonatina `53cafc46` measured 100,620 gas in 3,239 runtime bytes at `-O 2`, or 88,905 gas in 20,450 bytes with [the optional speed setting](verifiers/README.md). The latter was also the highest gas used across the four valid protocol fixtures. These are warm calls. They exclude the account's verification frame and deployment.

Baseline gas for one accepting verification

| Scheme | [Fe](verifiers/fe/) | [Core Solidity](verifiers/core-solidity/) (Sonatina) | Core Solidity (Yul) | [Classic Solidity](verifiers/solidity/) | Classic Solidity (SSA-CFG) | [Upstream reference](verifiers/solidity/reference/) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 24,347 | 28,422 | 42,083 | 43,218 | 65,123 | |
| leanXMSS (144-bit, EIP-8483) | 23,769 | 27,410 | 41,087 | 42,218 | | |
| leanSPHINCS (EIP-8141) | 115,296 | 130,398 | 153,440 | 206,362 | 305,429 | 81,950 |
| leanSPHINCS (EIP-8141 protocol verifier) | 114,751 | 127,960 | 144,565 | 204,109 | | |
| leanSPHINCS (pre-2026-12-11) | 102,055 | 116,946 | 142,691 | 201,583 | 264,355 | |

Runtime bytes:

| Scheme | Fe | Core Solidity (Sonatina) | Core Solidity (Yul) | Classic Solidity | Classic Solidity (SSA-CFG) | Upstream reference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 810 | 1,019 | 1,684 | 1,502 | 2,154 | |
| leanXMSS (144-bit, EIP-8483) | 732 | 1,035 | 1,723 | 1,514 | | |
| leanSPHINCS (EIP-8141) | 1,043 | 1,418 | 2,098 | 2,548 | 2,960 | 11,582 |
| leanSPHINCS (EIP-8141 protocol verifier) | 819 | 1,093 | 1,374 | 2,311 | | |
| leanSPHINCS (pre-2026-12-11) | 989 | 1,313 | 2,078 | 2,113 | 2,769 | |

The `leanSPHINCS (EIP-8141)` row is the 18-byte-node scheme of `ethereum/lean-sphincs` at `e03316d` through `verify(bytes,bytes,bytes)` (36-byte public key and message, 5,646-byte signature). The `leanSPHINCS (EIP-8141 protocol verifier)` row wraps that scheme in the raw 5,746-byte `key || msg || pk || signature` contract-verifier interface (`key == keccak256(pk)`, signed message `msg || 0x00000000`, empty return on accept, revert on reject). The `leanSPHINCS (pre-2026-12-11)` row is kept for historical comparison with the earlier 16-byte-node / 7,740-byte-signature format specified by EIP-8141 before 2026-12-11 (`4ac9c0fd`).

The SSA-CFG column is the same Solidity source compiled with `--experimental --via-ssa-cfg --optimize` by a development build of solc (0.9.1-develop), which is the only place that code generator exists. That build's ordinary IR pipeline gives 42,871, 202,684 and 200,611 gas for leanXMSS, pre-2026-12-11 leanSPHINCS, and EIP-8141 leanSPHINCS. Both classic Solidity columns use `--optimize-runs 1000000`; `999999999` produces the same code. At solc's default of 200 that compiler gives 42,040, 208,338 and 202,617 gas through the IR pipeline and 65,633, 264,958 and 307,837 with SSA-CFG, in 1,244, 1,764 and 1,854 bytes and 1,789, 2,299 and 2,379 bytes. The 144-bit leanXMSS profile and the EIP-8141 protocol verifier row were not built with the 0.9.1-develop SSA-CFG compiler; the upstream unrolled leanXMSS library (`ethereum/leanxmss-evm-verifier` at `b7378cb`) targets solc 0.8.38 and is not compiled in this solc 0.8.33 tree.

The harness, the vectors and the commands that reproduce these figures are described in [`verifiers/README.md`](verifiers/README.md). The existing Fe and Core Solidity (Sonatina) rows were built with Sonatina at `eeaf2fddca` and Fe at `897b3418a7`; the EIP-8141 protocol verifier row was built with Fe at `81ef19728b`, Core Solidity at `6a0ffc4d`, and Sonatina at `45378e81`.
