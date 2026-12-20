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

Gas for one accepting warm call on Osaka. Fe and Core Solidity use the variable-length ABI except in the protocol row. The Core Solidity protocol build uses `SPHINCS_OPTIMIZE_RUNS=max`. At the default `-O 2` it uses 100,620 gas in 3,239 runtime bytes.

| Scheme | [Fe](verifiers/fe/) | [Core Solidity](verifiers/core-solidity/) (Sonatina) | Core Solidity (Yul) | [Classic Solidity](verifiers/solidity/) | Classic Solidity (SSA-CFG) | [Upstream reference](verifiers/solidity/reference/) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 16,787 | 28,401 | 42,083 | 43,218 | 65,123 | |
| leanXMSS (144-bit, EIP-8483) | 16,221 | 26,934 | 41,087 | 42,218 | | |
| leanSPHINCS (EIP-8141) | 69,414 | 102,320 | 126,791 | 206,362 | 305,429 | 81,950 |
| leanSPHINCS (EIP-8141 protocol verifier) | 69,022 | 88,905 | 117,625 | 204,109 | | |
| leanSPHINCS (pre-2026-12-11) | 67,437 | 103,690 | 124,433 | 201,583 | 264,355 | |

Deployed runtime bytes

| Scheme | Fe | Core Solidity (Sonatina) | Core Solidity (Yul) | Classic Solidity | Classic Solidity (SSA-CFG) | Upstream reference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 13,581 | 1,015 | 1,684 | 1,502 | 2,154 | |
| leanXMSS (144-bit, EIP-8483) | 11,250 | 1,023 | 1,723 | 1,514 | | |
| leanSPHINCS (EIP-8141) | 14,521 | 3,369 | 3,877 | 2,548 | 2,960 | 11,582 |
| leanSPHINCS (EIP-8141 protocol verifier) | 13,316 | 20,450 | 3,168 | 2,311 | | |
| leanSPHINCS (pre-2026-12-11) | 19,015 | 1,719 | 2,475 | 2,113 | 2,769 | |

Across the four valid protocol fixtures, peak gas was 69,024 for Fe, 88,905 for Core Solidity via Sonatina, 117,625 for Core Solidity via Yul and 204,172 for classic Solidity. These calls exclude deployment and the account verification frame.

The fixed-width Fe entry points take the same signatures with fixed-size key and message arguments.

| Scheme | Gas | Runtime bytes |
| --- | ---: | ---: |
| leanXMSS | 16,541 | 13,452 |
| leanXMSS (144-bit, EIP-8483) | 16,012 | 11,157 |
| leanSPHINCS (EIP-8141) | 69,190 | 14,422 |
| leanSPHINCS (pre-2026-12-11) | 67,194 | 18,908 |

The `leanSPHINCS (EIP-8141)` row is the 18-byte-node scheme of `ethereum/lean-sphincs` at `e03316d` through `verify(bytes,bytes,bytes)` (36-byte public key and message, 5,646-byte signature). The `leanSPHINCS (EIP-8141 protocol verifier)` row wraps that scheme in the raw 5,746-byte `key || msg || pk || signature` contract-verifier interface (`key == keccak256(pk)`, signed message `msg || 0x00000000`, empty return on accept, revert on reject). The `leanSPHINCS (pre-2026-12-11)` row is kept for historical comparison with the earlier 16-byte-node / 7,740-byte-signature format specified by EIP-8141 before 2026-12-11 (`4ac9c0fd`).

The SSA-CFG column is the same Solidity source compiled with `--experimental --via-ssa-cfg --optimize` by a development build of solc (0.9.1-develop), which is the only place that code generator exists. That build's ordinary IR pipeline gives 42,871, 202,684 and 200,611 gas for leanXMSS, pre-2026-12-11 leanSPHINCS, and EIP-8141 leanSPHINCS. Both classic Solidity columns use `--optimize-runs 1000000`; `999999999` produces the same code. At solc's default of 200 that compiler gives 42,040, 208,338 and 202,617 gas through the IR pipeline and 65,633, 264,958 and 307,837 with SSA-CFG, in 1,244, 1,764 and 1,854 bytes and 1,789, 2,299 and 2,379 bytes. The 144-bit leanXMSS profile and the EIP-8141 protocol verifier row were not built with the 0.9.1-develop SSA-CFG compiler; the upstream unrolled leanXMSS library (`ethereum/leanxmss-evm-verifier` at `b7378cb`) targets solc 0.8.38 and is not compiled in this solc 0.8.33 tree.

The harness, the vectors and the commands that reproduce these figures are described in [`verifiers/README.md`](verifiers/README.md). Fe used `87d11ddfd9` plus the library changes from [Fe #2188](https://github.com/argotorg/fe/pull/2188) at `82bccc34cc`, Sonatina [`e4a29b203`](https://github.com/fe-lang/sonatina/commit/e4a29b20373023542828b28268270bb3eac4fb75) and `-O 2` for the tables above. Core Solidity used Solcore `74d032d3` with Sonatina `53cafc46`, `-O 2` and the protocol setting above. The Yul build used solc 0.8.33 with one million optimizer runs.

### leanSPHINCS 160-bit profile

The [upstream 160-bit profile](https://github.com/ethereum/lean-sphincs/pull/90) at `b8baf1b` uses 40-byte keys and messages and 6,772-byte signatures. The proposed 6,876-byte protocol adaptation verifies `msg || 0x0000000000000000`. Each cell gives warm call gas / deployed runtime bytes on Osaka for the first valid fixture.

| Build | Variable ABI | Fixed ABI | Protocol |
| --- | ---: | ---: | ---: |
| Fe | 76,498 / 14,666 | 76,137 / 15,466 | 75,971 / 14,386 |
| Fe (standalone, canonical calldata, `-O 2`) | 76,515 / 14,506 | | |
| Fe (standalone, canonical calldata, `-O s`) | 77,715 / 8,738 | | |
| Core Solidity (Sonatina, `-O 2`) | 112,077 / 3,335 | | 110,208 / 3,205 |
| Core Solidity (Sonatina, `SPHINCS_OPTIMIZE_RUNS=max`) | | | 102,616 / 10,647 |
| Core Solidity (Yul) | 137,453 / 3,853 | | 128,291 / 3,140 |
| Classic Solidity | 220,532 / 2,545 | | 219,902 / 2,303 |
| [Upstream reference](verifiers/solidity/reference/sphincs-160/) | | 90,086 / 11,918 | |

These measurements use Fe `87d11ddfd9` plus the Fe #2188 libraries and Sonatina [`0bad5df1c`](https://github.com/fe-lang/sonatina/commit/0bad5df1c20354fc587db9e022cf7a349a10e9c9) at `-O 2` unless indicated. The standalone WOTS loop relies on this compiler revision to turn the runtime starting digit into a jump table. Core Solidity used Solcore `74d032d3` with Sonatina `53cafc46`. The vendored reference requires solc 0.8.39, so the 160-bit tests, Classic Solidity and Yul builds use that version with one million optimizer runs. The earlier tables retain their original compiler versions.

## Public devnet admission

On 15 December 2026, each build of `LeanSphincsEip8141` was deployed on `hegota-devnet-0` (chain ID 705632405). The initial transactions requested 90,000 gas for a PROOF frame targeting the deployed verifier and 10,000 gas for the account's VERIFY frame. The account checked the claim against the transaction signature hash before approving a transfer in the SENDER frame.

| Verifier | Warm call gas | Public RPC result |
| --- | ---: | --- |
| Fe | 69,784 | [Mined in block 6,127](https://dora.hegota-devnet-0.ethpandaops.io/tx/0x1154f2a7c22f11a6ff2df95a2e9b8801bfad971020eaeadc1ce805fb6356610f) |
| Core Solidity (Sonatina) | 88,905 | [Mined in block 6,153](https://dora.hegota-devnet-0.ethpandaops.io/tx/0x61317ca565d78845e2e1dde04847af733d53d3013be9ed55f0744a46272f44f4) on retry with 95,000 gas for PROOF and 5,000 for VERIFY |
| Core Solidity (Yul) | 117,625 | No receipt within 180 seconds |
| Classic Solidity (via IR) | 204,109 | No receipt within 180 seconds |

Both mined transactions completed all three frames and transferred the expected amount. Their receipts report the full PROOF limits of 90,000 and 95,000 gas respectively, plus 298 gas for VERIFY in each case. The warm call column measures the verifier separately in Foundry.

The first Core Solidity (Sonatina) attempt also timed out. The retry used a fresh account and proof, so the result does not establish a minimum gas limit. A timeout alone does not show why a transaction was not included.

Earlier tests on 14 December also confirmed a [sponsored Fe account transaction](https://dora.hegota-devnet-0.ethpandaops.io/tx/0xee6357a9172a143ee8e20ccd0e3e9beb6e3a713f54a0ad7ea9dc20b805d90e37) and a [Core Solidity migration](https://dora.hegota-devnet-0.ethpandaops.io/tx/0xedac1da6546c9398e4177d027c52f8c677289f9c580e80bfda0779c6fd3cb73e).
