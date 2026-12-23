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
| leanXMSS | 16,721 | 28,401 | 42,083 | 43,218 | 65,123 | |
| leanXMSS (144-bit, EIP-8483) | 16,155 | 26,934 | 41,087 | 42,218 | | |
| leanSPHINCS (EIP-8141) | 69,348 | 102,320 | 126,791 | 206,362 | 305,429 | 81,950 |
| leanSPHINCS (EIP-8141 protocol verifier) | 69,022 | 88,905 | 117,625 | 204,109 | | |
| leanSPHINCS (pre-2026-12-11) | 67,371 | 103,690 | 124,433 | 201,583 | 264,355 | |

Deployed runtime bytes

| Scheme | Fe | Core Solidity (Sonatina) | Core Solidity (Yul) | Classic Solidity | Classic Solidity (SSA-CFG) | Upstream reference |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| leanXMSS | 13,524 | 1,015 | 1,684 | 1,502 | 2,154 | |
| leanXMSS (144-bit, EIP-8483) | 11,172 | 1,023 | 1,723 | 1,514 | | |
| leanSPHINCS (EIP-8141) | 14,370 | 3,369 | 3,877 | 2,548 | 2,960 | 11,582 |
| leanSPHINCS (EIP-8141 protocol verifier) | 13,198 | 20,450 | 3,168 | 2,311 | | |
| leanSPHINCS (pre-2026-12-11) | 18,534 | 1,719 | 2,475 | 2,113 | 2,769 | |

Across the four valid protocol fixtures, peak gas was 69,024 for Fe, 88,905 for Core Solidity via Sonatina, 117,625 for Core Solidity via Yul and 204,172 for classic Solidity. These calls exclude deployment and the account verification frame.

The fixed-width Fe entry points take the same signatures with fixed-size key and message arguments.

| Scheme | Gas | Runtime bytes |
| --- | ---: | ---: |
| leanXMSS | 16,511 | 13,425 |
| leanXMSS (144-bit, EIP-8483) | 15,982 | 11,105 |
| leanSPHINCS (EIP-8141) | 69,160 | 14,285 |
| leanSPHINCS (pre-2026-12-11) | 67,164 | 18,455 |

The `leanSPHINCS (EIP-8141)` row is the 18-byte-node scheme of `ethereum/lean-sphincs` at `e03316d` through `verify(bytes,bytes,bytes)` (36-byte public key and message, 5,646-byte signature). The `leanSPHINCS (EIP-8141 protocol verifier)` row wraps that scheme in the raw 5,746-byte `key || msg || pk || signature` contract-verifier interface (`key == keccak256(pk)`, signed message `msg || 0x00000000`, empty return on accept, revert on reject). The `leanSPHINCS (pre-2026-12-11)` row is kept for historical comparison with the earlier 16-byte-node / 7,740-byte-signature format specified by EIP-8141 before 2026-12-11 (`4ac9c0fd`).

The SSA-CFG column is the same Solidity source compiled with `--experimental --via-ssa-cfg --optimize` by a development build of solc (0.9.1-develop), which is the only place that code generator exists. That build's ordinary IR pipeline gives 42,871, 202,684 and 200,611 gas for leanXMSS, pre-2026-12-11 leanSPHINCS, and EIP-8141 leanSPHINCS. Both classic Solidity columns use `--optimize-runs 1000000`; `999999999` produces the same code. At solc's default of 200 that compiler gives 42,040, 208,338 and 202,617 gas through the IR pipeline and 65,633, 264,958 and 307,837 with SSA-CFG, in 1,244, 1,764 and 1,854 bytes and 1,789, 2,299 and 2,379 bytes. The 144-bit leanXMSS profile and the EIP-8141 protocol verifier row were not built with the 0.9.1-develop SSA-CFG compiler; the upstream unrolled leanXMSS library (`ethereum/leanxmss-evm-verifier` at `b7378cb`) targets solc 0.8.38 and is not compiled in this solc 0.8.33 tree.

The harness, the vectors and the commands that reproduce these figures are described in [`verifiers/README.md`](verifiers/README.md). We built the Fe verifiers above with [Fe `0035f94109`](https://github.com/argotorg/fe/commit/0035f9410935a2bbbfbcb3d827effe210a29f881) and its pinned Sonatina [`9ecbb81b05`](https://github.com/fe-lang/sonatina/commit/9ecbb81b05d096a584fad286427b870a989401d8) at `-O 2`. Core Solidity used Solcore `74d032d3` with Sonatina `53cafc46`, `-O 2` and the protocol setting above. The Yul build used solc 0.8.33 with one million optimizer runs.

### leanSPHINCS 160-bit profile

The [upstream 160-bit profile](https://github.com/ethereum/lean-sphincs/pull/90) at `b8baf1b` uses 40-byte keys and messages and 6,772-byte signatures. The proposed 6,876-byte protocol adaptation verifies `msg || 0x0000000000000000`. Each cell gives warm call gas / deployed runtime bytes on Osaka for the first valid fixture.

| Build | Variable ABI | Fixed ABI | Protocol |
| --- | ---: | ---: | ---: |
| Fe | 76,432 / 14,507 | 76,107 / 15,320 | 75,971 / 14,259 |
| [Fe standalone](verifiers/fe-sphincs-160/src/lib.fe) (`-O s`) | 77,674 / 8,554 | | |
| Fe standalone (`-O 2`) | 76,563 / 14,350 | | |
| Fe standalone (`-O 2 --optimize-runs max`) | 76,425 / 17,617 | | |
| Core Solidity (Sonatina, `-O 2`) | 112,077 / 3,335 | | 110,208 / 3,205 |
| Core Solidity (Sonatina, `SPHINCS_OPTIMIZE_RUNS=max`) | | | 102,616 / 10,647 |
| Core Solidity (Yul) | 137,453 / 3,853 | | 128,291 / 3,140 |
| Classic Solidity | 220,532 / 2,545 | | 219,902 / 2,303 |
| [Upstream reference](verifiers/solidity/reference/sphincs-160/) | | 90,086 / 11,918 | |

We used the Fe and Sonatina revisions above with `-O 2` unless the row specifies different flags. The [standalone ingot](verifiers/README.md#standalone-leansphincs-160-in-fe) requires canonical calldata and reverts on wrong lengths. All three standalone builds passed [the 79,000-gas check](verifiers/core-solidity/test/Fe.t.sol) on all 16 accepted fixtures.

Core Solidity used Solcore `74d032d3` with Sonatina `53cafc46`. The vendored reference requires solc 0.8.39, so the 160-bit tests, Classic Solidity and Yul builds use that version with one million optimizer runs.

#### Standalone Fe and upstream Geas

The [upstream harness](https://github.com/ethereum/lean-sphincs/blob/8cc0d76056d9a102bb08fd245d96bb08e77b3e0a/evm/test/LeanSphincs.t.sol) measures ten warm calls on Prague. Its fixtures and gas measurement code differ from the Osaka harness above. All four builds passed the same 41 tests with Forge 1.5.1 and solc 0.8.39.

To reproduce the Fe rows, use a clean copy of [the upstream EVM project](https://github.com/ethereum/lean-sphincs/tree/8cc0d76056d9a102bb08fd245d96bb08e77b3e0a/evm) for each build. Copy the Fe `.bin` and `.runtime.bin` outputs into `bytecode/leansphincs_initcode.hex` and `bytecode/leansphincs.hex` respectively. In `src/LeanSphincs.sol` set `RUNTIME_CODEHASH` to the Keccak-256 hash of the deployed bytecode. Run `forge test -vv` in `evm/` with the original tests.

| Build | Warm call gas | Runtime bytes |
| --- | ---: | ---: |
| Geas (`8cc0d76`) | 80,783–80,861 | 10,362 |
| Fe (`-O s`) | 77,689–77,692 | 8,554 |
| Fe (`-O 2`) | 76,578–76,581 | 14,350 |
| Fe (`-O 2 --optimize-runs max`) | 76,440–76,443 | 17,617 |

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
