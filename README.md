# Post-quantum contracts

An account, a migrator and a paymaster for Ethereum's frame transactions (EIP-8141, with EIP-7851 for the migrator), targeting hegota-devnet-0, the first test network of the Hegotá upgrade. Each is written in classic Solidity, Fe and Core Solidity. They mirror the hand-written geas contracts that the test network's load generator uses.

Each contract has its own folder with the three sources and their compiled bytecode under `build/`. The builds that go through Sonatina also have a `.geas` listing there, which assembles back to the same creation bytecode with [geas](https://github.com/fjl/geas/tree/b2e2b0003c01765e5a9bd68d992dddfc2067d0b0).

## Size and gas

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

## Building

All three compilers need their frame transaction branches (see References).

```sh
# Classic Solidity
solc --experimental --evm-version bogota --via-ir --optimize --no-cbor-metadata \
  --bin --bin-runtime account/solidity/LeanAccount.sol

# Fe
fe build --evm-version bogota --optimize 2 --emit bytecode,runtime-bytecode \
  --contract LeanAccount --out-dir out account/fe/lean_account.fe

# Core Solidity
solcore --std-root std --evm-version bogota account/core-solidity/lean_account.sol
```

## Testing

The contracts were run on [fevm](https://github.com/fe-lang/fevm/pull/35), an EVM written in Fe that implements the test network's rules. In nine account scenarios every build behaves as the hand-written account does, each migrator disables the old key and keeps frame execution working, and each paymaster sponsors a transaction.

Limits: the post-quantum signature verifier in those tests is a stand-in, nothing has run on a live network, and admission by the public mempool is untested. Both compiled paymasters read their own storage during validation, which the proposal allows only for its canonical paymaster.

The specifications are drafts. EIP-7851 assigns opcode 0xA7 to SETSELFDELEGATE; the remaining frame-transaction opcode numbers are still provisional.

## References

- [EIP-8141](https://github.com/ethereum/EIPs/blob/4ac9c0fd0002975c199cfdecc49f9c025d036bd6/EIPS/eip-8141.md), [EIP-7851](https://github.com/ethereum/EIPs/blob/3e077bf4a72708a04cf0afeb98eabf66eeabe190/EIPS/eip-7851.md)
- Original contracts: [account.geas and migrator.geas](https://github.com/ethpandaops/spamoor/tree/d163f41154bba1b5db67ca99f9c8973c3c0d65c5/scenarios/frametx-lean); the paymaster is adapted from the assets of EIP-8141
- Compilers: [Sonatina #635](https://github.com/fe-lang/sonatina/pull/635), [Fe](https://github.com/micahscopes/fe/tree/frame-transactions), [Core Solidity](https://github.com/micahscopes/solcore-rs/tree/frame-transactions), [classic Solidity](https://github.com/micahscopes/solidity/tree/bogota-frame-transactions)

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option. Files that carry a different SPDX identifier keep the license of the reference code they follow.
