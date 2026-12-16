# Post-quantum contracts

Example contracts for Ethereum's frame transactions (EIP-8141) and the proposals that travel with them in the Hegotá upgrade, each written in classic Solidity, Fe and Core Solidity. The repository is a starting point for contract developers who want to write against the new instructions before they ship, and a place to report what is missing in the compilers.

Everything here is a draft. The proposals are still changing, the compiler support lives on draft branches, and opcode numbers and semantics may move. The revisions that the contracts follow are listed under [References](#references).

## Start here

- [Frame transaction cheat sheet and implementation branches](docs/frame-proposals.md) covers the proposed claim formats, signing rules and mixed-signature example.
- [Getting started](docs/getting-started.md): get a compiler, compile a first account, run it locally.
- [Language reference](docs/language-reference.md): each new instruction and how it is spelled in the three languages.
- [Known gaps](docs/known-gaps.md): what is awkward or missing today, so that it is known before it is hit.
- [Benchmarks](BENCHMARKS.md): size and gas of every contract and verifier, with the commands that reproduce them.

## Tracking frame transactions and post-quantum signatures

The `frames-pqai-latest` branches track proposed changes to frame transactions,
account migration and signature verification. The [proposal guide](docs/frame-proposals.md)
links the published revisions and explains which settings can be combined.
For the mixed-signature example, select `bogota+12930+12931+12932`.
The devnet examples below use the fixed claim format.

- The compilers and backend are [Classic Solidity](https://github.com/micahscopes/solidity/tree/frames-pqai-latest), [Core Solidity](https://github.com/micahscopes/solcore-rs/tree/frames-pqai-latest), [Fe](https://github.com/micahscopes/fe/tree/frames-pqai-latest) and [Sonatina](https://github.com/micahscopes/sonatina/tree/frames-pqai-latest).
- Execution and verification examples use [FEVM](https://github.com/micahscopes/fevm/tree/frames-pqai-latest), [evmone](https://github.com/micahscopes/evmone/tree/frames-pqai-latest) and [hevm](https://github.com/micahscopes/hevm/tree/frames-pqai-latest).

## What is in the repository

| Folder | Contract | What it shows |
| --- | --- | --- |
| [`account/`](account/) | Lean account | The smallest account: check a post-quantum claim in a VERIFY frame and approve the transaction. |
| [`migrator/`](migrator/) | Lean migrator | Move an existing account from an ECDSA key to code-controlled delegation (EIP-7851). |
| [`paymaster/`](paymaster/) | Paymaster | Pay for another account's transaction, with deposits and delayed withdrawal. |
| [`verifiers/`](verifiers/) | leanXMSS and leanSPHINCS verifiers | Hash-based signature verification as ordinary contract code. |

Each folder has the three sources, a short README on behavior, and compiled bytecode under `build/`.

## Feedback

Reports from people who try this are the purpose of the repository.

- A problem with a contract here, with these documents, or anything that does not fit elsewhere: [open an issue](https://github.com/argotorg/pq-contracts/issues).
- A problem in one compiler: comment on its draft pull request, listed under [References](#references).

A useful report has the source that was compiled, the exact command, the compiler revision (`solc --version`, `fe --version`, or the commit that `solcore` was built from), the actual result and the expected one. "This was hard to write" is a useful report too: include what was wanted and what had to be written instead.

## Status and limits

- The contracts were run on [fevm](https://github.com/fe-lang/fevm/pull/35), an EVM written in Fe that implements the test network's rules. In nine account scenarios every build behaves as the hand-written account of the test network's load generator does, each migrator disables the old key and keeps frame execution working, and each paymaster sponsors a transaction.
- The post-quantum verifier in those runs is a stand-in. A larger third-party account compiled with each of the three compilers also ran on a local chain of the test network client, with real leanSPHINCS proofs (see [Known gaps](docs/known-gaps.md)).
- On the public Hegotá devnet, frame transactions using deployed leanSPHINCS verifier contracts were tested with a 100,000-gas verification budget. See [admission results and receipts](BENCHMARKS.md#public-devnet-admission).
- The compiled paymasters read their own storage during validation. The [paymaster tests](paymaster/README.md) cover devnet admission under the rules in use there.
- Opcode numbers and protocol verifier addresses are provisional devnet assignments (see [Known gaps](docs/known-gaps.md#specification-drift)).

## References

- Proposals: [EIP-8141](https://github.com/ethereum/EIPs/blob/2a8d5a46622e01fe04eb602965c33fdd1cc6d57f/EIPS/eip-8141.md) (frame transactions), [EIP-7851](https://github.com/ethereum/EIPs/blob/3e077bf4a72708a04cf0afeb98eabf66eeabe190/EIPS/eip-7851.md) (code-controlled delegation)
- Compiler drafts: [classic Solidity](https://github.com/argotorg/solidity/pull/17416) (also [applied to the 0.8.38 release](https://github.com/micahscopes/solidity/tree/bogota-frame-transactions-0.8.38)), [Fe](https://github.com/argotorg/fe/pull/2141), [Core Solidity](https://github.com/argotorg/solcore-rs/pull/216), and the shared backend [Sonatina #635](https://github.com/fe-lang/sonatina/pull/635) and [#648](https://github.com/fe-lang/sonatina/pull/648)
- Original contracts: [account.geas and migrator.geas](https://github.com/ethpandaops/spamoor/tree/d163f41154bba1b5db67ca99f9c8973c3c0d65c5/scenarios/frametx-lean); the paymaster is adapted from the assets of EIP-8141

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option. Files that carry a different SPDX identifier keep the license of the reference code they follow.
