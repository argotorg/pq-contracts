# Known gaps

What is awkward or missing today for someone writing frame-transaction contracts with these compilers. The list comes from porting a third-party account ([pq-frames](https://github.com/rahul-kothari/pq-frames) `PQAccount`: a VERIFY entry, ERC-1271, a signed ETH transfer with an EIP-712 digest, an event and custom errors) to all three languages on 2026-12-11, at the compiler revisions of the draft pull requests on that date. All three ports compile, expose the same function selectors, and completed that project's example (a sponsored Permit2 transfer and a signed ETH transfer in one frame transaction) on a local chain of the test network client, ethrex at `df337036`.

Runtime size of that account, optimized: classic Solidity 1,374 bytes (IR pipeline), Fe 1,304, Core Solidity 1,844 (Sonatina) or 2,193 (Yul). Gas of its VERIFY frame: classic Solidity 352 (default pipeline), Fe 367, Core Solidity 2,480 (Sonatina) or 2,807 (Yul); the Core Solidity figure includes a storage read where the others read an immutable.

Additions and corrections are welcome: see [Feedback](../README.md#feedback).

## All three

- **No local test runner executes the instructions.** `fe test`, Foundry and anvil run pre-Hegotá rules, so the success path of a VERIFY frame or a claim check cannot be unit tested. The failure paths before the first frame instruction can.
- **The frame instructions halt outside a frame transaction.** `eth_call` and gas estimation against a contract that reaches them fail. A contract that is also called normally must check the caller first.
- **Typed layers stop at the sender's VERIFY frame.** The typed frame layers of Fe and Core Solidity do not cover a claim check in an ordinary call (ERC-1271, a signed transfer) or an account that approves payment for another sender. Those use the raw instruction.

## Classic Solidity

- **Two branches.** The draft pull request is on the 0.9 development line, which refuses sources that declare `pragma solidity ^0.8.x`. The branch `bogota-frame-transactions-0.8.38` applies the same change to the 0.8.38 release and accepts them. It is built as a pre-release, so a pragma that requires exactly `0.8.38` or later is refused.
- **Needs `--experimental`** together with `--evm-version bogota`.
- **No named constants** for the verifier addresses, approval scopes and frame modes. Contracts declare their own.
- Everything else the ported account needed is a member of `tx`, with no inline assembly.

## Fe

- **`bytes calldata` parameters are copied to memory.** A view type is rejected in a message definition.
- **No `receive`.** A catch-all handler with a check for empty call data stands in, and the ABI output has a `fallback` entry in its place.
- **No `immutable` keyword and no generated getters.** A `pub` field compiles but has no getter; a constructor parameter cannot share a field's name.
- **Verifier addresses, scopes and modes are plain `u256` constants** on the raw instruction, so a key and a message can be swapped without a compile error.
- **No `abi.encode` for hashing.** An EIP-712 struct hash is assembled word by word, and the field order is not checked.
- **A contract-level `uses` clause is not inherited** by the handlers inside `recv`; each repeats it.
- **Error selectors appear shifted in the bytecode** after optimization, which matters only to tools that search bytecode for selector constants.

## Core Solidity

- **No bytecode output on the frame-transaction branch.** The compiler emits Yul or a geas listing; reaching deployable bytes takes a second tool, and the runtime code has to be cut out of the listing by hand. Direct bytecode output is a separate draft ([solcore-rs#217](https://github.com/argotorg/solcore-rs/pull/217)) that is not yet combined with the frame-transaction branch.
- **No events or custom errors.** Both are written by hand with `log` and `mstore`, and neither appears in the ABI output.
- **No immutables or constants.** A value fixed at deployment goes in storage, so the storage layout differs from a classic Solidity contract with an immutable.
- **No `view`, no getters.** The ABI output marks every function `nonpayable`.
- **No `abi.encode`, `abi.encodePacked` or `receive`,** and `bytes calldata` is not supported. `std.eip712` covers the domain separator and the final digest.
- **`approve` is reachable only through an `assembly` block,** and `hasclaim` takes untyped words.
- **Block and message values are raw words.** There is no `block.timestamp`, `address(this)` or `msg.sender` syntax, and a low-level value call is a seven-argument `call`.

## Specification drift

- **leanSPHINCS format.** The published EIP-8141 draft ([EIPs#12912](https://github.com/ethereum/EIPs/pull/12912)) currently pins the 18-byte-node scheme of `ethereum/lean-sphincs@e03316d` (36-byte public keys, 5,646-byte signatures, 5,746-byte protocol input, `msg || 0x00000000`). Upstream `ethereum/lean-sphincs` has since moved to the 20-byte-node `sphincs-160` profile at `b8baf1b` ([lean-sphincs#90](https://github.com/ethereum/lean-sphincs/pull/90): 40-byte public keys, 6,772-byte signatures, 6,876-byte protocol input, `msg || 0x0000000000000000`). In both profiles the claim key is `keccak256(publicKey)`, so the accounts here (which store a 32-byte claim key) work unchanged. [`verifiers/`](../verifiers/) retains the published 144-bit `e03316d` verifier (`LeanSphincsV2` / `LeanSphincsEip8141`) and adds the upstream `sphincs-160` verifier and its proposed 6,876-byte protocol adaptation (`LeanSphincs160` / `LeanSphincs160Eip8141`) alongside it in all three languages (as well as the pre-2026-12-11 `v1` design).
- **Opcode numbers and verifier addresses** are test network assignments.
