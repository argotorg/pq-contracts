# Language reference

How each new instruction is written in the three languages. The names are those of the draft branches listed in the [README](../README.md#references) and may change with the proposals.

All three compilers select the instruction set with `--evm-version bogota`. Classic Solidity also needs `--experimental`.

## Instructions

| Instruction | Classic Solidity | Fe (`std::evm::FrameTx`) | Core Solidity (`std.opcodes`) |
| --- | --- | --- | --- |
| `TXPARAM` (`0xb0`) | `tx.sighash`, `tx.sender`, `tx.framecount`, `tx.frameindex`, `tx.stategasleft` | `frame.tx_param(P)`, `frame.sig_hash()`, `frame.frame_count()`, `frame.current_frame_index()` | `txparam(selector)` |
| `FRAMEPARAM` (`0xb3`) | `tx.framemode(i)`, `tx.framescope(i)`, `tx.frametarget(i)`, `tx.frameflags(i)`, `tx.framedatalength(i)`, `tx.framestatus(i)`, and the other `tx.frame...(i)` members | `frame.frame_param(frame: i, P)` | `frameparam(frameIndex, selector)` |
| `FRAMEDATALOAD` (`0xb1`) | `tx.framedataword(i, offset)` | `frame.frame_data_load(frame: i, offset: o)` | `framedataload(dataOffset, frameIndex)` |
| `FRAMEDATACOPY` (`0xb2`) | `tx.framedata(i)` | `frame.frame_data_copy(...)` | `framedatacopy(memOffset, dataOffset, length, frameIndex)` |
| `HASCLAIM` (`0xb4`) | `tx.hasclaim(verifier, key, message)` | `frame.has_claim(verifier: v, key: k, message: m)` | `hasclaim(verifier, key, digest)` |
| `APPROVE` (`0xaa`) | `tx.approve(scope)` | `frame.approve(grant)`, `frame.approve_raw(scope)` | `approve(0, 0, scope)` in an `assembly` block |
| `SETSELFDELEGATE` (`0xa7`, EIP-7851) | `setselfdelegate(delegate)` | `delegation.set_self_delegate(delegate, authorization: proof)` (effect `Delegation`) | `setselfdelegate(delegate)` |

In classic Solidity the same instructions are also Yul builtins under their lowercase names (`txparam`, `frameparam`, `framedataload`, `framedatacopy`, `hasclaim`, `approve`, `setselfdelegate`), for inline assembly.

`APPROVE` and `SETSELFDELEGATE` end the current call, like `return`. Code after them does not run.

## Constants

| Meaning | Value | Fe (`std::evm::frame`) | Core Solidity (`std.eip8141`) |
| --- | --- | --- | --- |
| Entry point: the caller of DEFAULT, VERIFY and PROOF frames | `0xaa` | `ENTRY_POINT` | `entryPoint()` |
| secp256k1 verifier | `0x81a1` | `SECP256K1_VERIFIER` | `secp256k1Verifier()` |
| leanSPHINCS verifier | `0x81a3` | `LEANSPHINCS_VERIFIER` | `leanSphincsVerifier()` |
| Scope: payment | `1` | `Grant::payment()` | `approvePayment()` |
| Scope: execution | `2` | `Grant::execution()` | `approveExecution()` |
| Scope: execution and payment | `3` | `Grant::both()` | `approveExecutionAndPayment()` |
| Mode: default, verify, sender, proof | `0`, `1`, `2`, `3` | `FRAME_MODE_VERIFY` and the `FRAMEPARAM_*`, `TXPARAM_*` selectors | `frameModeDefault()`, `frameModeVerify()`, `frameModeSender()`, `frameModeProof()`, and the `frameParam...()`, `txParam...()` selectors |

Classic Solidity has no named constants for these yet; contracts declare their own (see [`account/solidity/LeanAccount.sol`](../account/solidity/LeanAccount.sol)).

The verifier addresses are test network assignments, not final. The proposal no longer has a P-256 verifier at `0x81a2`; the constants `P256_VERIFIER` (Fe) and `p256Verifier()` (Core Solidity) remain on the draft branches until they are updated.

## Typed layers

Fe and Core Solidity each have a typed layer over the raw instructions, in which the type system checks the caller, the frame mode and the list of frames before a VERIFY frame can approve:

- Fe: `std::evm::frame` (`enter_verify<S>()`, `VerifyFrame`, `Grant`, `Claim`, `TxView`). Example: `pq_wallet.fe` in the Fe draft's fixtures.
- Core Solidity: `std.frame` and `std.delivery`.

Both currently cover the VERIFY frame of a sending account only. Claim checks in ordinary calls, such as an ERC-1271 `isValidSignature`, use the raw instruction (see [Known gaps](known-gaps.md)).

## Optional proposals

- EIP-7906 (transaction trace, `TXTRACE` `0xb6` and `EVENTDATACOPY` `0xb7`): `--evm-version @future` in classic Solidity, `--evm-version bogota+7906` in Fe and Core Solidity.
- EIP-8298 (`SETCODEFROM`, which shares opcode `0xa7` with `SETSELFDELEGATE`): `--evm-version bogota-7851+8298` in Fe and Core Solidity. Not in classic Solidity.
