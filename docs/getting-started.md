# Getting started

This guide takes a contract developer from nothing to a compiled account for frame transactions, in classic Solidity, Fe or Core Solidity. It assumes familiarity with contracts and with one of the three languages, and none with frame transactions.

## The model in brief

A frame transaction (EIP-8141) is a list of frames. Each frame is a call with a mode:

- A **PROOF** frame carries a signature and names a protocol verifier. The protocol checks it before any code runs and records a *claim*: (verifier, key, message).
- A **VERIFY** frame calls an account, read-only. The account decides whether to approve the transaction, usually by asking whether a claim exists, and approves a *scope*: execution, payment, or both.
- **SENDER** and **DEFAULT** frames do the work, as calls from the sender or from the entry point.

So a contract never sees or checks the signature. It asks one question, "does this transaction prove that key K signed message M under verifier V?" (`HASCLAIM`), and answers with `APPROVE`. That is what makes post-quantum signatures practical: verification is done by the protocol, and the account holds only its policy.

Three things follow that surprise people:

1. The frame instructions halt outside a frame transaction, using all gas. A contract that can also be called normally must check the caller before touching them. `eth_call` cannot evaluate them either.
2. `APPROVE` ends the call. Nothing after it runs.
3. A claim is visible to every contract called in the transaction, not only in the VERIFY frame. An ERC-1271 `isValidSignature` can answer with `HASCLAIM`, which lets existing applications accept post-quantum signatures unchanged.

## 1. Get a compiler

Only one is needed. All are draft branches built from source.

### Classic Solidity

```sh
git clone --branch bogota-frame-transactions https://github.com/micahscopes/solidity
cd solidity && mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DUSE_Z3=OFF -DUSE_CVC4=OFF
cmake --build . --target solc -j
./solc/solc --version
```

Needs CMake, a C++20 compiler and Boost (see the [Solidity build documentation](https://docs.soliditylang.org/en/latest/installing-solidity.html#building-from-source)). The branch is on the 0.9 development line, so sources must accept that version: `pragma solidity ^0.8.x;` is refused (see [Known gaps](known-gaps.md#classic-solidity)).

### Fe

```sh
git clone --branch frame-transactions https://github.com/micahscopes/fe
cd fe && cargo build --release -p fe
./target/release/fe --version
```

### Core Solidity

```sh
git clone --branch frame-transactions https://github.com/micahscopes/solcore-rs
cd solcore-rs && cargo build --release --locked -p solcore-driver
./target/release/solcore --help
```

The frame-transaction branch emits Yul or a [geas](https://github.com/fjl/geas) assembly listing, not bytecode. Step 3 shows both routes.

## 2. A first account

The lean account in [`account/`](../account/) is the smallest useful contract: it holds one public key, and in a VERIFY frame it approves the transaction if a leanSPHINCS claim over the transaction's signature hash exists for that key.

Classic Solidity ([`account/solidity/LeanAccount.sol`](../account/solidity/LeanAccount.sol)), the core of it:

```solidity
function enter() private {
    if (msg.sender != ENTRY_POINT) return;              // a plain call: do nothing
    uint256 index = tx.frameindex;
    if (tx.framemode(index) != MODE_VERIFY) return;     // not a VERIFY frame
    if (!tx.hasclaim(LEANSPHINCS_VERIFIER, publicKey, tx.sighash)) revert();
    tx.approve(tx.framescope(index));                   // approve what the frame allows
}
```

Fe ([`account/fe/lean_account.fe`](../account/fe/lean_account.fe)):

```fe
_ uses (ctx, mut frame, key) {
    if ctx.caller() != Address::new(ENTRY_POINT) { return }
    let current = frame.current_frame_index()
    if frame.frame_param(frame: current, FRAMEPARAM_MODE) != VERIFY_MODE { return }
    if !frame.has_claim(verifier: Address::new(LEANSPHINCS_VERIFIER), key, message: frame.sig_hash()) {
        revert_empty()
    }
    frame.approve_raw(frame.frame_param(frame: current, FRAMEPARAM_ALLOWED_SCOPE))
}
```

Core Solidity ([`account/core-solidity/lean_account.sol`](../account/core-solidity/lean_account.sol)):

```solidity
fallback() payable {
    if (msgSender() == entryPoint()) {
        let current = txparam(txParamCurrentFrameIndex());
        if (frameparam(current, frameParamMode()) == frameModeVerify()) {
            if (hasclaim(Typedef.rep(leanSphincsVerifier()), Typedef.rep(key), txparam(txParamSigHash())) == 0) {
                revert_(0, 0);
            }
            let scope = frameparam(current, frameParamAllowedScope());
            assembly { approve(0, 0, scope) }
        }
    }
}
```

The three do the same four things in the same order: check the caller, check the mode, check the claim, approve the allowed scope. The [language reference](language-reference.md) lists every instruction and constant.

## 3. Compile

From the root of this repository:

```sh
# Classic Solidity
solc --experimental --evm-version bogota --via-ir --optimize --no-cbor-metadata \
  --bin --bin-runtime account/solidity/LeanAccount.sol

# Fe
fe build --evm-version bogota --optimize 2 --emit bytecode,runtime-bytecode \
  --contract LeanAccount --out-dir out account/fe/lean_account.fe

# Core Solidity, through Yul and the classic compiler above
solcore --std-root /path/to/solcore-rs/std --evm-version bogota \
  --emit-yul=out/lean_account.yul account/core-solidity/lean_account.sol
solc --experimental --evm-version bogota --strict-assembly --optimize --bin out/lean_account.yul

# Core Solidity, through Sonatina and geas
solcore --std-root /path/to/solcore-rs/std --evm-version bogota \
  --emit-geas=out/lean_account.geas account/core-solidity/lean_account.sol
(cd out && geas -a -no-nl lean_account.geas > lean_account.creation.hex)
```

The compiled results for each contract are also checked in under its `build/` folder, for comparison.

Without the version flag, each compiler names what is missing. For example, classic Solidity at its default version reports `"frameindex" is not supported by the VM version.`, and Fe reports the library function and the `--evm-version` value that enables it.

## 4. Run

There is no public test network endpoint to point at yet, and the usual local tools (anvil, revm, `fe test`) do not implement frame transactions. Two things do:

- [fevm](https://github.com/fe-lang/fevm), an EVM written in Fe, runs with `--fork bogota`. The contracts in this repository were tested on it.
- The test network's execution client, [ethrex](https://github.com/lambdaclass/ethrex) on its `hegota-devnet-0` branch, run as a one-node local chain (`ethrex --dev --network fixtures/genesis/l1-hegota.json`). The third-party project [pq-frames](https://github.com/rahul-kothari/pq-frames) has a script that starts one, a TypeScript library that encodes and signs frame transactions, and a leanSPHINCS signer. Its example account, compiled with each of the three compilers here, runs on that chain.

A frame transaction for the lean account has three frames: a PROOF frame to the leanSPHINCS verifier (`0x81a3`), a VERIFY frame to the account with the scope to approve, and a SENDER frame with the call to make. The [account README](../account/README.md) describes the self-paid and sponsored shapes.

## 5. Go further

- [`paymaster/`](../paymaster/): an account that approves payment only, for someone else's transaction.
- [`migrator/`](../migrator/): moving an existing key-controlled account to code-controlled delegation with `SETSELFDELEGATE`.
- [`verifiers/`](../verifiers/): leanXMSS and leanSPHINCS verification in contract code, for use where no protocol verifier exists.
- ERC-1271: an `isValidSignature(hash, signature)` that returns the magic value when `HASCLAIM(verifier, key, hash)` holds lets applications that already accept contract signatures work with post-quantum keys. The signature argument is unused; the proof is in a PROOF frame of the same transaction.

## 6. Report what happened

See [Feedback](../README.md#feedback). The [known gaps](known-gaps.md) list is the current state of what is missing; additions are welcome.
