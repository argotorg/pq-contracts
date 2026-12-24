# Getting started

How to compile and run a contract that uses frame transactions (EIP-8141), in classic Solidity, Fe or Core Solidity.

## The model

A frame transaction is a list of frames. Each frame is a call with a mode:

- **PROOF**: carries a signature and names a protocol verifier. The protocol checks it before any code runs and records a *claim*: (verifier, key, message).
- **VERIFY**: a read-only call to an account, which decides whether to approve the transaction and for what *scope*: execution, payment, or both.
- **SENDER** and **DEFAULT**: the work, as calls from the sender or from the entry point.

A contract does not check the signature. It asks whether a claim exists (`HASCLAIM`) and answers with `APPROVE`.

Three rules to know before writing code:

1. The frame instructions halt outside a frame transaction and use all gas. A contract that is also called normally must check the caller first. `eth_call` cannot evaluate them.
2. `APPROVE` ends the call. Nothing after it runs.
3. A claim is visible to every contract called in the transaction. An ERC-1271 `isValidSignature` can answer with `HASCLAIM`.

## 1. Get a compiler

One is enough. All are draft branches built from source.

**Classic Solidity**

```sh
git clone --branch bogota-frame-transactions-0.8.38 https://github.com/micahscopes/solidity
cd solidity
git submodule update --init --depth 1 deps/fmtlib deps/nlohmann-json deps/range-v3
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DUSE_Z3=OFF -DUSE_CVC4=OFF
cmake --build . --target solc -j
```

CMake initializes those three submodules implicitly when they are missing, which clones their full histories. Initializing them shallowly first avoids those extra downloads.

This branch is the draft applied to the 0.8.38 release, so existing `^0.8.x` sources and libraries compile unchanged. The branch `bogota-frame-transactions` is the same change on the 0.9 development line. Build requirements are those of the [Solidity build documentation](https://docs.soliditylang.org/en/latest/installing-solidity.html#building-from-source).

**Fe**

```sh
git clone --branch frame-transactions https://github.com/micahscopes/fe
cd fe && cargo build --release -p fe
```

**Core Solidity**

```sh
git clone --branch frame-transactions https://github.com/micahscopes/solcore-rs
cd solcore-rs && cargo build --release --locked -p solcore-driver
```

This branch emits Yul or a [geas](https://github.com/fjl/geas) assembly listing, not bytecode.

## 2. A first account

The lean account in [`account/`](../account/) holds one 32-byte claim key, which for leanSPHINCS is `keccak256` of the public key (36 bytes in the published EIP-8141 draft at `e03316d`; 40 bytes in the upstream `sphincs-160` profile at `b8baf1b`). In a VERIFY frame it approves the transaction if a leanSPHINCS claim over the transaction's signature hash exists for that key.

Classic Solidity ([`LeanAccount.sol`](../account/solidity/LeanAccount.sol)):

```solidity
function enter() private {
    if (msg.sender != ENTRY_POINT) return;              // a plain call: do nothing
    uint256 index = tx.frameindex;
    if (tx.framemode(index) != MODE_VERIFY) return;     // not a VERIFY frame
    if (!tx.hasclaim(LEANSPHINCS_VERIFIER, publicKey, tx.sighash)) revert();
    tx.approve(tx.framescope(index));                   // approve what the frame allows
}
```

Fe ([`lean_account.fe`](../account/fe/lean_account.fe)):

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

Core Solidity ([`lean_account.sol`](../account/core-solidity/lean_account.sol)):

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

Each checks the caller, the mode and the claim, then approves the allowed scope. The [language reference](language-reference.md) lists every instruction and constant.

## 3. Compile

From the root of this repository:

```sh
# Classic Solidity
solc --experimental --evm-version bogota --via-ir --optimize --no-cbor-metadata \
  --bin --bin-runtime account/solidity/LeanAccount.sol

# Fe
fe build --evm-version bogota --optimize 2 --emit bytecode,runtime-bytecode \
  --contract LeanAccount --out-dir out account/fe/lean_account.fe

# Fe, optional Geas listing of the deployment code (out/LeanAccount.geas)
fe build --evm-version bogota --optimize 2 --emit geas \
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

Compiled results for each contract are checked in under its `build/` folder. Without `--evm-version bogota`, each compiler reports which instruction is unavailable.

## 4. Run

Anvil, revm and `fe test` do not implement frame transactions. The following environments were used to test them.

- [fevm](https://github.com/fe-lang/fevm), an EVM written in Fe, with `--fork bogota`. The contracts here were tested on it.
- [ethrex](https://github.com/lambdaclass/ethrex) on its `hegota-devnet-0` branch, as a one-node local chain: `ethrex --dev --network fixtures/genesis/l1-hegota.json`. The third-party project [pq-frames](https://github.com/rahul-kothari/pq-frames) has a TypeScript library that encodes and signs frame transactions and a leanSPHINCS signer.
- The public `hegota-devnet-0` network. See [transaction receipts](../BENCHMARKS.md#public-devnet-admission) for the deployed contract verifiers.

A frame transaction for the lean account has three frames: a PROOF frame to the leanSPHINCS verifier (`0x81a3`), a VERIFY frame to the account, and a SENDER frame with the call to make. The [account README](../account/README.md) describes the self-paid and sponsored shapes.

## Next

- [`paymaster/`](../paymaster/): approve payment only, for another account's transaction.
- [`migrator/`](../migrator/): move a key-controlled account to code-controlled delegation with `SETSELFDELEGATE`.
- [`verifiers/`](../verifiers/): leanXMSS and leanSPHINCS verification in contract code.
- [Known gaps](known-gaps.md) and [how to report a problem](../README.md#feedback).
