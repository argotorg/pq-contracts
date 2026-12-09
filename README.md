# Frame transaction contracts for hegota-devnet-0

This repository collects an [account](account/), a [migrator](migrator/) and a [paymaster](paymaster/) for the Bogota execution-layer fork. Each contract has classic Solidity, Fe and Core Solidity sources with archived creation and runtime bytecode. The account and paymaster use EIP-8141 frame transactions, and the migrator uses EIP-7851 to switch off ECDSA authority after migration.

## Runtime size and gas

Each cell gives runtime bytes / gas. The columns use successful account VERIFY frame gas, migration self-call transaction gas and successful paymaster payment frame gas. The migration self-calls use different calldata, so their totals include different intrinsic calldata charges. The Fe paymaster size is the deployed runtime with its immutable word.

| Build | Account | Migrator | Paymaster |
| --- | ---: | ---: | ---: |
| Hand-written Spamoor account | 48 / 2,293 | n/a | n/a |
| Classic Solidity, optimized via IR | 74 / 2,344 | 40 / 135,264 | 958 / 5,252 |
| Fe, Sonatina | 49 / 2,298 | 40 / 135,492 | 737 / 5,277 |
| Core Solidity, Sonatina | 63 / 2,337 | 46 / 135,507 | 1,244 / 7,399 |
| Core Solidity, Yul | 116 / 2,457 | 83 / 135,594 | 1,268 / 7,728 |

The table uses the local fevm results. Those tests ran the hand-written account, the compiled EIP-7851 migrators and the compiled single-contract paymasters. [Pinned fevm fixtures](https://github.com/fe-lang/fevm/blob/72dc09a3fed0bbfbd8e9d09010e3553b431dd97c/ingots/chain/src/devnet_contract_artifacts.fe)

## Compilation

The creation files exclude ABI-encoded constructor arguments. The contract READMEs describe the arguments and runtime templates.

### Classic Solidity

The draft source pin is [`dc11f695a`](https://github.com/micahscopes/solidity/tree/dc11f695a56eced61f8060ffc35ffaa52eeee960). The archived artifact replay used a compiler identifying itself as `333d184c.mod` with the Bogota changes at `1771b7921`.

The compilation commands below were not run during assembly.

```sh
for source in account/solidity/LeanAccount.sol migrator/solidity/LeanMigrator.sol \
  paymaster/solidity/CanonicalPaymasterSingle.sol paymaster/solidity/CanonicalPaymaster.sol
do
  solc --experimental --evm-version bogota --no-cbor-metadata --via-ir --optimize \
    --combined-json abi,bin,bin-runtime "$source"
done

jq -n --rawfile src paymaster/solidity/CanonicalPaymasterPay.yul '
  {language:"Yul",sources:{"CanonicalPaymasterPay.yul":{content:$src}},settings:{
    experimental:true,evmVersion:"bogota",optimizer:{enabled:true},
    outputSelection:{"*":{"*":["evm.bytecode.object","evm.deployedBytecode.object","evm.deployedBytecode.immutableReferences"]}}
  }}' | solc --standard-json
```

### Fe

The included source is pinned at [`7b51b23201`](https://github.com/micahscopes/fe/tree/7b51b23201eb673b21233e79a0b7a7a4cc5097d8). The archived build used [`59e7d992bd`](https://github.com/micahscopes/fe/tree/59e7d992bd28627f6f78b96c7017795d1ec13eac) and the fixtures are identical at both revisions. From this repository, with the draft `fe` on PATH, the command writes both bytecode objects into the selected build directory.

The three compilation commands below were not run during assembly.

```sh
fe build --evm-version bogota --emit bytecode,runtime-bytecode --contract LeanAccount \
  --optimize 2 --out-dir account/fe/build account/fe/lean_account.fe
fe build --evm-version bogota --emit bytecode,runtime-bytecode --contract LeanMigrator \
  --optimize 2 --out-dir migrator/fe/build migrator/fe/lean_migrator.fe
fe build --evm-version bogota --emit bytecode,runtime-bytecode --contract Paymaster \
  --optimize 2 --out-dir paymaster/fe/build paymaster/fe/paymaster.fe
```

### Core Solidity

The included source is pinned at [`52002588`](https://github.com/micahscopes/solcore-rs/tree/520025885966c5e0e496e4f160d39fff07c48572). Both archived bytecode variants were built at [`a76134d7`](https://github.com/micahscopes/solcore-rs/tree/a76134d7d45bdb86d4b3fe52d0ad9747eb13f817), before changes to the account and paymaster source and comment edits in the migrator. Run these historical commands from the Core Solidity checkout at the artifact revision. Set `OUT` to an existing output directory and put the draft `solc` on PATH.

The Cargo command and the Yul commands below were not run during assembly. The recorded Yul build used the same Bogota draft assembler family as classic Solidity.

```sh
SOLCORE_ARTIFACT_DIR="$OUT" CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  CARGO_INCREMENTAL=0 cargo test -j4 -p solcore-sonatina --test lowering -- --ignored write_devnet_artifacts

FIXTURES=crates/sonatina/tests/fixtures/frame_tx/devnet
for stem in lean_account lean_migrator paymaster; do
  target/debug/solcore --std-root std --evm-version bogota \
    --emit-yul="$OUT/$stem.yul" "$FIXTURES/$stem.sol"
  solc --strict-assembly --experimental --evm-version bogota --optimize --bin "$OUT/$stem.yul"
  jq -n --arg file "$stem.yul" --rawfile source "$OUT/$stem.yul" '
    {language:"Yul",sources:{($file):{content:$source}},settings:{
      experimental:true,evmVersion:"bogota",optimizer:{enabled:true},
      outputSelection:{"*":{"*":["evm.bytecode.object","evm.deployedBytecode.object"]}}
    }}' | solc --standard-json
done
```

## Test scope

Local [fevm at `72dc09a`](https://github.com/fe-lang/fevm/tree/72dc09a3fed0bbfbd8e9d09010e3553b431dd97c) exercised ordinary and frame calls, sponsorship and migration with a leanSPHINCS stand-in and real secp256k1 proofs. The receipts cover local execution. Network execution, real leanSPHINCS verification and public mempool admission remain untested. The compiled single-contract paymasters and the adapted two-contract paymaster read their own storage during validation. The proposal's public mempool exception for that read applies only to the canonical paymaster recognized by runtime code. [EIP-8141 validation rules](https://github.com/ethereum/EIPs/blob/d44d2fd4d748a6b5620529e377349d865e9fc7f0/EIPS/eip-8141.md#canonical-paymaster)

## References

EIP-8141 and EIP-7851 are drafts. Opcode assignments are provisional. [EIP-8141](https://github.com/ethereum/EIPs/blob/d44d2fd4d748a6b5620529e377349d865e9fc7f0/EIPS/eip-8141.md) · [EIP-7851](https://github.com/ethereum/EIPs/blob/2531ce094ea203db1999382143aa12b081b524e1/EIPS/eip-7851.md)

- Original sources. [Spamoor account](https://github.com/ethpandaops/spamoor/blob/d163f41154bba1b5db67ca99f9c8973c3c0d65c5/scenarios/frametx-lean/account.geas) · [Spamoor migrator](https://github.com/ethpandaops/spamoor/blob/d163f41154bba1b5db67ca99f9c8973c3c0d65c5/scenarios/frametx-lean/migrator.geas) · [EIP-8141 paymaster and helper](https://github.com/ethereum/EIPs/tree/d44d2fd4d748a6b5620529e377349d865e9fc7f0/assets/eip-8141)
- Implementation pull requests. [Sonatina #635](https://github.com/fe-lang/sonatina/pull/635) · [fevm #35](https://github.com/fe-lang/fevm/pull/35)
- Proposal pull requests. [Frame transaction encoding #12845](https://github.com/ethereum/EIPs/pull/12845) · [SETSELFDELEGATE call-context rules #12858](https://github.com/ethereum/EIPs/pull/12858)
- Fork branches. [Classic Solidity `bogota-frame-transactions`](https://github.com/micahscopes/solidity/tree/bogota-frame-transactions) · [Fe `frame-transactions`](https://github.com/micahscopes/fe/tree/frame-transactions) · [Core Solidity `frame-transactions`](https://github.com/micahscopes/solcore-rs/tree/frame-transactions) · [Sonatina Fe pin `3f3e28ad`](https://github.com/micahscopes/sonatina/tree/3f3e28ad152f31c1a802853c189e52ee3c0ea871) · [Sonatina Core Solidity pin `18a61e4f`](https://github.com/micahscopes/sonatina/tree/18a61e4f1f52db618fff178c7332a0622b16155d)
