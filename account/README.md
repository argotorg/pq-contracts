# Lean account

The account validates a leanSPHINCS claim for the transaction signature hash. A leading PROOF frame targets the verifier at `0x81a3`. The account's VERIFY frame checks the claim against the key in storage slot 0 and approves the scope allowed by the frame. A missing or mismatched claim causes an empty revert. Ordinary calls and other frame modes return successfully without changing the key.

A self-paid transaction uses PROOF, VERIFY with scope 3 (execution and payment), and SENDER. A sponsored transaction gives the account's VERIFY frame scope 2 (execution) and adds sponsor validation with scope 1 (payment) before SENDER. The validation code ignores VERIFY calldata.

Each account constructor takes one 32-byte claim key (`keccak256` of the leanSPHINCS public key: 36 bytes in the published EIP-8141 draft at `e03316d`, or 40 bytes in the upstream `sphincs-160` profile at `b8baf1b`). A migrated account reads that word from its own slot 0 when it runs the implementation through delegation. Classic Solidity also includes `LeanAccountTemplate`, which takes no arguments and emits the same runtime as `LeanAccount`.

The archived builds matched the hand-written account on the tested receipts and state changes, with different bytecode and gas usage. [Hand-written account](https://github.com/ethpandaops/spamoor/blob/d163f41154bba1b5db67ca99f9c8973c3c0d65c5/scenarios/frametx-lean/account.geas) · [Fe runtime listing](fe/build/lean_account.sonatina-o2.geas)
