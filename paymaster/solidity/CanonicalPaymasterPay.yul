// SPDX-License-Identifier: CC0-1.0
// Adapted from ethereum/EIPs, assets/eip-8141/CanonicalPaymasterPay.yul,
// commit d44d2fd4d748a6b5620529e377349d865e9fc7f0 (CC0-1.0).
// Replaced the txParam and hasClaim verbatim wrappers with direct txparam(0x08)
// and hasclaim(verifier, owner, hash) calls. Replaced the raw APPROVE verbatim
// with approve(0, 0, 1). Updated the introductory and APPROVE comments,
// added a Bogota compile note, and added this attribution header.
/// Pay path of the EIP-8141 canonical paymaster, with the builtins of the draft compiler in place of `verbatim`.
/// Same structure as `CanonicalPaymasterPay.yul` of the proposal (assets/eip-8141): `CanonicalPaymaster.sol` calls it
/// through `DELEGATECALL`.
///
/// Calldata is two words: `owner || verifier`. If the transaction proves the claim
/// `(verifier, owner, compute_sig_hash(tx))`, i.e. `owner`'s signature over the canonical signature hash,
/// the helper calls `APPROVE(APPROVE_PAYMENT)`, which under `DELEGATECALL` approves the calling paymaster
/// as payer. Otherwise it reverts with `InvalidProof()`, or halts outside a frame transaction.
///
/// The helper refuses direct calls, so a balance it holds can never pay for a transaction.
///
/// Compile with `solc --strict-assembly --experimental --evm-version bogota`.
object "CanonicalPaymasterPay" {
    code {
        let size := datasize("runtime")
        datacopy(0, dataoffset("runtime"), size)
        setimmutable(0, "self", address())
        return(0, size)
    }

    object "runtime" {
        code {
            if eq(address(), loadimmutable("self")) { revert(0, 0) }
            if iszero(eq(calldatasize(), 64)) { revert(0, 0) }

            // TXPARAM(0x08) is the canonical signature hash.
            if iszero(hasclaim(calldataload(32), calldataload(0), txparam(0x08))) { invalidProof() }

            // APPROVE(offset = 0, length = 0, scope = APPROVE_PAYMENT) approves payment and exits.
            approve(0, 0, 1)

            function invalidProof() {
                mstore(0, shl(224, 0x09bde339)) // InvalidProof()
                revert(0, 4)
            }
        }
    }
}
