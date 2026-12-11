// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24;

/// @title LeanAccount
/// @notice A frame account for post-quantum keys, written in Solidity with no inline assembly. It is meant as a
/// behavioural drop-in for `account.geas` of the `frametx-lean` scenario of spamoor, the load generator of the
/// test network hegota-devnet-0.
/// @dev The conventions are those of `account.geas` and of the EIP-8141 canonical paymaster:
///   - Storage slot 0 holds the 32-byte public key (PK.seed || PK.root). The code holds no key, so every account
///     shares the same runtime code.
///   - A call whose caller is not the entry point (address 0xaa) is a plain call: it succeeds, takes any value and
///     does nothing. So does a frame that is not a VERIFY frame.
///   - A VERIFY frame has empty call data and is recognised by the caller (0xaa) and the frame mode (1), not by a
///     function selector. If a leading PROOF frame proves the claim (LEANSPHINCS_VERIFIER, public key, signature
///     hash), the frame approves the scope that the frame allows, with empty return data. Otherwise it reverts with
///     empty data.
/// There is no function, so the dispatcher of the compiler has nothing to match: `receive` and `fallback` are the
/// whole contract. Both are needed: without `receive`, the compiler warns that a payable fallback has no receive
/// function.
abstract contract LeanAccountCode {
    /// @dev Storage slot 0: PK.seed || PK.root.
    bytes32 internal publicKey;

    /// @dev The caller of DEFAULT, VERIFY and PROOF frames (EIP-8141).
    address internal constant ENTRY_POINT = address(0xaa);
    /// @dev The protocol verifier of leanSPHINCS (provisional devnet address, EIP-8141).
    address internal constant LEANSPHINCS_VERIFIER = address(0x81a3);
    /// @dev Frame mode VERIFY.
    uint256 internal constant MODE_VERIFY = 1;

    /// @notice A call with empty call data: a plain transfer of ether, or a frame.
    receive() external payable {
        enter();
    }

    /// @notice A call with call data: a plain call, or a frame whose data is ignored.
    fallback() external payable {
        enter();
    }

    function enter() private {
        // Outside the entry point this is a plain call. It also keeps the frame members below from halting in an
        // ordinary transaction.
        if (msg.sender != ENTRY_POINT) return;
        uint256 index = tx.frameindex;
        // Frames that are not VERIFY frames succeed and do nothing.
        if (tx.framemode(index) != MODE_VERIFY) return;
        // The claim over the signature hash for the stored key, proven by a PROOF frame before any other frame.
        if (!tx.hasclaim(LEANSPHINCS_VERIFIER, publicKey, tx.sighash)) revert();
        // Approve what the frame allows. A frame that allows nothing reverts here, as in APPROVE.
        tx.approve(tx.framescope(index));
    }
}

/// @notice The account with the key given to the constructor: spamoor's `deploy` mode. The creation code is followed
/// by the key as one 32-byte word. The constructor stores the key in slot 0 and returns the code.
contract LeanAccount is LeanAccountCode {
    constructor(bytes32 key) payable {
        publicKey = key;
    }
}

/// @notice The account code with no key: the template of spamoor's `adopt` mode. The runtime code of this contract is
/// the same as that of `LeanAccount` when compiled without CBOR metadata.
contract LeanAccountTemplate is LeanAccountCode {}
