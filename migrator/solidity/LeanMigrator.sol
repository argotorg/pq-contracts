// SPDX-License-Identifier: MIT
pragma solidity >=0.9.0;

/// @title LeanMigrator
/// @notice Turns an externally owned account into a post-quantum account in one transaction (EIP-7702 and EIP-7851).
/// It replaces `migrator.geas` of the `frametx-lean` scenario of spamoor, which uses SETCODEFROM (EIP-8298), an
/// instruction that hegota-devnet-0 dropped in favour of SETSELFDELEGATE (EIP-7851).
/// @dev The account first delegates to this contract with an EIP-7702 authorization (indicator 0xef0100 ||
/// migrator). It then calls itself with
///
///     call data = PK.seed || PK.root || bytes32(address of the account implementation)
///
/// (64 bytes, no selector). The code runs as the account: it stores the public key in slot 0, where `LeanAccount`
/// reads it, and calls SETSELFDELEGATE with the address of the implementation. At the end of the transaction the
/// indicator is 0xef0101 || implementation: the original ECDSA key can neither send transactions nor delegate again.
/// Only the account itself may call: anyone could otherwise install their own key on a delegated account before its
/// owner does. Plain calls from others revert, also those that carry value.
contract LeanMigrator {
    /// @dev Storage slot 0 of the account: PK.seed || PK.root. `LeanAccount` reads the same slot.
    bytes32 private publicKey;

    fallback() external payable {
        if (msg.sender != address(this)) revert();
        (bytes32 key, bytes32 implementation) = abi.decode(msg.data, (bytes32, bytes32));
        publicKey = key;
        // The instruction takes the low 160 bits of the word, so the conversion truncates like it does.
        if (!setselfdelegate(address(uint160(uint256(implementation))))) revert();
    }
}
