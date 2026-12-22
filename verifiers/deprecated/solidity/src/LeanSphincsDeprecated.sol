// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {Digest, HashScratch} from "../../../solidity/src/HashSig.sol";
import {LeanSphincs} from "../../../solidity/src/LeanSphincs.sol";

/// @title LeanSphincsV1
/// @notice Pre-2026-12-11 EIP-8141 leanSPHINCS verifier (n=16, 32-byte ADRS, layers [8,8,10], FORS 24x10, WOTS+C w=2 v=64 T=128).
contract LeanSphincsV1 is LeanSphincs {
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        return _verify(key, message, signature);
    }

    function _width() internal pure override returns (uint256) {
        return 16;
    }

    function _messageLength() internal pure override returns (uint256) {
        return 32;
    }

    function _addressLength() internal pure override returns (uint256) {
        return 32;
    }

    function _forsTrees() internal pure override returns (uint256) {
        return 24;
    }

    function _digitBits() internal pure override returns (uint256) {
        return 2;
    }

    function _targetSum() internal pure override returns (uint256) {
        return 128;
    }

    function _layerHeight(uint256 layer) internal pure override returns (uint256) {
        return layer == 2 ? 10 : 8;
    }

    function _addressBase(uint256 layer, uint256 tree, uint256 keypair) internal pure override returns (uint256) {
        unchecked {
            return (layer << 224) | (tree << 128) | (keypair << 64);
        }
    }

    // Unframed 2-call MGF1 message digest: Keccak256(R(16) || seed(16) || root(16) || message(32) || BE32(i)).
    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        override
        returns (uint256 first, uint256 second)
    {
        HashScratch.write(scratch, 0, Digest.unwrap(randomizer));
        HashScratch.write(scratch, 16, Digest.unwrap(seed));
        HashScratch.write(scratch, 32, Digest.unwrap(root));
        HashScratch.write(scratch, 48, bytes32(message[0:32]));
        HashScratch.write(scratch, 80, bytes32(0));
        first = uint256(HashScratch.keccak(scratch, 0, 84));
        HashScratch.write(scratch, 80, bytes32(uint256(1) << 224));
        second = uint256(HashScratch.keccak(scratch, 0, 84));
    }
}

/// @title LeanSphincsV2Base
/// @notice EIP-8141 143-bit leanSPHINCS core (n=18, 22-byte ADRSc, layers [5,5,18], FORS 16x10, WOTS+C w=4 v=36 T=340).
abstract contract LeanSphincsV2Base is LeanSphincs {
    function _width() internal pure override returns (uint256) {
        return 18;
    }

    function _messageLength() internal pure virtual override returns (uint256) {
        return 36;
    }

    function _addressLength() internal pure override returns (uint256) {
        return 22;
    }

    function _forsTrees() internal pure override returns (uint256) {
        return 16;
    }

    function _digitBits() internal pure override returns (uint256) {
        return 4;
    }

    function _targetSum() internal pure override returns (uint256) {
        return 340;
    }

    function _layerHeight(uint256 layer) internal pure override returns (uint256) {
        return layer == 2 ? 18 : 5;
    }

    function _addressBase(uint256 layer, uint256 tree, uint256 keypair) internal pure override returns (uint256) {
        unchecked {
            return (layer << 248) | (tree << 184) | (keypair << 144);
        }
    }

    // Framed 1-call message digest: Keccak256(R(18) || P(18) || root(18) || FRAME(42) || message(36)).
    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        virtual
        override
        returns (uint256 first, uint256 second)
    {
        HashScratch.write(scratch, 0, Digest.unwrap(randomizer));
        HashScratch.write(scratch, 18, Digest.unwrap(seed));
        HashScratch.write(scratch, 36, Digest.unwrap(root));
        // 0x00 || 0x28 || "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340" (42 bytes).
        HashScratch.write(
            scratch, 54, bytes32(uint256(0x00286c65616e535048494e43533a6e31383a68352e352e31383a6b3136613130))
        );
        HashScratch.write(scratch, 86, bytes32(uint256(0x77313676333654333430) << 176));
        HashScratch.write(scratch, 96, bytes32(message[0:32]));
        HashScratch.write(scratch, 128, bytes32(bytes4(message[32:36])));
        first = uint256(HashScratch.keccak(scratch, 0, 132));
        second = 0;
    }
}

/// @title LeanSphincsV2
/// @notice EIP-8141 143-bit leanSPHINCS verifier with variable-length ABI (36-byte key and message).
contract LeanSphincsV2 is LeanSphincsV2Base {
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature) external pure returns (bool) {
        return _verify(key, message, signature);
    }
}

/// @title LeanSphincsEip8141
/// @notice EIP-8141 leanSPHINCS protocol verifier contract interface:
///         raw calldata = key (32 B) || msg (32 B) || pk (36 B) || signature (5,646 B).
///         Succeeds with empty return data when key == keccak256(pk) and signature verifies
///         msg || 0x00000000 under pk; reverts on every invalid input or other length.
contract LeanSphincsEip8141 is LeanSphincsV2Base {
    uint256 private constant PROTOCOL_INPUT_LENGTH = 5746;

    function _messageLength() internal pure override returns (uint256) {
        return 32;
    }

    // Framed 1-call message digest for 32-byte msg padded with four trailing zero bytes.
    function _messageDigest(bytes memory scratch, Digest randomizer, Digest seed, Digest root, bytes calldata message)
        internal
        pure
        override
        returns (uint256 first, uint256 second)
    {
        HashScratch.write(scratch, 0, Digest.unwrap(randomizer));
        HashScratch.write(scratch, 18, Digest.unwrap(seed));
        HashScratch.write(scratch, 36, Digest.unwrap(root));
        // 0x00 || 0x28 || "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340" (42 bytes).
        HashScratch.write(
            scratch, 54, bytes32(uint256(0x00286c65616e535048494e43533a6e31383a68352e352e31383a6b3136613130))
        );
        HashScratch.write(scratch, 86, bytes32(uint256(0x77313676333654333430) << 176));
        HashScratch.write(scratch, 96, bytes32(message[0:32]));
        HashScratch.write(scratch, 128, bytes32(0));
        first = uint256(HashScratch.keccak(scratch, 0, 132));
        second = 0;
    }

    fallback() external {
        bytes calldata input = msg.data;
        if (input.length != PROTOCOL_INPUT_LENGTH) revert();
        bytes calldata pk = input[64:100];
        if (bytes32(input[0:32]) != keccak256(pk)) revert();
        if (!_verify(pk, input[32:64], input[100:5746])) revert();
    }
}
