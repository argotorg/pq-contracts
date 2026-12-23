// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {LeanSphincs160, LeanSphincs160Eip8141} from "../src/LeanSphincs.sol";
import {LeanXmss160} from "../src/LeanXmss160.sol";
import {LeanSphincs as ReferenceLeanSphincs160} from "../reference/sphincs-160/LeanSphincs.sol";
import {Sphincs160Vectors, Sphincs160Eip8141Vectors} from "./VerifierVectors.sol";
import {Xmss160Vectors} from "./Xmss160Vectors.sol";

contract ClassicXmss160Test is Xmss160Vectors {
    function deployXmss160() internal override returns (address) {
        return address(new LeanXmss160());
    }
}

contract ClassicSphincs160Test is Sphincs160Vectors {
    function deploySphincs160() internal override returns (address) {
        return address(new LeanSphincs160());
    }
}

contract ClassicSphincs160Eip8141Test is Sphincs160Eip8141Vectors {
    function deploySphincs160Eip8141() internal override returns (address) {
        return address(new LeanSphincs160Eip8141());
    }
}

contract ReferenceSphincs160Test is Sphincs160Vectors {
    function deploySphincs160() internal override returns (address) {
        return address(new ReferenceLeanSphincs160());
    }

    function verifyCall(Vector memory item) internal pure override returns (bytes memory) {
        require(item.key.length == 40 && item.message.length == 40, "wrong reference ABI input length");
        bytes memory key = item.key;
        bytes memory message = item.message;
        bytes32 seed;
        bytes32 root;
        bytes32 first;
        bytes32 last;
        assembly ("memory-safe") {
            seed := shl(96, shr(96, mload(add(key, 32))))
            root := shl(96, shr(96, mload(add(key, 52))))
            first := mload(add(message, 32))
            last := shl(192, shr(192, mload(add(message, 64))))
        }
        return abi.encodeCall(ReferenceLeanSphincs160.verify, (seed, root, first, last, item.signature));
    }

    // The fixed ABI cannot represent shorter keys or messages.
    function badLengths(address target, Vector memory item, bool longSignature) internal view override {
        signatureLengths(target, item, longSignature);
    }
}
