// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {LeanXmss, LeanXmss144} from "../src/LeanXmss.sol";
import {
    LeanSphincsV1,
    LeanSphincsV2,
    LeanSphincsEip8141,
    LeanSphincs160,
    LeanSphincs160Eip8141
} from "../src/LeanSphincs.sol";
import {LeanSphincs as ReferenceLeanSphincs} from "../reference/LeanSphincs.sol";
import {LeanSphincs as ReferenceLeanSphincs160} from "../reference/sphincs-160/LeanSphincs.sol";
import {
    XmssVectors,
    Xmss144Vectors,
    SphincsV1Vectors,
    SphincsV2Vectors,
    SphincsEip8141Vectors,
    Sphincs160Vectors,
    Sphincs160Eip8141Vectors
} from "./VerifierVectors.sol";

contract ClassicXmssTest is XmssVectors {
    function deployXmss() internal override returns (address) {
        return address(new LeanXmss());
    }
}

contract ClassicXmss144Test is Xmss144Vectors {
    function deployXmss144() internal override returns (address) {
        return address(new LeanXmss144());
    }
}

contract ClassicSphincsV1Test is SphincsV1Vectors {
    function deploySphincsV1() internal override returns (address) {
        return address(new LeanSphincsV1());
    }
}

contract ClassicSphincsV2Test is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return address(new LeanSphincsV2());
    }
}

contract ClassicSphincsEip8141Test is SphincsEip8141Vectors {
    function deploySphincsEip8141() internal override returns (address) {
        return address(new LeanSphincsEip8141());
    }
}

contract ReferenceSphincsV2Test is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return address(new ReferenceLeanSphincs());
    }

    function verifyCall(Vector memory item) internal pure override returns (bytes memory) {
        require(item.key.length == 36 && item.message.length == 36, "wrong reference ABI input length");
        bytes memory key = item.key;
        bytes memory message = item.message;
        bytes32 seed;
        bytes32 root;
        bytes32 first;
        bytes32 last;
        assembly ("memory-safe") {
            seed := shl(112, shr(112, mload(add(key, 32))))
            root := shl(112, shr(112, mload(add(key, 50))))
            first := mload(add(message, 32))
            last := shl(224, shr(224, mload(add(message, 64))))
        }
        return abi.encodeCall(ReferenceLeanSphincs.verify, (seed, root, first, last, item.signature));
    }

    // The fixed ABI cannot represent shorter keys or messages.
    function badLengths(address target, Vector memory item, bool longSignature) internal view override {
        signatureLengths(target, item, longSignature);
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
