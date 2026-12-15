// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {CoreSolidity} from "./CoreSolidity.t.sol";
import {
    VerifierVectors,
    XmssVectors,
    Xmss144Vectors,
    SphincsV1Vectors,
    SphincsV2Vectors,
    SphincsEip8141Vectors
} from "verifier-tests/VerifierVectors.sol";

interface Fixed32Verifier {
    function verify(bytes32 key, bytes32 message, bytes calldata signature) external view returns (bool);
}

interface Fixed36Verifier {
    function verify(bytes32 seed, bytes32 root, bytes32 message, bytes32 tail, bytes calldata signature)
        external
        view
        returns (bool);
}

contract FeXmssTest is XmssVectors {
    function deployXmss() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanXmssBytesVerifier");
    }
}

contract FeXmss144Test is Xmss144Vectors {
    function deployXmss144() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanXmss144BytesVerifier");
    }
}

contract FeSphincsV1Test is SphincsV1Vectors {
    function deploySphincsV1() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV1BytesVerifier");
    }
}

contract FeSphincsV2Test is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV2BytesVerifier");
    }
}

contract FeSphincsEip8141Test is SphincsEip8141Vectors {
    function deploySphincsEip8141() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsEip8141");
    }
}

contract FeXmssFixedTest is XmssVectors {
    function deployXmss() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanXmssVerifier");
    }

    function verifyCall(Vector memory item) internal pure override returns (bytes memory) {
        require(item.key.length == 32 && item.message.length == 32, "wrong fixed ABI input length");
        bytes memory key = item.key;
        bytes memory message = item.message;
        bytes32 keyWord;
        bytes32 messageWord;
        assembly ("memory-safe") {
            keyWord := mload(add(key, 32))
            messageWord := mload(add(message, 32))
        }
        return abi.encodeCall(Fixed32Verifier.verify, (keyWord, messageWord, item.signature));
    }

    function badLengths(address target, Vector memory item, bool longSignature) internal view override {
        signatureLengths(target, item, longSignature);
    }
}

contract FeSphincsV1FixedTest is VerifierVectors {
    function deploySphincsV1() internal returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV1Verifier");
    }

    function verifyCall(Vector memory item) internal pure override returns (bytes memory) {
        require(item.key.length == 32 && item.message.length == 32, "wrong fixed ABI input length");
        bytes memory key = item.key;
        bytes memory message = item.message;
        bytes32 keyWord;
        bytes32 messageWord;
        assembly ("memory-safe") {
            keyWord := mload(add(key, 32))
            messageWord := mload(add(message, 32))
        }
        return abi.encodeCall(Fixed32Verifier.verify, (keyWord, messageWord, item.signature));
    }

    function testSphincsV1FixedKnownAnswers() public {
        string[] memory fixtures = fixtureFunctions("sphincs_v1");
        address target = deploySphincsV1();
        uint256 accepted;
        for (uint256 i; i < 26; ++i) {
            Vector memory item = vector(fixtures, i, false);
            if (item.key.length != 32 || item.message.length != 32) continue;
            expect(target, item, "fixed v1 known answer", i);
            if (item.accepted) ++accepted;
        }
        require(accepted == 3, "wrong fixed v1 acceptance count");
        signatureLengths(target, vector(fixtures, 0, false), true);
    }

    function testSphincsV1FixedGas() public {
        measure(
            deploySphincsV1(), vector(fixtureFunctions("sphincs_v1"), 0, false), "leanSPHINCS (pre-2026-12-11) fixed ABI gas"
        );
    }
}

contract FeXmss144FixedTest is Xmss144Vectors {
    function deployXmss144() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanXmss144Verifier");
    }

    function verifyCall(Vector memory item) internal pure override returns (bytes memory) {
        require(item.key.length == 36 && item.message.length == 36, "wrong fixed ABI input length");
        bytes memory key = item.key;
        bytes memory message = item.message;
        bytes32 root;
        bytes32 param;
        bytes32 first;
        bytes32 last;
        assembly ("memory-safe") {
            root := shl(112, shr(112, mload(add(key, 32))))
            param := shl(112, shr(112, mload(add(key, 50))))
            first := mload(add(message, 32))
            last := shl(224, shr(224, mload(add(message, 64))))
        }
        return abi.encodeCall(Fixed36Verifier.verify, (root, param, first, last, item.signature));
    }

    function badLengths(address target, Vector memory item, bool longSignature) internal view override {
        signatureLengths(target, item, longSignature);
    }

    function testXmss144DirtyPadding() public {
        address target = deployXmss144();
        Vector memory item = vector(fixtureFunctions("xmss_144"), 0, false);
        bytes memory key = item.key;
        bytes memory message = item.message;
        bytes32 root;
        bytes32 param;
        bytes32 first;
        bytes32 last;
        assembly ("memory-safe") {
            root := shl(112, shr(112, mload(add(key, 32))))
            param := shl(112, shr(112, mload(add(key, 50))))
            first := mload(add(message, 32))
            last := shl(224, shr(224, mload(add(message, 64))))
        }
        Fixed36Verifier verifier = Fixed36Verifier(target);
        require(verifier.verify(root, param, first, last, item.signature), "clean padding should pass");
        for (uint256 mask = 1; mask < 8; ++mask) {
            bytes32 dirtyRoot = (mask & 1) != 0 ? (root | bytes32(uint256(1))) : root;
            bytes32 dirtyParam = (mask & 2) != 0 ? (param | bytes32(uint256(1))) : param;
            bytes32 dirtyLast = (mask & 4) != 0 ? (last | bytes32(uint256(1))) : last;
            require(!verifier.verify(dirtyRoot, dirtyParam, first, dirtyLast, item.signature), "dirty padding accepted");
        }
    }
}

contract FeSphincsV2FixedTest is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV2Verifier");
    }

    function verifyCall(Vector memory item) internal pure override returns (bytes memory) {
        require(item.key.length == 36 && item.message.length == 36, "wrong fixed ABI input length");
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
        return abi.encodeCall(Fixed36Verifier.verify, (seed, root, first, last, item.signature));
    }

    function badLengths(address target, Vector memory item, bool longSignature) internal view override {
        signatureLengths(target, item, longSignature);
    }

    function testSphincsV2DirtyPadding() public {
        address target = deploySphincsV2();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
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
        Fixed36Verifier verifier = Fixed36Verifier(target);
        require(verifier.verify(seed, root, first, last, item.signature), "clean padding should pass");
        for (uint256 mask = 1; mask < 8; ++mask) {
            bytes32 dirtySeed = (mask & 1) != 0 ? (seed | bytes32(uint256(1))) : seed;
            bytes32 dirtyRoot = (mask & 2) != 0 ? (root | bytes32(uint256(1))) : root;
            bytes32 dirtyLast = (mask & 4) != 0 ? (last | bytes32(uint256(1))) : last;
            require(!verifier.verify(dirtySeed, dirtyRoot, first, dirtyLast, item.signature), "dirty padding accepted");
        }
    }

    function testSphincsV2NonCanonicalOffset() public {
        address target = deploySphincsV2();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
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
        bytes memory nonCanonical = bytes.concat(
            Fixed36Verifier.verify.selector,
            abi.encode(seed, root, first, last, uint256(0xc0), bytes32(uint256(0xdeadbeef)), item.signature.length),
            item.signature
        );
        (bool ok, bytes memory ret) = target.staticcall(nonCanonical);
        require(ok && ret.length == 32 && abi.decode(ret, (bool)), "non-canonical valid signature rejected");

        nonCanonical[nonCanonical.length - 1] ^= 0x01;
        (ok, ret) = target.staticcall(nonCanonical);
        require(ok && ret.length == 32 && !abi.decode(ret, (bool)), "non-canonical mutated signature accepted");
    }
}
