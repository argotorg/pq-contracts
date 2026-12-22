// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {CoreSolidity} from "./CoreSolidity.t.sol";
import {
    VerifierVectors,
    Sphincs160Vectors,
    Sphincs160Eip8141Vectors
} from "verifier-tests/VerifierVectors.sol";
import {Xmss160Vectors} from "verifier-tests/Xmss160Vectors.sol";
import {
    XmssVectors,
    Xmss144Vectors,
    SphincsV1Vectors,
    SphincsV2Vectors,
    SphincsEip8141Vectors
} from "deprecated-tests/DeprecatedVerifierVectors.sol";

interface Fixed32Verifier {
    function verify(bytes32 key, bytes32 message, bytes calldata signature) external view returns (bool);
}

interface FixedSplitWordsVerifier {
    function verify(bytes32 seed, bytes32 root, bytes32 message, bytes32 tail, bytes calldata signature)
        external
        view
        returns (bool);
}

contract FeXmss160Test is Xmss160Vectors {
    function deployXmss160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanXmss160Verifier");
    }
}

contract FeXmss160CompactTest is Xmss160Vectors {
    function deployXmss160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanXmss160CompactVerifier");
    }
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

// Reversing the two equally padded tails leaves the signature at 0x144.
// Its start says nothing about the addresses or lengths of the other fields.
function reorderedTails(VerifierVectors.Vector memory item) pure returns (bytes memory callData) {
    callData = abi.encodeWithSignature("verify(bytes,bytes,bytes)", item.message, item.key, item.signature);
    assembly ("memory-safe") {
        // Skip the in-memory length and selector. Swap only the two head offsets.
        let head := add(callData, 36)
        let first := mload(head)
        mstore(head, mload(add(head, 32)))
        mstore(add(head, 32), first)
    }
}

function checkReorderedTails(address target, VerifierVectors.Vector memory item) view {
    bytes memory callData = reorderedTails(item);
    (bool ok, bytes memory ret) = target.staticcall(callData);
    require(ok && abi.decode(ret, (bool)), "reordered tails rejected");

    // Shorten each decoded field independently without moving the signature.
    for (uint256 i; i < 2; ++i) {
        uint256 tail;
        assembly ("memory-safe") {
            let head := add(callData, 36)
            tail := add(head, mload(add(head, mul(i, 32))))
            mstore(tail, sub(mload(tail), 1))
        }
        (ok, ret) = target.staticcall(callData);
        require(ok && !abi.decode(ret, (bool)), "wrong field length");
        assembly ("memory-safe") {
            mstore(tail, add(mload(tail), 1))
        }
    }
}

// Fixture 0 fits these budgets with the unrolled trees on both ABIs.
// The compact paths take over 84k and 92k gas respectively.
uint256 constant SPHINCS_144_GAS = 72_000;
uint256 constant SPHINCS_160_GAS = 79_000;

function checkFastPath(address target, bytes memory input, uint256 gasBudget) view {
    require(target.code.length <= 24_576, "verifier exceeds EIP-170");
    (bool ok, bytes memory ret) = target.staticcall{gas: gasBudget}(input);
    require(ok, "canonical call failed within gas budget");
    require(abi.decode(ret, (bool)), "canonical signature rejected");
}

function checkSignatureExtent(address target, bytes memory callData, uint256 signatureLength) view {
    // A final bytes tail may end immediately after its data.
    uint256 padding = (32 - signatureLength % 32) % 32;
    uint256 end = callData.length - padding;
    assembly ("memory-safe") {
        mstore(callData, end)
    }
    (bool ok, bytes memory ret) = target.staticcall(callData);
    require(ok && abi.decode(ret, (bool)), "unpadded payload rejected");

    assembly ("memory-safe") {
        mstore(callData, sub(end, 1))
    }
    (ok, ret) = target.staticcall(callData);
    require(!ok && ret.length == 0, "short frame should revert");
}

// These calls end at the last signature byte, without ABI padding.
// The top layer's WOTS signature ends just before its authentication path.
function checkMovedSignature(address target, bytes memory input, uint256 authPathBytes) view {
    (bool ok, bytes memory ret) = target.staticcall(input);
    require(ok && ret.length == 32 && abi.decode(ret, (bool)), "moved signature rejected");

    uint256 last = input.length - 1;
    uint256[2] memory positions = [last - authPathBytes, last];
    for (uint256 i; i < positions.length; ++i) {
        input[positions[i]] ^= 0x01;
        (ok, ret) = target.staticcall(input);
        require(ok && ret.length == 32 && !abi.decode(ret, (bool)), "moved signature mutation accepted");
        input[positions[i]] ^= 0x01;
    }
}

contract FeSphincsV2Test is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV2BytesVerifier");
    }

    function testSphincsV2BytesFastPath() public {
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
        checkFastPath(deploySphincsV2(), verifyCall(item), SPHINCS_144_GAS);
    }

    function testSphincsV2BytesExtent() public {
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
        checkSignatureExtent(deploySphincsV2(), verifyCall(item), item.signature.length);
    }

    function testSphincsV2BytesReorderedTails() public {
        checkReorderedTails(deploySphincsV2(), vector(fixtureFunctions("sphincs_v2"), 0, false));
    }

    function testSphincsV2BytesNonCanonicalOffset() public {
        address target = deploySphincsV2();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
        // Non-canonical ABI layout: insert an extra 32-byte gap before `signature` (offset 0x140 instead of 0x120; payload start 0x164 instead of 0x144).
        bytes memory nonCanonical = bytes.concat(
            bytes4(keccak256("verify(bytes,bytes,bytes)")),
            abi.encode(uint256(0x60), uint256(0xc0), uint256(0x140)),
            abi.encode(item.key.length),
            item.key,
            new bytes(32 - (item.key.length % 32)),
            abi.encode(item.message.length),
            item.message,
            new bytes(32 - (item.message.length % 32)),
            bytes32(uint256(0xdeadbeef)),
            abi.encode(item.signature.length),
            item.signature
        );
        checkMovedSignature(target, nonCanonical, 18 * 18);
    }
}

contract FeSphincsEip8141Test is SphincsEip8141Vectors {
    function deploySphincsEip8141() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsEip8141");
    }
}

abstract contract FeSphincs160Canonical is Sphincs160Vectors {
    function testSphincs160BytesFastPath() public {
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        checkFastPath(deploySphincs160(), verifyCall(item), SPHINCS_160_GAS);
    }

    function expectRevertEmpty(address target, bytes memory input) internal view {
        (bool ok, bytes memory ret) = target.staticcall(input);
        require(!ok && ret.length == 0, "expected empty revert");
    }

    function testSphincs160BytesExtent() public {
        address target = deploySphincs160();
        bytes memory input = verifyCall(vector(fixtureFunctions("sphincs_160"), 0, false));
        require(input.length == 7108, "unexpected canonical size");
        expectRevertEmpty(target, bytes.concat(input, hex"00"));
        expectRevertEmpty(target, bytes.concat(input, hex"01"));

        // Truncate the final padding one byte at a time, then the payload.
        for (uint256 size = input.length - 1; size >= 7095; --size) {
            assembly ("memory-safe") {
                mstore(input, size)
            }
            expectRevertEmpty(target, input);
        }
    }

    function testSphincs160BytesPadding() public {
        address target = deploySphincs160();
        bytes memory input = verifyCall(vector(fixtureFunctions("sphincs_160"), 0, false));
        // First and last padding bytes of the key, message and signature.
        uint256[6] memory offsets = [uint256(172), 195, 268, 291, 7096, 7107];
        for (uint256 i; i < offsets.length; ++i) {
            input[offsets[i]] = 0x01;
            expectRevertEmpty(target, input);
            input[offsets[i]] = 0;
        }
    }

    function testSphincs160BytesOffsets() public {
        address target = deploySphincs160();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        expectRevertEmpty(target, reorderedTails(item));

        bytes memory input = verifyCall(item);
        // Alias either of the equal-length fields without changing the total size.
        input[35] = 0xc0;
        expectRevertEmpty(target, input);
        input[35] = 0x60;
        input[67] = 0x60;
        expectRevertEmpty(target, input);

        // Move the signature length and payload one byte into its padding.
        // All three values and the total calldata size are unchanged.
        input[67] = 0xc0;
        input[99] = 0x21; // 0x120 -> 0x121
        uint256 tailSize = 32 + item.signature.length;
        assembly ("memory-safe") {
            let tail := add(input, 324) // bytes header + selector + 0x120
            mcopy(add(tail, 1), tail, tailSize)
        }
        expectRevertEmpty(target, input);
    }
}

contract FeSphincs160Test is FeSphincs160Canonical {
    function deploySphincs160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincs160BytesVerifier");
    }

    function expectFalse(address target, bytes memory input) private view {
        (bool ok, bytes memory ret) = target.staticcall(input);
        require(ok && ret.length == 32 && !abi.decode(ret, (bool)), "expected false");
    }

    function testSphincs160BytesLengthPrecedence() public {
        address target = deploySphincs160();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        bytes memory input = reorderedTails(item);
        input[131] = 0x27; // First tail declares 39 bytes.
        expectFalse(target, input);
        // A malformed later argument still takes precedence over a wrong length.
        input[68] = 0xff;
        expectRevertEmpty(target, input);
        expectFalse(target, abi.encodeWithSelector(bytes4(keccak256("verify(bytes,bytes,bytes)")), 0, 0, 0));

        // Check every length before inspecting padding, even for earlier fields.
        item.signature = bytes.concat(item.signature, hex"00");
        input = verifyCall(item);
        input[172] = 0x01; // Dirty key padding, but the signature has the wrong length.
        expectFalse(target, input);
    }
}

contract FeSphincs160StandaloneTest is FeSphincs160Canonical {
    function deploySphincs160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincs160Standalone");
    }

    // Geas #138 rejects wrong lengths even when the ABI is otherwise well formed.
    function badLengths(address target, Vector memory item, bool) internal view override {
        uint256[3] memory fieldLengths = [uint256(0), 39, 41];
        uint256[3] memory sigLengths = [uint256(0), 6771, 6773];
        for (uint256 i; i < fieldLengths.length; ++i) {
            bytes memory field = new bytes(fieldLengths[i]);
            bytes memory sig = new bytes(sigLengths[i]);
            expectRevertEmpty(target, verifyCall(Vector(field, item.message, item.signature, false)));
            expectRevertEmpty(target, verifyCall(Vector(item.key, field, item.signature, false)));
            expectRevertEmpty(target, verifyCall(Vector(item.key, item.message, sig, false)));
        }
    }

    function testSphincs160StandaloneEnvelope() public {
        address target = deploySphincs160();
        bytes memory input = verifyCall(vector(fixtureFunctions("sphincs_160"), 0, false));
        (bool ok, bytes memory ret) = target.call{value: 1}(input);
        require(!ok && ret.length == 0, "unexpected payable verifier");
        input[0] ^= 0x01;
        expectRevertEmpty(target, input);
        expectRevertEmpty(target, hex"de8f50a1");
        expectRevertEmpty(target, verifyCall(Vector("", "", "", false)));
    }
}

contract FeSphincs160Eip8141Test is Sphincs160Eip8141Vectors {
    function deploySphincs160Eip8141() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincs160Eip8141");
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

function fixed36Words(bytes memory key, bytes memory message)
    pure
    returns (bytes32 w0, bytes32 w1, bytes32 first, bytes32 last)
{
    require(key.length == 36 && message.length == 36, "wrong fixed ABI input length");
    assembly ("memory-safe") {
        w0 := shl(112, shr(112, mload(add(key, 32))))
        w1 := shl(112, shr(112, mload(add(key, 50))))
        first := mload(add(message, 32))
        last := shl(224, shr(224, mload(add(message, 64))))
    }
}

contract FeXmss144FixedTest is Xmss144Vectors {
    function deployXmss144() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanXmss144Verifier");
    }

    function verifyCall(Vector memory item) internal pure override returns (bytes memory) {
        (bytes32 root, bytes32 param, bytes32 first, bytes32 last) = fixed36Words(item.key, item.message);
        return abi.encodeCall(FixedSplitWordsVerifier.verify, (root, param, first, last, item.signature));
    }

    function badLengths(address target, Vector memory item, bool longSignature) internal view override {
        signatureLengths(target, item, longSignature);
    }

    function testXmss144DirtyPadding() public {
        address target = deployXmss144();
        Vector memory item = vector(fixtureFunctions("xmss_144"), 0, false);
        (bytes32 root, bytes32 param, bytes32 first, bytes32 last) = fixed36Words(item.key, item.message);
        FixedSplitWordsVerifier verifier = FixedSplitWordsVerifier(target);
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
        (bytes32 seed, bytes32 root, bytes32 first, bytes32 last) = fixed36Words(item.key, item.message);
        return abi.encodeCall(FixedSplitWordsVerifier.verify, (seed, root, first, last, item.signature));
    }

    function badLengths(address target, Vector memory item, bool longSignature) internal view override {
        signatureLengths(target, item, longSignature);
    }

    function testSphincsV2DirtyPadding() public {
        address target = deploySphincsV2();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
        (bytes32 seed, bytes32 root, bytes32 first, bytes32 last) = fixed36Words(item.key, item.message);
        FixedSplitWordsVerifier verifier = FixedSplitWordsVerifier(target);
        require(verifier.verify(seed, root, first, last, item.signature), "clean padding should pass");
        for (uint256 mask = 1; mask < 8; ++mask) {
            bytes32 dirtySeed = (mask & 1) != 0 ? (seed | bytes32(uint256(1))) : seed;
            bytes32 dirtyRoot = (mask & 2) != 0 ? (root | bytes32(uint256(1))) : root;
            bytes32 dirtyLast = (mask & 4) != 0 ? (last | bytes32(uint256(1))) : last;
            require(!verifier.verify(dirtySeed, dirtyRoot, first, dirtyLast, item.signature), "dirty padding accepted");
        }
    }

    function testSphincsV2FixedFastPath() public {
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
        checkFastPath(deploySphincsV2(), verifyCall(item), SPHINCS_144_GAS);
    }

    function testSphincsV2FixedExtent() public {
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
        checkSignatureExtent(deploySphincsV2(), verifyCall(item), item.signature.length);
    }

    function testSphincsV2NonCanonicalOffset() public {
        address target = deploySphincsV2();
        Vector memory item = vector(fixtureFunctions("sphincs_v2"), 0, false);
        (bytes32 seed, bytes32 root, bytes32 first, bytes32 last) = fixed36Words(item.key, item.message);
        bytes memory nonCanonical = bytes.concat(
            FixedSplitWordsVerifier.verify.selector,
            abi.encode(seed, root, first, last, uint256(0xc0), bytes32(uint256(0xdeadbeef)), item.signature.length),
            item.signature
        );
        checkMovedSignature(target, nonCanonical, 18 * 18);
    }
}

function fixed40Words(bytes memory key, bytes memory message)
    pure
    returns (bytes32 w0, bytes32 w1, bytes32 first, bytes32 last)
{
    require(key.length == 40 && message.length == 40, "wrong fixed ABI input length");
    assembly ("memory-safe") {
        w0 := shl(96, shr(96, mload(add(key, 32))))
        w1 := shl(96, shr(96, mload(add(key, 52))))
        first := mload(add(message, 32))
        last := shl(192, shr(192, mload(add(message, 64))))
    }
}

contract FeSphincs160FixedTest is Sphincs160Vectors {
    function deploySphincs160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincs160Verifier");
    }

    function verifyCall(Vector memory item) internal pure override returns (bytes memory) {
        (bytes32 seed, bytes32 root, bytes32 first, bytes32 last) = fixed40Words(item.key, item.message);
        return abi.encodeCall(FixedSplitWordsVerifier.verify, (seed, root, first, last, item.signature));
    }

    function badLengths(address target, Vector memory item, bool longSignature) internal view override {
        signatureLengths(target, item, longSignature);
    }

    function testSphincs160DirtyPadding() public {
        address target = deploySphincs160();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        (bytes32 seed, bytes32 root, bytes32 first, bytes32 last) = fixed40Words(item.key, item.message);
        FixedSplitWordsVerifier verifier = FixedSplitWordsVerifier(target);
        require(verifier.verify(seed, root, first, last, item.signature), "clean padding should pass");
        for (uint256 mask = 1; mask < 8; ++mask) {
            bytes32 dirtySeed = (mask & 1) != 0 ? (seed | bytes32(uint256(1))) : seed;
            bytes32 dirtyRoot = (mask & 2) != 0 ? (root | bytes32(uint256(1))) : root;
            bytes32 dirtyLast = (mask & 4) != 0 ? (last | bytes32(uint256(1))) : last;
            require(!verifier.verify(dirtySeed, dirtyRoot, first, dirtyLast, item.signature), "dirty padding accepted");
        }
    }

    function testSphincs160FixedFastPath() public {
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        checkFastPath(deploySphincs160(), verifyCall(item), SPHINCS_160_GAS);
    }

    function testSphincs160FixedExtent() public {
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        checkSignatureExtent(deploySphincs160(), verifyCall(item), item.signature.length);
    }

    function testSphincs160NonCanonicalOffset() public {
        address target = deploySphincs160();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        (bytes32 seed, bytes32 root, bytes32 first, bytes32 last) = fixed40Words(item.key, item.message);
        bytes memory nonCanonical = bytes.concat(
            FixedSplitWordsVerifier.verify.selector,
            abi.encode(seed, root, first, last, uint256(0xc0), bytes32(uint256(0xdeadbeef)), item.signature.length),
            item.signature
        );
        checkMovedSignature(target, nonCanonical, 20 * 20);
    }
}

contract FeSphincsV2BalancedTest is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV2BalancedBytesVerifier");
    }

    function testSphincsV2BalancedReorderedTails() public {
        checkReorderedTails(deploySphincsV2(), vector(fixtureFunctions("sphincs_v2"), 0, false));
    }
}

contract FeSphincsV2CompactTest is SphincsV2Vectors {
    function deploySphincsV2() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincsV2CompactBytesVerifier");
    }

    function testSphincsV2CompactReorderedTails() public {
        checkReorderedTails(deploySphincsV2(), vector(fixtureFunctions("sphincs_v2"), 0, false));
    }
}

contract FeSphincs160BalancedTest is Sphincs160Vectors {
    function deploySphincs160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincs160BalancedBytesVerifier");
    }

    function testSphincs160BalancedCanonicalRejection() public {
        address target = deploySphincs160();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        bytes memory input = verifyCall(item);
        (bool ok, bytes memory ret) = target.staticcall(bytes.concat(input, hex"00"));
        require(!ok && ret.length == 0, "balanced 160 accepted trailing byte");
        input[172] = 0x01;
        (ok, ret) = target.staticcall(input);
        require(!ok && ret.length == 0, "balanced 160 accepted dirty key padding");
    }
}

contract FeSphincs160CompactTest is Sphincs160Vectors {
    function deploySphincs160() internal override returns (address) {
        return CoreSolidity.deploy(vm, "fe", "LeanSphincs160CompactBytesVerifier");
    }

    function testSphincs160CompactCanonicalRejection() public {
        address target = deploySphincs160();
        Vector memory item = vector(fixtureFunctions("sphincs_160"), 0, false);
        bytes memory input = verifyCall(item);
        // Trailing byte must revert.
        (bool ok, bytes memory ret) = target.staticcall(bytes.concat(input, hex"00"));
        require(!ok && ret.length == 0, "compact 160 accepted trailing byte");
        // Dirty key padding must revert.
        input[172] = 0x01;
        (ok, ret) = target.staticcall(input);
        require(!ok && ret.length == 0, "compact 160 accepted dirty key padding");
    }
}
