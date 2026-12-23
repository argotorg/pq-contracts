// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {CoreSolidity} from "./CoreSolidity.t.sol";
import {FixedSplitWordsVerifier} from "./Fe.t.sol";
import {Verifier, VerifierVectors} from "verifier-tests/VerifierVectors.sol";
import {
    LeanSphincs160 as ClassicLeanSphincs160,
    LeanSphincs160Eip8141 as ClassicLeanSphincs160Eip8141
} from "verifier-src/LeanSphincs.sol";
import {LeanSphincs as ReferenceLeanSphincs160} from "verifier-ref/sphincs-160/LeanSphincs.sol";

contract DifferentialFuzzTest is VerifierVectors {
    error Disagreement(string scheme, string impl, bool baseOk, bytes baseRet, bool otherOk, bytes otherRet);

    struct SchemeTargets {
        address classic;
        address coreYul;
        address coreSonatina;
        address feBytes;
        address feFixed;
        address referenceImpl;
    }

    SchemeTargets private sphincs160;
    SchemeTargets private sphincs160Eip8141;

    Vector[] private s160Valid;
    Vector[] private s160All;
    Vector[] private eip8141_160Valid;

    function setUp() public {
        sphincs160 = SchemeTargets({
            classic: address(new ClassicLeanSphincs160()),
            coreYul: CoreSolidity.deploy(vm, "yul", "LeanSphincs160"),
            coreSonatina: CoreSolidity.deploy(vm, "sonatina", "LeanSphincs160"),
            feBytes: CoreSolidity.deploy(vm, "fe", "LeanSphincs160BytesVerifier"),
            feFixed: CoreSolidity.deploy(vm, "fe", "LeanSphincs160Verifier"),
            referenceImpl: address(new ReferenceLeanSphincs160())
        });

        sphincs160Eip8141 = SchemeTargets({
            classic: address(new ClassicLeanSphincs160Eip8141()),
            coreYul: CoreSolidity.deploy(vm, "yul", "LeanSphincs160Eip8141"),
            coreSonatina: CoreSolidity.deploy(vm, "sonatina", "LeanSphincs160Eip8141"),
            feBytes: CoreSolidity.deploy(vm, "fe", "LeanSphincs160Eip8141"),
            feFixed: address(0),
            referenceImpl: address(0)
        });

        string[] memory s160Fixtures = fixtureFunctions("sphincs_160");
        for (uint256 i; i < 50; ++i) {
            Vector memory item = vector(s160Fixtures, i, false);
            s160All.push(item);
            if (item.accepted) {
                s160Valid.push(item);
                if (i >= 41 && i <= 44) eip8141_160Valid.push(item);
            }
        }
    }

    // --- Kind 1: Fully random bytes of random length ---

    function testFuzzSphincs160Random(bytes calldata key, bytes calldata message, bytes calldata signature) public view {
        checkAll(sphincs160, "leanSPHINCS-160", key, message, signature, 40, 40);
    }

    function testFuzzSphincs160Eip8141Random(bytes calldata rawInput) public view {
        checkProtocolAll(sphincs160Eip8141, "leanSPHINCS-160-eip8141", rawInput);
    }

    function testFuzzSphincs160Eip8141Structured(uint8 vecIdx, uint8 op, uint16 pos, uint8 param, bytes32 extra)
        public
        view
    {
        Vector memory item = cloneVector(eip8141_160Valid[uint256(vecIdx) % eip8141_160Valid.length]);
        bytes32 keyHash = keccak256(item.key);
        bytes32 msgWord;
        bytes memory msgBuf = item.message;
        assembly ("memory-safe") {
            msgWord := mload(add(msgBuf, 32))
        }
        bytes memory raw = abi.encodePacked(keyHash, msgWord, item.key, item.signature);
        uint256 mode = op % 10;
        if (mode == 0) {
        } else if (mode == 1) {
            flipBitAt(raw, uint256(pos) % 32, param);
        } else if (mode == 2) {
            flipBitAt(raw, 32 + (uint256(pos) % 32), param);
        } else if (mode == 3) {
            flipBitAt(raw, 64 + (uint256(pos) % 40), param);
            if ((param & 1) != 0) {
                bytes32 updatedHash;
                assembly ("memory-safe") {
                    updatedHash := keccak256(add(raw, 96), 40)
                    mstore(add(raw, 32), updatedHash)
                }
            }
        } else if (mode == 4) {
            flipBitAt(raw, 104 + (uint256(pos) % 6772), param);
        } else if (mode == 5) {
            raw = abi.encodePacked(keyHash, msgWord, item.signature, item.key);
        } else if (mode == 6) {
            raw = sliceBytes(raw, pickShortLen(raw.length, param, pos));
        } else if (mode == 7) {
            raw = bytes.concat(raw, pseudoRandomBytes(pickExtendLen(param, pos), extra));
        } else if (mode == 8) {
            flipSphincs160Deep(item.signature, param, pos);
            raw = abi.encodePacked(keyHash, msgWord, item.key, item.signature);
        } else {
            bytes memory randPk = pseudoRandomBytes(40, keccak256(abi.encode(extra, uint256(1))));
            bytes memory randSig = pseudoRandomBytes(6772, keccak256(abi.encode(extra, uint256(2))));
            raw = abi.encodePacked(keccak256(randPk), extra, randPk, randSig);
        }
        checkProtocolAll(sphincs160Eip8141, "leanSPHINCS-160-eip8141", raw);
    }

    function checkProtocolAll(SchemeTargets storage targets, string memory label, bytes memory rawInput) private view {
        (bool baseOk, bytes memory baseRet) = targets.classic.staticcall(rawInput);
        checkPair(label, "core-yul", baseOk, baseRet, targets.coreYul, rawInput);
        checkPair(label, "core-sonatina", baseOk, baseRet, targets.coreSonatina, rawInput);
        checkPair(label, "fe", baseOk, baseRet, targets.feBytes, rawInput);
    }

    function testFuzzSphincs160Structured(uint8 vecIdx, uint8 op, uint16 pos1, uint16 pos2, uint8 param, bytes32 extra)
        public
        view
    {
        Vector memory item = cloneVector(s160Valid[uint256(vecIdx) % s160Valid.length]);
        uint256 mode = op % 16;
        if (mode == 0) {
            flipBit(item.key, pos1, param);
        } else if (mode == 1) {
            flipBit(item.message, pos1, param);
        } else if (mode == 2) {
            flipBit(item.signature, pos1, param);
        } else if (mode == 3) {
            flipSphincs160Deep(item.signature, param, pos1);
        } else if (mode == 4) {
            corruptMultiBytes(item.signature, pos1, 2 + (param % 7), extra);
        } else if (mode == 5) {
            truncateOne(item, param, pos1);
        } else if (mode == 6) {
            extendOne(item, param, pos1, extra);
        } else if (mode == 7) {
            swapSphincs160Fields(item, param, pos1, pos2);
        } else if (mode == 8) {
            mutateSphincs160Counter(item.signature, param, extra);
        } else if (mode == 9) {
            replaceSliceRandom(item, param, pos1, extra);
        } else if (mode == 10) {
            Vector memory other = s160All[uint256(param) % s160All.length];
            spliceSphincs(item, other, pos1, 3760);
        } else if (mode == 11) {
            fillBlock(item, param, pos1, (pos2 & 1) == 0 ? bytes1(0x00) : bytes1(0xff), 20);
        } else if (mode == 12) {
            flipSphincs160Deep(item.signature, param, pos1);
            if ((pos2 & 1) == 0) {
                truncateOne(item, uint8(pos2 >> 1), pos2);
            } else {
                extendOne(item, uint8(pos2 >> 1), pos2, extra);
            }
        } else if (mode == 13) {
            item = s160All[uint256(param) % s160All.length];
        } else if (mode == 14) {
            item.key = pseudoRandomBytes(40, keccak256(abi.encode(extra, uint256(1))));
            item.message = pseudoRandomBytes(40, keccak256(abi.encode(extra, uint256(2))));
            item.signature = pseudoRandomBytes(6772, keccak256(abi.encode(extra, uint256(3))));
        } else {
            flipBitAt(item.signature, 20 + (uint256(pos1) % 3740), param);
        }
        checkAll(sphincs160, "leanSPHINCS-160", item.key, item.message, item.signature, 40, 40);
    }

    function testFuzzSphincs160FixedRandom(bytes32 seed, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata signature)
        public
        view
    {
        bytes memory callData = abi.encodeCall(FixedSplitWordsVerifier.verify, (seed, root, m0, m1, signature));
        (bool refOk, bytes memory refRet) = sphincs160.referenceImpl.staticcall(callData);
        checkPair("leanSPHINCS-160-fixed", "fe-fixed", refOk, refRet, sphincs160.feFixed, callData);

        if ((uint256(seed) << 160) == 0 && (uint256(root) << 160) == 0 && (uint256(m1) << 64) == 0) {
            bytes memory key = abi.encodePacked(bytes20(seed), bytes20(root));
            bytes memory message = abi.encodePacked(m0, bytes8(m1));
            bytes memory bytesCall = abi.encodeCall(Verifier.verify, (key, message, signature));
            checkPair("leanSPHINCS-160-fixed", "classic", refOk, refRet, sphincs160.classic, bytesCall);
            checkPair("leanSPHINCS-160-fixed", "core-yul", refOk, refRet, sphincs160.coreYul, bytesCall);
            checkPair("leanSPHINCS-160-fixed", "core-sonatina", refOk, refRet, sphincs160.coreSonatina, bytesCall);
            checkPair("leanSPHINCS-160-fixed", "fe-bytes", refOk, refRet, sphincs160.feBytes, bytesCall);
        }
    }

    function testFuzzSphincs160FixedDirtyPadding(
        uint8 vecIdx,
        uint8 mask,
        bytes32 dirtySeed,
        bytes32 dirtyRoot,
        bytes32 dirtyTail,
        uint16 sigPos,
        uint8 sigBit
    ) public view {
        Vector memory item = cloneVector(s160Valid[uint256(vecIdx) % s160Valid.length]);
        if ((mask & 8) != 0) {
            flipBit(item.signature, sigPos, sigBit);
        }
        (bytes32 seed, bytes32 root, bytes32 m0, bytes32 m1) = splitFixed40(item.key, item.message);
        uint256 low12 = (uint256(1) << 96) - 1;
        uint256 low24 = (uint256(1) << 192) - 1;
        if ((mask & 1) != 0) seed |= bytes32(uint256(dirtySeed) & low12);
        if ((mask & 2) != 0) root |= bytes32(uint256(dirtyRoot) & low12);
        if ((mask & 4) != 0) m1 |= bytes32(uint256(dirtyTail) & low24);

        bytes memory callData = abi.encodeCall(FixedSplitWordsVerifier.verify, (seed, root, m0, m1, item.signature));
        (bool refOk, bytes memory refRet) = sphincs160.referenceImpl.staticcall(callData);
        checkPair("leanSPHINCS-160-padding", "fe-fixed", refOk, refRet, sphincs160.feFixed, callData);
    }

    // --- Comparison harness ---

    function checkAll(
        SchemeTargets storage targets,
        string memory scheme,
        bytes memory key,
        bytes memory message,
        bytes memory signature,
        uint256 fixedKeyLen,
        uint256 fixedMsgLen
    ) private view {
        bytes memory callData = abi.encodeCall(Verifier.verify, (key, message, signature));
        (bool baseOk, bytes memory baseRet) = targets.classic.staticcall(callData);

        checkPair(scheme, "core-yul", baseOk, baseRet, targets.coreYul, callData);
        checkPair(scheme, "core-sonatina", baseOk, baseRet, targets.coreSonatina, callData);
        checkPair(scheme, "fe-bytes", baseOk, baseRet, targets.feBytes, callData);

        if (key.length == fixedKeyLen && message.length == fixedMsgLen) {
            if (fixedKeyLen == 40) {
                bytes memory fixedCall = encodeFixed40(key, message, signature);
                if (targets.feFixed != address(0)) {
                    checkPair(scheme, "fe-fixed", baseOk, baseRet, targets.feFixed, fixedCall);
                }
                if (targets.referenceImpl != address(0)) {
                    checkPair(scheme, "reference", baseOk, baseRet, targets.referenceImpl, fixedCall);
                }
            }
        }
    }

    function checkPair(
        string memory scheme,
        string memory label,
        bool baseOk,
        bytes memory baseRet,
        address other,
        bytes memory callData
    ) private view {
        (bool otherOk, bytes memory otherRet) = other.staticcall(callData);
        if (otherOk != baseOk || otherRet.length != baseRet.length || keccak256(otherRet) != keccak256(baseRet)) {
            revert Disagreement(scheme, label, baseOk, baseRet, otherOk, otherRet);
        }
    }

    function splitFixed40(bytes memory key, bytes memory message)
        private
        pure
        returns (bytes32 seed, bytes32 root, bytes32 m0, bytes32 m1)
    {
        assembly ("memory-safe") {
            seed := shl(96, shr(96, mload(add(key, 32))))
            root := shl(96, shr(96, mload(add(key, 52))))
            m0 := mload(add(message, 32))
            m1 := shl(192, shr(192, mload(add(message, 64))))
        }
    }

    function encodeFixed40(bytes memory key, bytes memory message, bytes memory signature)
        private
        pure
        returns (bytes memory)
    {
        (bytes32 seed, bytes32 root, bytes32 m0, bytes32 m1) = splitFixed40(key, message);
        return abi.encodeCall(FixedSplitWordsVerifier.verify, (seed, root, m0, m1, signature));
    }

    // --- Mutation helpers ---

    function cloneVector(Vector storage src) private view returns (Vector memory) {
        return Vector(src.key, src.message, src.signature, src.accepted);
    }

    function flipBit(bytes memory data, uint16 pos, uint8 bit) private pure {
        if (data.length == 0) return;
        uint256 idx = uint256(pos) % data.length;
        data[idx] ^= bytes1(uint8(1 << (bit & 7)));
    }

    function flipBitAt(bytes memory data, uint256 idx, uint8 bit) private pure {
        data[idx] ^= bytes1(uint8(1 << (bit & 7)));
    }

    function corruptMultiBytes(bytes memory data, uint16 pos, uint256 count, bytes32 extra) private pure {
        uint256 start = uint256(pos) % data.length;
        for (uint256 i; i < count; ++i) {
            uint256 idx = (start + i * 7) % data.length;
            bytes1 mask = extra[i % 32];
            if (mask == 0) mask = bytes1(uint8(1));
            data[idx] ^= mask;
        }
    }

    function truncateOne(Vector memory item, uint8 which, uint16 pos) private pure {
        uint256 field = which % 3;
        if (field == 0) {
            item.key = sliceBytes(item.key, pickShortLen(item.key.length, which >> 2, pos));
        } else if (field == 1) {
            item.message = sliceBytes(item.message, pickShortLen(item.message.length, which >> 2, pos));
        } else {
            item.signature = sliceBytes(item.signature, pickShortLen(item.signature.length, which >> 2, pos));
        }
    }

    function pickShortLen(uint256 fullLen, uint8 hint, uint16 pos) private pure returns (uint256) {
        uint256 h = hint % 6;
        if (h == 0) return 0;
        if (h == 1) return 1;
        if (h == 2) return fullLen - 1;
        if (h == 3 && fullLen > 16) return fullLen - 16;
        if (h == 4 && fullLen > 32) return fullLen - 32;
        return uint256(pos) % fullLen;
    }

    function extendOne(Vector memory item, uint8 which, uint16 pos, bytes32 extra) private pure {
        uint256 addLen = pickExtendLen(which >> 2, pos);
        bytes memory tail = pseudoRandomBytes(addLen, extra);
        uint256 field = which % 3;
        if (field == 0) {
            item.key = bytes.concat(item.key, tail);
        } else if (field == 1) {
            item.message = bytes.concat(item.message, tail);
        } else {
            item.signature = bytes.concat(item.signature, tail);
        }
    }

    function pickExtendLen(uint8 hint, uint16 pos) private pure returns (uint256) {
        uint256 h = hint % 6;
        if (h == 0) return 1;
        if (h == 1) return 4;
        if (h == 2) return 16;
        if (h == 3) return 18;
        if (h == 4) return 32;
        return 1 + (uint256(pos) % 128);
    }

    function flipSphincs160Deep(bytes memory sig, uint8 param, uint16 pos) private pure {
        uint256 layer = param % 3;
        uint256 base;
        uint256 span;
        if (layer == 0) {
            base = 3764;
            span = 900;
        } else if (layer == 1) {
            base = 4668;
            span = 900;
        } else {
            base = 5572;
            span = 1200;
        }
        flipBitAt(sig, base + (uint256(pos) % span), param >> 2);
    }

    function swapSphincs160Fields(Vector memory item, uint8 param, uint16 pos1, uint16 pos2) private pure {
        uint256 kind = param % 6;
        if (kind == 0) {
            (item.key, item.message) = (item.message, item.key);
        } else if (kind == 1) {
            swapRanges(item.key, 0, 20, 20);
        } else if (kind == 2) {
            uint256 a = 20 + (uint256(pos1) % 17) * 220;
            uint256 b = 20 + (uint256(pos2) % 17) * 220;
            swapRanges(item.signature, a, b, 220);
        } else if (kind == 3) {
            swapRanges(item.signature, 3760, 4664, 904);
        } else if (kind == 4) {
            uint256 a = 5572 + (uint256(pos1) % 40) * 20;
            uint256 b = 5572 + (uint256(pos2) % 40) * 20;
            swapRanges(item.signature, a, b, 20);
        } else {
            uint256 a = 6372 + (uint256(pos1) % 20) * 20;
            uint256 b = 6372 + (uint256(pos2) % 20) * 20;
            swapRanges(item.signature, a, b, 20);
        }
    }

    function mutateSphincs160Counter(bytes memory sig, uint8 param, bytes32 extra) private pure {
        uint256 layer = param % 3;
        uint256 off = layer == 0 ? 3760 : (layer == 1 ? 4664 : 5568);
        writeBoundaryU32(sig, off, param >> 2, extra);
    }

    function writeBoundaryU32(bytes memory buf, uint256 off, uint8 hint, bytes32 extra) private pure {
        uint32 val;
        uint256 k = hint % 6;
        if (k == 0) val = 0;
        else if (k == 1) val = 1;
        else if (k == 2) val = 0x7fffffff;
        else if (k == 3) val = 0x80000000;
        else if (k == 4) val = 0xffffffff;
        else val = uint32(uint256(extra));
        buf[off] = bytes1(uint8(val >> 24));
        buf[off + 1] = bytes1(uint8(val >> 16));
        buf[off + 2] = bytes1(uint8(val >> 8));
        buf[off + 3] = bytes1(uint8(val));
    }

    function spliceSphincs(Vector memory item, Vector memory other, uint16 pos, uint256 layersOff) private pure {
        uint256 which = pos % 4;
        if (which == 0 && other.key.length == item.key.length) {
            item.key = other.key;
        } else if (which == 1 && other.message.length == item.message.length) {
            item.message = other.message;
        } else if (which == 2 && other.signature.length == item.signature.length) {
            copyRange(item.signature, other.signature, 0, layersOff);
        } else if (other.signature.length == item.signature.length) {
            copyRange(item.signature, other.signature, layersOff, item.signature.length - layersOff);
        } else {
            item.signature = other.signature;
        }
    }

    function replaceSliceRandom(Vector memory item, uint8 param, uint16 pos, bytes32 extra) private pure {
        uint256 field = param % 3;
        if (field == 0) {
            item.key = pseudoRandomBytes(item.key.length, extra);
        } else if (field == 1) {
            item.message = pseudoRandomBytes(item.message.length, extra);
        } else {
            uint256 len = 1 + (uint256(param >> 2) % 64);
            uint256 off = uint256(pos) % item.signature.length;
            if (off + len > item.signature.length) len = item.signature.length - off;
            bytes memory patch = pseudoRandomBytes(len, extra);
            for (uint256 i; i < len; ++i) {
                item.signature[off + i] = patch[i];
            }
        }
    }

    function fillBlock(Vector memory item, uint8 param, uint16 pos, bytes1 val, uint256 width) private pure {
        uint256 field = param % 3;
        bytes memory target = field == 0 ? item.key : (field == 1 ? item.message : item.signature);
        uint256 len = width < target.length ? width : target.length;
        uint256 off = uint256(pos) % (target.length - len + 1);
        for (uint256 i; i < len; ++i) {
            target[off + i] = val;
        }
    }

    function swapRanges(bytes memory buf, uint256 a, uint256 b, uint256 len) private pure {
        if (a == b) return;
        for (uint256 i; i < len; ++i) {
            bytes1 tmp = buf[a + i];
            buf[a + i] = buf[b + i];
            buf[b + i] = tmp;
        }
    }

    function copyRange(bytes memory dst, bytes memory src, uint256 off, uint256 len) private pure {
        for (uint256 i; i < len; ++i) {
            dst[off + i] = src[off + i];
        }
    }

    function sliceBytes(bytes memory src, uint256 newLen) private pure returns (bytes memory out) {
        out = new bytes(newLen);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(src, 32), newLen)
        }
    }

    function pseudoRandomBytes(uint256 len, bytes32 seed) private pure returns (bytes memory out) {
        out = new bytes(len);
        bytes32 h = seed;
        uint256 off;
        while (off < len) {
            h = keccak256(abi.encode(h, off));
            uint256 rem = len - off;
            if (rem >= 32) {
                assembly ("memory-safe") {
                    mstore(add(add(out, 32), off), h)
                }
                off += 32;
            } else {
                for (uint256 i; i < rem; ++i) {
                    out[off + i] = h[i];
                }
                break;
            }
        }
    }
}
