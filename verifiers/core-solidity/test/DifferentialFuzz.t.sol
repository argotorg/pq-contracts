// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import {CoreSolidity} from "./CoreSolidity.t.sol";
import {Fixed32Verifier, FixedSplitWordsVerifier} from "./Fe.t.sol";
import {Verifier, VerifierVectors} from "verifier-tests/VerifierVectors.sol";
import {LeanXmss as ClassicLeanXmss, LeanXmss144 as ClassicLeanXmss144} from "verifier-src/LeanXmss.sol";
import {
    LeanSphincsV1 as ClassicLeanSphincsV1,
    LeanSphincsV2 as ClassicLeanSphincsV2,
    LeanSphincsEip8141 as ClassicLeanSphincsEip8141,
    LeanSphincs160 as ClassicLeanSphincs160,
    LeanSphincs160Eip8141 as ClassicLeanSphincs160Eip8141
} from "verifier-src/LeanSphincs.sol";
import {LeanSphincs as ReferenceLeanSphincs} from "verifier-ref/LeanSphincs.sol";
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

    SchemeTargets private xmss;
    SchemeTargets private xmss144;
    SchemeTargets private sphincsV1;
    SchemeTargets private sphincsV2;
    SchemeTargets private sphincsEip8141;
    SchemeTargets private sphincs160;
    SchemeTargets private sphincs160Eip8141;

    Vector[] private xmssAll;
    Vector[] private xmss144Valid;
    Vector[] private xmss144All;
    Vector[] private v1Valid;
    Vector[] private v1All;
    Vector[] private v2Valid;
    Vector[] private v2All;
    Vector[] private eip8141Valid;
    Vector[] private s160Valid;
    Vector[] private s160All;
    Vector[] private eip8141_160Valid;

    function setUp() public {
        xmss = SchemeTargets({
            classic: address(new ClassicLeanXmss()),
            coreYul: CoreSolidity.deploy(vm, "yul", "LeanXmss"),
            coreSonatina: CoreSolidity.deploy(vm, "sonatina", "LeanXmss"),
            feBytes: CoreSolidity.deploy(vm, "fe", "LeanXmssBytesVerifier"),
            feFixed: CoreSolidity.deploy(vm, "fe", "LeanXmssVerifier"),
            referenceImpl: address(0)
        });

        xmss144 = SchemeTargets({
            classic: address(new ClassicLeanXmss144()),
            coreYul: CoreSolidity.deploy(vm, "yul", "LeanXmss144"),
            coreSonatina: CoreSolidity.deploy(vm, "sonatina", "LeanXmss144"),
            feBytes: CoreSolidity.deploy(vm, "fe", "LeanXmss144BytesVerifier"),
            feFixed: CoreSolidity.deploy(vm, "fe", "LeanXmss144Verifier"),
            referenceImpl: address(0)
        });

        sphincsV1 = SchemeTargets({
            classic: address(new ClassicLeanSphincsV1()),
            coreYul: CoreSolidity.deploy(vm, "yul", "LeanSphincsV1"),
            coreSonatina: CoreSolidity.deploy(vm, "sonatina", "LeanSphincsV1"),
            feBytes: CoreSolidity.deploy(vm, "fe", "LeanSphincsV1BytesVerifier"),
            feFixed: CoreSolidity.deploy(vm, "fe", "LeanSphincsV1Verifier"),
            referenceImpl: address(0)
        });

        sphincsV2 = SchemeTargets({
            classic: address(new ClassicLeanSphincsV2()),
            coreYul: CoreSolidity.deploy(vm, "yul", "LeanSphincsV2"),
            coreSonatina: CoreSolidity.deploy(vm, "sonatina", "LeanSphincsV2"),
            feBytes: CoreSolidity.deploy(vm, "fe", "LeanSphincsV2BytesVerifier"),
            feFixed: CoreSolidity.deploy(vm, "fe", "LeanSphincsV2Verifier"),
            referenceImpl: address(new ReferenceLeanSphincs())
        });

        sphincsEip8141 = SchemeTargets({
            classic: address(new ClassicLeanSphincsEip8141()),
            coreYul: CoreSolidity.deploy(vm, "yul", "LeanSphincsEip8141"),
            coreSonatina: CoreSolidity.deploy(vm, "sonatina", "LeanSphincsEip8141"),
            feBytes: CoreSolidity.deploy(vm, "fe", "LeanSphincsEip8141"),
            feFixed: address(0),
            referenceImpl: address(0)
        });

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

        string[] memory xmssFixtures = fixtureFunctions("xmss");
        for (uint256 i; i < 12; ++i) {
            xmssAll.push(vector(xmssFixtures, i, true));
        }

        string[] memory xmss144Fixtures = fixtureFunctions("xmss_144");
        for (uint256 i; i < 23; ++i) {
            Vector memory item = vector(xmss144Fixtures, i, false);
            xmss144All.push(item);
            if (item.accepted) xmss144Valid.push(item);
        }

        string[] memory v1Fixtures = fixtureFunctions("sphincs_v1");
        for (uint256 i; i < 26; ++i) {
            Vector memory item = vector(v1Fixtures, i, false);
            v1All.push(item);
            if (item.accepted) v1Valid.push(item);
        }

        string[] memory v2Fixtures = fixtureFunctions("sphincs_v2");
        for (uint256 i; i < 55; ++i) {
            Vector memory item = vector(v2Fixtures, i, false);
            v2All.push(item);
            if (item.accepted) {
                v2Valid.push(item);
                if (i >= 46 && i <= 49) eip8141Valid.push(item);
            }
        }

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

    function testFuzzXmssRandom(bytes calldata key, bytes calldata message, bytes calldata signature) public view {
        checkAll(xmss, "leanXMSS", key, message, signature, 32, 32);
    }

    function testFuzzXmss144Random(bytes calldata key, bytes calldata message, bytes calldata signature) public view {
        checkAll(xmss144, "leanXMSS-144", key, message, signature, 36, 36);
    }

    function testFuzzSphincsV1Random(bytes calldata key, bytes calldata message, bytes calldata signature) public view {
        checkAll(sphincsV1, "leanSPHINCS-v1", key, message, signature, 32, 32);
    }

    function testFuzzSphincsV2Random(bytes calldata key, bytes calldata message, bytes calldata signature) public view {
        checkAll(sphincsV2, "leanSPHINCS-v2", key, message, signature, 36, 36);
    }

    function testFuzzSphincsEip8141Random(bytes calldata rawInput) public view {
        checkProtocolAll(sphincsEip8141, "leanSPHINCS-eip8141", rawInput);
    }

    function testFuzzSphincs160Random(bytes calldata key, bytes calldata message, bytes calldata signature) public view {
        checkAll(sphincs160, "leanSPHINCS-160", key, message, signature, 40, 40);
    }

    function testFuzzSphincs160Eip8141Random(bytes calldata rawInput) public view {
        checkProtocolAll(sphincs160Eip8141, "leanSPHINCS-160-eip8141", rawInput);
    }

    function testFuzzSphincsEip8141Structured(uint8 vecIdx, uint8 op, uint16 pos, uint8 param, bytes32 extra)
        public
        view
    {
        Vector memory item = cloneVector(eip8141Valid[uint256(vecIdx) % eip8141Valid.length]);
        bytes32 keyHash = keccak256(item.key);
        bytes32 msgWord;
        bytes memory msgBuf = item.message;
        assembly ("memory-safe") {
            msgWord := mload(add(msgBuf, 32))
        }
        bytes memory raw = abi.encodePacked(keyHash, msgWord, item.key, item.signature);
        uint256 mode = op % 10;
        if (mode == 0) {
            // Valid input unmodified.
        } else if (mode == 1) {
            // Corrupt key hash.
            flipBitAt(raw, uint256(pos) % 32, param);
        } else if (mode == 2) {
            // Corrupt message.
            flipBitAt(raw, 32 + (uint256(pos) % 32), param);
        } else if (mode == 3) {
            // Corrupt public key (and optionally recompute key hash so verification runs).
            flipBitAt(raw, 64 + (uint256(pos) % 36), param);
            if ((param & 1) != 0) {
                bytes32 updatedHash;
                assembly ("memory-safe") {
                    updatedHash := keccak256(add(raw, 96), 36)
                    mstore(add(raw, 32), updatedHash)
                }
            }
        } else if (mode == 4) {
            // Corrupt signature.
            flipBitAt(raw, 100 + (uint256(pos) % 5646), param);
        } else if (mode == 5) {
            // Public key placed after signature.
            raw = abi.encodePacked(keyHash, msgWord, item.signature, item.key);
        } else if (mode == 6) {
            // Truncate.
            raw = sliceBytes(raw, pickShortLen(raw.length, param, pos));
        } else if (mode == 7) {
            // Extend.
            raw = bytes.concat(raw, pseudoRandomBytes(pickExtendLen(param, pos), extra));
        } else if (mode == 8) {
            // Stage-targeted deep flip inside signature.
            flipSphincsV2Deep(item.signature, param, pos);
            raw = abi.encodePacked(keyHash, msgWord, item.key, item.signature);
        } else {
            // Random 5,746-byte payload with valid key hash.
            bytes memory randPk = pseudoRandomBytes(36, keccak256(abi.encode(extra, uint256(1))));
            bytes memory randSig = pseudoRandomBytes(5646, keccak256(abi.encode(extra, uint256(2))));
            raw = abi.encodePacked(keccak256(randPk), extra, randPk, randSig);
        }
        checkProtocolAll(sphincsEip8141, "leanSPHINCS-eip8141", raw);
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

    // Exercise leanXMSS at leaf_index = 0xffffffff with a randomizer satisfying digitSum == 133,
    // so every implementation executes all 64 WOTS chains and all 32 Merkle levels.
    function testXmssMaxLeafIndexAgreement() public view {
        Vector memory item = cloneVector(xmssAll[0]);
        item.signature[0] = 0xff;
        item.signature[1] = 0xff;
        item.signature[2] = 0xff;
        item.signature[3] = 0xff;
        // Precomputed randomizer prefix (nonce 22655) yielding target digit sum 133 for leaf 0xffffffff.
        item.signature[4] = 0x7f;
        item.signature[5] = 0x58;
        item.signature[6] = 0x00;
        checkAll(xmss, "leanXMSS", item.key, item.message, item.signature, 32, 32);
    }

    // Exercise 144-bit leanXMSS at leaf_index = 0xffffffff (valid_leaf_max) so every implementation
    // executes all 72 WOTS chains and all 32 Merkle levels at the maximum 32-bit leaf index.
    function testXmss144MaxLeafIndexAgreement() public view {
        Vector memory item = cloneVector(xmss144Valid[2]);
        checkAll(xmss144, "leanXMSS-144", item.key, item.message, item.signature, 36, 36);
    }

    // --- Kind 2: Structured mutations of valid vectors ---

    function testFuzzXmssStructured(uint8 op, uint16 pos1, uint16 pos2, uint8 param, bytes32 extra) public view {
        Vector memory item = cloneVector(xmssAll[0]);
        uint256 mode = op % 16;
        if (mode == 0) {
            flipBit(item.key, pos1, param);
        } else if (mode == 1) {
            flipBit(item.message, pos1, param);
        } else if (mode == 2) {
            flipBit(item.signature, pos1, param);
        } else if (mode == 3) {
            // Mutate WOTS chains (20..1044) or Merkle path (1044..1556), keeping digitSum == 133.
            uint256 deepOffset = 20 + (uint256(pos1) % (item.signature.length - 20));
            flipBitAt(item.signature, deepOffset, param);
        } else if (mode == 4) {
            corruptMultiBytes(item.signature, pos1, 2 + (param % 7), extra);
        } else if (mode == 5) {
            truncateOne(item, param, pos1);
        } else if (mode == 6) {
            extendOne(item, param, pos1, extra);
        } else if (mode == 7) {
            swapXmssFields(item, param, pos1, pos2);
        } else if (mode == 8) {
            mutateXmssBoundary(item, param, pos1, extra);
        } else if (mode == 9) {
            replaceSliceRandom(item, param, pos1, extra);
        } else if (mode == 10) {
            Vector memory other = xmssAll[uint256(param) % xmssAll.length];
            spliceXmss(item, other, pos1);
        } else if (mode == 11) {
            fillBlock(item, param, pos1, (pos2 & 1) == 0 ? bytes1(0x00) : bytes1(0xff), 16);
        } else if (mode == 12) {
            flipBit(item.signature, pos1, param);
            if ((pos2 & 1) == 0) {
                truncateOne(item, uint8(pos2 >> 1), pos2);
            } else {
                extendOne(item, uint8(pos2 >> 1), pos2, extra);
            }
        } else if (mode == 13) {
            item = xmssAll[uint256(param) % xmssAll.length];
        } else if (mode == 14) {
            item.key = pseudoRandomBytes(32, keccak256(abi.encode(extra, uint256(1))));
            item.message = pseudoRandomBytes(32, keccak256(abi.encode(extra, uint256(2))));
            item.signature = pseudoRandomBytes(1556, keccak256(abi.encode(extra, uint256(3))));
        } else {
            // Mutate only root (0..16) or deep Merkle path, preserving full chain + path execution.
            if ((param & 1) == 0) {
                flipBitAt(item.key, uint256(pos1) % 16, param >> 1);
            } else {
                flipBitAt(item.signature, 1044 + (uint256(pos1) % 512), param >> 1);
            }
        }
        checkAll(xmss, "leanXMSS", item.key, item.message, item.signature, 32, 32);
    }

    function testFuzzXmss144Structured(uint8 vecIdx, uint8 op, uint16 pos1, uint16 pos2, uint8 param, bytes32 extra)
        public
        view
    {
        Vector memory item = cloneVector(xmss144Valid[uint256(vecIdx) % xmss144Valid.length]);
        uint256 mode = op % 16;
        if (mode == 0) {
            flipBit(item.key, pos1, param);
        } else if (mode == 1) {
            flipBit(item.message, pos1, param);
        } else if (mode == 2) {
            flipBit(item.signature, pos1, param);
        } else if (mode == 3) {
            // Mutate WOTS chains (22..1318) or Merkle path (1318..1894), keeping digitSum == 147.
            uint256 deepOffset = 22 + (uint256(pos1) % (item.signature.length - 22));
            flipBitAt(item.signature, deepOffset, param);
        } else if (mode == 4) {
            corruptMultiBytes(item.signature, pos1, 2 + (param % 7), extra);
        } else if (mode == 5) {
            truncateOne(item, param, pos1);
        } else if (mode == 6) {
            extendOne(item, param, pos1, extra);
        } else if (mode == 7) {
            swapXmss144Fields(item, param, pos1, pos2);
        } else if (mode == 8) {
            mutateXmss144Boundary(item, param, pos1, extra);
        } else if (mode == 9) {
            replaceSliceRandom(item, param, pos1, extra);
        } else if (mode == 10) {
            Vector memory other = xmss144All[uint256(param) % xmss144All.length];
            spliceXmss144(item, other, pos1);
        } else if (mode == 11) {
            fillBlock(item, param, pos1, (pos2 & 1) == 0 ? bytes1(0x00) : bytes1(0xff), 18);
        } else if (mode == 12) {
            flipBit(item.signature, pos1, param);
            if ((pos2 & 1) == 0) {
                truncateOne(item, uint8(pos2 >> 1), pos2);
            } else {
                extendOne(item, uint8(pos2 >> 1), pos2, extra);
            }
        } else if (mode == 13) {
            item = xmss144All[uint256(param) % xmss144All.length];
        } else if (mode == 14) {
            item.key = pseudoRandomBytes(36, keccak256(abi.encode(extra, uint256(1))));
            item.message = pseudoRandomBytes(36, keccak256(abi.encode(extra, uint256(2))));
            item.signature = pseudoRandomBytes(1894, keccak256(abi.encode(extra, uint256(3))));
        } else {
            // Mutate only root (0..18) or deep Merkle path, preserving full chain + path execution.
            if ((param & 1) == 0) {
                flipBitAt(item.key, uint256(pos1) % 18, param >> 1);
            } else {
                flipBitAt(item.signature, 1318 + (uint256(pos1) % 576), param >> 1);
            }
        }
        checkAll(xmss144, "leanXMSS-144", item.key, item.message, item.signature, 36, 36);
    }

    function testFuzzXmss144FixedDirtyPadding(
        uint8 vecIdx,
        uint8 mask,
        bytes32 dirtyRoot,
        bytes32 dirtyParam,
        bytes32 dirtyTail,
        uint16 sigPos,
        uint8 sigBit
    ) public view {
        Vector memory item = cloneVector(xmss144Valid[uint256(vecIdx) % xmss144Valid.length]);
        if ((mask & 8) != 0) {
            flipBit(item.signature, sigPos, sigBit);
        }
        (bytes32 root, bytes32 param, bytes32 m0, bytes32 m1) = splitFixed36(item.key, item.message);
        uint256 low14 = (uint256(1) << 112) - 1;
        uint256 low28 = (uint256(1) << 224) - 1;
        bool dirty;
        if ((mask & 1) != 0) {
            uint256 bits = uint256(dirtyRoot) & low14;
            root |= bytes32(bits);
            dirty = dirty || bits != 0;
        }
        if ((mask & 2) != 0) {
            uint256 bits = uint256(dirtyParam) & low14;
            param |= bytes32(bits);
            dirty = dirty || bits != 0;
        }
        if ((mask & 4) != 0) {
            uint256 bits = uint256(dirtyTail) & low28;
            m1 |= bytes32(bits);
            dirty = dirty || bits != 0;
        }

        bytes memory callData = abi.encodeCall(FixedSplitWordsVerifier.verify, (root, param, m0, m1, item.signature));
        if (dirty) {
            checkPair("leanXMSS-144-padding", "fe-fixed", true, abi.encode(false), xmss144.feFixed, callData);
        } else {
            bytes memory bytesCall = abi.encodeCall(Verifier.verify, (item.key, item.message, item.signature));
            (bool baseOk, bytes memory baseRet) = xmss144.classic.staticcall(bytesCall);
            checkPair("leanXMSS-144-padding", "fe-fixed", baseOk, baseRet, xmss144.feFixed, callData);
        }
    }

    function testFuzzSphincsV1Structured(uint8 vecIdx, uint8 op, uint16 pos1, uint16 pos2, uint8 param, bytes32 extra)
        public
        view
    {
        Vector memory item = cloneVector(v1Valid[uint256(vecIdx) % v1Valid.length]);
        uint256 mode = op % 16;
        if (mode == 0) {
            flipBit(item.key, pos1, param);
        } else if (mode == 1) {
            flipBit(item.message, pos1, param);
        } else if (mode == 2) {
            flipBit(item.signature, pos1, param);
        } else if (mode == 3) {
            // Stage-targeted deep flip inside layer 0/1/2 WOTS chains or Merkle siblings (passes digitSum).
            flipSphincsV1Deep(item.signature, param, pos1);
        } else if (mode == 4) {
            corruptMultiBytes(item.signature, pos1, 2 + (param % 7), extra);
        } else if (mode == 5) {
            truncateOne(item, param, pos1);
        } else if (mode == 6) {
            extendOne(item, param, pos1, extra);
        } else if (mode == 7) {
            swapSphincsV1Fields(item, param, pos1, pos2);
        } else if (mode == 8) {
            mutateSphincsV1Counter(item.signature, param, extra);
        } else if (mode == 9) {
            replaceSliceRandom(item, param, pos1, extra);
        } else if (mode == 10) {
            Vector memory other = v1All[uint256(param) % v1All.length];
            spliceSphincs(item, other, pos1, 4240);
        } else if (mode == 11) {
            fillBlock(item, param, pos1, (pos2 & 1) == 0 ? bytes1(0x00) : bytes1(0xff), 16);
        } else if (mode == 12) {
            flipSphincsV1Deep(item.signature, param, pos1);
            if ((pos2 & 1) == 0) {
                truncateOne(item, uint8(pos2 >> 1), pos2);
            } else {
                extendOne(item, uint8(pos2 >> 1), pos2, extra);
            }
        } else if (mode == 13) {
            item = v1All[uint256(param) % v1All.length];
        } else if (mode == 14) {
            item.key = pseudoRandomBytes(32, keccak256(abi.encode(extra, uint256(1))));
            item.message = pseudoRandomBytes(32, keccak256(abi.encode(extra, uint256(2))));
            item.signature = pseudoRandomBytes(7740, keccak256(abi.encode(extra, uint256(3))));
        } else {
            // Mutate FORS secret or path specifically (offset 16..4240).
            flipBitAt(item.signature, 16 + (uint256(pos1) % 4224), param);
        }
        checkAll(sphincsV1, "leanSPHINCS-v1", item.key, item.message, item.signature, 32, 32);
    }

    function testFuzzSphincsV2Structured(uint8 vecIdx, uint8 op, uint16 pos1, uint16 pos2, uint8 param, bytes32 extra)
        public
        view
    {
        Vector memory item = cloneVector(v2Valid[uint256(vecIdx) % v2Valid.length]);
        uint256 mode = op % 16;
        if (mode == 0) {
            flipBit(item.key, pos1, param);
        } else if (mode == 1) {
            flipBit(item.message, pos1, param);
        } else if (mode == 2) {
            flipBit(item.signature, pos1, param);
        } else if (mode == 3) {
            // Stage-targeted deep flip inside layer 0/1/2 WOTS chains or Merkle siblings (passes digitSum).
            flipSphincsV2Deep(item.signature, param, pos1);
        } else if (mode == 4) {
            corruptMultiBytes(item.signature, pos1, 2 + (param % 7), extra);
        } else if (mode == 5) {
            truncateOne(item, param, pos1);
        } else if (mode == 6) {
            extendOne(item, param, pos1, extra);
        } else if (mode == 7) {
            swapSphincsV2Fields(item, param, pos1, pos2);
        } else if (mode == 8) {
            mutateSphincsV2Counter(item.signature, param, extra);
        } else if (mode == 9) {
            replaceSliceRandom(item, param, pos1, extra);
        } else if (mode == 10) {
            Vector memory other = v2All[uint256(param) % v2All.length];
            spliceSphincs(item, other, pos1, 3186);
        } else if (mode == 11) {
            fillBlock(item, param, pos1, (pos2 & 1) == 0 ? bytes1(0x00) : bytes1(0xff), 18);
        } else if (mode == 12) {
            flipSphincsV2Deep(item.signature, param, pos1);
            if ((pos2 & 1) == 0) {
                truncateOne(item, uint8(pos2 >> 1), pos2);
            } else {
                extendOne(item, uint8(pos2 >> 1), pos2, extra);
            }
        } else if (mode == 13) {
            item = v2All[uint256(param) % v2All.length];
        } else if (mode == 14) {
            item.key = pseudoRandomBytes(36, keccak256(abi.encode(extra, uint256(1))));
            item.message = pseudoRandomBytes(36, keccak256(abi.encode(extra, uint256(2))));
            item.signature = pseudoRandomBytes(5646, keccak256(abi.encode(extra, uint256(3))));
        } else {
            // Mutate FORS secret or path specifically (offset 18..3186).
            flipBitAt(item.signature, 18 + (uint256(pos1) % 3168), param);
        }
        checkAll(sphincsV2, "leanSPHINCS-v2", item.key, item.message, item.signature, 36, 36);
    }

    // --- Fixed-ABI v2 fuzzing (Reference vs Fe Fixed, including dirty padding) ---

    function testFuzzSphincsV2FixedRandom(bytes32 seed, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata signature)
        public
        view
    {
        bytes memory callData = abi.encodeCall(FixedSplitWordsVerifier.verify, (seed, root, m0, m1, signature));
        (bool refOk, bytes memory refRet) = sphincsV2.referenceImpl.staticcall(callData);
        checkPair("leanSPHINCS-v2-fixed", "fe-fixed", refOk, refRet, sphincsV2.feFixed, callData);

        if ((uint256(seed) << 144) == 0 && (uint256(root) << 144) == 0 && (uint256(m1) << 32) == 0) {
            bytes memory key = abi.encodePacked(bytes18(seed), bytes18(root));
            bytes memory message = abi.encodePacked(m0, bytes4(m1));
            bytes memory bytesCall = abi.encodeCall(Verifier.verify, (key, message, signature));
            checkPair("leanSPHINCS-v2-fixed", "classic", refOk, refRet, sphincsV2.classic, bytesCall);
            checkPair("leanSPHINCS-v2-fixed", "core-yul", refOk, refRet, sphincsV2.coreYul, bytesCall);
            checkPair("leanSPHINCS-v2-fixed", "core-sonatina", refOk, refRet, sphincsV2.coreSonatina, bytesCall);
            checkPair("leanSPHINCS-v2-fixed", "fe-bytes", refOk, refRet, sphincsV2.feBytes, bytesCall);
        }
    }

    function testFuzzSphincsV2FixedDirtyPadding(
        uint8 vecIdx,
        uint8 mask,
        bytes32 dirtySeed,
        bytes32 dirtyRoot,
        bytes32 dirtyTail,
        uint16 sigPos,
        uint8 sigBit
    ) public view {
        Vector memory item = cloneVector(v2Valid[uint256(vecIdx) % v2Valid.length]);
        if ((mask & 8) != 0) {
            flipBit(item.signature, sigPos, sigBit);
        }
        (bytes32 seed, bytes32 root, bytes32 m0, bytes32 m1) = splitFixed36(item.key, item.message);
        uint256 low14 = (uint256(1) << 112) - 1;
        uint256 low28 = (uint256(1) << 224) - 1;
        if ((mask & 1) != 0) seed |= bytes32(uint256(dirtySeed) & low14);
        if ((mask & 2) != 0) root |= bytes32(uint256(dirtyRoot) & low14);
        if ((mask & 4) != 0) m1 |= bytes32(uint256(dirtyTail) & low28);

        bytes memory callData = abi.encodeCall(FixedSplitWordsVerifier.verify, (seed, root, m0, m1, item.signature));
        (bool refOk, bytes memory refRet) = sphincsV2.referenceImpl.staticcall(callData);
        checkPair("leanSPHINCS-v2-padding", "fe-fixed", refOk, refRet, sphincsV2.feFixed, callData);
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
            if (fixedKeyLen == 32 && targets.feFixed != address(0)) {
                bytes memory fixedCall = encodeFixed32(key, message, signature);
                checkPair(scheme, "fe-fixed", baseOk, baseRet, targets.feFixed, fixedCall);
            } else if (fixedKeyLen == 36) {
                bytes memory fixedCall = encodeFixed36(key, message, signature);
                if (targets.feFixed != address(0)) {
                    checkPair(scheme, "fe-fixed", baseOk, baseRet, targets.feFixed, fixedCall);
                }
                if (targets.referenceImpl != address(0)) {
                    checkPair(scheme, "reference", baseOk, baseRet, targets.referenceImpl, fixedCall);
                }
            } else if (fixedKeyLen == 40) {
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

    function encodeFixed32(bytes memory key, bytes memory message, bytes memory signature)
        private
        pure
        returns (bytes memory)
    {
        bytes32 keyWord;
        bytes32 msgWord;
        assembly ("memory-safe") {
            keyWord := mload(add(key, 32))
            msgWord := mload(add(message, 32))
        }
        return abi.encodeCall(Fixed32Verifier.verify, (keyWord, msgWord, signature));
    }

    function splitFixed36(bytes memory key, bytes memory message)
        private
        pure
        returns (bytes32 seed, bytes32 root, bytes32 m0, bytes32 m1)
    {
        assembly ("memory-safe") {
            seed := shl(112, shr(112, mload(add(key, 32))))
            root := shl(112, shr(112, mload(add(key, 50))))
            m0 := mload(add(message, 32))
            m1 := shl(224, shr(224, mload(add(message, 64))))
        }
    }

    function encodeFixed36(bytes memory key, bytes memory message, bytes memory signature)
        private
        pure
        returns (bytes memory)
    {
        (bytes32 seed, bytes32 root, bytes32 m0, bytes32 m1) = splitFixed36(key, message);
        return abi.encodeCall(FixedSplitWordsVerifier.verify, (seed, root, m0, m1, signature));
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

    function swapXmssFields(Vector memory item, uint8 param, uint16 pos1, uint16 pos2) private pure {
        uint256 kind = param % 5;
        if (kind == 0) {
            (item.key, item.message) = (item.message, item.key);
        } else if (kind == 1) {
            swapRanges(item.key, 0, 16, 16);
        } else if (kind == 2) {
            uint256 a = 20 + (uint256(pos1) % 64) * 16;
            uint256 b = 20 + (uint256(pos2) % 64) * 16;
            swapRanges(item.signature, a, b, 16);
        } else if (kind == 3) {
            uint256 a = 1044 + (uint256(pos1) % 32) * 16;
            uint256 b = 1044 + (uint256(pos2) % 32) * 16;
            swapRanges(item.signature, a, b, 16);
        } else {
            // Reverse the 4 leaf-index bytes (LE <-> BE).
            bytes1 b0 = item.signature[0];
            bytes1 b1 = item.signature[1];
            item.signature[0] = item.signature[3];
            item.signature[1] = item.signature[2];
            item.signature[2] = b1;
            item.signature[3] = b0;
        }
    }

    function mutateXmssBoundary(Vector memory item, uint8 param, uint16 pos1, bytes32 extra) private pure {
        uint256 kind = param % 7;
        uint32 leafVal;
        if (kind == 0) leafVal = 0;
        else if (kind == 1) leafVal = 1;
        else if (kind == 2) leafVal = 0x7fffffff;
        else if (kind == 3) leafVal = 0x80000000;
        else if (kind == 4) leafVal = 0xfffffffe;
        else if (kind == 5) leafVal = 0xffffffff;
        else leafVal = uint32(uint256(extra));

        if ((pos1 & 1) == 0) {
            item.signature[0] = bytes1(uint8(leafVal));
            item.signature[1] = bytes1(uint8(leafVal >> 8));
            item.signature[2] = bytes1(uint8(leafVal >> 16));
            item.signature[3] = bytes1(uint8(leafVal >> 24));
        } else {
            // Preserve valid leaf_index, set one chain or path node to all 0x00 or 0xff.
            uint256 off = 20 + (uint256(pos1) % 96) * 16;
            bytes1 fill = (kind & 1) == 0 ? bytes1(0x00) : bytes1(0xff);
            for (uint256 i; i < 16; ++i) {
                item.signature[off + i] = fill;
            }
        }
    }

    function spliceXmss(Vector memory item, Vector memory other, uint16 pos) private pure {
        uint256 which = pos % 4;
        if (which == 0) item.key = other.key;
        else if (which == 1) item.message = other.message;
        else if (which == 2) copyRange(item.signature, other.signature, 0, 20);
        else copyRange(item.signature, other.signature, 20, 1536);
    }

    function swapXmss144Fields(Vector memory item, uint8 param, uint16 pos1, uint16 pos2) private pure {
        uint256 kind = param % 5;
        if (kind == 0) {
            (item.key, item.message) = (item.message, item.key);
        } else if (kind == 1) {
            swapRanges(item.key, 0, 18, 18);
        } else if (kind == 2) {
            uint256 a = 22 + (uint256(pos1) % 72) * 18;
            uint256 b = 22 + (uint256(pos2) % 72) * 18;
            swapRanges(item.signature, a, b, 18);
        } else if (kind == 3) {
            uint256 a = 1318 + (uint256(pos1) % 32) * 18;
            uint256 b = 1318 + (uint256(pos2) % 32) * 18;
            swapRanges(item.signature, a, b, 18);
        } else {
            // Reverse the 4 leaf-index bytes (LE <-> BE).
            bytes1 b0 = item.signature[0];
            bytes1 b1 = item.signature[1];
            item.signature[0] = item.signature[3];
            item.signature[1] = item.signature[2];
            item.signature[2] = b1;
            item.signature[3] = b0;
        }
    }

    function mutateXmss144Boundary(Vector memory item, uint8 param, uint16 pos1, bytes32 extra) private pure {
        uint256 kind = param % 7;
        uint32 leafVal;
        if (kind == 0) leafVal = 0;
        else if (kind == 1) leafVal = 1;
        else if (kind == 2) leafVal = 0x7fffffff;
        else if (kind == 3) leafVal = 0x80000000;
        else if (kind == 4) leafVal = 0xfffffffe;
        else if (kind == 5) leafVal = 0xffffffff;
        else leafVal = uint32(uint256(extra));

        if ((pos1 & 1) == 0) {
            item.signature[0] = bytes1(uint8(leafVal));
            item.signature[1] = bytes1(uint8(leafVal >> 8));
            item.signature[2] = bytes1(uint8(leafVal >> 16));
            item.signature[3] = bytes1(uint8(leafVal >> 24));
        } else {
            // Preserve valid leaf_index, set one chain or path node to all 0x00 or 0xff.
            uint256 off = 22 + (uint256(pos1) % 104) * 18;
            bytes1 fill = (kind & 1) == 0 ? bytes1(0x00) : bytes1(0xff);
            for (uint256 i; i < 18; ++i) {
                item.signature[off + i] = fill;
            }
        }
    }

    function spliceXmss144(Vector memory item, Vector memory other, uint16 pos) private pure {
        uint256 which = pos % 4;
        if (which == 0) item.key = other.key;
        else if (which == 1) item.message = other.message;
        else if (which == 2) copyRange(item.signature, other.signature, 0, 22);
        else copyRange(item.signature, other.signature, 22, 1872);
    }

    function flipSphincsV1Deep(bytes memory sig, uint8 param, uint16 pos) private pure {
        // Layer offsets for v1 (n=16, wots=4+64*16=1028, heights=[8,8,10]):
        // Layer 0: counter 4240..4244, chains+path 4244..5396 (1152 B)
        // Layer 1: counter 5396..5400, chains+path 5400..6552 (1152 B)
        // Layer 2: counter 6552..6556, chains+path 6556..7740 (1184 B)
        uint256 layer = param % 3;
        uint256 base;
        uint256 span;
        if (layer == 0) {
            base = 4244;
            span = 1152;
        } else if (layer == 1) {
            base = 5400;
            span = 1152;
        } else {
            base = 6556;
            span = 1184;
        }
        flipBitAt(sig, base + (uint256(pos) % span), param >> 2);
    }

    function flipSphincsV2Deep(bytes memory sig, uint8 param, uint16 pos) private pure {
        // Layer offsets for v2 (n=18, wots=4+36*18=652, heights=[5,5,18]):
        // Layer 0: counter 3186..3190, chains+path 3190..3928 (738 B)
        // Layer 1: counter 3928..3932, chains+path 3932..4670 (738 B)
        // Layer 2: counter 4670..4674, chains+path 4674..5646 (972 B)
        uint256 layer = param % 3;
        uint256 base;
        uint256 span;
        if (layer == 0) {
            base = 3190;
            span = 738;
        } else if (layer == 1) {
            base = 3932;
            span = 738;
        } else {
            base = 4674;
            span = 972;
        }
        flipBitAt(sig, base + (uint256(pos) % span), param >> 2);
    }

    function swapSphincsV1Fields(Vector memory item, uint8 param, uint16 pos1, uint16 pos2) private pure {
        uint256 kind = param % 6;
        if (kind == 0) {
            (item.key, item.message) = (item.message, item.key);
        } else if (kind == 1) {
            swapRanges(item.key, 0, 16, 16);
        } else if (kind == 2) {
            uint256 a = 16 + (uint256(pos1) % 24) * 176;
            uint256 b = 16 + (uint256(pos2) % 24) * 176;
            swapRanges(item.signature, a, b, 176);
        } else if (kind == 3) {
            // Swap layer 0 and layer 1 openings (both 1156 B).
            swapRanges(item.signature, 4240, 5396, 1156);
        } else if (kind == 4) {
            uint256 a = 6556 + (uint256(pos1) % 64) * 16;
            uint256 b = 6556 + (uint256(pos2) % 64) * 16;
            swapRanges(item.signature, a, b, 16);
        } else {
            uint256 a = 7580 + (uint256(pos1) % 10) * 16;
            uint256 b = 7580 + (uint256(pos2) % 10) * 16;
            swapRanges(item.signature, a, b, 16);
        }
    }

    function swapSphincsV2Fields(Vector memory item, uint8 param, uint16 pos1, uint16 pos2) private pure {
        uint256 kind = param % 6;
        if (kind == 0) {
            (item.key, item.message) = (item.message, item.key);
        } else if (kind == 1) {
            swapRanges(item.key, 0, 18, 18);
        } else if (kind == 2) {
            uint256 a = 18 + (uint256(pos1) % 16) * 198;
            uint256 b = 18 + (uint256(pos2) % 16) * 198;
            swapRanges(item.signature, a, b, 198);
        } else if (kind == 3) {
            // Swap layer 0 and layer 1 openings (both 742 B).
            swapRanges(item.signature, 3186, 3928, 742);
        } else if (kind == 4) {
            uint256 a = 4674 + (uint256(pos1) % 36) * 18;
            uint256 b = 4674 + (uint256(pos2) % 36) * 18;
            swapRanges(item.signature, a, b, 18);
        } else {
            uint256 a = 5322 + (uint256(pos1) % 18) * 18;
            uint256 b = 5322 + (uint256(pos2) % 18) * 18;
            swapRanges(item.signature, a, b, 18);
        }
    }

    function mutateSphincsV1Counter(bytes memory sig, uint8 param, bytes32 extra) private pure {
        uint256 layer = param % 3;
        uint256 off = layer == 0 ? 4240 : (layer == 1 ? 5396 : 6552);
        writeBoundaryU32(sig, off, param >> 2, extra);
    }

    function mutateSphincsV2Counter(bytes memory sig, uint8 param, bytes32 extra) private pure {
        uint256 layer = param % 3;
        uint256 off = layer == 0 ? 3186 : (layer == 1 ? 3928 : 4670);
        writeBoundaryU32(sig, off, param >> 2, extra);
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
