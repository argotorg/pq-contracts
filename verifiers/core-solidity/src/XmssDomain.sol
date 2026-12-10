pragma solcore;

import * from std;
import { keccak256, mload, mstore, mstore8, shl, shr } from std.opcodes;
import * from HashSig;

export {
    Xmss,
    XmssSignature(*),
    XmssDomain(*),
    reverse32,
    xmssAddress,
    parseXmssSignature,
    verifyXmss
};

enum Xmss {}

struct XmssSignature {
    leafIndex: word;
    leafLeTop: word;
    randomizer: word;
    wots: WotsOpening;
    path: MerklePath;
}

struct XmssRequest {
    key: PublicKey;
    message: word;
    signature: XmssSignature;
}

function reverse32(value: word) returns (word) {
    let swapped: word = shl(8, value & 0x00ff00ff) | (shr(8, value) & 0x00ff00ff);
    return shl(16, swapped & 0xffff) | shr(16, swapped);
}

// Byte-reverse a 32-bit unsigned integer directly into the top 32 bits of a word.
function reverse32Top(value: word) returns (word) {
    let swapped: word = shl(8, value & 0x00ff00ff) | (shr(8, value) & 0x00ff00ff);
    return shl(240, swapped) | shl(224, shr(16, swapped));
}

// LE32(lo) || LE24(hi) || (tag | step << 5) || zeroes.
function xmssAddress(tag: word, step: word, hi: word, lo: word) returns (word) {
    return reverse32Top(lo) | shl(200, shr(8, reverse32(hi))) | shl(192, tag | shl(5, step));
}

// Fast Merkle node address: height fits in byte 4 (1..32) and tag 3 in byte 7.
function xmssNodeAddress(height: word, index: word) returns (word) {
    return reverse32Top(index) | shl(216, height) | shl(192, 3);
}

impl SchemeParams<Xmss> {
    function digestWidth(p: Proxy<Xmss>) returns (word) {
        return 16;
    }
    function addressLength(p: Proxy<Xmss>) returns (word) {
        return 16;
    }
    function messageLength(p: Proxy<Xmss>) returns (word) {
        return 32;
    }
    function digitBits(p: Proxy<Xmss>) returns (word) {
        return 2;
    }
    function digitOrder(p: Proxy<Xmss>) returns (DigitOrder) {
        return .LittleEndian;
    }
    function targetSum(p: Proxy<Xmss>) returns (word) {
        return 133;
    }
    function treeHeight(p: Proxy<Xmss>) returns (word) {
        return 32;
    }
}

impl XmssHash<Xmss> {
    function prepareWots(p: Proxy<Xmss>, scratch: Scratch, otsBase: word) returns (word) {
        // Seed TWEAK_LEAF address in leafBuf and the invariant TWEAK_CHAIN prefix in shortBuf once.
        mstore(scratch.leafBuf + 16, otsBase | shl(192, 2));
        mstore(scratch.shortBuf + 16, otsBase | shl(192, 1));
        return scratch.leafBuf + 32;
    }

    function prepareChain(p: Proxy<Xmss>, scratch: Scratch, otsBase: word, chain: word) returns (word) {
        // LE128(chain), with the chain index below 64.
        return shl(248, chain);
    }

    function stepChain(p: Proxy<Xmss>, scratch: Scratch, chainState: word, step: word, value: word) returns (word) {
        let buf: word = scratch.shortBuf;
        // Byte 23 is address byte 7: tag (1) | (step << 5). Bytes 16..22 and 24..31 stay intact.
        mstore8(buf + 23, 1 | shl(5, step));
        mstore(buf + 32, value);
        mstore(buf + 48, chainState);
        return keccak256(buf, 64);
    }

    function parentHash(
        p: Proxy<Xmss>,
        scratch: Scratch,
        treeBase: word,
        height: word,
        index: word,
        left: word,
        right: word
    ) returns (word) {
        let buf: word = scratch.shortBuf;
        mstore(buf + 16, xmssNodeAddress(height, index));
        mstore(buf + 32, left);
        mstore(buf + 48, right);
        return keccak256(buf, 64);
    }

    function messageHash(p: Proxy<Xmss>, scratch: Scratch, leafLeTop: word, message: word, randomizer: word)
    returns (word)
    {
        let buf: word = scratch.shortBuf;
        mstore(buf + 16, leafLeTop | shl(192, 12));
        mstore(buf + 32, mload(message));
        mstore(buf + 64, randomizer);
        return keccak256(buf, 80);
    }
}

function parseXmssSignature<s>(p: Proxy<s>, sigPtr: word) returns (XmssSignature) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let chains: word = chainsCount(p);
    let height: word = SchemeParams.treeHeight(p);
    let headWord: word = mload(sigPtr);
    let leafLeTop: word = shl(224, shr(224, headWord));
    let leafIndex: word = reverse32(shr(224, headWord));
    let randomizer: word = mload(sigPtr + 4);
    let chainsStart: word = sigPtr + 4 + width;
    let pathStart: word = chainsStart + chains * width;
    return XmssSignature(leafIndex, leafLeTop, randomizer, WotsOpening(chainsStart), MerklePath(pathStart, height));
}

function parseXmssRequest<s>(
    p: Proxy<s>,
    key: memory<bytes>,
    message: memory<bytes>,
    signature: memory<bytes>
) returns (Maybe<XmssRequest>) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let chains: word = chainsCount(p);
    let height: word = SchemeParams.treeHeight(p);
    let sigLen: word = 4 + width + chains * width + height * width;
    if (MemorySize.len(key) != keyLength(p) || MemorySize.len(message) != SchemeParams.messageLength(p)
        || MemorySize.len(signature) != sigLen) {
        return .Nothing;
    }
    let keyPtr: word = MemoryPointer.ptr(key);
    let root: word = mload(keyPtr);
    let seed: word = mload(keyPtr + width);
    let sig: XmssSignature = parseXmssSignature(p, MemoryPointer.ptr(signature));
    return .Just(XmssRequest(PublicKey(seed, root), MemoryPointer.ptr(message), sig));
}

function verifyXmss<s>(
    p: Proxy<s>,
    key: memory<bytes>,
    message: memory<bytes>,
    signature: memory<bytes>
) returns (bool) where s: SchemeParams, s: XmssHash {
    let valid: comptime<word> = validateSchemeParams(p);
    match (parseXmssRequest(p, key, message, signature)) {
        case .Nothing {
            return false;
        }
        case .Just(req) {
            let scratch: Scratch = allocateScratch(p, req.key.seed);
            let digest: word = XmssHash.messageHash(
                p, scratch, req.signature.leafLeTop, req.message, req.signature.randomizer
            );
            match (recoverWotsLeaf(p, scratch, req.signature.leafLeTop, digest, req.signature.wots)) {
                case .Nothing {
                    return false;
                }
                case .Just(leaf) {
                    let computed: word = foldMerklePath(p, scratch, 0, req.signature.path, leaf, req.signature.leafIndex);
                    return digestsEqual(p, computed, req.key.root);
                }
            }
        }
    }
}

// Legacy domain retained for PrimitiveChecks until unification.
struct XmssDomain {
    seed: word;
    leafIndex: word;
}

impl ChainHash<XmssDomain> {
    function stepHash(domain: XmssDomain, work: word, chain: word, step: word, value: word) returns (word) {
        let payload = begin(work, domain.seed, 16, xmssAddress(1, step, 0, domain.leafIndex), 16);
        mstore(payload, value);
        mstore(payload + 16, shl(248, chain));
        return prefix(keccak256(work, 64), 16);
    }
}

impl NodeHash<XmssDomain> {
    function parentHash(domain: XmssDomain, work: word, height: word, index: word, left: word, right: word) returns (word) {
        let payload = begin(work, domain.seed, 16, xmssAddress(3, 0, height, index), 16);
        mstore(payload, left);
        mstore(payload + 16, right);
        return prefix(keccak256(work, 64), 16);
    }
}
