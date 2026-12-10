pragma solcore;

import * from std;
import { keccak256, mload, mstore, shl, shr } from std.opcodes;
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
    return shr(24, value) | (shr(8, value) & 0xff00) | shl(8, value & 0xff00) | shl(24, value & 0xff);
}

// LE32(lo) || LE24(hi) || (tag | step << 5) || zeroes.
function xmssAddress(tag: word, step: word, hi: word, lo: word) returns (word) {
    return shl(224, reverse32(lo)) | shl(200, shr(8, reverse32(hi))) | shl(192, tag | shl(5, step));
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
    function stepHash(p: Proxy<Xmss>, scratch: Scratch, leafIndex: word, chain: word, step: word, value: word)
    returns (word)
    {
        let buf: word = scratch.shortBuf;
        mstore(buf + 16, xmssAddress(1, step, 0, leafIndex));
        mstore(buf + 32, value);
        // LE128(chain), with the chain index below 64.
        mstore(buf + 48, shl(248, chain));
        return keccak256(buf, 64);
    }

    function parentHash(p: Proxy<Xmss>, scratch: Scratch, height: word, index: word, left: word, right: word)
    returns (word)
    {
        let buf: word = scratch.shortBuf;
        mstore(buf + 16, xmssAddress(3, 0, height, index));
        mstore(buf + 32, left);
        mstore(buf + 48, right);
        return keccak256(buf, 64);
    }

    function messageHash(p: Proxy<Xmss>, scratch: Scratch, leafIndex: word, message: word, randomizer: word)
    returns (word)
    {
        let buf: word = scratch.shortBuf;
        mstore(buf + 16, xmssAddress(12, 0, 0, leafIndex));
        mstore(buf + 32, mload(message));
        mstore(buf + 64, randomizer);
        return keccak256(buf, 80);
    }

    function leafPrefix(p: Proxy<Xmss>, scratch: Scratch, leafIndex: word) returns (word) {
        let buf: word = scratch.leafBuf;
        mstore(buf + 16, xmssAddress(2, 0, 0, leafIndex));
        return buf + 32;
    }
}

function parseXmssSignature<s>(p: Proxy<s>, sigPtr: word) returns (XmssSignature) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let chains: word = chainsCount(p);
    let height: word = SchemeParams.treeHeight(p);
    let leafIndex: word = reverse32(shr(224, mload(sigPtr)));
    let randomizer: word = mload(sigPtr + 4);
    let chainsStart: word = sigPtr + 4 + width;
    let pathStart: word = chainsStart + chains * width;
    return XmssSignature(leafIndex, randomizer, WotsOpening(chainsStart), MerklePath(pathStart, height));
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
                p, scratch, req.signature.leafIndex, req.message, req.signature.randomizer
            );
            let end: word = XmssHash.leafPrefix(p, scratch, req.signature.leafIndex);
            match (recoverWotsLeaf(p, scratch, req.signature.leafIndex, digest, req.signature.wots, end)) {
                case .Nothing {
                    return false;
                }
                case .Just(leaf) {
                    let computed: word = foldMerklePath(p, scratch, req.signature.path, leaf, req.signature.leafIndex);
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
