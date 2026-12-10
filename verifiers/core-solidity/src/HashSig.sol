pragma solcore;

import * from std;
import { byte as evmByte, keccak256, mload, mstore, shl, shr } from std.opcodes;

export {
    // Legacy exports kept until leanSPHINCS and PrimitiveChecks move onto the unified verifier.
    WotsCode(*),
    WotsLeaf(*),
    ChainHash,
    NodeHash,
    digit,
    prefix,
    readPrefix,
    begin,
    wotsLeaf,
    foldPath,
    // Idiomatic type-class and ADT layer.
    Maybe(*),
    DigitOrder(*),
    ChildSide(*),
    PublicKey(*),
    Scratch(*),
    WotsOpening(*),
    MerklePath(*),
    SchemeParams,
    XmssHash,
    chainsCount,
    chainLast,
    keyLength,
    validateSchemeParams,
    allocateScratch,
    digestsEqual,
    schemeDigit,
    childSide,
    recoverWotsLeaf,
    foldMerklePath
};

// Input and node values occupy the high bytes of a word.
function prefix(value: word, width: word) returns (word) {
    let shift: word = (32 - width) * 8;
    return shl(shift, shr(shift, value));
}

function readPrefix(ptr: word, width: word) returns (word) {
    return prefix(mload(ptr), width);
}

// The work buffers reserve a word beyond the logical capacity. A short
// append can write a full word and the next append overwrites its suffix.
function begin(buffer: word, seed: word, width: word, addressWord: word, addressLength: word) returns (word) {
    mstore(buffer, seed);
    mstore(buffer + width, addressWord);
    return buffer + width + addressLength;
}

// --- Core algebraic data types ---

enum Maybe<a> {
    Nothing,
    Just(a)
}

enum DigitOrder {
    LittleEndian,
    BigEndian
}

enum ChildSide {
    Left,
    Right
}

struct PublicKey {
    seed: word;
    root: word;
}

struct Scratch {
    shortBuf: word;
    leafBuf: word;
}

struct WotsOpening {
    chains: word;
}

struct MerklePath {
    siblings: word;
    height: word;
}

// --- Type classes for scheme parameters and tweakable hashing ---

trait SchemeParams<s> {
    function digestWidth(p: Proxy<s>) returns (word);
    function addressLength(p: Proxy<s>) returns (word);
    function messageLength(p: Proxy<s>) returns (word);
    function digitBits(p: Proxy<s>) returns (word);
    function digitOrder(p: Proxy<s>) returns (DigitOrder);
    function targetSum(p: Proxy<s>) returns (word);
    function treeHeight(p: Proxy<s>) returns (word);
}

trait XmssHash<s> where s: SchemeParams {
    function prepareWots(p: Proxy<s>, scratch: Scratch, otsBase: word) returns (word);
    function prepareChain(p: Proxy<s>, shortBuf: word, otsBase: word, chain: word) returns (word);
    function stepChain(p: Proxy<s>, shortBuf: word, chainState: word, step: word, value: word) returns (word);
    function parentHash(p: Proxy<s>, shortBuf: word, treeBase: word, height: word, index: word, left: word, right: word)
    returns (word);
    function messageHash(p: Proxy<s>, shortBuf: word, leafLeTop: word, message: word, randomizer: word)
    returns (word);
}

function chainsCount<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return 8 * SchemeParams.digestWidth(p) / SchemeParams.digitBits(p);
}

function chainLast<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return shl(SchemeParams.digitBits(p), 1) - 1;
}

function keyLength<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    return 2 * SchemeParams.digestWidth(p);
}

// Allocate one pre-seeded scratchpad holding both the short tweakable-hash
// region (160 bytes) and the leaf/compression buffer. Writing `seed` once
// avoids re-storing it on every hash because address writes begin at `+width`.
function allocateScratch<s>(p: Proxy<s>, seed: word) returns (Scratch) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let addrLen: word = SchemeParams.addressLength(p);
    let chains: word = chainsCount(p);
    let shortCap: word = 160;
    let leafCap: word = width + addrLen + chains * width + 32;
    let shortBuf: word = allocate_memory(shortCap + leafCap);
    let leafBuf: word = shortBuf + shortCap;
    mstore(shortBuf, seed);
    mstore(leafBuf, seed);
    return Scratch(shortBuf, leafBuf);
}

function digestsEqual<s>(p: Proxy<s>, a: word, b: word) returns (bool) where s: SchemeParams {
    let shift: word = (32 - SchemeParams.digestWidth(p)) * 8;
    return shr(shift, a) == shr(shift, b);
}

function validateSchemeParams<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let bits: word = SchemeParams.digitBits(p);
    let chains: word = chainsCount(p);
    let last: word = chainLast(p);
    let target: word = SchemeParams.targetSum(p);
    if (width == 0 || width > 32) {
        panic(0x51);
    }
    if (!((width == 16 && bits == 2) || (width == 18 && bits == 4))) {
        panic(0x52);
    }
    if (chains * bits != 8 * width) {
        panic(0x53);
    }
    if (target == 0 || target >= chains * last) {
        panic(0x54);
    }
    return 1;
}

// Sum all Winternitz digits in the top `digestWidth` bytes in parallel (SWAR).
// Byte and intra-byte digit order only permute summands, so the sum is order-invariant.
function digitSum<s>(p: Proxy<s>, digest: word) returns (word) where s: SchemeParams {
    if (SchemeParams.digitBits(p) == 2) {
        let d: word = shr(128, digest);
        let m2: word = 0x33333333333333333333333333333333;
        let s: word = (d & m2) + (shr(2, d) & m2);
        let m4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
        s = (s + shr(4, s)) & m4;
        return evmByte(16, s * 0x01010101010101010101010101010101);
    }
    let d: word = shr(112, digest);
    let m4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
    let s: word = (d & m4) + (shr(4, d) & m4);
    let m8: word = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff;
    s = (s & m8) + (shr(8, s) & m8);
    return shr(128, s * 0x000100010001000100010001000100010001) & 0xffff;
}

// Reorder intra-byte 2-bit digits into MSB-first order when the scheme is little-endian,
// so every scheme consumes digits via the same constant-shift loop.
function normalizeDigits<s>(p: Proxy<s>, digest: word) returns (word) where s: SchemeParams {
    match (SchemeParams.digitOrder(p)) {
        case .BigEndian {
            return digest;
        }
        case .LittleEndian {
            let d: word = shr(128, digest);
            let m2: word = 0x33333333333333333333333333333333;
            let t: word = shl(2, d & m2) | (shr(2, d) & m2);
            let m4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
            return shl(128, shl(4, t & m4) | (shr(4, t) & m4));
        }
    }
}

function schemeDigit<s>(p: Proxy<s>, digest: word, chain: word) returns (word) where s: SchemeParams {
    let bits: word = SchemeParams.digitBits(p);
    let bit: word = chain * bits;
    let mask: word = chainLast(p);
    match (SchemeParams.digitOrder(p)) {
        case .LittleEndian {
            let shift: word = 248 - (bit / 8) * 8 + bit % 8;
            return shr(shift, digest) & mask;
        }
        case .BigEndian {
            let shift: word = 256 - bit - bits;
            return shr(shift, digest) & mask;
        }
    }
}

function childSide(index: word) returns (ChildSide) {
    if ((index & 1) == 0) {
        return .Left;
    }
    return .Right;
}

function recoverWotsLeaf<s>(
    p: Proxy<s>,
    scratch: Scratch,
    otsBase: word,
    digest: word,
    wots: WotsOpening
) returns (Maybe<word>) where s: SchemeParams, s: XmssHash {
    let width: word = SchemeParams.digestWidth(p);
    let addrLen: word = SchemeParams.addressLength(p);
    let bits: word = SchemeParams.digitBits(p);
    let chains: word = chainsCount(p);
    let last: word = chainLast(p);
    let target: word = SchemeParams.targetSum(p);

    if (digitSum(p, digest) != target) {
        return .Nothing;
    }

    let shortBuf: word = scratch.shortBuf;
    let cursor: word = XmssHash.prepareWots(p, scratch, otsBase);
    let rem: word = normalizeDigits(p, digest);
    let sigPtr: word = wots.chains;
    let chain: word = 0;
    while (chain < chains) {
        let value: word = mload(sigPtr);
        let step: word = shr(256 - bits, rem);
        rem = shl(bits, rem);
        if (step < last) {
            let chainState: word = XmssHash.prepareChain(p, shortBuf, otsBase, chain);
            for (; true;) {
                value = XmssHash.stepChain(p, shortBuf, chainState, step, value);
                step = step + 1;
                if (step == last) {
                    break;
                }
            }
        }
        mstore(cursor, value);
        cursor = cursor + width;
        sigPtr = sigPtr + width;
        chain = chain + 1;
    }
    return .Just(keccak256(scratch.leafBuf, width + addrLen + chains * width));
}

function foldMerklePath<s>(
    p: Proxy<s>,
    shortBuf: word,
    treeBase: word,
    path: MerklePath,
    leaf: word,
    leafIndex: word
) returns (word) where s: SchemeParams, s: XmssHash {
    let width: word = SchemeParams.digestWidth(p);
    let node: word = leaf;
    let index: word = leafIndex;
    let sibPtr: word = path.siblings;
    let limit: word = path.height + 1;
    let level: word = 1;
    while (level < limit) {
        let sibling: word = mload(sibPtr);
        let left: word = node;
        let right: word = sibling;
        match (index & 1) {
            case 0 {}
            default {
                left = sibling;
                right = node;
            }
        }
        index = shr(1, index);
        node = XmssHash.parentHash(p, shortBuf, treeBase, level, index, left, right);
        sibPtr = sibPtr + width;
        level = level + 1;
    }
    return node;
}

// --- Legacy helpers for LeanSphincs and PrimitiveChecks ---

struct WotsCode {
    width: word;
    bits: word;
    chains: word;
    targetSum: word;
    leastFirst: bool;
}

function digit(code: WotsCode, digest: word, chain: word) returns (word) {
    let bit: word = chain * code.bits;
    let shift: word = 256 - bit - code.bits;
    if (code.leastFirst) {
        shift = 248 - (bit / 8) * 8 + bit % 8;
    }
    return shr(shift, digest) & (shl(code.bits, 1) - 1);
}

struct WotsLeaf {
    valid: bool;
    node: word;
}

trait ChainHash<domain> {
    function stepHash(hashDomain: domain, work: word, chain: word, step: word, value: word) returns (word);
}

function wotsLeaf<domain>(
    code: WotsCode,
    digest: word,
    chains: word,
    hashDomain: domain,
    work: word,
    compression: word,
    end: word
) returns (WotsLeaf) where domain: ChainHash {
    let sum: word = 0;
    let chain: word = 0;
    while (chain < code.chains) {
        sum = sum + digit(code, digest, chain);
        chain = chain + 1;
    }
    if (sum != code.targetSum) {
        return WotsLeaf(false, 0);
    }

    let last: word = shl(code.bits, 1) - 1;
    let cursor: word = end;
    chain = 0;
    while (chain < code.chains) {
        let value: word = readPrefix(chains + chain * code.width, code.width);
        let step: word = digit(code, digest, chain);
        while (step < last) {
            value = ChainHash.stepHash(hashDomain, work, chain, step, value);
            step = step + 1;
        }
        mstore(cursor, value);
        cursor = cursor + code.width;
        chain = chain + 1;
    }
    return WotsLeaf(true, prefix(keccak256(compression, cursor - compression), code.width));
}

trait NodeHash<domain> {
    function parentHash(hashDomain: domain, work: word, height: word, index: word, left: word, right: word) returns (word);
}

function foldPath<domain>(
    hashDomain: domain, work: word, width: word, siblings: word, leaf: word, leafIndex: word, height: word
) returns (word) where domain: NodeHash {
    let node: word = leaf;
    let index: word = leafIndex;
    let level: word = 0;
    while (level < height) {
        let sibling: word = readPrefix(siblings + level * width, width);
        let rightChild: bool = (index & 1) != 0;
        index = shr(1, index);
        if (rightChild) {
            node = NodeHash.parentHash(hashDomain, work, level + 1, index, sibling, node);
        } else {
            node = NodeHash.parentHash(hashDomain, work, level + 1, index, node, sibling);
        }
        level = level + 1;
    }
    return node;
}
