pragma solcore;

import * from std;
import { keccak256, mload, mstore, shl, shr } from std.opcodes;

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
    WotsOpening(*),
    MerklePath(*),
    SchemeParams,
    XmssHash,
    chainsCount,
    chainLast,
    keyLength,
    validateSchemeParams,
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
    function stepHash(p: Proxy<s>, seed: word, leafIndex: word, work: word, chain: word, step: word, value: word)
    returns (word);
    function parentHash(p: Proxy<s>, seed: word, work: word, height: word, index: word, left: word, right: word)
    returns (word);
    function messageHash(p: Proxy<s>, seed: word, leafIndex: word, work: word, message: word, randomizer: word)
    returns (word);
    function leafPrefix(p: Proxy<s>, seed: word, leafIndex: word, compression: word) returns (word);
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

function validateSchemeParams<s>(p: Proxy<s>) returns (word) where s: SchemeParams {
    let width: word = SchemeParams.digestWidth(p);
    let bits: word = SchemeParams.digitBits(p);
    let chains: word = chainsCount(p);
    let last: word = chainLast(p);
    let target: word = SchemeParams.targetSum(p);
    if (width == 0 || width > 32) {
        panic(0x51);
    }
    if (bits != 2 && bits != 4) {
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
    seed: word,
    leafIndex: word,
    digest: word,
    wots: WotsOpening,
    work: word,
    compression: word,
    end: word
) returns (Maybe<word>) where s: SchemeParams, s: XmssHash {
    let width: word = SchemeParams.digestWidth(p);
    let chains: word = chainsCount(p);
    let last: word = chainLast(p);
    let target: word = SchemeParams.targetSum(p);

    let sum: word = 0;
    let chain: word = 0;
    while (chain < chains) {
        sum = sum + schemeDigit(p, digest, chain);
        chain = chain + 1;
    }
    if (sum != target) {
        return .Nothing;
    }

    let cursor: word = end;
    chain = 0;
    while (chain < chains) {
        let value: word = readPrefix(wots.chains + chain * width, width);
        let step: word = schemeDigit(p, digest, chain);
        while (step < last) {
            value = XmssHash.stepHash(p, seed, leafIndex, work, chain, step, value);
            step = step + 1;
        }
        mstore(cursor, value);
        cursor = cursor + width;
        chain = chain + 1;
    }
    return .Just(prefix(keccak256(compression, cursor - compression), width));
}

function foldMerklePath<s>(
    p: Proxy<s>,
    seed: word,
    work: word,
    path: MerklePath,
    leaf: word,
    leafIndex: word
) returns (word) where s: SchemeParams, s: XmssHash {
    let width: word = SchemeParams.digestWidth(p);
    let node: word = leaf;
    let index: word = leafIndex;
    let level: word = 0;
    while (level < path.height) {
        let sibling: word = readPrefix(path.siblings + level * width, width);
        let side: ChildSide = childSide(index);
        index = shr(1, index);
        match (side) {
            case .Left {
                node = XmssHash.parentHash(p, seed, work, level + 1, index, node, sibling);
            }
            case .Right {
                node = XmssHash.parentHash(p, seed, work, level + 1, index, sibling, node);
            }
        }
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
