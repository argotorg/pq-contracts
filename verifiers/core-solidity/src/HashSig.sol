pragma solcore;

import * from std;
import { keccak256, mload, mstore, shl, shr } from std.opcodes;

export { WotsCode(*), WotsLeaf(*), ChainHash, NodeHash, digit, prefix, readPrefix, begin, wotsLeaf, foldPath };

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
