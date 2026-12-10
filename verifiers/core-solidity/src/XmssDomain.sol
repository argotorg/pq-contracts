pragma solcore;

import * from std;
import { keccak256, mload, mstore, shl, shr } from std.opcodes;
import * from HashSig;
export { XmssDomain(*), reverse32, xmssAddress };

struct XmssDomain {
    seed: word;
    leafIndex: word;
}

function reverse32(value: word) returns (word) {
    return shr(24, value) | (shr(8, value) & 0xff00) | shl(8, value & 0xff00) | shl(24, value & 0xff);
}

// LE32(lo) || LE24(hi) || (tag | step << 5) || zeroes.
function xmssAddress(tag: word, step: word, hi: word, lo: word) returns (word) {
    return shl(224, reverse32(lo)) | shl(200, shr(8, reverse32(hi))) | shl(192, tag | shl(5, step));
}

impl ChainHash<XmssDomain> {
    function stepHash(domain: XmssDomain, work: word, chain: word, step: word, value: word) returns (word) {
        let payload = begin(work, domain.seed, 16, xmssAddress(1, step, 0, domain.leafIndex), 16);
        mstore(payload, value);
        // LE128(chain), with the chain index below 64.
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
