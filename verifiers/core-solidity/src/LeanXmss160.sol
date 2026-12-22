// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import * from std.dispatch;
import {
    calldataload,
    calldatasize,
    callvalue,
    eq,
    keccak256,
    mstore,
    mstore8,
    return_,
    revert_,
    shl,
    shr,
    xor
} from std.opcodes;

// Stateless verifier for upstream 160-bit single-tree leanXMSS signatures
// (ethereum/lean-xmss: n=20, 22-byte FIPS 205 ADRSc, height 32, 80 base-4 WOTS+C chains, T=160).
// Enforces canonical 2,596-byte `abi.encodeCall` encoding (`0xde8f50a1`).
contract LeanXmss160 {
    fallback() {
        let bad: word = callvalue()
            | xor(shr(224, calldataload(0)), 0xde8f50a1)
            | xor(calldatasize(), 0xa24)
            | xor(calldataload(0x04), 0x60)
            | xor(calldataload(0x24), 0xc0)
            | xor(calldataload(0x44), 0x120)
            | xor(calldataload(0x64), 40)
            | xor(calldataload(0xc4), 40)
            | xor(calldataload(0x124), 2264)
            | shr(64, calldataload(0xac))
            | shr(64, calldataload(0x10c))
            | shr(192, calldataload(0xa1c));
        if (bad != 0) {
            revert_(0, 0);
        }

        let seed: word = calldataload(0x84);
        let root: word = calldataload(0x98);
        let e: word = shr(224, calldataload(0x144));

        // Scratch layout: [0..160) message digest / chain / node buffer; [160..1834) WOTS_PK buffer.
        let buf: word = allocate_memory(1920);
        let leafBuf: word = buf + 160;

        // Phase 1: H_msg = keccak256(R(20) || P(20) || root(20) || FRAME(20) || M(40) || BE32(e))
        mstore(buf, calldataload(0x148));
        mstore(buf + 20, seed);
        mstore(buf + 40, root);
        mstore(buf + 60, 0x00126c65616e584d53533a3136302d7631000000000000000000000000000000);
        mstore(buf + 80, calldataload(0xe4));
        mstore(buf + 112, calldataload(0x104));
        mstore(buf + 120, shl(224, e));
        let digest: word = keccak256(buf, 124);

        // Branchless SWAR sum of 80 2-bit digits in top 20 bytes (mod 255).
        let d: word = shr(96, digest);
        let mask2: word = 0x3333333333333333333333333333333333333333;
        let mask4: word = 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
        let p: word = (d & mask2) + (shr(2, d) & mask2);
        let b: word = (p + shr(4, p)) & mask4;
        if ((b % 0xff) != 160) {
            mstore(buf, 0);
            return_(buf, 32);
        }

        // Phase 2: WOTS+C chain completion and leaf hash.
        let otsBase: word = shl(144, e);
        mstore(buf, seed);
        mstore(buf + 20, otsBase);
        mstore(leafBuf, seed);
        mstore(leafBuf + 20, otsBase | shl(176, 1));

        let rem: word = digest;
        let cdPtr: word = 0x15c;
        let endPtr: word = leafBuf + 42;
        let chain: word = 0;
        while (chain < 80) {
            let digit: word = shr(254, rem);
            rem = shl(2, rem);
            let val: word = calldataload(cdPtr);
            cdPtr = cdPtr + 20;
            if (digit < 3) {
                mstore8(buf + 37, chain);
                if (digit == 0) {
                    mstore8(buf + 41, 0);
                    mstore(buf + 42, val);
                    val = keccak256(buf, 62);
                }
                if (digit <= 1) {
                    mstore8(buf + 41, 1);
                    mstore(buf + 42, val);
                    val = keccak256(buf, 62);
                }
                mstore8(buf + 41, 2);
                mstore(buf + 42, val);
                val = keccak256(buf, 62);
            }
            mstore(endPtr, val);
            endPtr = endPtr + 20;
            chain = chain + 1;
        }

        let current: word = keccak256(leafBuf, 1642);

        // Phase 3: Merkle path climb (height 32).
        let treeBase: word = shl(176, shr(96, seed)) | shr(80, shl(176, 2));
        let sibPtr: word = 0x79c;
        let idx: word = e;
        let h: word = 1;
        while (h < 33) {
            let parity: word = idx & 1;
            idx = shr(1, idx);
            mstore(buf + 10, treeBase | shl(32, h) | idx);
            let sib: word = calldataload(sibPtr);
            sibPtr = sibPtr + 20;
            if (parity == 0) {
                mstore(buf + 42, current);
                mstore(buf + 62, sib);
            } else {
                mstore(buf + 42, sib);
                mstore(buf + 62, current);
            }
            current = keccak256(buf, 82);
            h = h + 1;
        }

        mstore(buf, eq(shr(96, current), shr(96, root)));
        return_(buf, 32);
    }
}
