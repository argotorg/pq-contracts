// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import * from std.dispatch;
import { calldatacopy, calldataload, calldatasize, keccak256, mstore, revert_ } from std.opcodes;
import { verifyHypertreePointers } from HashSig;
import { NewDesign } from LeanSphincs;

// EIP-8141 leanSPHINCS protocol verifier contract interface:
// raw calldata = key (32 B) || msg (32 B) || pk (36 B) || signature (5,646 B).
// Succeeds with empty return data when key == keccak256(pk) and signature verifies
// msg || 0x00000000 under pk; reverts on every invalid input or other length.
contract LeanSphincsEip8141 {
    fallback() {
        if (calldatasize() != 5746) {
            revert_(0, 0);
        }
        // Copy pk (36 B) || signature (5,646 B) with 32 bytes of trailing read slack.
        let proofBuf: word = allocate_memory(5682 + 32);
        calldatacopy(proofBuf, 64, 5682);
        if (calldataload(0) != keccak256(proofBuf, 36)) {
            revert_(0, 0);
        }
        // Signed message is msg (32 B) || 0x00000000 (4 B).
        let msgBuf: word = allocate_memory(64);
        mstore(msgBuf, calldataload(32));
        mstore(msgBuf + 32, 0);
        if (!verifyHypertreePointers(@NewDesign, proofBuf, msgBuf, proofBuf + 36)) {
            revert_(0, 0);
        }
    }
}
