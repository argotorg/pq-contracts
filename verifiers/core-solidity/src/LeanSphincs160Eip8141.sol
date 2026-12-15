// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import * from std.dispatch;
import { calldatacopy, calldataload, calldatasize, keccak256, mstore, revert_ } from std.opcodes;
import { verifyHypertreeCalldata } from HashSig;
import { Sphincs160 } from LeanSphincs;

// Proposed sphincs-160 adaptation of the EIP-8141 protocol verifier interface:
// raw calldata = key (32 B) || msg (32 B) || pk (40 B) || signature (6,772 B).
// Succeeds with empty return data when key == keccak256(pk) and signature verifies
// msg || 0x0000000000000000 under pk; reverts on every invalid input or other length.
contract LeanSphincs160Eip8141 {
    fallback() {
        if (calldatasize() != 6876) {
            revert_(0, 0);
        }
        // Keep only the key in memory. The checked signature starts at byte 104.
        let proofBuf: word = allocate_memory(64);
        calldatacopy(proofBuf, 64, 40);
        if (calldataload(0) != keccak256(proofBuf, 40)) {
            revert_(0, 0);
        }
        // Signed message is msg (32 B) || 0x0000000000000000 (8 B).
        let msgBuf: word = allocate_memory(64);
        mstore(msgBuf, calldataload(32));
        mstore(msgBuf + 32, 0);
        if (!verifyHypertreeCalldata(@Sphincs160, proofBuf, msgBuf, 104)) {
            revert_(0, 0);
        }
    }
}
