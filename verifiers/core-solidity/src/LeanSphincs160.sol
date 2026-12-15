// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import * from std.dispatch;
import { verifySignature } from HashSig;
import { Sphincs160 } from LeanSphincs;

contract LeanSphincs160 {
    function verify(key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>) public returns (bool) {
        return verifySignature(@Sphincs160, key, message, signature);
    }
}
