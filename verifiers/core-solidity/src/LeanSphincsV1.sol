// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import * from std.dispatch;
import { verifySignature } from HashSig;
import { Eip8141 } from LeanSphincs;

contract LeanSphincsV1 {
    function verify(key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>) public returns (bool) {
        return verifySignature(@Eip8141, key, message, signature);
    }
}
