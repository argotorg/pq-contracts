// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import * from std.dispatch;
import { verifySignature } from HashSig;
import { Xmss144 } from XmssDomain;

contract LeanXmss144 {
    function verify(key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>) public returns (bool) {
        return verifySignature(@Xmss144, key, message, signature);
    }
}
