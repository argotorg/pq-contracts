// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solcore;

import * from std;
import * from std.dispatch;
import { verifySignature } from HashSig;
import { Xmss } from XmssDomain;

contract LeanXmss {
    function verify(key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>) public returns (bool) {
        return verifySignature(@Xmss, key, message, signature);
    }
}
