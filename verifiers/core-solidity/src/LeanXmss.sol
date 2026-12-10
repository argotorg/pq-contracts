pragma solcore;

import * from std;
import * from std.dispatch;
import { Xmss, verifyXmss } from XmssDomain;

contract LeanXmss {
    function verify(key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>) public returns (bool) {
        return verifyXmss(@Xmss, key, message, signature);
    }
}
