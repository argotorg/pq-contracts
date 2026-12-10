pragma solcore;

import * from std;
import * from std.dispatch;
import { Eip8141, verifySphincs } from LeanSphincs;

contract LeanSphincsV1 {
    function verify(key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>) public returns (bool) {
        return verifySphincs(Eip8141.Eip8141, key, message, signature);
    }
}
