pragma solcore;

import * from std;
import * from std.dispatch;
import { NewDesign, verifySphincs } from LeanSphincs;

contract LeanSphincsV2 {
    function verify(key: memory<bytes>, message: memory<bytes>, signature: memory<bytes>) public returns (bool) {
        return verifySphincs(NewDesign.NewDesign, key, message, signature);
    }
}
