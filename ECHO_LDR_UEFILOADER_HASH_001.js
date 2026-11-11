// ID:          ECHO_LDR_UEFILOADER_HASH_001
// Name:        UEFI-Loader (dllhost hollowing loader) - exact SHA-1 in Amcache
// Category:    03 LOADERS | Priority P0 | Severity severe | Confidence high
// Samples:     S002 loader.bin, S001 bypass.bin (payload embedded in S002 @0x44C0)
// Indicators:  IND-001, IND-002
// Evidence:    amcache() - records file presence/execution metadata; an Amcache
//              entry is strong but not absolute proof of execution.
// API:         amcache(), result(), log()  (documentation/echo_api_reference.md)
// FP analysis: exact SHA-1 of full file (files < 31 MB, Amcache hashes the whole
//              file); no realistic collision. Renamed copies still match.
// Testing:     LOCALLY_TESTED (mock runtime, tests/) - not VERIFIED in Echo.

var KNOWN_SHA1 = {
    "4cabca85ab25ff87e124ffd87e63e9881e6ef5bd": "S002 UEFI-Loader (spawns suspended dllhost.exe, hollows it, tampers with the Sysmon ETW session)",
    "6131e78e89c400d66efcbccc8f50d804d3f6dcd6": "S001 Themida-packed payload of UEFI-Loader (normally injected, not run from disk)"
};

// Amcache FileId values are sometimes stored as "0000" + sha1.
function normalizeSha1(value) {
    var s = String(value || "").toLowerCase();
    if (s.length === 44 && s.indexOf("0000") === 0) {
        s = s.substring(4);
    }
    return s;
}

var amc = amcache();
var hits = 0;
var seen = {};
if (amc && amc.length) {
    for (var i = 0; i < amc.length; i++) {
        var entry = amc[i];
        if (!entry) {
            continue;
        }
        var sha1 = normalizeSha1(entry.sha1);
        if (!KNOWN_SHA1.hasOwnProperty(sha1)) {
            continue;
        }
        var key = sha1 + "|" + String(entry.path || "").toLowerCase();
        if (seen[key]) {
            continue;
        }
        seen[key] = true;
        hits++;
        log("[ECHO_LDR_UEFILOADER_HASH_001] " + KNOWN_SHA1[sha1] + " | sha1=" + sha1 +
            " | path=" + entry.path + " | last_executed=" + entry.last_executed);
    }
}

if (hits > 0) {
    result("UEFI-Loader cheat loader found in Amcache (exact SHA-1 match, " + hits + " entr" + (hits === 1 ? "y" : "ies") + ")", severe);
}
