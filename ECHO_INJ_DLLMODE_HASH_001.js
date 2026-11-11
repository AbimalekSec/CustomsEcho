// ID:          ECHO_INJ_DLLMODE_HASH_001
// Name:        dll-mode browser injector (service DLL + embedded payloads) - exact SHA-1 in Amcache
// Category:    04 INJECTORS | Priority P0 | Severity severe | Confidence high
// Samples:     S003 WbemSec.dat, S004 NlsLexicons040C.dat, S005/S006 (carved payloads)
// Indicators:  IND-011, IND-012, IND-013, IND-014
// Evidence:    amcache(). Limitation: Amcache does not reliably record DLLs that
//              are loaded as service DLLs, so a miss here is NOT evidence of absence;
//              ECHO_INJ_DLLMODE_MEM_001 and ECHO_HUNT_YARA_001 cover other paths.
// API:         amcache(), result(), log()
// FP analysis: exact SHA-1; no realistic collision.
// Testing:     LOCALLY_TESTED (mock runtime) - not VERIFIED in Echo.

var KNOWN_SHA1 = {
    "733ade90ff89c1e4933cb0de8b4a44dcc9e235a2": "S003 dll-mode service DLL (manual-maps a payload into brave.exe)",
    "dd4f1e7427ff9038bcafc118280f05a7924edde1": "S004 dll-mode service DLL (manual-maps a payload into msedge.exe)",
    "21be1b2078b4ce9c70a6230fe24e8325f2e6b801": "S005 dll-mode embedded payload (WinHTTP/crypto DLL)",
    "62d415aea6ad2781137b1b4256503d2a9fc507b4": "S006 dll-mode embedded payload (libcurl DLL)"
};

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
        log("[ECHO_INJ_DLLMODE_HASH_001] " + KNOWN_SHA1[sha1] + " | sha1=" + sha1 +
            " | path=" + entry.path + " | last_executed=" + entry.last_executed);
    }
}

if (hits > 0) {
    result("dll-mode browser injector found in Amcache (exact SHA-1 match, " + hits + " entr" + (hits === 1 ? "y" : "ies") + ")", severe);
}
