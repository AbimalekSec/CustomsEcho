// ID:          ECHO_INJ_DLLMODE_MEM_001
// Name:        dll-mode injector loaded in a svchost.exe service host (live memory)
// Category:    04 INJECTORS | Priority P1 | Severity severe (2+ markers) / warning (1 marker)
// Samples:     S003, S004
// Indicators:  IND-015, IND-016, IND-017, IND-019
// Evidence:    scanPattern() over svchost.exe memory. Proves the injector image is
//              currently mapped (the service is active); says nothing about history.
// Rationale:   S003/S004 export only ServiceMain and register a service control
//              handler, i.e. they run as a ServiceDll inside svchost.exe. Their log
//              format strings are plaintext ASCII in .rdata and are mapped with the image.
// API:         scanPattern(pattern, process, flags), result(), log()
// FP analysis: the markers are the sample's own debug format strings / build name;
//              not observed in Windows binaries (see tests/negative). Requiring two
//              distinct markers for "severe" guards against an accidental single hit.
// Limitations: encoding used by scanPattern for literal text is undocumented (the
//              markers are ASCII in the sample). If the service DLL is hosted by a
//              process other than svchost.exe it will be missed. Inactive service = no hit.
// Testing:     LOCALLY_TESTED (mock runtime) - not VERIFIED in Echo.

var TARGET_PROCESS = "svchost.exe";
var MARKERS = [
    "manual_map: hMod=%p (Init fail?)",
    "loop: found pid=%lu, injecting",
    "loop: OpenProcess FAILED err=%lu",
    "dll-mode_brave.dll",
    "dll-mode_edge.dll"
];

var matched = [];
for (var i = 0; i < MARKERS.length; i++) {
    var count = scanPattern(MARKERS[i], TARGET_PROCESS, 0);
    if (typeof count === "number" && count > 0) {
        matched.push(MARKERS[i]);
        log("[ECHO_INJ_DLLMODE_MEM_001] marker in " + TARGET_PROCESS + " memory: \"" + MARKERS[i] + "\" x" + count);
    }
}

if (matched.length >= 2) {
    result("dll-mode browser injector active in a service host (" + matched.length + " unique markers in svchost.exe memory)", severe);
} else if (matched.length === 1) {
    result("Possible dll-mode browser injector marker in svchost.exe memory - manual review", warning);
}
