// ID:          ECHO_INJ_DLLMODE_PAYLOAD_MEM_001
// Name:        dll-mode payload manually mapped inside a browser (brave/msedge/chrome)
// Category:    04 INJECTORS | Priority P1 | Severity severe (2+ markers) / warning (1 marker)
// Samples:     S005 (payload mapped by S003/S004 FUN_180001000)
// Indicators:  IND-023, IND-024, IND-025
// Evidence:    scanPattern() over browser memory. The injector wipes the payload's PE
//              header (first 0x1000 bytes zeroed) after init, so MZ/header scans miss it;
//              the markers below live in .text/.rdata, which stay mapped:
//              - X.509 CNs of the embedded mTLS client certificate ("squid-mtls-ca",
//                "squid-client") used with PFXImportCertStore + WinHTTP;
//              - code of the WER/crash-dialog suppression routine (LoadLibraryW("wer.dll"),
//                WerSetFlags(2), SetErrorMode(2), SetUnhandledExceptionFilter); RIP-relative
//                displacements are wildcarded.
//              Proves the payload is mapped in the browser at scan time.
// API:         scanPattern(pattern, process, flags), result(), log()
// FP analysis: CN strings are ASCII (DER); browsers keep page text as UTF-16, so a web
//              page mentioning "squid" is unlikely to produce the ASCII CN; two distinct
//              markers are required for "severe". chrome.exe is scanned as a likely
//              variant target (not observed in a sample).
// Limitations: payload not mapped / browser closed = no hit. Rebuilt payload with
//              different certificate CNs will only match the code pattern.
// Testing:     LOCALLY_TESTED (mock runtime) - not VERIFIED in Echo.

var BROWSERS = ["brave.exe", "msedge.exe", "chrome.exe"];
var MARKERS = [
    { id: "IND-023", label: "mTLS CA CN", pattern: "squid-mtls-ca" },
    { id: "IND-024", label: "mTLS client CN", pattern: "squid-client" },
    { id: "IND-025", label: "WER suppression routine",
      pattern: "40 53 48 83 EC 20 48 8D 0D ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 48 8B D8 48 85 C0 74 25 48 8D 15 ?? ?? ?? ?? 48 8B C8 FF 15 ?? ?? ?? ?? 48 85 C0 74 07 B9 02 00 00 00 FF D0 48 8B CB FF 15 ?? ?? ?? ?? B9 02 00 00 00 FF 15" }
];

var hitsByBrowser = {};
for (var b = 0; b < BROWSERS.length; b++) {
    var browser = BROWSERS[b];
    for (var m = 0; m < MARKERS.length; m++) {
        var count = scanPattern(MARKERS[m].pattern, browser, 0);
        if (typeof count === "number" && count > 0) {
            if (!hitsByBrowser.hasOwnProperty(browser)) {
                hitsByBrowser[browser] = [];
            }
            hitsByBrowser[browser].push(MARKERS[m].label);
            log("[ECHO_INJ_DLLMODE_PAYLOAD_MEM_001] " + browser + ": " + MARKERS[m].id + " " + MARKERS[m].label + " x" + count);
        }
    }
}

for (var name in hitsByBrowser) {
    if (hitsByBrowser.hasOwnProperty(name)) {
        var found = hitsByBrowser[name];
        if (found.length >= 2) {
            result("Cheat payload manually mapped into " + name + " (dll-mode: " + found.join(", ") + ")", severe);
        } else {
            result("Possible cheat payload marker in " + name + " memory (" + found[0] + ") - manual review", warning);
        }
    }
}
