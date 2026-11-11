// ID:          ECHO_TECH_HOLLOW_DLLHOST_MEM_001
// Name:        Cheat image hollowed into dllhost.exe (UEFI-Loader technique)
// Category:    04 INJECTORS / 11 MODULE ANALYSIS | Priority P1 | Severity severe / warning
// Samples:     S002 (hollows suspended C:\Windows\System32\dllhost.exe with S001)
// Indicators:  IND-026, IND-027, IND-033, IND-034
// Evidence:    scanPattern() over dllhost.exe memory. Signals:
//              - IND-026 exact S001 section table (".themida" + ".boot" with this build's
//                sizes) -> severe on its own (this exact payload);
//              - IND-027 any ".themida" header followed by ".boot" (Themida x64 layout);
//              - IND-033/034 strings that exist ONLY after Themida unpacks S001 in memory
//                (absent from the file; observed by the VirusTotal sandbox in the memory
//                of the executed loader): Dear ImGui FAQ URL and the C2PA CA URL of an
//                embedded image. They survive a Themida header wipe.
//              2+ independent signals -> severe; 1 signal -> warning.
//              Process tree loader -> dllhost.exe (no arguments) + "injected into dllhost"
//              confirmed by the VT sandbox (Zenbox/CAPE).
// API:         scanPattern(pattern, process, flags), result(), log()
// FP analysis: dllhost.exe is Microsoft's COM surrogate. A Themida image or an ImGui UI
//              inside it is anomalous; a protected COM DLL or a thumbnail handler parsing a
//              C2PA image could produce ONE signal -> warning only. 0 hits in VM corpus.
// Limitations: payload hollowed into another host process is not scanned; markers
//              require the cheat to be running at scan time.
// Testing:     LOCALLY_TESTED (mock runtime) - not VERIFIED in Echo.

var HOST = "dllhost.exe";
var EXACT_S001_SECTIONS = "2E 74 68 65 6D 69 64 61 00 C0 5D 00 00 70 B4 00 00 00 00 00 00 66 AB 00 00 00 00 00 00 00 00 00 00 00 00 00 60 00 00 E0 2E 62 6F 6F 74 00 00 00 00 08 36 00 00 30 12 01 00 08 36 00 00 66 AB 00";
var GENERIC_THEMIDA_SECTIONS = "2E 74 68 65 6D 69 64 61 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 2E 62 6F 6F 74 00 00 00";
var UNPACKED_MARKERS = [
    { id: "IND-033", label: "Dear ImGui UI (unpacked)", pattern: "github.com/ocornut/imgui/blob/master/docs/FAQ.md" },
    { id: "IND-034", label: "embedded C2PA image CA (unpacked)", pattern: "ca.trufo.ai/c2pa-ca.crt" }
];

function found(count) {
    return typeof count === "number" && count > 0;
}

var signals = [];
var exact = scanPattern(EXACT_S001_SECTIONS, HOST, 0);
if (found(exact)) {
    signals.push("IND-026 exact S001 section table");
}
var generic = scanPattern(GENERIC_THEMIDA_SECTIONS, HOST, 0);
if (found(generic) && !found(exact)) {
    signals.push("IND-027 Themida section layout");
}
for (var i = 0; i < UNPACKED_MARKERS.length; i++) {
    if (found(scanPattern(UNPACKED_MARKERS[i].pattern, HOST, 0))) {
        signals.push(UNPACKED_MARKERS[i].id + " " + UNPACKED_MARKERS[i].label);
    }
}

for (var s = 0; s < signals.length; s++) {
    log("[ECHO_TECH_HOLLOW_DLLHOST_MEM_001] " + HOST + ": " + signals[s]);
}

if (found(exact) || signals.length >= 2) {
    result("Cheat hollowed into dllhost.exe (UEFI-Loader bypass): " + signals.join("; "), severe);
} else if (signals.length === 1) {
    result("Suspicious image inside dllhost.exe (" + signals[0] + ") - possible process hollowing, manual review", warning);
}
