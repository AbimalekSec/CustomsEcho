// ID:          ECHO_TECH_INJECTOR_HUNT_001
// Name:        Injection-technique tooling on disk (family-independent)
// Category:    12 CORRELATION / 04 INJECTORS / 06 ANTI-FORENSICS | Priority P2 | Severity per finding
// Samples:     technique derived from S002 (hollowing), S003/S004 (service-DLL manual mapper)
// Indicators:  IND-028..IND-032
// Evidence:    Candidate paths from Amcache, ShimCache, PCA, UserAssist and USN
//              (created/rename_b). For each existing MZ file:
//              1) YARA technique rules (imports + embedded plaintext PE + key strings);
//              2) disguise check: a PE whose extension is not .exe/.dll/.sys and that
//                 exports ServiceMain (service DLL hidden as .dat/.bin/...), via pe().
//              Detects rebuilt/renamed tools using the same techniques, not one family.
// API:         amcache(), shimcache(), pcaClient(), userAssist(), journal(),
//              firstBytes(), yara(), pe(), result(), log()
// FP analysis: rules require several independent traits (all imports + >=2 PE
//              headers in one file); validated on 5,583 benign binaries (see
//              reports/false_positive_report.md). Debuggers/injector dev tools may match
//              the generic rules -> "warning" unless combined with the disguise check.
// Limitations: encrypted/packed embedded payloads are not counted as embedded PEs; files
//              already deleted cannot be scanned; capped at MAX_SCANS files.
// Testing:     PARTIALLY_TESTED - mock runtime + real-byte rule validation; YARA engine
//              and pe() not run locally.

var MAX_SCANS = 1500;
var CANDIDATE_EXTENSIONS = [".exe", ".dll", ".dat", ".bin", ".sys", ".tmp", ".scr", ".cpl", ".ocx", ".log", ".db", ".cache"];
var NORMAL_PE_EXTENSIONS = [".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx"];

var YARA_RULES = [
    "rule ECHO_TECH_ManualMap_RemoteInjector {",
    "  strings:",
    "    $a1 = \"VirtualAllocEx\" ascii",
    "    $a2 = \"WriteProcessMemory\" ascii",
    "    $a3 = \"VirtualProtectEx\" ascii",
    "    $a4 = \"CreateToolhelp32Snapshot\" ascii",
    "    $t1 = \"NtCreateThreadEx\" ascii",
    "    $dos = \"This program cannot be run in DOS mode\" ascii",
    "  condition:",
    "    uint16(0) == 0x5A4D and all of ($a*) and $t1 and #dos >= 2",
    "}",
    "rule ECHO_TECH_ProcessHollowing_EmbeddedPE {",
    "  strings:",
    "    $c1 = \"CreateProcess\" ascii",
    "    $c2 = \"GetThreadContext\" ascii",
    "    $c3 = \"SetThreadContext\" ascii",
    "    $c4 = \"ResumeThread\" ascii",
    "    $c5 = \"WriteProcessMemory\" ascii",
    "    $c6 = \"VirtualAllocEx\" ascii",
    "    $dos = \"This program cannot be run in DOS mode\" ascii",
    "  condition:",
    "    uint16(0) == 0x5A4D and all of ($c*) and #dos >= 2",
    "}",
    "rule ECHO_TECH_ServiceDll_Injector {",
    "  strings:",
    "    $s1 = \"ServiceMain\" ascii",
    "    $s2 = \"RegisterServiceCtrlHandler\" ascii",
    "    $i1 = \"VirtualAllocEx\" ascii",
    "    $i2 = \"WriteProcessMemory\" ascii",
    "    $i3 = \"CreateToolhelp32Snapshot\" ascii",
    "    $dos = \"This program cannot be run in DOS mode\" ascii",
    "  condition:",
    "    uint16(0) == 0x5A4D and all of ($s*) and all of ($i*) and #dos >= 2",
    "}",
    "rule ECHO_TECH_SysmonEtw_Tamper {",
    "  strings:",
    "    $sysmon = \"Microsoft-Windows-Sysmon\" wide ascii",
    "    $e1 = \"EnableTraceEx2\" ascii",
    "    $e2 = \"QueryAllTracesW\" ascii",
    "    $e3 = \"ImpersonateLoggedOnUser\" ascii",
    "  condition:",
    "    uint16(0) == 0x5A4D and $sysmon and all of ($e*)",
    "}"
].join("\n");

var RULE_INFO = {
    "ECHO_TECH_ManualMap_RemoteInjector": "Manual-map remote injector with embedded PE (NtCreateThreadEx)",
    "ECHO_TECH_ProcessHollowing_EmbeddedPE": "Process-hollowing loader with embedded PE",
    "ECHO_TECH_ServiceDll_Injector": "Service-DLL process injector with embedded PE",
    "ECHO_TECH_SysmonEtw_Tamper": "Tool that tampers with the Sysmon ETW session"
};

function endsWithAny(path, list) {
    var p = path.toLowerCase();
    for (var i = 0; i < list.length; i++) {
        if (p.length >= list[i].length && p.substring(p.length - list[i].length) === list[i]) {
            return true;
        }
    }
    return false;
}

var candidates = [];
var candidateIndex = {};

function addCandidate(path, source) {
    if (typeof path !== "string" || path.length < 4 || !endsWithAny(path, CANDIDATE_EXTENSIONS)) {
        return;
    }
    var key = path.replace(/\\/g, "/").toLowerCase();
    if (candidateIndex.hasOwnProperty(key)) {
        var existing = candidates[candidateIndex[key]];
        if (existing.sources.indexOf(source) === -1) {
            existing.sources.push(source);
        }
        return;
    }
    candidateIndex[key] = candidates.length;
    candidates.push({ path: path, sources: [source] });
}

function collect(entries, source, getPath) {
    if (!entries || !entries.length) {
        return;
    }
    for (var i = 0; i < entries.length; i++) {
        if (entries[i]) {
            addCandidate(getPath(entries[i]), source);
        }
    }
}

function pathField(e) { return e.path; }
function self(e) { return e; }

collect(amcache(), "amcache", pathField);
collect(shimcache(), "shimcache", pathField);
collect(pcaClient(), "pca", self);
collect(userAssist(), "userassist", pathField);
var usn = journal();
if (usn && usn.length) {
    for (var j = 0; j < usn.length; j++) {
        var u = usn[j];
        if (u && (u.reason === "created" || u.reason === "rename_b")) {
            addCandidate(u.path, "usn:" + u.reason);
        }
    }
}

function exportsServiceMain(path) {
    var info;
    try {
        info = pe(path);
    } catch (e) {
        return false;
    }
    if (!info || !info.exports || !info.exports.length) {
        return false;
    }
    for (var i = 0; i < info.exports.length; i++) {
        if (info.exports[i] && info.exports[i].name === "ServiceMain") {
            return true;
        }
    }
    return false;
}

var scanned = 0;
var severeHits = [];
var warningHits = [];
for (var k = 0; k < candidates.length && scanned < MAX_SCANS; k++) {
    var c = candidates[k];
    var head = firstBytes(c.path);
    if (typeof head !== "string" || head.toLowerCase().indexOf("4d5a") !== 0) {
        continue;
    }
    scanned++;
    var matched = [];
    var rules = yara(c.path, YARA_RULES);
    if (rules && rules.length) {
        for (var r = 0; r < rules.length; r++) {
            if (RULE_INFO.hasOwnProperty(rules[r])) {
                matched.push(RULE_INFO[rules[r]]);
            }
        }
    }
    var disguised = !endsWithAny(c.path, NORMAL_PE_EXTENSIONS);
    var hiddenServiceDll = disguised && exportsServiceMain(c.path);
    if (hiddenServiceDll) {
        matched.push("Service DLL disguised with a non-PE extension");
    }
    if (!matched.length) {
        continue;
    }
    var line = c.path + " -> " + matched.join("; ") + " (referenced by: " + c.sources.join(", ") + ")";
    log("[ECHO_TECH_INJECTOR_HUNT_001] " + line);
    // Severe when two independent traits co-occur (e.g. disguised service DLL + injector rule).
    if (matched.length >= 2) {
        severeHits.push(c.path);
    } else {
        warningHits.push(c.path);
    }
}

log("[ECHO_TECH_INJECTOR_HUNT_001] candidates=" + candidates.length + " scanned=" + scanned +
    (candidates.length > 0 && scanned >= MAX_SCANS ? " (scan cap reached)" : ""));

if (severeHits.length) {
    result("Cheat injection tooling on disk (multiple injection/evasion techniques) - " + severeHits.length + " file(s), first: " + severeHits[0], severe);
}
if (warningHits.length) {
    result("Injection-technique tooling on disk - " + warningHits.length + " file(s), first: " + warningHits[0] + " - manual review", warning);
}
