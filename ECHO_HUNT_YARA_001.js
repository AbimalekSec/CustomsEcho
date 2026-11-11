// ID:          ECHO_HUNT_YARA_001
// Name:        UEFI-Loader / dll-mode file content on disk (YARA over artifact-referenced paths)
// Category:    12 MULTI-ARTIFACT CORRELATION | Priority P1 | Severity per rule (see RULE_SEVERITY)
// Samples:     S002 (F01), S003, S004 (F02)
// Indicators:  IND-005, IND-006, IND-008, IND-015..IND-019
// Evidence:    Candidate paths come from execution/filesystem artifacts (Amcache,
//              ShimCache, PCA, UserAssist, USN journal). Each still-existing file with
//              an MZ header is scanned with yara(). A match proves the file content is
//              present NOW at that path; the artifact source tells why it was a candidate.
//              Catches renamed/rebuilt copies that the hash detections miss.
// API:         amcache(), shimcache(), pcaClient(), userAssist(), journal(),
//              firstBytes(), yara(), result(), log()
// Rules:       plain strings + uint16(0) only (YARA modules in Echo are undocumented).
// FP analysis: see reports/false_positive_report.md - strings validated against the
//              Windows System32 corpus of the analysis VM (0 hits).
// Limitations: files deleted before the scan cannot be scanned (hash/journal evidence
//              only); paths only referenced by artifacts not collected by Echo are missed;
//              scan is capped at MAX_SCANS files.
// Testing:     PARTIALLY_TESTED - orchestration tested with mocks; rule strings
//              validated against real sample bytes; YARA engine itself not run locally.

var MAX_SCANS = 1500;
var CANDIDATE_EXTENSIONS = [".exe", ".dll", ".dat", ".bin", ".sys", ".tmp", ".scr"];

var YARA_RULES = [
    "rule ECHO_F01_UEFILoader_PDB {",
    "  meta:",
    "    family = \"UEFI-Loader\"",
    "    indicators = \"IND-005\"",
    "  strings:",
    "    $pdb = \"UEFI-Loader.pdb\" ascii nocase",
    "  condition:",
    "    uint16(0) == 0x5A4D and $pdb",
    "}",
    "rule ECHO_F01_UEFILoader_Behavior {",
    "  meta:",
    "    family = \"UEFI-Loader\"",
    "    indicators = \"IND-006,IND-007,IND-008\"",
    "  strings:",
    "    $sysmon = \"EventLog-Microsoft-Windows-Sysmon-Operational\" wide",
    "    $dllhost = \"dllhost.exe\" wide nocase",
    "    $api1 = \"QueryAllTracesW\" ascii",
    "    $api2 = \"EnableTraceEx2\" ascii",
    "    $api3 = \"ImpersonateLoggedOnUser\" ascii",
    "    $api4 = \"SetThreadContext\" ascii",
    "  condition:",
    "    uint16(0) == 0x5A4D and $sysmon and $dllhost and all of ($api*)",
    "}",
    "rule ECHO_F02_DllMode_Injector {",
    "  meta:",
    "    family = \"dll-mode\"",
    "    indicators = \"IND-015,IND-016,IND-017,IND-018,IND-019\"",
    "  strings:",
    "    $log1 = \"manual_map: hMod=%p (Init fail?)\" ascii",
    "    $log2 = \"loop: found pid=%lu, injecting\" ascii",
    "    $log3 = \"loop: OpenProcess FAILED err=%lu\" ascii",
    "    $log4 = \"loop: waiting for %S\" ascii",
    "    $log5 = \"VirtualAllocEx pTargetBase\" ascii",
    "    $log6 = \"WriteProcessMemory headers\" ascii",
    "    $name = \"dll-mode_\" ascii",
    "    $svc = \"ServiceMain\" ascii",
    "  condition:",
    "    uint16(0) == 0x5A4D and (3 of ($log*) or ($name and $svc and 1 of ($log*)))",
    "}"
].join("\n");

var RULE_INFO = {
    "ECHO_F01_UEFILoader_PDB": { severity: "severe", text: "UEFI-Loader cheat loader file (PDB marker)" },
    "ECHO_F01_UEFILoader_Behavior": { severity: "warning", text: "Loader with Sysmon ETW tampering + dllhost hollowing traits (UEFI-Loader-like)" },
    "ECHO_F02_DllMode_Injector": { severity: "severe", text: "dll-mode browser injector service DLL file" }
};

function hasCandidateExtension(path) {
    var p = path.toLowerCase();
    for (var i = 0; i < CANDIDATE_EXTENSIONS.length; i++) {
        var ext = CANDIDATE_EXTENSIONS[i];
        if (p.length >= ext.length && p.substring(p.length - ext.length) === ext) {
            return true;
        }
    }
    return false;
}

var candidates = [];
var candidateIndex = {};

function addCandidate(path, source) {
    if (typeof path !== "string" || path.length < 4) {
        return;
    }
    if (!hasCandidateExtension(path)) {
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
        // Only names that came into existence; deleted files cannot be scanned.
        if (u && (u.reason === "created" || u.reason === "rename_b")) {
            addCandidate(u.path, "usn:" + u.reason);
        }
    }
}

var scanned = 0;
var findings = {};
var findingCount = 0;
for (var k = 0; k < candidates.length && scanned < MAX_SCANS; k++) {
    var c = candidates[k];
    var head = firstBytes(c.path);
    if (typeof head !== "string" || head.toLowerCase().indexOf("4d5a") !== 0) {
        continue;
    }
    scanned++;
    var matches = yara(c.path, YARA_RULES);
    if (!matches || !matches.length) {
        continue;
    }
    for (var m = 0; m < matches.length; m++) {
        var rule = matches[m];
        if (!RULE_INFO.hasOwnProperty(rule)) {
            continue;
        }
        if (!findings.hasOwnProperty(rule)) {
            findings[rule] = [];
        }
        findings[rule].push(c.path);
        findingCount++;
        log("[ECHO_HUNT_YARA_001] " + rule + " matched " + c.path + " (referenced by: " + c.sources.join(", ") + ")");
    }
}

log("[ECHO_HUNT_YARA_001] candidates=" + candidates.length + " scanned=" + scanned +
    (candidates.length > 0 && scanned >= MAX_SCANS ? " (scan cap reached)" : ""));

for (var r in findings) {
    if (findings.hasOwnProperty(r)) {
        var info = RULE_INFO[r];
        var text = info.text + " - " + findings[r].length + " file(s), first: " + findings[r][0];
        result(text, info.severity === "severe" ? severe : warning);
    }
}
