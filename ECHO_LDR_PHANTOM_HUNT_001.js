// ID:          ECHO_LDR_PHANTOM_HUNT_001
// Name:        Phantom bypass inject - loader DLL and .NLS shellcode container on disk
// Category:    04 INJECTORS / 12 MULTI-ARTIFACT CORRELATION | Priority P1 | Severity severe / warning
// Confidence:  High for the loader rule and the .NLS container; Medium for the generic signals.
// Samples:     S007 WindowsUpdate.20261017.22322258.520.6.etl (loader DLL, from leaked source).
//              The payload C_212*.NLS was NOT in the leak; its format comes from the parser
//              in Source.cpp (readShellcodeFromFile): text, bytes as "\xNN" between quotes.
// Indicators:  IND-038 (indirect-syscall stub bytes), IND-039 (export Rundll32Function),
//              IND-040 (System32\C_212*.NLS), IND-041 (PE disguised as .etl/.nls/.log),
//              IND-042 (.NLS holding "\xNN" text)
// Evidence:    Candidate paths come from the USN journal (created / renamed-to) and from
//              Amcache, ShimCache, PCA and UserAssist. Each file that still exists is read with
//              firstBytes():
//              - MZ file  -> yara() with the PE rules; MZ + .etl/.nls/.log = disguise signal.
//                Real .etl files start 00 10 00 00, real .NLS start 0D 00 (checked on the VM).
//              - .nls not MZ -> yara() with the shellcode-text rule.
//              Loader rule match, or .NLS container match -> severe.
//              Generic stubs + disguised extension -> severe. One generic signal -> warning.
// API:         journal(), amcache(), shimcache(), pcaClient(), userAssist(), firstBytes(),
//              yara(), result(), log()
// Rules:       uses YARA hex strings with wildcards, a match count (#stub) and one regex.
//              These are core YARA syntax (no modules), but Echo's YARA build is undocumented:
//              see documentation/echo_runtime_constraints.md.
// FP analysis: rules run with YARA 4.6.0 over System32, SysWOW64, WinSxS and both Program
//              Files trees of the analysis VM: see tests/test_results/rule_yara_phantom.txt.
//              The generic stub rule can match legitimate software that does its own
//              syscalls (some anti-cheats, EDR, game protectors) -> warning only, unless the
//              PE also hides behind a non-executable extension.
// Limitations: no directory listing in Echo, so a C_212*.NLS that no collected artifact
//              references is missed; deleted files cannot be scanned; capped at MAX_SCANS.
// Testing:     LOCALLY_TESTED (mock runtime) + rules PARTIALLY_TESTED (real YARA 4.6.0 on the
//              loader DLL, a SYNTHETIC .NLS and the VM corpus) - not VERIFIED in Echo.

var MAX_SCANS = 1500;
var CANDIDATE_EXTENSIONS = [".etl", ".nls", ".dll", ".dat", ".log", ".bin", ".tmp"];
var DISGUISE_EXTENSIONS = [".etl", ".nls", ".log"];

// IND-038: mov r10,rcx / mov eax,[rip+SSN] / jmp qword ptr [rip+syscall] (panda.asm stubs)
var PE_RULES = [
    "rule ECHO_F03_Phantom_Loader {",
    "  meta:",
    "    family = \"Phantom\"",
    "    indicators = \"IND-038,IND-039\"",
    "  strings:",
    "    $stub = { 4C 8B D1 8B 05 ?? ?? ?? ?? FF 25 ?? ?? ?? ?? }",
    "    $exp = \"Rundll32Function\" ascii",
    "  condition:",
    "    uint16(0) == 0x5A4D and #stub >= 4 and $exp",
    "}",
    "rule ECHO_TECH_IndirectSyscall_Stubs {",
    "  meta:",
    "    indicators = \"IND-038\"",
    "  strings:",
    "    $stub = { 4C 8B D1 8B 05 ?? ?? ?? ?? FF 25 ?? ?? ?? ?? }",
    "  condition:",
    "    uint16(0) == 0x5A4D and #stub >= 3",
    "}"
].join("\n");

// IND-042: the loader takes the text between the first and last quote and converts "\xNN"
var NLS_RULES = [
    "rule ECHO_F03_Phantom_NLS_Shellcode {",
    "  meta:",
    "    family = \"Phantom\"",
    "    indicators = \"IND-042\"",
    "  strings:",
    "    $hex = /\"(\\\\x[0-9a-fA-F]{2}){64,}/",
    "  condition:",
    "    uint16(0) != 0x5A4D and $hex",
    "}"
].join("\n");

var FINDING_INFO = {
    loader:        { severity: "severe",  text: "Phantom bypass inject loader DLL (indirect syscalls + Early Bird APC into msedge)" },
    nls_payload:   { severity: "severe",  text: "Phantom shellcode container: .NLS file holding \\xNN shellcode text" },
    stubs_disguised: { severity: "severe", text: "Indirect-syscall loader disguised with a non-executable extension" },
    stubs:         { severity: "warning", text: "PE with indirect-syscall stubs (injector/anti-hook technique) - manual review" },
    disguised_pe:  { severity: "warning", text: "PE disguised as a non-executable file (.etl/.nls/.log) - manual review" },
    payload_name:  { severity: "warning", text: "File named like the Phantom payload (System32\\C_212*.NLS) - manual review" }
};
var FINDING_ORDER = ["loader", "nls_payload", "stubs_disguised", "stubs", "disguised_pe", "payload_name"];

function endsWithAny(p, list) {
    for (var i = 0; i < list.length; i++) {
        var ext = list[i];
        if (p.length >= ext.length && p.substring(p.length - ext.length) === ext) {
            return ext;
        }
    }
    return null;
}

function normalize(path) {
    return path.replace(/\\/g, "/").toLowerCase();
}

// IND-040
function isPhantomPayloadName(norm) {
    return /\/system32\/[^\/]*c_212[^\/]*\.nls$/.test(norm);
}

var candidates = [];
var candidateIndex = {};

function addCandidate(path, source) {
    if (typeof path !== "string" || path.length < 5) {
        return;
    }
    var key = normalize(path);
    if (!endsWithAny(key, CANDIDATE_EXTENSIONS)) {
        return;
    }
    if (candidateIndex.hasOwnProperty(key)) {
        var existing = candidates[candidateIndex[key]];
        if (existing.sources.indexOf(source) === -1) {
            existing.sources.push(source);
        }
        return;
    }
    candidateIndex[key] = candidates.length;
    candidates.push({ path: path, norm: key, sources: [source] });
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

var usn = journal();
if (usn && usn.length) {
    for (var j = 0; j < usn.length; j++) {
        var u = usn[j];
        // Only names that came into existence; deleted files cannot be read.
        if (u && (u.reason === "created" || u.reason === "rename_b")) {
            addCandidate(u.path, "usn:" + u.reason);
        }
    }
}
collect(amcache(), "amcache", pathField);
collect(shimcache(), "shimcache", pathField);
collect(pcaClient(), "pca", self);
collect(userAssist(), "userassist", pathField);

var findings = {};

function addFinding(type, c, why) {
    if (!findings.hasOwnProperty(type)) {
        findings[type] = [];
    }
    findings[type].push(c.path);
    log("[ECHO_LDR_PHANTOM_HUNT_001] " + type + ": " + c.path + " (" + why + "; referenced by: " + c.sources.join(", ") + ")");
}

function hasRule(matches, name) {
    if (!matches || !matches.length) {
        return false;
    }
    for (var i = 0; i < matches.length; i++) {
        if (matches[i] === name) {
            return true;
        }
    }
    return false;
}

var scanned = 0;
for (var k = 0; k < candidates.length && scanned < MAX_SCANS; k++) {
    var c = candidates[k];
    var head = firstBytes(c.path);
    if (typeof head !== "string" || head.length < 4) {
        continue; // missing or unreadable
    }
    head = head.toLowerCase();
    var disguiseExt = endsWithAny(c.norm, DISGUISE_EXTENSIONS);

    if (head.indexOf("4d5a") === 0) {
        scanned++;
        var m = yara(c.path, PE_RULES);
        if (hasRule(m, "ECHO_F03_Phantom_Loader")) {
            addFinding("loader", c, "rule ECHO_F03_Phantom_Loader");
        } else if (hasRule(m, "ECHO_TECH_IndirectSyscall_Stubs")) {
            if (disguiseExt) {
                addFinding("stubs_disguised", c, "indirect-syscall stubs + PE named " + disguiseExt);
            } else {
                addFinding("stubs", c, "rule ECHO_TECH_IndirectSyscall_Stubs");
            }
        } else if (disguiseExt) {
            addFinding("disguised_pe", c, "MZ header in a " + disguiseExt + " file");
        }
        continue;
    }

    if (endsWithAny(c.norm, [".nls"])) {
        scanned++;
        var n = yara(c.path, NLS_RULES);
        if (hasRule(n, "ECHO_F03_Phantom_NLS_Shellcode")) {
            addFinding("nls_payload", c, "\\xNN shellcode text" + (isPhantomPayloadName(c.norm) ? ", Phantom payload name" : ""));
        } else if (isPhantomPayloadName(c.norm) && head.indexOf("0d00") !== 0) {
            addFinding("payload_name", c, "header " + head + " is not a code-page NLS header");
        }
    }
}

log("[ECHO_LDR_PHANTOM_HUNT_001] candidates=" + candidates.length + " scanned=" + scanned +
    (candidates.length > 0 && scanned >= MAX_SCANS ? " (scan cap reached)" : ""));

for (var f = 0; f < FINDING_ORDER.length; f++) {
    var type = FINDING_ORDER[f];
    if (findings.hasOwnProperty(type)) {
        var info = FINDING_INFO[type];
        result(info.text + " - " + findings[type].length + " file(s), first: " + findings[type][0],
            info.severity === "severe" ? severe : warning);
    }
}
