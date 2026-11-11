//log("Test Running")
//if (fileSize("C:\\Users\\admin\\Music\\hello.py") == 0){return}
//log("Test Running")



if (typeof platform !== "undefined" && platform !== "windows") {
    return;
}

var CHECK_NAME = "TPM_WBCL_CurrentBoot_Logger_Detections";

// -------------------------
// Testing / output controls
// -------------------------
var ENABLE_WOULD_FLAG_ANALYSIS = true;
var EMIT_SIGNAL_RESULTS = false;        // KEEP FALSE while testing. If true, warning/severe signals call result().
var LOG_EVENT_SUMMARY_LINES = false;    // Raw [TPM][EVENT] lines. Keep false for readable output.
var LOG_INFO_SIGNALS = true;            // Logs info-level notes. These are NOT counted as would-flags.
var LOG_IMAGE_DETAIL_LINES = true;     // Raw [TPM][IMAGE] lines. Useful for EFI driver fingerprints.
var LOG_VAR_DETAIL_LINES = false;       // Raw [TPM][VAR] lines.
var LOG_BOOTENTRY_DETAIL_LINES = true;  // Raw [TPM][BOOT_ENTRY] lines.
var LOG_EFI_DISK_FILE_LINES = false;    // Raw ESP file inventory.
var LOG_SECUREBOOT_DETAIL_LINES = false;// Raw PK/KEK/db/dbx hashes.
var LOG_FWVAR_DETAIL_LINES = true;      // BootCurrent/BootOrderRuntime; short and useful.
var LOG_EFI_DRIVER_RESOLUTION_LINES = true; // Summaries for pathless / firmware-volume EFI drivers.
var COUNT_INFO_SIGNALS_AS_WOULD_FLAGS = false; // Keep false to avoid clean scans showing wouldFlags from informational telemetry.
var LOG_UNPARSED_EFI_IMAGE_PATHS = true; // Logs pathless EFI image telemetry. Important for EFI-driver baselines.
var ENABLE_SIZE_HEURISTICS = false;     // Keep false; image size is weak and only useful as telemetry.
var ENABLE_METADATA_ON_WOULD_FLAG = false; // Keep false while testing. If true, set metadata only for warning/severe would-flags.
var ENABLE_FWVAR_BOOTCURRENT_COLLECTOR = true; // Reads BootCurrent/BootNext/BootOrder from UEFI runtime vars.
var ENABLE_EFI_DISK_IMGLEN_COMPARE = true; // Tries to compare TPM ImgLen against disk EFI length metadata from the same ESP file.
var ENABLE_EFI_DISK_IMGLEN_WOULD_FLAGS = false; // Keep false: ImgLen differs across firmware implementations; log as telemetry unless calibrated.
var ENABLE_WINDOWS_BOOT_EFI_FALLBACK_COMPARE = false; // Optional weak fallback: compare C:\Windows\Boot\EFI copy if ESP cannot be read.
var ENABLE_BOOTCURRENT_WOULD_FLAGS = true; // Real boot-source detections based on BootCurrent.
var ENABLE_SECUREBOOT_STATE_WOULD_FLAGS = false; // Keep false: SecureBoot disabled / SetupMode are telemetry only by default.
var ENABLE_FAKE_SECUREBOOT_MISMATCH_WOULD_FLAGS = false; // Keep false while testing; fake-SB mismatches are logged as SECUREBOOT_NOTE only by default.

var MAX_EVENT_LOGS = 140;
var MAX_IMAGE_LOGS = 80;
var MAX_VAR_LOGS = 140;
var MAX_BOOT_LOGS = 80;
var MAX_SIGNAL_LOGS = 80;

// Fill these after you collect real TPM measurement hashes from known bad EFI samples.
var KNOWN_BAD_TPM_SHA256 = [
    // "example_tpm_measurement_sha256_here"
];

// -----------------------------------------------------------------------------
// Specific TPM/WBCL detections
//
// These rules are intended for calibrated cheat-specific detections.
// If EMIT_SIGNAL_RESULTS=true, the `name` below is passed directly to result()
// as the detection/flag name.
// -----------------------------------------------------------------------------
var ENABLE_INACTIVE_BOOTENTRY_WOULD_FLAGS = false; // Avoid false positives from old/inactive USB/BOOTX64 boot options.
var ENABLE_USB_FIRST_TO_WINDOWS_CHAINLOAD_PATTERN = true;
var ENABLE_PATHLESS_EFI_DRIVER_BEFORE_BOOTMGFW_NOTES = true;
var ENABLE_PATHLESS_EFI_DRIVER_BEFORE_BOOTMGFW_WOULD_FLAGS = false; // Keep false until calibrated with clean baselines.
var ENABLE_FIRMWARE_VOLUME_DRIVER_NOTES = true;

// Known-good pathless EFI driver tuples. Add clean baseline tuples here to suppress notes.
var KNOWN_GOOD_EFI_IMAGE_TUPLES = [
    // { eventName: "EV_EFI_BOOT_SERVICES_DRIVER", pcr: "2", sha256: "clean_tpm_sha256", imgLen: "186536", pathEmpty: true }
];

// Known-bad TPM-measured EFI image tuples. These do not need the disk bootx64.efi file.
var SPECIFIC_EFI_IMAGE_DETECTIONS = [
    // Example only - keep disabled until you confirm on cheat boots and clean baselines.
    // {
    //     enabled: false,
    //     name: "Example Known Bad Pathless EFI Driver",
    //     severity: "warning",
    //     eventName: "EV_EFI_BOOT_SERVICES_DRIVER",
    //     pcr: "2",
    //     sha256: "d5aee9859691977ba4e3a1fcfc897f431183ed33527ca591faad7e6fbb6c8781",
    //     imgLen: "186536",
    //     requireBeforeBootmgfw: true,
    //     requirePathEmpty: true,
    //     requireUsbFirst: false,
    //     requireBootCurrentWindows: false
    // }
];

// PCR event tag rules are useful when the EFI file itself is hidden but PCR12/13/14 pattern is stable.
var SPECIFIC_PCR_EVENT_DETECTIONS = [
    // {
    //     enabled: false,
    //     name: "Example Known Bad PCR12 Event Tag",
    //     severity: "warning",
    //     eventName: "EV_EVENT_TAG",
    //     pcr: "12",
    //     eventSize: "280",
    //     eventDataSha256: "5107567bfc0802438f1f82bf1b3aaf90b1e40d402d444863638360e0dd199a04"
    // }
];

// Boot#### variable detections. Useful when a cheat leaves a stable boot entry payload.
var SPECIFIC_BOOT_ENTRY_DETECTIONS = [
    // {
    //     enabled: false,
    //     name: "Example Known Bad Boot Entry",
    //     severity: "warning",
    //     dataSha256: "boot_entry_variable_data_sha256",
    //     requireFirst: true
    // }
];

// Normal Windows paths. Case-insensitive. Keep this conservative.
var ALLOWED_EFI_APPLICATION_PATHS = [
    "\\efi\\microsoft\\boot\\bootmgfw.efi",
    "\\efi\\microsoft\\boot\\memtest.efi"
];

var GENERALLY_ALLOWED_EFI_SUBSTRINGS = [
    "\\efi\\microsoft\\boot\\bootmgfw.efi",
    "\\efi\\microsoft\\boot\\memtest.efi"
];

function safeLog(s) { try { log(String(s)); } catch (e) {} }
function safeResult(name, sev) {
    try {
        if (typeof severe !== "undefined" && sev === "severe") return result(name, severe);
        if (typeof warning !== "undefined" && sev === "warning") return result(name, warning);
        return result(name, sev || "warning");
    } catch (e1) { try { return result(name, sev || "warning"); } catch (e2) {} }
}
function safeMetadata(k, v) {
    try {
        if (typeof metadata === "function") return metadata(k, v);
        if (typeof setMetadata === "function") return setMetadata(k, v);
    } catch (e) {}
}
function norm(v) { if (v === null || typeof v === "undefined") return ""; return String(v).replace(/^\s+|\s+$/g, ""); }
function lower(v) { return norm(v).toLowerCase(); }
function parseIntLoose(v) { var n = parseInt(norm(v), 10); return isNaN(n) ? null : n; }
function parseBoolLoose(v) {
    var x = lower(v);
    if (x === "true" || x === "1" || x === "yes" || x === "on") return true;
    if (x === "false" || x === "0" || x === "no" || x === "off") return false;
    return null;
}
function shapeOf(v) {
    try {
        if (v === null) return "null";
        if (typeof v === "undefined") return "undefined";
        if (Array.isArray(v)) return "array(len=" + v.length + ", first=" + (v.length ? typeof v[0] : "none") + ")";
        if (typeof v === "object") { var ks=[]; for (var k in v) { if (Object.prototype.hasOwnProperty.call(v,k)) ks.push(k); if (ks.length>=8) break; } return "object(keys="+ks.join(",")+")"; }
        return typeof v;
    } catch (e) { return "shape_error"; }
}
function normalizePSLines(v) {
    var out = [];
    function add(x) {
        if (x === null || typeof x === "undefined") return;
        if (Array.isArray(x)) { for (var i=0;i<x.length;i++) add(x[i]); return; }
        if (typeof x === "object") {
            if (typeof x.stdout === "string") return add(x.stdout);
            if (typeof x.output === "string") return add(x.output);
            if (typeof x.result === "string") return add(x.result);
            if (typeof x.data === "string") return add(x.data);
            if (typeof x.text === "string")
0x282cd49e074 (8192): log("Anyad " + fileSize("C:\\Users\\admin\\Music\\hello.py"))