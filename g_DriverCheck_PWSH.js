 log("Anyad " + fileSize("C:\\Users\\admin\\Music\\hello.py"))

if (fileSize("C:\\Users\\admin\\Music\\hello.py") == 0){return}
// ============================================================================
// g_DriverCheck PWSH - staged full feature version
//
// Why staged:
// - Echo performPS returns output as line arrays in your working modules.
// - The old huge ECHO_JSON-at-the-end script could return one empty line if it
//   timed out, crashed, or was killed before the final Write-Output.
// - This version keeps the original feature set, but every PowerShell collector
//   emits ECHO_* lines immediately and JavaScript parses those lines.
//
// Features included:
// - VulnerableDriverBlocklistEnable / DeviceGuard context
// - Win32_SystemDriver running driver anomalies
// - Recent suspicious .sys files in writable/user paths
// - System 7045 driver/service install events
// - Code Integrity Operational driver/signature events
// - Sysmon Event ID 6 driver-load events when Sysmon exists
// - Security Event ID 4688 mapper/service-creation commands when audit exists
// - User-mode hollowing/manual-map memory scan via VirtualQueryEx/Add-Type
// ============================================================================

if (platform !== "windows") {
    return;
}

var DETECTION_PREFIX = "g_DriverCheck PWSH";
var HIGH = (typeof severe !== "undefined") ? severe : "severe";
var WARN = (typeof warning !== "undefined") ? warning : "warning";

var ENABLE_MEMORY_SCAN = true;
var LOG_RAW_LINES = true;
var RAW_LINE_LIMIT_PER_COLLECTOR = 45;

function safeLog(s) {
    try { log(String(s)); } catch (e) {}
}

function safeResult(name, sev) {
    try { result(String(name), sev); } catch (e) { safeLog(DETECTION_PREFIX + " result() failed: " + e.message); }
}

function norm(v) {
    if (v === null || v === undefined) return "";
    return String(v).replace(/^\s+|\s+$/g, "");
}

function oneLine(v, max) {
    var s = norm(v).replace(/\s+/g, " ");
    if (s.length > max) return s.substring(0, max) + "...";
    return s;
}

function lower(v) {
    return norm(v).toLowerCase();
}

function jsonUnescape(jsonText) {
    return JSON.parse(jsonText);
}

function normalizePerformPSOutput(output) {
    if (output === null || output === undefined) return [];

    if (Array.isArray(output)) {
        var arr = [];
        for (var i = 0; i < output.length; i++) {
            if (output[i] !== null && output[i] !== undefined) {
                arr.push(String(output[i]));
            }
        }
        return arr;
    }

    if (typeof output === "string") {
        if (output.length === 0) return [];
        return output.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
    }

    try {
        if (typeof output.length === "number") {
            var out = [];
            for (var j = 0; j < output.length; j++) {
                if (output[j] !== null && output[j] !== undefined) {
                    out.push(String(output[j]));
                }
            }
            return out;
        }
    } catch (e) {}

    try { return [String(output)]; } catch (e2) { return []; }
}

function runCollector(name, ps) {
    safeLog(DETECTION_PREFIX + " collector start | " + name);

    var obj = null;
    var lines = [];

    try {
        obj = performPS(ps);
        lines = normalizePerformPSOutput(obj);
        safeLog(
            DETECTION_PREFIX + " collector done | " + name +
            " | typeof=" + typeof obj +
            " | isArray=" + Array.isArray(obj) +
            " | len=" + lines.length
        );
    } catch (e) {
        safeLog(DETECTION_PREFIX + " collector failed | " + name + " | " + e.message);
        return [];
    }

    if (LOG_RAW_LINES) {
        for (var i = 0; i < lines.length && i < RAW_LINE_LIMIT_PER_COLLECTOR; i++) {
            var line = norm(lines[i]);
            if (line.length > 0) {
                safeLog(DETECTION_PREFIX + " raw[" + name + "] " + oneLine(line, 1000));
            }
        }
        if (lines.length > RAW_LINE_LIMIT_PER_COLLECTOR) {
            safeLog(DETECTION_PREFIX + " raw[" + name + "] truncated " + (lines.length - RAW_LINE_LIMIT_PER_COLLECTOR) + " lines");
        }
    }

    return lines;
}

function parseDelimitedLines(lines) {
    var findings = [];

    for (var i = 0; i < lines.length; i++) {
        var line = norm(lines[i]);
        if (line.indexOf("ECHO_") !== 0) continue;

        var p = line.split("|");
        var type = p[0];

        if (type === "ECHO_LOG") {
            findings.push({ kind: "log", stage: p[1] || "", message: p.slice(2).join("|") });
        } else if (type === "ECHO_ERR") {
            findings.push({ kind: "err", stage: p[1] || "", message: p.slice(2).join("|") });
        } else if (type === "ECHO_DRIVER") {
            findings.push({
                kind: "driver",
                severity: p[1] || "info",
                signal: p[2] || "",
                name: p[3] || "",
                path: p[4] || "",
                state: p[5] || "",
                startMode: p[6] || "",
                signatureStatus: p[7] || "",
                signer: p[8] || "",
                sha1: p[9] || "",
                reason: p.slice(10).join("|")
            });
        } else if (type === "ECHO_EVENT") {
            findings.push({
                kind: "event",
                severity: p[1] || "info",
                signal: p[2] || "",
                logName: p[3] || "",
                eventId: p[4] || "",
                timeCreated: p[5] || "",
                summary: p[6] || "",
                details: p.slice(7).join("|")
            });
        } else if (type === "ECHO_PROC") {
            findings.push({
                kind: "process",
                severity: p[1] || "info",
                signal: p[2] || "",
                pid: p[3] || "",
                process: p[4] || "",
                path: p[5] || "",
                commandLine: p[6] || "",
                parent: p[7] || "",
                base: p[8] || "",
                allocationBase: p[9] || "",
                regionSize: p[10] || "",
                protect: p[11] || "",
                typeName: p[12] || "",
                atMainImage: p[13] || "",
                mappedPath: p[14] || "",
                reason: p.slice(15).join("|")
            });
        }
    }

    return findings;
}

function sevIs(v, s) {
    return lower(v) === s;
}

function handleFindings(findings) {
    for (var i = 0; i < findings.length; i++) {
        var f = findings[i];

        if (f.kind === "log") {
            safeLog(DETECTION_PREFIX + " ps-log | " + f.stage + " | " + oneLine(f.message, 850));
            continue;
        }

        if (f.kind === "err") {
            safeLog(DETECTION_PREFIX + " ps-error | " + f.stage + " | " + oneLine(f.message, 850));
            continue;
        }

        if (f.kind === "driver") {
            safeLog(
                DETECTION_PREFIX + " driver | sev=" + f.severity +
                " | signal=" + f.signal +
                " | name=" + f.name +
                " | state=" + f.state +
                " | start=" + f.startMode +
                " | sig=" + f.signatureStatus +
                " | signer=" + oneLine(f.signer, 180) +
                " | sha1=" + f.sha1 +
                " | path=" + f.path +
                " | reason=" + oneLine(f.reason, 420)
            );

            if (sevIs(f.severity, "high")) {
                safeResult("Manual Mapped Driver / BYOVD Artifact [" + (f.name || "driver") + "] [" + f.signal + "]", HIGH);
            } else if (sevIs(f.severity, "medium")) {
                safeResult("Suspicious Driver / Mapper Artifact [" + (f.name || "driver") + "] [" + f.signal + "]", WARN);
            }
            continue;
        }

        if (f.kind === "event") {
            safeLog(
                DETECTION_PREFIX + " event | sev=" + f.severity +
                " | signal=" + f.signal +
                " | log=" + f.logName +
                " | id=" + f.eventId +
                " | time=" + f.timeCreated +
                " | summary=" + oneLine(f.summary, 700)
            );

            if (sevIs(f.severi