// ID:          ECHO_EXP_PHANTOM_EDGE_HIDDEN_001   *** EXPERIMENTAL - NOT FOR PRODUCTION ***
// Name:        Hidden msedge.exe / MusNotifyIcon.exe started by a DLL host (Early Bird APC target)
// Category:    04 INJECTORS / 11 MODULE ANALYSIS | Priority P2 | Severity warning / severe
// Samples:     S007 (Source.cpp:637-645: CreateProcessA(msedge.exe, NULL, ...,
//              CREATE_NO_WINDOW | CREATE_SUSPENDED, ..., "C:\Windows\System32\") and the
//              fallback C:\Windows\System32\MusNotifyIcon.exe, then NtQueueApcThread on the
//              main thread + ResumeThread).
// Indicators:  IND-043 (msedge/MusNotifyIcon whose parent is rundll32/regsvr32),
//              IND-044 (msedge main process with no arguments, no window and no child process)
// Why experimental: enumerating PIDs needs processIDs(), which appears only in Echo's
//              examples and is NOT in the documented function list. The script degrades to
//              a log line if processIDs is absent.
// Evidence:    the shellcode runs before Edge's entry point, so Edge never starts its normal
//              process tree (renderer, gpu-process, crashpad) and never shows a window.
//              Per process:
//              - A parent rundll32.exe / regsvr32.exe          (strong; loader is a DLL)
//              - B empty command line (only the exe path)       (weak alone)
//              - C no visible window and no child msedge.exe    (weak alone)
//              A + (B or C) -> severe. A alone, or B + C -> warning.
//              MusNotifyIcon.exe: A -> severe (Windows Update starts it, never a DLL host).
// API:         processInfo() (documented), processIDs() (UNDOCUMENTED), result(), log()
// FP analysis: a user can start Edge with no arguments, and Startup Boost keeps a hidden Edge
//              (with --no-startup-window and child processes), so B and C need each other.
//              The loader exits about 15 s after injecting: after that A is invisible
//              (dead parent), leaving only B + C -> warning.
// Limitations: needs the cheat running at scan time; shellcode content is unknown, so no
//              memory marker is scanned; RWX private pages are not queryable through Echo.
// Testing:     LOCALLY_TESTED (mock) - BLOCKED for production until processIDs is confirmed.

var DLL_HOSTS = ["rundll32.exe", "regsvr32.exe"];

function baseName(p) {
    var s = String(p || "").replace(/\\/g, "/").toLowerCase();
    var parts = s.split("/");
    return parts[parts.length - 1];
}

function argsOf(info) {
    // Command line minus the (optionally quoted) executable path.
    var cmd = String(info.command_line || "").replace(/^\s+|\s+$/g, "");
    if (cmd.charAt(0) === "\"") {
        var q = cmd.indexOf("\"", 1);
        return q === -1 ? "" : cmd.substring(q + 1).replace(/^\s+/, "");
    }
    var exe = String(info.exe || "");
    if (exe && cmd.toLowerCase().indexOf(exe.toLowerCase()) === 0) {
        return cmd.substring(exe.length).replace(/^\s+/, "");
    }
    var sp = cmd.indexOf(" ");
    return sp === -1 ? "" : cmd.substring(sp + 1).replace(/^\s+/, "");
}

function parentName(info) {
    if (info.parent_id === undefined || info.parent_id === null) {
        return "";
    }
    var p = processInfo(info.parent_id);
    if (!p || p.is_running === false) {
        return "";
    }
    return baseName(p.name || p.exe);
}

if (typeof processIDs !== "function") {
    log("[ECHO_EXP_PHANTOM_EDGE_HIDDEN_001] processIDs() not available - detection skipped");
} else {
    var severeHits = [];
    var warningHits = [];

    var edgePids = processIDs("msedge.exe") || [];
    var edgeInfos = [];
    var parentsWithEdgeChild = {};
    for (var i = 0; i < edgePids.length; i++) {
        var info = processInfo(edgePids[i]);
        if (!info || info.is_running === false) {
            continue;
        }
        edgeInfos.push(info);
        if (info.parent_id !== undefined && info.parent_id !== null) {
            parentsWithEdgeChild[String(info.parent_id)] = true;
        }
    }

    for (var e = 0; e < edgeInfos.length; e++) {
        var ed = edgeInfos[e];
        var pname = parentName(ed);
        var a = DLL_HOSTS.indexOf(pname) !== -1;
        var b = argsOf(ed) === "";
        var c = ed.is_visible !== true && !parentsWithEdgeChild[String(ed.id)];
        if (!a && !(b && c)) {
            continue;
        }
        var line = "msedge.exe pid=" + ed.id + " parent=" + (pname || "?") + "(" + ed.parent_id + ")" +
            " noArgs=" + b + " hiddenNoChildren=" + c + " cmd=" + JSON.stringify(ed.command_line || "");
        log("[ECHO_EXP_PHANTOM_EDGE_HIDDEN_001] " + line);
        if (a && (b || c)) {
            severeHits.push(line);
        } else {
            warningHits.push(line);
        }
    }

    var musPids = processIDs("MusNotifyIcon.exe") || [];
    for (var m = 0; m < musPids.length; m++) {
        var mi = processInfo(musPids[m]);
        if (!mi || mi.is_running === false) {
            continue;
        }
        var mp = parentName(mi);
        if (DLL_HOSTS.indexOf(mp) !== -1) {
            var mline = "MusNotifyIcon.exe pid=" + mi.id + " parent=" + mp + "(" + mi.parent_id + ")";
            log("[ECHO_EXP_PHANTOM_EDGE_HIDDEN_001] " + mline);
            severeHits.push(mline);
        }
    }

    if (severeHits.length > 0) {
        result("Process started by a DLL host and hidden - Early Bird APC injection target (Phantom technique): " +
            severeHits.length + " process(es), first: " + severeHits[0], severe);
    }
    if (warningHits.length > 0) {
        result("Hidden msedge.exe with no arguments and no child processes - possible injected Edge, manual review: " +
            warningHits.length + " process(es), first: " + warningHits[0], warning);
    }
}
