// ID:          ECHO_EXP_DLLHOST_NOARGS_001   *** EXPERIMENTAL - NOT FOR PRODUCTION ***
// Name:        dllhost.exe running without /Processid (process-hollowing host)
// Category:    11 MODULE ANALYSIS | Priority P2 | Severity warning
// Samples:     S002 (CreateProcessW("C:\Windows\System32\dllhost.exe", NULL, ..., CREATE_SUSPENDED))
// Indicators:  IND-009
// Why experimental: enumerating PIDs needs processIDs(), which appears only in
//              Echo's examples and is NOT in the documented function list. The script
//              degrades to a log line if processIDs is absent.
// Evidence:    legitimate COM surrogates run as "dllhost.exe /Processid:{CLSID}". A
//              dllhost with no arguments is anomalous. Not specific to UEFI-Loader -
//              any hollowing tool using dllhost would match; treat as lead, not proof.
// API:         processInfo() (documented), processIDs() (UNDOCUMENTED), result(), log()
// Testing:     LOCALLY_TESTED (mock) - BLOCKED for production until processIDs is confirmed.

if (typeof processIDs !== "function") {
    log("[ECHO_EXP_DLLHOST_NOARGS_001] processIDs() not available - detection skipped");
} else {
    var pids = processIDs("dllhost.exe") || [];
    var suspicious = [];
    for (var i = 0; i < pids.length; i++) {
        var info = processInfo(pids[i]);
        if (!info || info.is_running === false) {
            continue;
        }
        var cmd = String(info.command_line || "").toLowerCase();
        if (cmd.indexOf("/processid:") === -1) {
            suspicious.push(info);
            log("[ECHO_EXP_DLLHOST_NOARGS_001] pid=" + info.id + " exe=" + info.exe +
                " parent=" + info.parent_id + " cmd=" + JSON.stringify(info.command_line || ""));
        }
    }
    if (suspicious.length > 0) {
        result("dllhost.exe running without /Processid (" + suspicious.length + ") - possible hollowed process (UEFI-Loader technique)", warning);
    }
}
