// ============================================================
// CUSTOM: persistence_antiforensic_check
// TAG: [PersAF]
// Detecta PERSISTÊNCIA e ATIVIDADE ANTI-FORENSE residual:
//
// PERSISTÊNCIA confirmada no toolkit analisado:
//   - Run key HKCU: "WindowsSecurityHealthService", "WindowsSecurityUpdate", "SystemService"
//   - Winlogon Notify: HKLM\...\Winlogon\Notify\WinDefender
//   - AppInit_DLLs: LoadAppInit_DLLs=1, RequireSignedAppInit_DLLs=0
//   - COM Hijack: CLSID {42aedc87-2188-41fd-b9a3-0c966feabec1}
//   - Task Scheduler: "MicrosoftEdgeUpdateSched" (oculta, RunLevel=Highest)
//
// ANTI-FORENSE confirmado:
//   - Astrohook: sobrescreve .tmp com notepad.exe após execução
//   - LOLBIN chain: deleta .cs e .dll após InstallUtil
//   - Leviathan: zera header PE após injeção, fecha handles, libera memória
//   - Realtekaudio.sct: sobrescreve .cs e .dll com strings falsas
//   - mspaint restart: distractor visual para o jogador
//
// FONTES DE EVIDÊNCIA DESTRUÍDA:
//   - amcache.hve sobrescrito (limpa histórico de execução)
//   - USN Journal deletado via FSCTL_DELETE_USN_JOURNAL
//   - Event log limpo via wevtutil/API
//   - Prefetch .pf deletados
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// 1. TASK SCHEDULER — tarefas ocultas de alta prioridade
//    Toolkit usa "MicrosoftEdgeUpdateSched" oculta
// ---------------------------------------------------------------
log("[PersAF] Verificando Task Scheduler...");

const TASK_DIRS = [
    "C:/Windows/System32/Tasks",
    "C:/Windows/SysWOW64/Tasks"
];

const TASK_YARA = `
rule Task_KnownToolkitName {
    meta:
        severity = "severe"
        name = "Known Toolkit Task Scheduler Name"
    strings:
        $t1 = "MicrosoftEdgeUpdateSched" ascii nocase
        $t2 = "WindowsSecurityUpdate"    ascii nocase
        $t3 = "WindowsSecurityHealth"    ascii nocase
        $t4 = "SystemServiceUpdate"      ascii nocase
    condition:
        1 of them
}

rule Task_Hidden_HighestAvailable {
    meta:
        severity = "severe"
        name = "Hidden Task With Highest Privilege"
    strings:
        $hidden  = "Hidden" ascii
        $highest = "HighestAvailable" ascii nocase
        $runlev  = "RunLevel" ascii
    condition:
        $hidden and ($highest or $runlev)
}

rule Task_Suspicious_Command {
    meta:
        severity = "severe"
        name = "Task Executing Suspicious Command"
    strings:
        $iu  = "InstallUtil" ascii nocase
        $reg = "regsvr32"    ascii nocase
        $csc = "csc.exe"     ascii nocase
        $ps  = "powershell"  ascii nocase
        $tmp = ".tmp"        ascii nocase
        $sct = ".sct"        ascii nocase
        $dl  = "DownloadData" ascii nocase
        $dl2 = "WebClient"   ascii nocase
    condition:
        (($iu or $reg or $csc) and $tmp) or
        ($ps and ($dl or $dl2)) or
        $sct
}
`;

for (let d = 0; d < TASK_DIRS.length; d++) {
    try {
        walk(TASK_DIRS[d], function(taskPath) {
            if (!taskPath) return;

            let matches = [];
            try { matches = yara(taskPath, TASK_YARA) || []; } catch(e) { return; }
            if (matches.length === 0) return;

            const taskName = taskPath.split(/[\\/]/).pop();
            const dk       = taskPath.toLowerCase() + "|task";
            if (reported.has(dk)) return;

            const sev2 = matches.some(m => m.includes("KnownToolkitName") || m.includes("Suspicious") || m.includes("Highest")) ? severe : warning;
            result(
                "Suspicious Task Scheduler Entry [[" + taskName + "]] [" + matches[0] + "] [PersAF]",
                sev2
            );
            log("[PersAF] task: " + taskPath + " | rules: " + matches.join(", "));
            reported.add(dk);
        });
    } catch(e) {
        log("[PersAF] Erro ao varrer tasks " + TASK_DIRS[d] + ": " + e);
    }
}

// ---------------------------------------------------------------
// 2. JOURNAL — modificações em chaves de registro críticas
//    Run keys, AppInit_DLLs, Winlogon Notify, COM Hijack
// ---------------------------------------------------------------
log("[PersAF] Verificando journal por modificações de registry...");

const journalEntries = journal() || [];
const WINDOW_7D = 86400 * 7;

// Padrões de registry path relacionados à persistência do toolkit
const REGISTRY_PERSISTENCE_PATTERNS = [
    // Run keys (HKCU e HKLM)
    "currentversion\\run",
    "currentversion/run",
    // Winlogon Notify
    "winlogon\\notify",
    "winlogon/notify",
    // AppInit DLLs
    "appinit_dlls",
    // COM Hijack
    "42aedc87-2188-41fd-b9a3-0c966feabec1",
    // InprocServer32 (COM registration)
    "inprocserver32",
    // Amcache.hve (limpeza de histórico)
    "amcache.hve",
    // Task Scheduler registry
    "taskcache\\tree",
    // Winlogon DLL
    "windefender",
    // Run keys com nomes do toolkit
    "windowssecurityhealthservice",
    "windowssecurityupdate",
    "systemservice"
];

for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > WINDOW_7D) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();

    const matchedPattern = REGISTRY_PERSISTENCE_PATTERNS.find(p => lower.includes(p));
    if (!matchedPattern) continue;

    const dk = lower + "|" + reason + "|registry";
    if (reported.has(dk)) continue;

    const isWrite = reason.includes("data_extend") || reason.includes("data_overwrite") ||
                    reason.includes("close") || reason.includes("rename");
    if (!isWrite) continue;

    const isCritical = [
        "appinit_dlls", "winlogon", "42aedc87",
        "amcache.hve", "windowssecurityhealthservice"
    ].some(c => lower.includes(c));

    result(
        "Registry Persistence Write [[" + matchedPattern + "]] [" + entry.reason + "] [PersAF]",
        isCritical ? severe : warning
    );
    log("[PersAF] registry journal: " + entry.path + " | reason: " + entry.reason +
        " | ts: " + new Date((entry.timestamp || 0) * 1000).toISOString());
    reported.add(dk);
}

// ---------------------------------------------------------------
// 3. AMCACHE — payload de persistência (winhlp64.exe)
//    Toolkit cria C:\Windows\winhlp64.exe com timestamp falsificado (2019)
// ---------------------------------------------------------------
log("[PersAF] Verificando payload de persistência no histórico...");

const PERSISTENCE_PAYLOADS = [
    "winhlp64.exe", "winhlp64.dll",
    "windowssecurityhealthservice.exe",
    "windowssecurityupdate.exe",
    "systemservice.exe"
];

const FAKE_TIMESTAMP_MAX = new Date("2020-01-01").getTime() / 1000;

const amc = amcache() || [];
for (let i = 0; i < amc.length; i++) {
    const entry = amc[i];
    if (!entry?.path) continue;

    const lower = entry.path.toLowerCase().replace(/\\/g, "/");
    const fname = lower.split("/").pop();
    const dk    = lower + "|persist";

    if (!PERSISTENCE_PAYLOADS.some(p => fname.includes(p.toLowerCase()))) continue;
    if (reported.has(dk)) continue;

    // Timestamp falsificado: lastWrite antes de 2020 = fabricado
    const lm = entry.last_modified || 0;
    if (lm > 0 && lm < FAKE_TIMESTAMP_MAX) {
        result(
            "Persistence Payload With Fake Timestamp [[" + (entry.file_name || fname) + "]] [[pre-2020 timestamp]] [PersAF]",
            severe
        );
        log("[PersAF] fake timestamp: " + entry.path + " | ts: " + new Date(lm * 1000).toISOString() + " | SHA1: " + (entry.sha1 || "?"));
    } else {
        result(
            "Persistence Payload in Amcache [[" + (entry.file_name || fname) + "]] [PersAF]",
            severe
        );
        log("[PersAF] persist payload: " + entry.path + " | SHA1: " + (entry.sha1 || "?"));
    }
    reported.add(dk);
}

// ---------------------------------------------------------------
// 4. ANTI-FORENSE — evidências de destruição de artefatos
// ---------------------------------------------------------------
log("[PersAF] Verificando evidências de destruição de artefatos...");

// 4a. Amcache.hve sobrescrito/modificado recentemente
for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > WINDOW_7D) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();

    // Amcache.hve modificado = possível limpeza de histórico de execução
    if (lower.includes("amcache.hve") || lower.includes("amcache")) {
        const isWrite = reason.includes("data") || reason.includes("close");
        if (isWrite) {
            const dk = "amcache_write_" + entry.timestamp;
            if (!reported.has(dk)) {
                result(
                    "Amcache.hve Modified — Execution History Possibly Cleared [PersAF]",
                    severe
                );
                log("[PersAF] amcache.hve modified: " + entry.path + " | " + entry.reason +
                    " | ts: " + new Date((entry.timestamp || 0) * 1000).toISOString());
                reported.add(dk);
            }
        }
    }

    // Prefetch .pf deletados em massa
    if (lower.includes("/prefetch/") && lower.endsWith(".pf") &&
        reason.includes("deleted")) {
        const dk = "pf_delete_" + entry.timestamp;
        if (!reported.has(dk)) {
            // Só alerta se houver múltiplas deleções (não uma única)
            const deletedPfs = journalEntries.filter(function(e) {
                return e?.path && e.path.toLowerCase().includes("/prefetch/") &&
                       e.path.toLowerCase().endsWith(".pf") &&
                       String(e.reason || "").toLowerCase().includes("deleted") &&
                       Math.abs((e.timestamp || 0) - (entry.timestamp || 0)) < 300;
            });

            if (deletedPfs.length >= 3) {
                result(
                    "Prefetch Files Mass Deleted [[" + deletedPfs.length + " .pf files]] — Anti-Forensic [PersAF]",
                    severe
                );
                log("[PersAF] prefetch mass delete: " + deletedPfs.length + " files @ " +
                    new Date((entry.timestamp || 0) * 1000).toISOString());
                reported.add(dk);
            }
        }
    }

    // USN Journal deletado (FSCTL_DELETE_USN_JOURNAL)
    // Aparece como rename/overwrite do próprio $UsnJrnl
    if ((lower.includes("$usnjrnl") || lower.includes("usn journal")) && reason.includes("deleted")) {
        const dk = "usn_delete_" + entry.timestamp;
        if (!reported.has(dk)) {
            result(
                "USN Journal Deleted — Forensic Timeline Destroyed [PersAF]",
                severe
            );
            log("[PersAF] USN journal deleted: " + entry.path + " | ts: " +
                new Date((entry.timestamp || 0) * 1000).toISOString());
            reported.add(dk);
        }
    }
}

// 4b. WER Report deletado/limpo (toolkit limpa crash reports)
for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > WINDOW_7D) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();

    if ((lower.includes("reportqueue") || lower.includes("reportarchive")) &&
        lower.includes("/wer/") && reason.includes("deleted")) {
        const dk = "wer_delete_" + entry.timestamp;
        if (!reported.has(dk)) {
            result(
                "WER Crash Report Deleted — Anti-Forensic Indicator [PersAF]",
                warning
            );
            log("[PersAF] WER deleted: " + entry.path + " | ts: " +
                new Date((entry.timestamp || 0) * 1000).toISOString());
            reported.add(dk);
        }
    }
}

// ---------------------------------------------------------------
// 5. EVENTO 7045 — Novo serviço instalado (possível driver BYOVD)
// ---------------------------------------------------------------
log("[PersAF] Verificando event log por instalação de serviço...");

const sysEvents = events("system") || [];
for (let i = 0; i < sysEvents.length; i++) {
    const ev = sysEvents[i];
    if (ev.event_id !== 7045) continue; // New Service Installed
    if (now - (ev.timestamp || 0) > 86400 * 7) continue;

    const msg   = (ev.message || "").toLowerCase();
    const isUser = msg.includes("/users/") || msg.includes("/temp/") ||
                   msg.includes("/appdata/") || msg.includes("/downloads/");

    const dk = "svc7045_" + ev.timestamp;
    if (reported.has(dk)) continue;

    if (isUser) {
        result(
            "New Service Installed from User Path [[Event 7045]] — Possible BYOVD Driver [PersAF]",
            severe
        );
    } else {
        result(
            "New Service Installed [[Event 7045]] [PersAF]",
            warning
        );
    }
    log("[PersAF] Event 7045: " + (ev.message || "").substring(0, 300));
    reported.add(dk);
}

// ---------------------------------------------------------------
// 6. JUMP LISTS — limpeza de Recent files
//    Toolkit limpa AutomaticDestinations para remover evidência de uso
// ---------------------------------------------------------------
log("[PersAF] Verificando limpeza de Jump Lists...");

for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > 86400 * 3) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();

    if (lower.includes("automaticdestinations") &&
        (reason.includes("deleted") || reason.includes("data_overwrite"))) {
        const dk = "jl_" + entry.timestamp;
        if (!reported.has(dk)) {
            result(
                "Jump Lists Cleaned [[AutomaticDestinations]] — Anti-Forensic [PersAF]",
                warning
            );
            log("[PersAF] jump list clean: " + entry.path + " | reason: " + entry.reason);
            reported.add(dk);
        }
    }
}

log("[PersAF] Persistence + anti-forensic check concluído. Reports: " + reported.size);
