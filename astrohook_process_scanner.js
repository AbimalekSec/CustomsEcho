// ============================================================
// CUSTOM: astrohook_process_scanner
// TAG: [Astro]
// Detecta Astrohook bypass loader e Leviathan Bypass V2 ativos
// em memória de processo via strings confirmadas em análise estática.
//
// FONTES: Análise dos arquivos bypassdo.fsx, exu.fsx, k534gfd.fsx,
//         Ng4kfg.fsx, fodasse.fsx, leviathan.fsx do repo
//         github.com/hugoleitevitor-cyber/aaaaaaaaaaaaaaa
// ============================================================

if (platform !== "windows") return;

// ---------------------------------------------------------------
// WHITELIST — processos que NUNCA devem ser escaneados
// ---------------------------------------------------------------
const WHITELIST = [
    "fivem_gtaprocess", "fivem_b", "redm_gtaprocess",
    "redm_rosservice", "redm_roslauncher", "parsecd",
    "echo-", "msmpeng", "windefend", "msseces",
    // buscas de texto indexam disco inteiro
    "searchfilterhost", "searchprotocolhost",
    // processos do sistema
    "registry", "smss", "csrss", "wininit", "services"
];

function isWhitelisted(name) {
    const lower = name.toLowerCase();
    return WHITELIST.some(w => lower.includes(w));
}

// ---------------------------------------------------------------
// GRUPOS DE STRINGS — organizados por família e severidade
// ---------------------------------------------------------------

// Grupo 1: Identidade hardcoded (1 hit = severe)
const IDENTITY_STRINGS = [
    "astrohook",
    "bypass mta",
    "LEVIATHAN BYPASS V2",
    "hugoleitevitor-cyber",
    "[EXEC] Cheat rodando!",
    "[STUB] Criada",
    "downloadAndInject",
    "restartMSpaint",
    "pyayload.bin",
    "[inject] pid="
];

// Grupo 2: APIs de injeção + debug strings do Leviathan (2+ = severe)
const INJECTION_STRINGS = [
    "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory",
    "NtProtectVirtualMemory",
    "NtFreeVirtualMemory",
    "NtTerminateThread",
    "NtSetInformationThread",
    "NtQuerySystemInformation",
    "CreateRemoteThread",
    "VirtualAllocEx",
    "WriteProcessMemory"
];

// Grupo 3: AMSI bypass + loader .NET (2+ = warning, 3+ = severe)
const BYPASS_STRINGS = [
    "AmsiScanBuffer",
    "AmsiInitialize",
    "AmsiOpenSession",
    "Assembly.Load",
    "EntryPoint.Invoke",
    "DownloadData",
    "GetByteArrayAsync",
    "VirtualProtect"
];

// Grupo 4: Cleanup / anti-forensic do Leviathan
const CLEANUP_STRINGS = [
    "[CLEAN] Headers zerados",
    "[CLEAN] Memoria liberada",
    "[CLEAN] Handles fechadas",
    "[CLEAN] Threads ocultadas",
    "HideFromDebugger",
    "HideFromKernel",
    "LIMPANDO VESTIGIOS",
    "LIMPEZA COMPLETA"
];

// ---------------------------------------------------------------
// PROCESSOS DO SISTEMA — threshold diferenciado
// ---------------------------------------------------------------
const SYSTEM_PROCESS_NAMES = [
    "svchost", "lsass", "csrss", "winlogon", "dwm",
    "explorer", "services", "wininit", "smss", "taskhostw",
    "runtimebroker", "sihost", "fontdrvhost"
];

function isSystemProcess(name) {
    const lower = name.toLowerCase();
    return SYSTEM_PROCESS_NAMES.some(s => lower.includes(s));
}

// ---------------------------------------------------------------
// SCAN INDIVIDUAL DE PROCESSO
// ---------------------------------------------------------------
const MAX_WORKERS = 20;
const scanned = new Set();

async function scanProcess(pid) {
    if (pid === 0 || pid === 4) return;
    if (scanned.has(pid)) return;
    scanned.add(pid);

    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelisted(info.name)) return;

    const procName = info.name.toLowerCase();
    const isSys = isSystemProcess(procName);

    // Varredura de cada grupo
    let foundIdentity   = [];
    let foundInjection  = [];
    let foundBypass     = [];
    let foundCleanup    = [];

    try { foundIdentity  = strings([pid], IDENTITY_STRINGS,  true) || []; } catch(e) {}
    try { foundInjection = strings([pid], INJECTION_STRINGS, true) || []; } catch(e) {}
    try { foundBypass    = strings([pid], BYPASS_STRINGS,    true) || []; } catch(e) {}
    try { foundCleanup   = strings([pid], CLEANUP_STRINGS,   true) || []; } catch(e) {}

    const totalHits = foundIdentity.length + foundInjection.length +
                      foundBypass.length + foundCleanup.length;

    if (totalHits === 0) return;

    // --- REGRAS DE DISPARO ---

    // Identity: 1 hit = always severe (strings muito específicas)
    if (foundIdentity.length >= 1) {
        result(
            "Astrohook/Leviathan Identity String in [[" + info.name + "]] [Astro]",
            severe
        );
        log("[Astro] PID: " + pid + " | Identity hits: " + foundIdentity.join(", "));
    }

    // Injection APIs: 1 em proc de sistema = severe; 3+ em qualquer = severe; 1-2 normal = warning
    if (foundInjection.length >= 1) {
        if (isSys || foundInjection.length >= 3) {
            result(
                "Injection APIs in [[" + info.name + "]] [" + foundInjection.length + " APIs] [Astro]",
                severe
            );
        } else {
            result(
                "Injection APIs Detected in [[" + info.name + "]] [Astro]",
                warning
            );
        }
        log("[Astro] PID: " + pid + " | Injection APIs: " + foundInjection.join(", "));
    }

    // AMSI bypass: 3+ = severe, 1-2 = warning
    if (foundBypass.length >= 3) {
        result(
            "AMSI Bypass Pattern in [[" + info.name + "]] [" + foundBypass.length + " hits] [Astro]",
            severe
        );
        log("[Astro] PID: " + pid + " | Bypass strings: " + foundBypass.join(", "));
    } else if (foundBypass.length >= 1 && foundIdentity.length === 0) {
        result(
            "AMSI Bypass String in [[" + info.name + "]] [Astro]",
            warning
        );
        log("[Astro] PID: " + pid + " | Bypass: " + foundBypass.join(", "));
    }

    // Cleanup strings: 2+ = severe (anti-forense ativo em processo)
    if (foundCleanup.length >= 2) {
        result(
            "Anti-Forensic Cleanup in [[" + info.name + "]] [" + foundCleanup.length + " hits] [Astro]",
            severe
        );
        log("[Astro] PID: " + pid + " | Cleanup: " + foundCleanup.join(", "));
    }

    // Correlação: hits em múltiplos grupos = confirmação extra
    let groupsHit = 0;
    if (foundIdentity.length > 0)  groupsHit++;
    if (foundInjection.length > 0) groupsHit++;
    if (foundBypass.length > 0)    groupsHit++;
    if (foundCleanup.length > 0)   groupsHit++;

    if (groupsHit >= 3 && totalHits >= 4) {
        result(
            "High-Confidence Bypass Loader [[" + info.name + "]] [" + totalHits + " total IOCs] [Astro]",
            severe
        );
        log("[Astro] PID: " + pid + " | Grupos: " + groupsHit + " | Total IOCs: " + totalHits);
    }

    // Conexão na porta usada pelo Leviathan (payload download ativo)
    if (info.connections && info.connections.length > 0) {
        for (let c = 0; c < info.connections.length; c++) {
            const conn = info.connections[c];
            const raddr = (conn.raddr || "").toLowerCase();
            if (raddr.includes("github") || raddr.includes("raw.githubusercontent")) {
                if (totalHits > 0) {
                    result(
                        "Active GitHub C2 Connection in [[" + info.name + "]] [Astro]",
                        severe
                    );
                    log("[Astro] PID: " + pid + " | C2: " + conn.raddr + " state: " + conn.state);
                }
            }
        }
    }
}

// ---------------------------------------------------------------
// PARALELISMO — 20 workers para não exceder timeout de 1 hora
// ---------------------------------------------------------------
async function scanParallel(pids) {
    const unique = [...new Set(pids)];
    const workers = [];
    for (let i = 0; i < MAX_WORKERS && i < unique.length; i++) {
        workers.push((async () => {
            for (let j = i; j < unique.length; j += MAX_WORKERS) {
                await scanProcess(unique[j]);
            }
        })());
    }
    await Promise.all(workers);
}

// ---------------------------------------------------------------
// ENTRY POINT
// ---------------------------------------------------------------
const allPids = (processIDs("*") || []).filter(p => p !== 0 && p !== 4);
log("[Astro] Total de PIDs para scan: " + allPids.length);

scanParallel(allPids);
