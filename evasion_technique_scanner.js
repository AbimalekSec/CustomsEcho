// ============================================================
// CUSTOM: evasion_technique_scanner
// TAG: [Evasao]
// Detecta TÉCNICAS DE EVASÃO ativas ou com rastro:
//
// 1. AMSI Patch ativo em memória
//    → VirtualProtect em amsi.dll → bytes B8 57 00 07 80 C3
//    → Detectável: strings "AmsiScanBuffer" + "VirtualProtect" no mesmo processo
//
// 2. Console Stealth (WS_EX_TOOLWINDOW + SW_HIDE)
//    → Astrohook esconde console da taskbar
//    → Detectável: processo sem window_title rodando .NET/F#
//
// 3. ETW/EventLog Disable
//    → Processo com EventWrite/EventWriteTransfer + VirtualProtect
//    → Indica patch de ETW (cega telemetria)
//
// 4. NtSetInformationThread HideFromDebugger (0x11) / HideFromKernel (0x12)
//    → Threads invisíveis para debuggers e kernel
//    → Leviathan aplica em threads do Discord após injeção
//
// 5. Process Spoofing / PPID Spoofing
//    → Processo filho com PPID falsificado (ex: Discord como filho do explorer)
//    → Detectável: start_time inconsistente com parent
//
// 6. Serviços de telemetria desabilitados
//    → PcaSvc, DPS, SysMain parados = fontes de detecção cegas
//    → Astrohook toolkit desabilita para reduzir rastros
//
// 7. Empty console title
//    → Console.Title = "" é padrão hardcoded do Astrohook
//    → Processo .NET com título vazio + janela oculta = loader stealth
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// WHITELIST
// ---------------------------------------------------------------
const WLIST_EVASION = [
    "fivem_gtaprocess", "fivem_b", "redm_", "parsecd", "echo-",
    "msmpeng", "windefend", "antimalware", "msseces",
    "searchfilterhost", "searchprotocolhost",
    // processos do sistema que legit usam VirtualProtect
    "smss", "csrss", "wininit", "lsass", "services", "svchost",
    // Dev tools que intencionalmente usam essas APIs
    "devenv", "vshost", "rider", "jetbrains"
];

function isWhitelistedEvasion(name) {
    const lower = name.toLowerCase();
    return WLIST_EVASION.some(w => lower.includes(w));
}

// ---------------------------------------------------------------
// 1. AMSI PATCH ATIVO EM MEMÓRIA
//    Detecta o padrão: processo com amsi.dll carregado +
//    strings de patch + VirtualProtect = AMSI neutralizado
// ---------------------------------------------------------------
log("[Evasao] Verificando AMSI patch em memória...");

const amsiPatchStrings = [
    "AmsiScanBuffer", "AmsiInitialize", "AmsiOpenSession",
    "AmsiCloseSession", "AmsiScanString", "amsi.dll",
    "VirtualProtect", "GetProcAddress", "LoadLibrary"
];

const allPids = (processIDs("*") || []).filter(p => p !== 0 && p !== 4);

async function checkAmsiPatch(pid) {
    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelistedEvasion(info.name)) return;

    const pname = info.name.toLowerCase();

    // Só processos .NET, scripts, ou shells (onde AMSI patch é relevante)
    const isDotNet = pname.includes("dotnet") || pname.includes("fsharp") ||
                     pname.includes("powershell") || pname.includes("pwsh") ||
                     pname.includes("csc") || pname.includes("msbuild") ||
                     pname.includes("installutil") || pname.includes("wscript") ||
                     pname.includes("cscript");

    if (!isDotNet) return;

    let found = [];
    try { found = strings([pid], amsiPatchStrings, true) || []; } catch(e) { return; }

    // Critério: tem amsi.dll + pelo menos 2 funções AMSI + VirtualProtect
    const hasAmsiDll = found.includes("amsi.dll");
    const amsiCount  = found.filter(s => s.startsWith("Amsi")).length;
    const hasVP      = found.includes("VirtualProtect");
    const hasGPA     = found.includes("GetProcAddress");

    if (hasAmsiDll && amsiCount >= 2 && hasVP && hasGPA) {
        result(
            "AMSI Patch Active in [[" + info.name + "]] [" + amsiCount + " AMSI funcs + VirtualProtect] [Evasao]",
            severe
        );
        log("[Evasao] AMSI patch PID " + pid + " | " + info.name + " | funcs: " + found.filter(s => s.startsWith("Amsi")).join(", "));
    } else if (hasAmsiDll && amsiCount >= 1 && hasVP) {
        result(
            "Possible AMSI Patch in [[" + info.name + "]] [Evasao]",
            warning
        );
        log("[Evasao] possible AMSI patch PID " + pid + " | " + info.name);
    }
}

// ---------------------------------------------------------------
// 2. ETW PATCH / EVENTLOG DESABILITADO EM MEMÓRIA
//    EventWriteTransfer patchado = telemetria cega
// ---------------------------------------------------------------
async function checkEtwPatch(pid) {
    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelistedEvasion(info.name)) return;

    const pname = info.name.toLowerCase();
    if (!pname.includes("powershell") && !pname.includes("dotnet") &&
        !pname.includes("fsharp") && !pname.includes("wscript") &&
        !pname.includes("cscript") && !pname.includes("pwsh")) return;

    let found = [];
    try {
        found = strings([pid], [
            "EtwEventWrite", "EtwEventWriteTransfer",
            "NtTraceControl", "EventWrite",
            "AdvancedETW", "wevtutil"
        ], false) || [];
    } catch(e) { return; }

    if (found.length >= 2) {
        result(
            "ETW Patch Strings in [[" + info.name + "]] [" + found.join(", ") + "] [Evasao]",
            severe
        );
        log("[Evasao] ETW patch PID " + pid + " | " + info.name + " | " + found.join(", "));
    }
}

// ---------------------------------------------------------------
// 3. HIDEDEBUGGER THREAD + PROCESSO
// ---------------------------------------------------------------
async function checkHideDebugger(pid) {
    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelistedEvasion(info.name)) return;

    let found = [];
    try {
        found = strings([pid], [
            "NtSetInformationThread",
            "ThreadHideFromDebugger",
            "HideFromDebugger",
            "HideFromKernel",
            "BeingDebugged",
            "NtQueryInformationProcess"
        ], false) || [];
    } catch(e) { return; }

    const hasHide  = found.some(s => s.toLowerCase().includes("hide"));
    const hasNtSIT = found.includes("NtSetInformationThread");

    if (hasHide && hasNtSIT) {
        result(
            "HideFromDebugger Evasion in [[" + info.name + "]] [Evasao]",
            severe
        );
        log("[Evasao] HideFromDebugger PID " + pid + " | " + info.name + " | " + found.join(", "));
    } else if (found.length >= 2) {
        result(
            "Anti-Debug Pattern in [[" + info.name + "]] [Evasao]",
            warning
        );
        log("[Evasao] anti-debug PID " + pid + " | " + info.name + " | " + found.join(", "));
    }
}

// ---------------------------------------------------------------
// 4. CONSOLE TITLE VAZIO + PROCESSO .NET
//    Console.Title = "" é hardcoded no Astrohook para stealth
// ---------------------------------------------------------------
log("[Evasao] Verificando processos com console vazio (stealth)...");

async function checkStealthConsole(pid) {
    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelistedEvasion(info.name)) return;

    const pname    = info.name.toLowerCase();
    const title    = info.window_title || "";
    const startAge = now - (info.start_time || 0);

    // Processo .NET/script com título EXATAMENTE vazio e rodando há menos de 2h
    const isDotNet = pname.includes("dotnet") || pname.includes("fsharp") ||
                     pname.includes("pwsh") || pname.includes("powershell");

    if (!isDotNet) return;
    if (title !== "") return;     // tem título = não é o Astrohook stealth
    if (startAge > 7200) return;  // muito antigo = provavelmente não é o loader

    // Confirma com strings do Astrohook
    let foundId = [];
    try {
        foundId = strings([pid], [
            "astrohook", "bypass mta", "hugoleitevitor",
            "AmsiScanBuffer", "Assembly.Load", "WebClient", "HttpClient"
        ], false) || [];
    } catch(e) { return; }

    if (foundId.length >= 2) {
        result(
            "Stealth .NET Process [[" + info.name + "]] Empty Title + Bypass Strings [Evasao]",
            severe
        );
        log("[Evasao] stealth console PID " + pid + " | " + info.name + " | age: " + Math.round(startAge) + "s | " + foundId.join(", "));
    } else if (foundId.length === 1) {
        result(
            "Stealth .NET Process [[" + info.name + "]] Empty Title [Evasao]",
            warning
        );
        log("[Evasao] empty title .NET PID " + pid + " | " + info.name + " | age: " + Math.round(startAge) + "s");
    }
}

// ---------------------------------------------------------------
// 5. SERVIÇOS DE TELEMETRIA DESABILITADOS
//    PcaSvc/DPS/SysMain parados = fontes forenses cegas
//    toolkit Astrohook desabilita para reduzir rastros
// ---------------------------------------------------------------
log("[Evasao] Verificando serviços de telemetria...");

const TELEMETRY_SERVICES = [
    { name: "PcaSvc",    desc: "Program Compatibility Assistant",  impact: "pcaClient() retorna vazio" },
    { name: "DPS",       desc: "Diagnostic Policy Service",        impact: "dps() retorna vazio" },
    { name: "SysMain",   desc: "Superfetch",                       impact: "prefetch desatualizado" },
    { name: "DiagTrack", desc: "Connected User Experiences",       impact: "telemetria Microsoft" },
    { name: "WinRM",     desc: "Windows Remote Management",        impact: "remediação remota" },
    { name: "EventLog",  desc: "Windows Event Log",                impact: "events() retorna vazio — CRÍTICO" }
];

for (let s = 0; s < TELEMETRY_SERVICES.length; s++) {
    const svc = TELEMETRY_SERVICES[s];
    let info;
    try { info = serviceInfo(svc.name); } catch(e) { continue; }

    if (!info) {
        // Serviço não encontrado = pode ter sido removido (mais suspeito que parado)
        if (svc.name === "EventLog") {
            result(
                "EventLog Service Not Found — Critical Forensic Source Missing [Evasao]",
                severe
            );
        }
        continue;
    }

    const state = String(info.state || "").toUpperCase().trim();
    const isRunning = state === "4" || state === "RUNNING" || state === "STARTED";

    if (!isRunning) {
        const sevLevel = (svc.name === "EventLog" || svc.name === "PcaSvc") ? severe : warning;
        result(
            "Telemetry Service Stopped [[" + svc.name + "]] — " + svc.impact + " [Evasao]",
            sevLevel
        );
        log("[Evasao] service stopped: " + svc.name + " | state: " + state + " | " + svc.desc);
    } else {
        log("[Evasao] service OK: " + svc.name + " (" + state + ")");
    }
}

// ---------------------------------------------------------------
// 6. EVENT LOG — sinais de limpeza e manipulação
//    Toolkit Astrohook usa AdvancedETW.h para desabilitar EventLog
// ---------------------------------------------------------------
log("[Evasao] Verificando event logs por sinais de evasão...");

const sysEvts = events("system") || [];
const secEvts = events("security") || [];
const appEvts = events("application") || [];

// IDs críticos de limpeza
const CLEAR_IDS = {
    104:  "System Log Cleared",
    1102: "Security Audit Log Cleared",
    1100: "Event Log Service Shutdown"
};

for (const evts of [sysEvts, secEvts]) {
    for (let i = 0; i < evts.length; i++) {
        const ev = evts[i];
        if (!CLEAR_IDS[ev.event_id]) continue;
        if (now - (ev.timestamp || 0) > 86400 * 7) continue; // últimos 7 dias

        const dk = "evt_" + ev.event_id + "_" + ev.timestamp;
        if (reported.has(dk)) continue;

        result(
            "Event Log Cleared [[" + CLEAR_IDS[ev.event_id] + "]] — Anti-Forensic Evasion [Evasao]",
            severe
        );
        log("[Evasao] event cleared: ID " + ev.event_id + " @ " + new Date((ev.timestamp || 0) * 1000).toISOString());
        reported.add(dk);
    }
}

// EventLog muito pequeno = possível limpeza recente
if (sysEvts.length === 0) {
    result(
        "System Event Log Empty — Critical: All Events Gone [Evasao]",
        severe
    );
} else if (sysEvts.length < 10) {
    result(
        "System Event Log Suspiciously Small [[" + sysEvts.length + " entries]] [Evasao]",
        warning
    );
}

// ---------------------------------------------------------------
// 7. AMCACHE / SHIMCACHE — rastro de processo com nome de evasão
//    Processo nomeado para se parecer com serviço legítimo do Windows
// ---------------------------------------------------------------
log("[Evasao] Verificando nomes de processo suspeitos no histórico...");

// Nomes usados para mascarar processo (confirmado em análise: ProcessSpoofing.h)
const SPOOF_NAMES = [
    "explorer.exe", "svchost.exe", "dwm.exe",
    "searchindexer.exe", "csrss.exe", "conhost.exe",
    "winlogon.exe", "lsass.exe", "taskhostw.exe"
];

// Combinação: nome de processo do sistema em pasta de usuário = spoofing
const amc = amcache() || [];
for (let i = 0; i < amc.length; i++) {
    const entry = amc[i];
    if (!entry?.path) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const fname  = lower.split("/").pop();
    const isSpoof = SPOOF_NAMES.includes(fname);
    const isUserPath = lower.includes("/users/") || lower.includes("/appdata/") ||
                       lower.includes("/temp/") || lower.includes("/programdata/");

    if (isSpoof && isUserPath) {
        const dk = lower + "|spoof";
        if (!reported.has(dk)) {
            result(
                "System Process Name in User Path [[" + entry.path + "]] — Process Spoofing [Evasao]",
                severe
            );
            log("[Evasao] spoof: " + entry.path + " | SHA1: " + (entry.sha1 || "?"));
            reported.add(dk);
        }
    }
}

// ---------------------------------------------------------------
// SCAN PARALELO DOS CHECKS
// ---------------------------------------------------------------
log("[Evasao] Iniciando scan paralelo de processos...");

const MAX_W = 20;
async function scanAllEvasion(pids) {
    const unique = [...new Set(pids)];
    const workers = [];
    for (let i = 0; i < MAX_W && i < unique.length; i++) {
        workers.push((async () => {
            for (let j = i; j < unique.length; j += MAX_W) {
                await checkAmsiPatch(unique[j]);
                await checkEtwPatch(unique[j]);
                await checkHideDebugger(unique[j]);
                await checkStealthConsole(unique[j]);
            }
        })());
    }
    await Promise.all(workers);
}

scanAllEvasion(allPids);
log("[Evasao] Scan de evasão concluído.");
