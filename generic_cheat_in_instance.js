// ============================================================
// CUSTOM: generic_cheat_in_instance
// TAG: [GCI]
// Generic Cheat In Instance — detecta payload injetado em processo
// legítimo (Discord, mspaint, dotnet, fsharp) sem precisar conhecer
// o nome do cheat específico.
//
// Detecta comportamentos confirmados em análise do toolkit:
//  1. Discord com APIs de injeção em memória (Leviathan V2)
//  2. mspaint.exe com strings suspeitas (usado como carrier/cleaner)
//  3. dotnet.exe / fsharp.exe com AMSI bypass ativo
//  4. Qualquer processo com HideFromDebugger threads + strings de bypass
//  5. Processo com conexão ativa para GitHub C2 + strings de bypass
//  6. Sleep stub pattern: processo com função Sleep patchada para loop
//
// BASEADO EM: leviathan.fsx (injeção no Discord + sleep stub + cleanup)
// ============================================================

if (platform !== "windows") return;

// ---------------------------------------------------------------
// WHITELIST
// ---------------------------------------------------------------
const WHITELIST = [
    "fivem_gtaprocess", "fivem_b", "redm_", "parsecd", "echo-",
    "msmpeng", "windefend", "msseces",
    "searchfilterhost", "searchprotocolhost"
];

function isWhitelisted(name) {
    const lower = name.toLowerCase();
    return WHITELIST.some(w => lower.includes(w));
}

// ---------------------------------------------------------------
// CARRIERS LEGÍTIMOS QUE SÃO ALVO DE INJEÇÃO
// Confirmados por análise: Discord (Leviathan), mspaint (Astrohook cleaner)
// ---------------------------------------------------------------
const KNOWN_CARRIERS = [
    "discord", "mspaint", "dotnet", "fsharp",
    "notepad", "explorer", "svchost", "taskmgr",
    "rundll32", "regsvr32", "msbuild", "csc",
    "installutil", "wscript", "cscript", "powershell", "pwsh"
];

function isKnownCarrier(name) {
    const lower = name.toLowerCase();
    return KNOWN_CARRIERS.some(c => lower.includes(c));
}

// ---------------------------------------------------------------
// STRINGS DE INJEÇÃO — APIs usadas pelo Leviathan e Astrohook
// ---------------------------------------------------------------
const INJECTION_APIS = [
    "NtAllocateVirtualMemory", "NtWriteVirtualMemory",
    "NtProtectVirtualMemory", "NtFreeVirtualMemory",
    "VirtualAllocEx", "WriteProcessMemory",
    "CreateRemoteThread", "NtCreateThreadEx"
];

// ---------------------------------------------------------------
// STRINGS DE BYPASS / AMSI — indicam loader ativo
// ---------------------------------------------------------------
const AMSI_STRINGS = [
    "AmsiScanBuffer", "AmsiInitialize", "AmsiOpenSession",
    "amsiInitFailed", "AmsiUtils"
];

// ---------------------------------------------------------------
// STRINGS DO ASTROHOOK / LEVIATHAN (identidade) — 1 hit = severe
// ---------------------------------------------------------------
const IDENTITY_STRINGS = [
    "astrohook", "bypass mta", "LEVIATHAN BYPASS V2",
    "hugoleitevitor-cyber", "[EXEC] Cheat rodando!",
    "[STUB] Criada", "pyayload.bin", "[inject] pid=",
    "downloadAndInject", "restartMSpaint",
    "LIMPANDO VESTIGIOS", "HideFromDebugger", "HideFromKernel"
];

// ---------------------------------------------------------------
// STRINGS GENÉRICAS DE CHEAT (para o generic)
// ---------------------------------------------------------------
const GENERIC_CHEAT_STRINGS = [
    // FiveM cheats gerais
    "silentEnabled", "silent_enabled", "aimbot_enabled",
    "Aimbot Settings", "Bone Aimbot", "Rage Aimbot",
    "aimbot_smoothing", "Show Aimbot FOV",
    "##Aimbot", "Enabled##Aimbot", "Draw##AimbotBone",
    "Skeleton Color", "players_skeleton_color",
    "Box ESP", "##ESP",
    "No Recoil", "Triggerbot", "Godmode Bind",
    "bypassinternal", "bypassexternal",
    "imgui_impl_dx11", "imgui_impl_win32",
    "ManualMap", "InjectShellcode", "ReflectiveDll",
    "AmsiScanBuffer", "amsiInitFailed", "EtwEventWrite",
    "keyauth.win", "keyauth.cc", "skript.gg", "licenseauth.cloud",
    "flex Bypass", "rdma fivem", "Fivem-External",
    // Leviathan/Astrohook específicos
    "astrohook", "bypass mta", "LEVIATHAN BYPASS V2",
    "hugoleitevitor-cyber", "pyayload.bin"
];

// ---------------------------------------------------------------
// GITHUB C2 DOMAINS
// ---------------------------------------------------------------
const C2_DOMAINS = [
    "hugoleitevitor-cyber", "github.com/hugoleit",
    "raw.githubusercontent.com", "vendetta1533",
    "quebrocamabox"
];

// ---------------------------------------------------------------
// SCAN DE PROCESSO
// ---------------------------------------------------------------
const MAX_WORKERS = 20;
const reported    = new Set();

async function scanProcess(pid) {
    if (pid === 0 || pid === 4) return;

    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelisted(info.name)) return;

    const procName  = info.name.toLowerCase();
    const isCarrier = isKnownCarrier(procName);
    const title     = (info.window_title || "").toLowerCase();

    // ---- 1. Identidade hardcoded — sempre severe ----
    let foundIdentity = [];
    try { foundIdentity = strings([pid], IDENTITY_STRINGS, true) || []; } catch(e) {}

    if (foundIdentity.length > 0) {
        result(
            "Bypass Identity String in [[" + info.name + "]] [GCI]",
            severe
        );
        log("[GCI] identity in " + info.name + " PID " + pid + ": " + foundIdentity.join(", "));
    }

    // ---- 2. Cheats genéricos em processo legítimo ----
    let foundCheat = [];
    try { foundCheat = strings([pid], GENERIC_CHEAT_STRINGS, false) || []; } catch(e) {}

    if (foundCheat.length > 0) {
        // Carriers legítimos: exigir mais de 1 hit para não FP
        // Processos de sistema: 1 hit já é severe
        const isSys = ["svchost", "lsass", "csrss", "winlogon", "dwm",
                        "services", "smss"].some(s => procName.includes(s));

        if (isSys) {
            result(
                "Cheat String in System Process [[" + info.name + "]] [" + foundCheat[0] + "] [GCI]",
                severe
            );
            log("[GCI] system proc cheat: " + info.name + " PID " + pid + " | " + foundCheat.join(", "));
        } else if (foundCheat.length >= 2) {
            result(
                "Generic Cheat Injected in [[" + info.name + "]] [" + foundCheat.length + " strings] [GCI]",
                severe
            );
            log("[GCI] cheat in " + info.name + " PID " + pid + ": " + foundCheat.join(", "));
        } else {
            result(
                "Cheat String Detected in [[" + info.name + "]] [" + foundCheat[0] + "] [GCI]",
                warning
            );
            log("[GCI] cheat string in " + info.name + " PID " + pid + ": " + foundCheat[0]);
        }
    }

    // ---- 3. APIs de injeção em carrier legítimo ----
    if (isCarrier) {
        let foundInj = [];
        try { foundInj = strings([pid], INJECTION_APIS, true) || []; } catch(e) {}

        if (foundInj.length >= 2) {
            result(
                "Injection APIs in Carrier [[" + info.name + "]] [" + foundInj.length + " APIs] [GCI]",
                severe
            );
            log("[GCI] injection APIs in " + info.name + " PID " + pid + ": " + foundInj.join(", "));
        }
    }

    // ---- 4. AMSI bypass ativo em processo não-compilador ----
    const isCompiler = ["csc", "msbuild", "dotnet", "fsharp"].some(c => procName.includes(c));
    if (!isCompiler) {
        let foundAmsi = [];
        try { foundAmsi = strings([pid], AMSI_STRINGS, true) || []; } catch(e) {}

        if (foundAmsi.length >= 2) {
            result(
                "AMSI Bypass Active in [[" + info.name + "]] [" + foundAmsi.length + " strings] [GCI]",
                severe
            );
            log("[GCI] AMSI in " + info.name + " PID " + pid + ": " + foundAmsi.join(", "));
        }
    }

    // ---- 5. Conexão ativa para GitHub C2 com IOCs presentes ----
    if (info.connections && info.connections.length > 0) {
        for (let c = 0; c < info.connections.length; c++) {
            const conn   = info.connections[c];
            const raddr  = (conn.raddr || "").toLowerCase();
            const isC2   = C2_DOMAINS.some(d => raddr.includes(d));
            const isLive = (conn.state || "").toUpperCase() === "ESTABLISHED";

            if (isC2 && isLive) {
                const hasIocs = foundCheat.length > 0 || foundIdentity.length > 0;
                const sev2    = hasIocs ? severe : warning;
                result(
                    "Active C2 Connection [[" + info.name + "]] → [[" + conn.raddr + "]] [GCI]",
                    sev2
                );
                log("[GCI] C2 conn: " + info.name + " PID " + pid + " → " + conn.raddr);
            }
        }
    }

    // ---- 6. Discord especificamente — Leviathan injeta aqui ----
    if (procName.includes("discord")) {
        // Discord com APIs de injeção = injetor rodando DENTRO do discord
        let foundInj = [];
        try { foundInj = strings([pid], INJECTION_APIS, true) || []; } catch(e) {}

        if (foundInj.length >= 1) {
            result(
                "Injection API Found in Discord [[" + info.name + "]] PID: " + pid + " [GCI]",
                severe
            );
            log("[GCI] Discord injection: PID " + pid + " | APIs: " + foundInj.join(", "));
        }

        // Discord com threads hide = Leviathan cleanup ativo
        let foundHide = [];
        try {
            foundHide = strings([pid], ["NtSetInformationThread", "HideFromDebugger"], true) || [];
        } catch(e) {}

        if (foundHide.length > 0) {
            result(
                "Thread HideFromDebugger in Discord [[PID: " + pid + "]] — Leviathan Cleanup [GCI]",
                severe
            );
            log("[GCI] Discord HideFromDebugger: PID " + pid + " | " + foundHide.join(", "));
        }
    }

    // ---- 7. mspaint.exe — usado como carrier/cleaner do Astrohook ----
    if (procName.includes("mspaint")) {
        let foundAny = [];
        try {
            foundAny = strings([pid], [
                ...IDENTITY_STRINGS, ...AMSI_STRINGS,
                "Assembly.Load", "VirtualProtect"
            ], false) || [];
        } catch(e) {}

        if (foundAny.length >= 1) {
            result(
                "Astrohook Carrier Activity in mspaint.exe [[PID: " + pid + "]] [GCI]",
                severe
            );
            log("[GCI] mspaint carrier: PID " + pid + " | " + foundAny.join(", "));
        }
    }
}

// ---------------------------------------------------------------
// PARALELISMO
// ---------------------------------------------------------------
async function scanParallel(pids) {
    const unique  = [...new Set(pids)];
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
log("[GCI] Iniciando Generic Cheat In Instance scan. PIDs: " + allPids.length);

scanParallel(allPids);
