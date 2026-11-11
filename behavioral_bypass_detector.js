// ============================================================
// CUSTOM: behavioral_bypass_detector
// TAG: [BehaviorBypass]
//
// FILOSOFIA: Não detecta pelo NOME do arquivo — detecta pelo
// COMPORTAMENTO que o método de bypass deixa no sistema.
//
// Independente de como o arquivo se chama ou se já foi deletado,
// as MARCAS ESTRUTURAIS do método de bypass sempre ficam:
//
// [A] AMSI PATCH — toda vez que o bypass roda, ele neutraliza
//     o AMSI. Isso deixa rastros independente do nome:
//     → Processo .NET com VirtualProtect + amsi.dll ativo
//     → Bytes de patch detectáveis em qualquer processo infectado
//     → O patch B8 57 00 07 80 C3 é o único jeito de retornar
//       AMSI_RESULT_CLEAN sem a flag correta — assinatura universal
//
// [B] REFLECTIVE LOADING — Assembly.Load() de byte array
//     é o único jeito de carregar .NET sem tocar o disco.
//     Qualquer processo que combine isso com download = bypass:
//     → DownloadData/GetByteArrayAsync + Assembly.Load
//     → EntryPoint.Invoke sem arquivo em disco
//
// [C] LOLBIN CHAIN — csc.exe/InstallUtil.exe são SEMPRE os
//     mesmos LOLBINs, independente do payload. O padrão
//     /logfile= /LogToConsole=false é assinatura única do InstallUtil
//     sendo usado para bypass (nunca aparece em uso legítimo)
//
// [D] PROCESSO INVISÍVEL — WS_EX_TOOLWINDOW + SW_HIDE esconde
//     o console da taskbar. Qualquer processo .NET sem janela
//     E sem título E com APIs de download = loader stealth
//
// [E] INJEÇÃO VIA Nt* — o modelo de injeção sempre usa o mesmo
//     trio de syscalls. O processo que usa esse trio junto com
//     um processo alvo = injeção confirmada, sem importar nomes
//
// [F] PROCESSO .NET EFÊMERO — processo que carrega byte array
//     e termina em < 30s = execute-and-exit, padrão de loader
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// WHITELIST COMPORTAMENTAL
// Baseada em papel funcional, não em nome
// ---------------------------------------------------------------
const PROC_WHITELIST = [
    // Anticheat / scanner
    "fivem_gtaprocess", "fivem_b", "redm_gtaprocess", "redm_ros",
    "parsecd", "echo-",
    // Segurança Microsoft
    "msmpeng", "windefend", "msseces", "nissrv", "antimalware",
    // Indexação (scaneiam tudo = FP garantido)
    "searchfilterhost", "searchprotocolhost", "searchindexer",
    // Sistema (nunca devem ter bypass)
    "registry", "smss",
    // IDEs e compiladores legítimos em contexto de dev
    // (só whitelist se tiver em Program Files)
];

function isWhitelisted(name, path_) {
    const lower = name.toLowerCase();
    if (PROC_WHITELIST.some(w => lower.includes(w))) return true;

    // Dev tools só são whitelisted se rodando de Program Files
    const devTools = ["devenv", "rider", "code", "jetbrains", "msbuild", "csc"];
    if (devTools.some(d => lower.includes(d))) {
        const p = (path_ || "").toLowerCase().replace(/\\/g, "/");
        if (p.includes("/program files/") || p.includes("/program files (x86)/")) return true;
        // csc/msbuild fora de program files = suspeito
        return false;
    }

    return false;
}

// ---------------------------------------------------------------
// [A] AMSI PATCH — ASSINATURA COMPORTAMENTAL
// Detecta: qualquer processo .NET que combina LoadLibrary de amsi.dll
// + GetProcAddress de função AMSI + VirtualProtect = patch ativo.
// Não importa o nome do processo nem do arquivo fonte.
// ---------------------------------------------------------------
log("[BehaviorBypass] [A] Verificando AMSI patch comportamental...");

// Processos que têm runtime .NET ativo (onde AMSI patch é aplicável)
// Wildcard: qualquer processo .NET — o bootstrap do .NET carrega CLR
const dotnetHosts = [
    "dotnet", "fsharp", "powershell", "pwsh",
    "csc", "installutil", "msbuild", "regsvcs",
    "regasm", "wscript", "cscript", "mshta"
];

const amsiPatchCombo  = ["AmsiScanBuffer", "VirtualProtect", "GetProcAddress", "amsi.dll"];
const amsiFullCombo   = ["AmsiScanBuffer", "AmsiInitialize", "VirtualProtect", "GetProcAddress"];

async function checkAmsiPatchBehavior(pid) {
    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;

    const pname = info.name.toLowerCase();
    const isDotNet = dotnetHosts.some(h => pname.includes(h));
    if (!isDotNet) return;

    // Também aceita qualquer processo que carrega clr.dll (runtime .NET)
    const mods = info.modules || [];
    const hasCLR = mods.some(function(m) {
        const ml = (typeof m === "string" ? m : (m.name || "")).toLowerCase();
        return ml.includes("clr.dll") || ml.includes("coreclr.dll") || ml.includes("mscorwks");
    });
    if (!isDotNet && !hasCLR) return;

    if (isWhitelisted(info.name, "")) return;

    // Busca os dois combos
    let foundFull = [], foundBasic = [];
    try { foundFull  = strings([pid], amsiFullCombo,  true) || []; } catch(e) {}
    try { foundBasic = strings([pid], amsiPatchCombo, true) || []; } catch(e) {}

    // Critério comportamental: amsi.dll + pelo menos 2 funções AMSI + VirtualProtect
    const amsiCount = (foundFull.concat(foundBasic)).filter(s => s.toLowerCase().startsWith("amsi")).length;
    const hasVP     = foundFull.includes("VirtualProtect") || foundBasic.includes("VirtualProtect");
    const hasGPA    = foundFull.includes("GetProcAddress")  || foundBasic.includes("GetProcAddress");
    const hasAmsi   = (foundFull.concat(foundBasic)).some(s => s === "amsi.dll");

    if (hasAmsi && amsiCount >= 2 && hasVP && hasGPA) {
        result(
            "AMSI Patch Behavior [[" + info.name + "]] — AMSI neutralizado sem importar nome [BehaviorBypass]",
            severe
        );
        log("[BehaviorBypass][A] AMSI patch PID " + pid + " proc: " + info.name +
            " | amsi hits: " + amsiCount + " | VP: " + hasVP + " | GPA: " + hasGPA);
    } else if (amsiCount >= 1 && hasVP) {
        result(
            "Possible AMSI Manipulation [[" + info.name + "]] [BehaviorBypass]",
            warning
        );
        log("[BehaviorBypass][A] possible AMSI PID " + pid + " | " + info.name);
    }
}

// ---------------------------------------------------------------
// [B] REFLECTIVE LOADING — download + Assembly.Load em memória
// Sem importar nome: qualquer processo que baixa bytes e os
// carrega como assembly = comportamento de loader de bypass.
// É impossível que um app legítimo faça isso durante o FiveM.
// ---------------------------------------------------------------
log("[BehaviorBypass] [B] Verificando reflective loading...");

// O conjunto mínimo irrefutável: download + load em memória + invoke sem disco
const REFLECTIVE_COMBO = [
    ["Assembly.Load", "DownloadData"],
    ["Assembly.Load", "GetByteArrayAsync"],
    ["Assembly.Load", "WebClient"],
    ["Assembly.Load", "HttpClient"],
    ["EntryPoint.Invoke", "DownloadData"],
    ["EntryPoint.Invoke", "GetByteArrayAsync"],
];

async function checkReflectiveLoad(pid) {
    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelisted(info.name, "")) return;

    const pname  = info.name.toLowerCase();
    const isDotNet = dotnetHosts.some(h => pname.includes(h));
    if (!isDotNet) return;

    for (let c = 0; c < REFLECTIVE_COMBO.length; c++) {
        const combo = REFLECTIVE_COMBO[c];
        let found = [];
        try { found = strings([pid], combo, true) || []; } catch(e) { continue; }

        if (combo.every(s => found.includes(s))) {
            result(
                "Reflective Assembly Load via Download [[" + info.name + "]] — Loader sem disco [BehaviorBypass]",
                severe
            );
            log("[BehaviorBypass][B] reflective load PID " + pid + " | " + info.name +
                " | combo: " + combo.join(" + "));
            return; // um combo é suficiente
        }
    }
}

// ---------------------------------------------------------------
// [C] LOLBIN CHAIN — padrão de argumentos, não nome do payload
// O InstallUtil com /logfile= /LogToConsole=false é assinatura
// única de bypass — nunca aparece em uso legítimo de CI/CD
// no PC de um jogador.
// ---------------------------------------------------------------
log("[BehaviorBypass] [C] Verificando LOLBIN chain comportamental...");

// Strings que aparecem APENAS quando InstallUtil é usado como bypass
// (não aparecem em uso legítimo de deploy/CI)
const LOLBIN_BYPASS_STRINGS = [
    "/logfile=",           // argumento vazio = suprimir log
    "/LogToConsole=false", // suprimir output
    "RunInstaller",        // classe instaladora criada dinamicamente
    "System.Configuration.Install" // namespace do bypass
];

// Processo ativo de csc.exe / installutil.exe com esses args
const lolbinPids = [
    ...(processIDs("csc.exe") || []),
    ...(processIDs("installutil.exe") || []),
    ...(processIDs("InstallUtil.exe") || []),
    // Wildcards para cópias renomeadas não funcionam aqui,
    // mas o journal/prefetch cobre o rastro
];

for (let i = 0; i < lolbinPids.length; i++) {
    const pid = lolbinPids[i];
    if (pid === 0 || pid === 4) continue;

    let info;
    try { info = processInfo(pid); } catch(e) { continue; }
    if (!info) continue;

    let found = [];
    try { found = strings([pid], LOLBIN_BYPASS_STRINGS, true) || []; } catch(e) {}

    if (found.length >= 2) {
        result(
            "LOLBIN Bypass Chain Ativo [[" + info.name + "]] PID " + pid + " — InstallUtil como bypass [BehaviorBypass]",
            severe
        );
        log("[BehaviorBypass][C] LOLBIN ativo PID " + pid + " | " + found.join(", "));
    }
}

// ---------------------------------------------------------------
// [D] PROCESSO STEALTH — janela oculta + .NET + download ativo
// O WS_EX_TOOLWINDOW + SW_HIDE esconde a janela.
// Sintoma: process sem window_title + conexão ou strings de download
// ---------------------------------------------------------------
log("[BehaviorBypass] [D] Verificando processos stealth...");

async function checkStealthProcess(pid) {
    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelisted(info.name, "")) return;

    const pname  = info.name.toLowerCase();
    const isDotNet = dotnetHosts.some(h => pname.includes(h));
    if (!isDotNet) return;

    // Processo sem título de janela = oculto ou sem UI
    const title    = info.window_title || "";
    const startAge = now - (info.start_time || now);

    if (title !== "") return;      // tem título = não é o stealth loader
    if (startAge > 3600 * 4) return; // > 4h rodando = não é o loader temporário

    // Conexão de rede ativa = está baixando payload agora
    const hasConn = (info.connections || []).some(function(c) {
        return (c.state || "").toUpperCase() === "ESTABLISHED";
    });

    if (!hasConn) {
        // Sem conexão — verifica se tem strings de download em memória
        let found = [];
        try {
            found = strings([pid], ["DownloadData", "GetByteArrayAsync", "WebClient", "HttpClient"], false) || [];
        } catch(e) {}

        if (found.length === 0) return; // não tem comportamento de download
    }

    result(
        "Stealth .NET Process With Network Activity [[" + info.name + "]] — Loader sem janela visível [BehaviorBypass]",
        hasConn ? severe : warning
    );
    log("[BehaviorBypass][D] stealth proc PID " + pid + " | " + info.name +
        " | age: " + Math.round(startAge) + "s | conn: " + hasConn);
}

// ---------------------------------------------------------------
// [E] INJEÇÃO NT* — trio mínimo irrefutável
// NtAlloc + NtWrite + NtProtect em processo que NÃO é debugger
// É o único conjunto de calls que realiza injeção de memória.
// Independe completamente de qual processo ou qual payload.
// ---------------------------------------------------------------
log("[BehaviorBypass] [E] Verificando injeção Nt* comportamental...");

// Trio mínimo de injeção — todos os 3 presentes = injeção
const NT_INJECTION_TRIO = [
    "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory",
    "NtProtectVirtualMemory"
];

// Alternativas via kernel32 (mesma semântica)
const K32_INJECTION_TRIO = [
    "VirtualAllocEx",
    "WriteProcessMemory",
    "VirtualProtectEx"
];

// Context hijacking (sem criar thread nova — mais stealth)
const CONTEXT_HIJACK = [
    "SuspendThread",
    "SetThreadContext"
];

// Processos que legitimamente usam essas APIs
const INJECTION_API_WHITELIST = [
    "windbg", "x64dbg", "x32dbg", "ollydbg", "ida64", "ida32",
    "procexp", "procexp64", "processhacker", "vmwarewu"
];

function isDebugger(name) {
    const lower = name.toLowerCase();
    return INJECTION_API_WHITELIST.some(d => lower.includes(d));
}

async function checkInjectionBehavior(pid) {
    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelisted(info.name, "")) return;
    if (isDebugger(info.name)) return;

    const dk = "inj_" + pid;
    if (reported.has(dk)) return;

    // Testa Nt* trio
    let foundNt = [];
    try { foundNt = strings([pid], NT_INJECTION_TRIO, true) || []; } catch(e) {}
    const hasNtTrio = NT_INJECTION_TRIO.every(s => foundNt.includes(s));

    // Testa K32 trio
    let foundK32 = [];
    try { foundK32 = strings([pid], K32_INJECTION_TRIO, true) || []; } catch(e) {}
    const hasK32Trio = K32_INJECTION_TRIO.every(s => foundK32.includes(s));

    // Testa context hijacking
    let foundCtx = [];
    try { foundCtx = strings([pid], CONTEXT_HIJACK, true) || []; } catch(e) {}
    const hasCtxHijack = CONTEXT_HIJACK.every(s => foundCtx.includes(s));

    if (hasNtTrio || hasK32Trio || hasCtxHijack) {
        const method = hasNtTrio ? "Nt* syscalls" :
                       hasK32Trio ? "K32 VirtualAllocEx" : "Thread Context Hijack";
        result(
            "Memory Injection Behavior [[" + info.name + "]] via [[" + method + "]] [BehaviorBypass]",
            severe
        );
        log("[BehaviorBypass][E] injection PID " + pid + " | " + info.name + " | method: " + method);
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// [F] COMPORTAMENTO FORENSE — marcas no journal sem nome
// O MÉTODO sempre deixa estas marcas, independente do nome:
//   → Arquivo criado em Temp + deletado em < 5 minutos
//     (instaladores legítimos ficam por mais tempo)
//   → Arquivo com extensão executável criado em path de usuário
//     e deletado logo após (execute-and-erase)
//   → .NET assembly (MZ + .NET header) criado em Temp
// ---------------------------------------------------------------
log("[BehaviorBypass] [F] Verificando padrão de execute-and-erase no journal...");

const journalEntries = journal() || [];
const WINDOW_24H = 86400;

// Agrupa por path para ver o ciclo de vida do arquivo
const pathLifecycle = {};

for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > WINDOW_24H) continue;

    const key = entry.path.toLowerCase().replace(/\\/g, "/");
    if (!pathLifecycle[key]) pathLifecycle[key] = { path: entry.path, events: [] };
    pathLifecycle[key].events.push({
        reason: String(entry.reason || "").toLowerCase(),
        ts: entry.timestamp || 0
    });
}

for (const key in pathLifecycle) {
    const lc    = pathLifecycle[key];
    const evts  = lc.events;
    const lower = key;

    // Só analisa paths suspeitos (Temp, AppData, User folders)
    const isUserPath = lower.includes("/temp/") || lower.includes("/appdata/") ||
                       lower.includes("/users/") || lower.includes("/programdata/");
    if (!isUserPath) continue;

    // Só analisa arquivos executáveis (não .txt, .log, etc)
    const isExec = lower.endsWith(".exe") || lower.endsWith(".dll") ||
                   lower.endsWith(".ps1") || lower.endsWith(".vbs") ||
                   lower.endsWith(".js")  || lower.endsWith(".bat") ||
                   lower.endsWith(".fsx") || lower.endsWith(".sct") ||
                   lower.endsWith(".cs")  || lower.endsWith(".hta") ||
                   lower.endsWith(".cmd") || lower.endsWith(".wsf");
    if (!isExec) continue;

    const creates = evts.filter(e => e.reason.includes("data_extend") || e.reason.includes("close")).map(e => e.ts);
    const deletes = evts.filter(e => e.reason.includes("deleted")).map(e => e.ts);

    if (creates.length === 0 || deletes.length === 0) continue;

    const firstCreate = Math.min(...creates);
    const firstDelete = Math.min(...deletes);
    if (firstDelete <= firstCreate) continue;

    const delta   = firstDelete - firstCreate; // segundos
    const fname   = lower.split("/").pop();
    const dk      = key + "|execute_erase";

    if (reported.has(dk)) continue;

    if (delta < 60) {
        // < 60 segundos = execute-and-erase rápido (LOLBIN cleanup)
        result(
            "Execute-and-Erase in " + delta + "s [[" + fname + "]] — " +
            lower.split("/").slice(-3, -1).join("/") + " [BehaviorBypass]",
            severe
        );
        log("[BehaviorBypass][F] fast erase: " + lc.path + " | delta: " + delta + "s");
        reported.add(dk);
    } else if (delta < 300) {
        // < 5 minutos = suspeito mas menos urgente
        result(
            "Short-lived Executable [[" + fname + "]] Created+Deleted in " + Math.floor(delta / 60) + "m [BehaviorBypass]",
            warning
        );
        log("[BehaviorBypass][F] short-lived: " + lc.path + " | delta: " + delta + "s");
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// [G] PROCESSO .NET BAIXANDO DE GITHUB / RAW URLs
// Qualquer processo abrindo conexão para raw.githubusercontent.com
// durante o FiveM é altamente suspeito — não existe uso legítimo
// de um "game mod" baixar binários direto do GitHub em runtime.
// ---------------------------------------------------------------
log("[BehaviorBypass] [G] Verificando conexões para raw download C2...");

for (let i = 0; i < allPids.length; i++) {
    const pid = allPids[i];
    let info;
    try { info = processInfo(pid); } catch(e) { continue; }
    if (!info || !info.name) continue;
    if (isWhitelisted(info.name, "")) continue;

    const conns = info.connections || [];
    for (let c = 0; c < conns.length; c++) {
        const conn  = conns[c];
        const raddr = (conn.raddr || "").toLowerCase();
        const state = (conn.state || "").toUpperCase();

        // raw.githubusercontent.com é EXCLUSIVAMENTE para download de arquivos de repo
        // Nenhum FiveM legítimo precisa disso durante o jogo
        const isRawGithub = raddr.includes("raw.githubusercontent") ||
                            raddr.includes("objects.githubusercontent");

        // github.com direto (não githubassets que é CDN de estáticos normais)
        const isGithubDirect = raddr.includes("github.com") &&
                               !raddr.includes("githubassets") &&
                               !raddr.includes("avatars");

        if (!isRawGithub && !isGithubDirect) continue;

        const isLive = state === "ESTABLISHED" || state === "CLOSE_WAIT" || state === "SYN_SENT";
        const dk     = "raw_github_" + pid + "_" + raddr;
        if (reported.has(dk)) continue;

        result(
            "Runtime Binary Download [[" + info.name + "]] → [[" + conn.raddr + "]] — " +
            (isRawGithub ? "raw GitHub C2" : "GitHub direct") + " [BehaviorBypass]",
            isLive ? severe : warning
        );
        log("[BehaviorBypass][G] raw download PID " + pid + " | " + info.name +
            " | → " + conn.raddr + " | state: " + state);
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// EXECUÇÃO PARALELA DOS CHECKS
// ---------------------------------------------------------------
const MAX_WORKERS = 20;
// allPids já definido no bloco [G] acima — definir antes se necessário
const _allPids = (processIDs("*") || []).filter(p => p !== 0 && p !== 4);

async function runAllBehavioralChecks(pids) {
    const unique = [...new Set(pids)];
    const workers = [];
    for (let i = 0; i < MAX_WORKERS && i < unique.length; i++) {
        workers.push((async () => {
            for (let j = i; j < unique.length; j += MAX_WORKERS) {
                await checkAmsiPatchBehavior(_allPids[j]);
                await checkReflectiveLoad(_allPids[j]);
                await checkStealthProcess(_allPids[j]);
                await checkInjectionBehavior(_allPids[j]);
            }
        })());
    }
    await Promise.all(workers);
}

runAllBehavioralChecks(_allPids);
log("[BehaviorBypass] Behavioral scan concluído.");
