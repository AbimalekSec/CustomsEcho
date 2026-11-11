// ============================================================
// CUSTOM: astrohook_forensic_scanner
// TAG: [AstroForense]
// Detecta rastros históricos do Astrohook e Leviathan via:
//   - amcache / shimcache / userAssist / pcaClient (execuções passadas)
//   - journal (criação/deleção de arquivos suspeitos)
//   - events (limpeza de logs = anti-forense)
//   - prefetch (DLLs e arquivos acessados)
// YARA usado: astrohook.yara (via file("astrohook.yara"))
//
// FONTES: Análise estática dos arquivos do repositório
//         hugoleitevitor-cyber/aaaaaaaaaaaaaaa
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// NOMES DE ARQUIVO SUSPEITOS — confirmados em análise
// ---------------------------------------------------------------
const SUSPICIOUS_NAMES = [
    "astrohook", "leviathan", "bypassdo", "pyayload",
    "pintox", "fodasse", "hooker.exe", "exu.exe",
    "exudodiabo", "injectortest", "leviathanmta",
    "payyload", "paylad",
    // Extensão suspeita de artefato
    "afa05005-0e1a-4291-b18d"
];

// Paths que NUNCA são legítimos para esses nomes
const SUSPICIOUS_PATHS = [
    "c:/users/", "/appdata/", "/temp/", "/downloads/",
    "/desktop/", "/documents/"
];

function isHighRiskPath(pathStr) {
    const lower = pathStr.toLowerCase().replace(/\\/g, "/");
    return SUSPICIOUS_PATHS.some(p => lower.includes(p));
}

function matchesSuspiciousName(pathStr) {
    const lower = pathStr.toLowerCase();
    return SUSPICIOUS_NAMES.some(n => lower.includes(n));
}

function dedupeKey(pathStr) {
    return pathStr.toLowerCase().replace(/\\/g, "/");
}

// ---------------------------------------------------------------
// YARA resource — carrega regras do painel
// ---------------------------------------------------------------
const yaraRules = file("astrohook.yara");
if (!yaraRules) {
    log("[AstroForense] AVISO: recurso YARA 'astrohook.yara' nao cadastrado no painel.");
    log("[AstroForense] Continuando sem YARA (analise forense por nome/path permanece ativa).");
}

// ---------------------------------------------------------------
// 1) AMCACHE — execuções históricas
// ---------------------------------------------------------------
log("[AstroForense] Iniciando scan amcache...");
const amc = amcache() || [];

for (let i = 0; i < amc.length; i++) {
    const entry = amc[i];
    if (!entry?.path) continue;

    const dk = dedupeKey(entry.path);
    if (reported.has(dk)) continue;

    if (!matchesSuspiciousName(entry.path) && !isHighRiskPath(entry.path)) continue;

    // YARA no arquivo (pode já ter sido deletado — tenta mesmo assim)
    let yaraHits = [];
    if (yaraRules) {
        try { yaraHits = yara(entry.path, yaraRules) || []; } catch(e) {}
    }

    if (yaraHits.length > 0) {
        result(
            "Astrohook Execution Confirmed [[" + (entry.file_name || entry.path.split(/[\\/]/).pop()) + "]] [AstroForense]",
            severe
        );
        log("[AstroForense] amcache YARA: " + entry.path + " | rules: " + yaraHits.join(", ") + " | SHA1: " + (entry.sha1 || "?"));
    } else if (matchesSuspiciousName(entry.path)) {
        result(
            "Suspicious Loader Name in Amcache [[" + (entry.file_name || entry.path.split(/[\\/]/).pop()) + "]] [AstroForense]",
            warning
        );
        log("[AstroForense] amcache name match: " + entry.path + " | SHA1: " + (entry.sha1 || "?"));
    }

    reported.add(dk);
}

// ---------------------------------------------------------------
// 2) SHIMCACHE + USERASSIST — execuções passadas adicionais
// ---------------------------------------------------------------
log("[AstroForense] Iniciando scan shimcache + userAssist...");
const shim = shimcache() || [];
const ua   = userAssist()  || [];

const histSources = [
    { entries: shim, src: "shimcache" },
    { entries: ua,   src: "userAssist" }
];

for (let s = 0; s < histSources.length; s++) {
    const src     = histSources[s].src;
    const entries = histSources[s].entries;

    for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];
        if (!entry?.path) continue;

        const dk = dedupeKey(entry.path);
        if (reported.has(dk)) continue;
        if (!matchesSuspiciousName(entry.path)) continue;

        result(
            "Suspicious Loader in " + src + " [[" + entry.path.split(/[\\/]/).pop() + "]] [AstroForense]",
            warning
        );
        log("[AstroForense] " + src + ": " + entry.path);
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// 3) PCACLIENT — instaladores recentes
// ---------------------------------------------------------------
log("[AstroForense] Iniciando scan pcaClient...");
const pca = pcaClient() || [];

for (let i = 0; i < pca.length; i++) {
    const pathStr = pca[i];
    if (!pathStr) continue;

    const dk = dedupeKey(pathStr);
    if (reported.has(dk)) continue;
    if (!matchesSuspiciousName(pathStr)) continue;

    result(
        "Suspicious Loader in pcaClient [[" + pathStr.split(/[\\/]/).pop() + "]] [AstroForense]",
        warning
    );
    log("[AstroForense] pcaClient: " + pathStr);
    reported.add(dk);
}

// ---------------------------------------------------------------
// 4) USN JOURNAL — criação/deleção de arquivos suspeitos
// ---------------------------------------------------------------
log("[AstroForense] Iniciando scan journal...");
const journalEntries = journal() || [];
const JOURNAL_WINDOW = 86400 * 7; // 7 dias

for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > JOURNAL_WINDOW) continue;

    const dk     = dedupeKey(entry.path) + "|" + (entry.reason || "");
    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();

    // a) Arquivo com nome suspeito criado/modificado/deletado
    if (matchesSuspiciousName(entry.path) && !reported.has(dk)) {
        const sev = (reason.includes("deleted") || reason.includes("rename")) ? severe : warning;
        result(
            "Suspicious Loader File in Journal [[" + entry.path.split(/[\\/]/).pop() + "]] [" + entry.reason + "] [AstroForense]",
            sev
        );
        log("[AstroForense] journal: " + entry.path + " | reason: " + entry.reason +
            " | ts: " + new Date((entry.timestamp || 0) * 1000).toISOString());
        reported.add(dk);
    }

    // b) Temp file GUID específico do a.vbs dropper
    if (lower.includes("afa05005-0e1a-4291-b18d") && !reported.has(dk)) {
        result(
            "Astrohook Certutil Dropper TMP File [[afa05005-0e1a-4291-b18d.tmp]] [AstroForense]",
            severe
        );
        log("[AstroForense] journal GUID tmp: " + entry.path + " | reason: " + entry.reason);
        reported.add(dk);
    }

    // c) .fsx ou .sct em pasta de usuário (loader script no disco)
    if ((lower.endsWith(".fsx") || lower.endsWith(".sct")) &&
        isHighRiskPath(entry.path) && !reported.has(dk)) {
        result(
            "Loader Script File [[" + entry.path.split(/[\\/]/).pop() + "]] in User Path [AstroForense]",
            severe
        );
        log("[AstroForense] journal script: " + entry.path + " | reason: " + entry.reason);
        reported.add(dk);
    }

    // d) Sobrescrita de arquivo .tmp com conteúdo de notepad.exe (anti-forense do a.vbs)
    if (lower.includes("/temp/") && lower.endsWith(".tmp") &&
        (reason.includes("data_overwrite") || reason.includes("data_change")) &&
        !reported.has(dk)) {
        // Só reporta se combinado com outros indicadores (não reporta sozinho)
        log("[AstroForense] journal tmp overwrite (possível anti-forense): " + entry.path);
    }
}

// ---------------------------------------------------------------
// 5) EVENTS — limpeza de logs = anti-forense
// ---------------------------------------------------------------
log("[AstroForense] Iniciando scan event logs...");

const systemEvents = events("system") || [];
const appEvents    = events("application") || [];
const secEvents    = events("security") || [];
const psEvents     = events("Windows PowerShell") || [];

// Evento 104 = Log do Sistema limpo
// Evento 1102 = Log de Auditoria limpo
const criticalIds = [104, 1102];

for (let i = 0; i < systemEvents.length; i++) {
    const ev = systemEvents[i];
    if (criticalIds.includes(ev.event_id)) {
        if (now - (ev.timestamp || 0) < 86400 * 3) { // últimos 3 dias
            result(
                "System Event Log Cleared [[Event ID " + ev.event_id + "]] — Possible Anti-Forensic [AstroForense]",
                severe
            );
            log("[AstroForense] Event " + ev.event_id + " @ " + new Date((ev.timestamp || 0) * 1000).toISOString());
        }
    }
}

for (let i = 0; i < secEvents.length; i++) {
    const ev = secEvents[i];
    if (ev.event_id === 1102 && now - (ev.timestamp || 0) < 86400 * 3) {
        result(
            "Security Audit Log Cleared [[Event 1102]] — Anti-Forensic Indicator [AstroForense]",
            severe
        );
        log("[AstroForense] Security Event 1102 @ " + new Date((ev.timestamp || 0) * 1000).toISOString());
    }
}

// PowerShell 403 com keywords suspeitas
for (let i = 0; i < psEvents.length; i++) {
    const ev = psEvents[i];
    if (ev.event_id !== 403) continue;
    const msg = (ev.message || "").toLowerCase();
    if (msg.includes("amsi") || msg.includes("encodedcommand") ||
        msg.includes("installutil") || msg.includes("assembly.load")) {
        result(
            "Suspicious PowerShell Activity [[Event 403]] [AstroForense]",
            severe
        );
        log("[AstroForense] PS Event 403: " + (ev.message || "").substring(0, 200));
    }
}

// Logs vazios = possível limpeza ativa
if (systemEvents.length < 5) {
    result(
        "System Event Log Suspiciously Empty [[" + systemEvents.length + " entries]] [AstroForense]",
        warning
    );
    log("[AstroForense] systemEvents retornou " + systemEvents.length + " entradas — possível limpeza ativa.");
}

// ---------------------------------------------------------------
// 6) PREFETCH — DLLs e arquivos acessados por loaders
// ---------------------------------------------------------------
log("[AstroForense] Iniciando scan prefetch...");

const prefetchDir = "C:/Windows/Prefetch";

try {
    walk(prefetchDir, async function(pfPath) {
        if (!pfPath.toLowerCase().endsWith(".pf")) return;

        const pfName = pfPath.split(/[\\/]/).pop().toLowerCase();

        // Só processa .pf de executáveis suspeitos
        const isInteresting = SUSPICIOUS_NAMES.some(n => pfName.includes(n)) ||
            pfName.includes("dotnet") || pfName.includes("fsharp") ||
            pfName.includes("csc.exe") || pfName.includes("installutil");

        if (!isInteresting) return;

        let pf;
        try { pf = await prefetch(pfPath); } catch(e) { return; }
        if (!pf || !pf.files_accessed) return;

        const exeName = pfName.replace(/-[^-]+\.pf$/i, "");
        const lastRun = (pf.last_run_times && pf.last_run_times.length > 0)
            ? Math.max(...pf.last_run_times) : 0;
        const lastRunStr = lastRun > 0
            ? new Date(lastRun * 1000).toISOString()
            : "unknown";

        if (SUSPICIOUS_NAMES.some(n => exeName.includes(n))) {
            result(
                "Astrohook Loader Execution in Prefetch [[" + exeName + "]] [AstroForense]",
                severe
            );
            log("[AstroForense] prefetch: " + exeName + " | last_run: " + lastRunStr +
                " | hash: " + (pf.hash || "?"));
        }

        // csc.exe ou installutil.exe com payloads suspeitos acessados
        if (exeName.includes("csc") || exeName.includes("installutil")) {
            for (let j = 0; j < pf.files_accessed.length; j++) {
                const acc = pf.files_accessed[j];
                if (!acc) continue;
                const accLower = acc.toLowerCase().replace(/\\/g, "/");
                // .tmp em temp com conteúdo .dll ou .cs (padrão LOLBIN)
                if (accLower.includes("/temp/") &&
                    (accLower.endsWith(".tmp") || accLower.endsWith(".cs") || accLower.endsWith(".dll"))) {
                    result(
                        "LOLBIN [[" + exeName + "]] Accessed Temp Script/DLL [[" +
                        acc.split(/[\\/]/).pop() + "]] [AstroForense]",
                        severe
                    );
                    log("[AstroForense] " + exeName + " accessed: " + acc + " | run: " + lastRunStr);
                    break;
                }
                // hugoleitevitor no path (se teve acesso à network share / mounted path)
                if (accLower.includes("hugoleitevitor")) {
                    result(
                        "Known C2 Path in Prefetch of [[" + exeName + "]] [AstroForense]",
                        severe
                    );
                    log("[AstroForense] C2 path em prefetch: " + acc);
                    break;
                }
            }
        }
    });
} catch(e) {
    log("[AstroForense] Erro ao varrer prefetch: " + e);
}

log("[AstroForense] Scan forense concluido.");
