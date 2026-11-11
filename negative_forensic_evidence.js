// ============================================================
// CUSTOM: negative_forensic_evidence
// TAG: [NegForense]
//
// FILOSOFIA: A AUSÊNCIA de dados é evidência tão forte quanto
// a PRESENÇA de dados. Quando um bypass é aplicado, ele apaga
// rastros — e essa limpeza em si é detectável.
//
// "Evidência negativa" = o que NÃO está lá, mas DEVERIA estar.
//
// PRINCÍPIO: Um sistema Windows funcionando normalmente TEM:
//   → centenas de eventos no System log
//   → entradas recentes no amcache
//   → prefetch atualizado dos últimos apps usados
//   → DPS com dados dos binários executados
//   → PcaClient com histórico de instaladores
//   → Journal com atividade normal do filesystem
//
// Se qualquer dessas fontes estiver VAZIA ou ZERADA, e o sistema
// não é novo, é porque algo as limpou.
//
// COMBINAÇÃO CRÍTICA: múltiplas fontes vazias ao mesmo tempo =
// toolkit de bypass com cleaner ativo (o Astrohook roda a cada 5min).
//
// MARCAS DE LIMPEZA DETECTÁVEIS:
//
// [1] EVENT LOG ZERADO — wevtutil / AdvancedETW.h
//     Sistema rodando há > 1h com < 10 eventos = limpeza.
//
// [2] DPS VAZIO — string_clean.hpp do toolkit limpa o DPS
//     explicitamente. DPS vazio num sistema ativo = limpeza.
//
// [3] PCACLIENT VAZIO — Pcasvc é alvo do string_clean.hpp
//     PcaClient vazio com aplicativos instalados = suspeito.
//
// [4] AMCACHE COM GAP TEMPORAL — se há amcache antes de X dias
//     e depois de Y dias mas nada no meio = limpeza no intervalo.
//
// [5] PREFETCH DELETADO EM MASSA — toolkit deleta .pf files.
//     Journal mostrando vários .pf deletados juntos = limpeza.
//
// [6] USN JOURNAL AUSENTE/ZERADO — FSCTL_DELETE_USN_JOURNAL
//     Journal vazio num sistema ativo = deleção intencional.
//
// [7] SHIMCACHE INCONSISTENTE — processos presentes no amcache
//     mas não no shimcache (deveria ter ambos) = limpeza parcial.
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// HELPER — estima tempo de boot do sistema
// ---------------------------------------------------------------
function estimateSystemUptime() {
    const sysEvts = events("system") || [];
    // Event 6005 = EventLog service started = reboot
    const bootEvent = sysEvts.find(e => e.event_id === 6005);
    if (bootEvent && bootEvent.timestamp) {
        return now - bootEvent.timestamp; // segundos desde o boot
    }
    return null; // não determinável
}

const systemUptime = estimateSystemUptime();
const uptimeHours  = systemUptime ? Math.floor(systemUptime / 3600) : null;
log("[NegForense] Uptime estimado: " + (uptimeHours !== null ? uptimeHours + "h" : "indeterminado"));

// ---------------------------------------------------------------
// [1] EVENT LOGS — vazios ou com pouquíssimas entradas
// ---------------------------------------------------------------
log("[NegForense] [1] Verificando vazio de event logs...");

const sysEvts = events("system")              || [];
const appEvts = events("application")         || [];
const secEvts = events("security")            || [];
const psEvts  = events("Windows PowerShell")  || [];

// Sistema rodando há mais de 1h DEVE ter centenas de eventos
const MIN_EXPECTED_SYSTEM_EVENTS = 50;

if (sysEvts.length === 0) {
    result(
        "System Event Log COMPLETELY EMPTY — Active Log Tampering [NegForense]",
        severe
    );
    log("[NegForense][1] sysEvts = 0 — log zerado");
} else if (sysEvts.length < MIN_EXPECTED_SYSTEM_EVENTS && uptimeHours !== null && uptimeHours >= 1) {
    result(
        "System Event Log Abnormally Small [[" + sysEvts.length + " events]] after " +
        uptimeHours + "h uptime — Partial Cleanup [NegForense]",
        severe
    );
    log("[NegForense][1] sysEvts = " + sysEvts.length + " | uptime: " + uptimeHours + "h");
}

if (appEvts.length === 0 && sysEvts.length === 0) {
    result(
        "ALL Event Logs Empty — Critical Forensic Source Destroyed [NegForense]",
        severe
    );
    log("[NegForense][1] todos logs zerados — AdvancedETW.h provavelmente aplicado");
}

// Verifica IDs de limpeza recentes
const clearIds = { 104: "System Log", 1102: "Security Audit", 1100: "EventLog Shutdown" };
for (const evts of [sysEvts, secEvts]) {
    for (let i = 0; i < evts.length; i++) {
        const ev = evts[i];
        if (!clearIds[ev.event_id]) continue;
        if (now - (ev.timestamp || 0) > 86400 * 7) continue;

        const dk = "clear_" + ev.event_id + "_" + ev.timestamp;
        if (!reported.has(dk)) {
            result(
                "Log Cleared [[" + clearIds[ev.event_id] + "]] — Anti-Forensic Evidence [NegForense]",
                severe
            );
            log("[NegForense][1] log cleared: ID " + ev.event_id + " @ " +
                new Date((ev.timestamp || 0) * 1000).toISOString());
            reported.add(dk);
        }
    }
}

// ---------------------------------------------------------------
// [2] DPS — vazio = toolkit limpou explicitamente
// string_clean.hpp do toolkit lista DPS como alvo direto
// ---------------------------------------------------------------
log("[NegForense] [2] Verificando DPS...");

const dpsEntries = dps() || [];

// Verifica se o serviço DPS está rodando
let dpsRunning = false;
try {
    const dpsService = serviceInfo("DPS");
    if (dpsService) {
        const s = String(dpsService.state || "").toUpperCase();
        dpsRunning = s === "4" || s === "RUNNING" || s === "STARTED";
    }
} catch(e) {}

if (dpsEntries.length === 0) {
    if (!dpsRunning) {
        result(
            "DPS Service Stopped + DPS Empty — Forensic Source Crippled [NegForense]",
            severe
        );
        log("[NegForense][2] DPS parado + dados zerados — bypass cleaner ativo");
    } else {
        result(
            "DPS Running But Empty — Execution History Possibly Wiped [NegForense]",
            warning
        );
        log("[NegForense][2] DPS rodando mas sem dados — string_clean.hpp pode ter limpado");
    }
}

// ---------------------------------------------------------------
// [3] PCACLIENT — vazio = Pcasvc foi limpo/parado
// Pcasvc é alvo explícito do toolkit
// ---------------------------------------------------------------
log("[NegForense] [3] Verificando PcaClient...");

const pcaEntries = pcaClient() || [];

let pcaRunning = false;
try {
    const pcaSvc = serviceInfo("PcaSvc");
    if (pcaSvc) {
        const s = String(pcaSvc.state || "").toUpperCase();
        pcaRunning = s === "4" || s === "RUNNING" || s === "STARTED";
    }
} catch(e) {}

if (pcaEntries.length === 0) {
    if (!pcaRunning) {
        result(
            "PcaSvc Stopped + PcaClient Empty — Forensic Source Disabled [NegForense]",
            severe
        );
        log("[NegForense][3] PcaSvc parado + dados zerados");
    } else {
        result(
            "PcaSvc Running But PcaClient Empty — History Possibly Cleared [NegForense]",
            warning
        );
        log("[NegForense][3] PcaSvc rodando mas sem dados");
    }
}

// ---------------------------------------------------------------
// [4] AMCACHE — GAP TEMPORAL
// Se há entradas antigas e entradas novas mas nenhuma no
// intervalo intermediário = limpeza aconteceu nesse intervalo.
// ---------------------------------------------------------------
log("[NegForense] [4] Verificando gap temporal no amcache...");

const amc = amcache() || [];

if (amc.length > 0) {
    // Extrai timestamps válidos e ordena
    const timestamps = amc
        .map(e => e.last_modified || 0)
        .filter(t => t > 0)
        .sort((a, b) => a - b);

    if (timestamps.length >= 10) {
        // Procura gap maior que 48h (continuidade quebrada)
        const GAP_THRESHOLD = 86400 * 2; // 48 horas
        let maxGap = 0, gapStart = 0, gapEnd = 0;

        for (let i = 1; i < timestamps.length; i++) {
            const gap = timestamps[i] - timestamps[i - 1];
            if (gap > maxGap) {
                maxGap    = gap;
                gapStart  = timestamps[i - 1];
                gapEnd    = timestamps[i];
            }
        }

        if (maxGap > GAP_THRESHOLD) {
            const gapDays      = Math.floor(maxGap / 86400);
            const gapStartStr  = new Date(gapStart * 1000).toISOString().split("T")[0];
            const gapEndStr    = new Date(gapEnd   * 1000).toISOString().split("T")[0];
            const isRecent     = gapEnd > now - 86400 * 7;

            if (isRecent) {
                result(
                    "Amcache Temporal Gap [[" + gapDays + " days]] " + gapStartStr + " → " + gapEndStr +
                    " — Execution History Cleared [NegForense]",
                    severe
                );
                log("[NegForense][4] amcache gap: " + gapDays + " dias | " + gapStartStr + " → " + gapEndStr);
            }
        }
    }
}

// ---------------------------------------------------------------
// [5] PREFETCH DELETADOS EM MASSA — continuous_cleaner
// O toolkit deleta .pf files a cada 5 minutos.
// Journal mostrando vários .pf deletados no mesmo intervalo = cleaner.
// ---------------------------------------------------------------
log("[NegForense] [5] Verificando deleção em massa de prefetch...");

const journalEntries = journal() || [];
const WINDOW_48H = 86400 * 2;

// Agrupa deleções de .pf por janela de 5 minutos
const pfDeletionWindows = {};

for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > WINDOW_48H) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();

    if (!lower.includes("/prefetch/") || !lower.endsWith(".pf")) continue;
    if (!reason.includes("deleted")) continue;

    // Bucket de 5 minutos
    const bucket = Math.floor((entry.timestamp || 0) / 300);
    if (!pfDeletionWindows[bucket]) pfDeletionWindows[bucket] = [];
    pfDeletionWindows[bucket].push(entry.timestamp);
}

for (const bucket in pfDeletionWindows) {
    const count = pfDeletionWindows[bucket].length;
    if (count >= 5) { // 5+ .pf deletados em 5 minutos = cleaner
        const ts  = parseInt(bucket) * 300;
        const dk  = "pf_mass_delete_" + bucket;
        if (!reported.has(dk)) {
            result(
                "Prefetch Mass Deletion [[" + count + " .pf files]] in 5 minutes — Continuous Cleaner Running [NegForense]",
                severe
            );
            log("[NegForense][5] prefetch mass delete: " + count + " files @ " +
                new Date(ts * 1000).toISOString());
            reported.add(dk);
        }
    } else if (count >= 3) {
        const ts  = parseInt(bucket) * 300;
        const dk  = "pf_batch_delete_" + bucket;
        if (!reported.has(dk)) {
            result(
                "Prefetch Batch Deletion [[" + count + " .pf files]] — Anti-Forensic [NegForense]",
                warning
            );
            log("[NegForense][5] prefetch batch: " + count + " files @ " + new Date(ts * 1000).toISOString());
            reported.add(dk);
        }
    }
}

// ---------------------------------------------------------------
// [6] MÚLTIPLAS FONTES FORENSES COMPROMETIDAS AO MESMO TEMPO
// A combinação de várias fontes zeradas = cleaner ativo
// Cada fonte zerada sozinha pode ter explicação legítima.
// Mas 3+ juntas = impossível ser coincidência.
// ---------------------------------------------------------------
log("[NegForense] [6] Avaliando combinação de fontes comprometidas...");

let compromisedSources = 0;
const compromisedList  = [];

if (sysEvts.length < 10)      { compromisedSources++; compromisedList.push("SystemEvents(" + sysEvts.length + ")"); }
if (dpsEntries.length === 0)   { compromisedSources++; compromisedList.push("DPS(empty)"); }
if (pcaEntries.length === 0)   { compromisedSources++; compromisedList.push("PcaClient(empty)"); }
if (journalEntries.length < 50){ compromisedSources++; compromisedList.push("Journal(" + journalEntries.length + ")"); }

// Verifica se SysMain (Superfetch) está parado
try {
    const sysmain = serviceInfo("SysMain");
    if (sysmain) {
        const s = String(sysmain.state || "").toUpperCase();
        if (s !== "4" && s !== "RUNNING") {
            compromisedSources++;
            compromisedList.push("SysMain(stopped)");
        }
    }
} catch(e) {}

if (compromisedSources >= 4) {
    result(
        "CRITICAL: " + compromisedSources + " Forensic Sources Compromised — [[" +
        compromisedList.join(", ") + "]] — Continuous Cleaner Almost Certain [NegForense]",
        severe
    );
    log("[NegForense][6] " + compromisedSources + " fontes comprometidas: " + compromisedList.join(", "));
} else if (compromisedSources >= 2) {
    result(
        "Multiple Forensic Sources Degraded [[" + compromisedList.join(", ") + "]] [NegForense]",
        warning
    );
    log("[NegForense][6] " + compromisedSources + " fontes degradadas: " + compromisedList.join(", "));
}

// ---------------------------------------------------------------
// [7] SHIMCACHE vs AMCACHE — inconsistência entre fontes
// Processo no amcache mas ausente do shimcache (quando deveria
// estar em ambos) = limpeza parcial que não apagou o amcache.
// ---------------------------------------------------------------
log("[NegForense] [7] Verificando inconsistência shimcache vs amcache...");

const shim = shimcache() || [];

// Constrói sets para comparação rápida
const amcPaths  = new Set(amc.map(e => (e.path || "").toLowerCase().replace(/\\/g, "/")));
const shimPaths = new Set(shim.map(e => (e.path || "").toLowerCase().replace(/\\/g, "/")));

// Analisa apenas arquivos recentes (últimos 7 dias no amcache)
const RECENT_WINDOW = 86400 * 7;
let amcOnlyCount = 0;
const amcOnlyExamples = [];

for (let i = 0; i < amc.length; i++) {
    const entry = amc[i];
    if (!entry?.path) continue;
    if (now - (entry.last_modified || 0) > RECENT_WINDOW) continue;

    const lower = entry.path.toLowerCase().replace(/\\/g, "/");

    // Pula Sistema e Program Files (às vezes não aparecem no shimcache)
    if (lower.includes("/windows/system32/")) continue;
    if (lower.includes("/program files/")) continue;

    // Pula se está em shimcache
    if (shimPaths.has(lower)) continue;

    // Executável recente no amcache mas ausente no shimcache = anômalo
    const ext = lower.match(/\.[a-z0-9]{1,5}$/)?.[0] || "";
    if (ext !== ".exe" && ext !== ".dll") continue;

    amcOnlyCount++;
    if (amcOnlyExamples.length < 5) amcOnlyExamples.push(lower.split("/").pop());
}

// Só alerta se houver múltiplos (1 ou 2 pode ser legítimo)
if (amcOnlyCount >= 5 && shimPaths.size > 0) {
    result(
        "Shimcache/Amcache Inconsistency [[" + amcOnlyCount + " entries in amcache only]] — Partial Cleanup [NegForense]",
        warning
    );
    log("[NegForense][7] amcache only: " + amcOnlyCount + " | examples: " + amcOnlyExamples.join(", "));
}

// ---------------------------------------------------------------
// [8] PROCESSO ATIVO COM START_TIME MUITO DEPOIS DO BOOT
//     mas sem entrada no amcache/shimcache
// Processo rodando = teve que ter sido carregado.
// Se não tem rastro no amcache = ou foi limpo ou foi carregado
// de forma não convencional (Assembly.Load, shellcode).
// ---------------------------------------------------------------
log("[NegForense] [8] Verificando processos sem rastro histórico...");

const dotnetHosts = ["powershell", "pwsh", "dotnet", "fsharp", "csc", "installutil"];
const allPids = (processIDs("*") || []).filter(p => p !== 0 && p !== 4);

for (let i = 0; i < allPids.length; i++) {
    const pid = allPids[i];
    let info;
    try { info = processInfo(pid); } catch(e) { continue; }
    if (!info || !info.name) continue;

    const pname    = info.name.toLowerCase();
    if (!dotnetHosts.some(h => pname.includes(h))) continue;

    const startAge = now - (info.start_time || now);
    if (startAge > 3600 * 4) continue; // > 4h = provavelmente legítimo
    if (startAge < 30) continue;       // < 30s = muito novo para ter rastro

    // Verifica se há entrada RECENTE no amcache para este processo
    const hasAmcEntry = amc.some(function(e) {
        const epath = (e.path || "").toLowerCase();
        return epath.includes(pname.replace(".exe", "")) &&
               (e.last_modified || 0) > now - RECENT_WINDOW;
    });

    if (!hasAmcEntry) {
        // Processo .NET ativo sem rastro no amcache = carregado via Assembly.Load ou shellcode
        result(
            "Active .NET Process [[" + info.name + "]] Without Amcache Entry — Possible In-Memory Load [NegForense]",
            warning
        );
        log("[NegForense][8] proc sem amcache: " + info.name + " PID " + pid +
            " | age: " + Math.round(startAge) + "s");
    }
}

log("[NegForense] Negative forensic evidence scan concluído. Reports: " + reported.size +
    " | Fontes comprometidas: " + compromisedSources);
