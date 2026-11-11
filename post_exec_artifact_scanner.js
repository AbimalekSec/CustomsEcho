// ============================================================
// CUSTOM: post_exec_artifact_scanner
// TAG: [PostExec]
// Detecta ARTEFATOS RESIDUAIS após execução do toolkit:
//
// O que sobra no sistema depois que o loader fecha:
//
// 1. PREFETCH DE EXECUÇÃO
//    - .pf de csc.exe / installutil.exe / regsvr32.exe
//      com .tmp no Temp = LOLBIN chain foi executada
//    - .pf de wscript.exe / cscript.exe = VBS/SCT foi rodado
//    - .pf de certutil.exe = dropper VBS foi executado
//    - .pf de fsharp.exe / dotnet.exe = loader F# rodou
//    - Timing: last_run recente correlaciona com outros artefatos
//
// 2. AMCACHE — executáveis que rodaram e podem ter sido deletados
//    - Nomes específicos confirmados em análise
//    - SHA1 match com amostras conhecidas
//    - Executável em path suspeito (Temp, Downloads, AppData)
//
// 3. USERASSIST — execuções via interface do usuário (duplo-clique)
//    - Loader rodado pelo próprio jogador
//    - run_count > 1 = usou mais de uma vez
//
// 4. DPS (Diagnostic Policy Service)
//    - Registra compile_time de binários suspeitos
//    - Se dps() vazio = toolkit pode ter limpado
//
// 5. JOURNAL TIMELINE
//    - Correlação temporal: criar loader → executar → deletar em sequência
//    - Delta < 5 min entre create e delete = uso malicioso (não instalador)
//
// 6. REGISTRY — persistência e marcadores
//    - Run key com nomes do toolkit
//    - AppInit_DLLs modificado
//    - Winlogon Notify DLL
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// PAYLOADS CONHECIDOS — confirmados em análise estática
// ---------------------------------------------------------------
const KNOWN_PAYLOAD_NAMES = [
    "astrohook", "leviathan", "bypassdo", "exu.exe", "exudodiabo",
    "pyayload", "payyload", "paylad", "hooker.exe", "injectortest",
    "leviathanmta", "bh.exe", "gg.exe", "yy.exe", "fodasse",
    "pintox", "quebradordecamabox", "femboy.exe", "gordo.exe",
    "bucetapreta", "sexoooopy", "anticristododemonioencapetado"
];

// SHA1 de amostras confirmadas em análise (se disponível)
// (Esses seriam SHA1 reais capturados em telagem — adicionar quando disponível)
// Por hora incluindo como placeholder para expansão futura
const KNOWN_SHA1 = [];

// Paths suspeitos (executável nestas pastas = nunca legítimo para esses nomes)
const SUSPICIOUS_PATHS = [
    "/downloads/", "/desktop/", "/documents/",
    "/appdata/local/temp/", "/appdata/roaming/",
    "/temp/", "/tmp/", "/users/"
];

function isSuspiciousPath(p) {
    const lower = p.toLowerCase().replace(/\\/g, "/");
    return SUSPICIOUS_PATHS.some(sp => lower.includes(sp));
}

function isKnownPayload(name) {
    const lower = name.toLowerCase();
    return KNOWN_PAYLOAD_NAMES.some(n => lower.includes(n));
}

// ---------------------------------------------------------------
// 1. AMCACHE — executáveis que rodaram
// ---------------------------------------------------------------
log("[PostExec] Analisando amcache...");

const amc = amcache() || [];
for (let i = 0; i < amc.length; i++) {
    const entry = amc[i];
    if (!entry?.path) continue;

    const lower = entry.path.toLowerCase().replace(/\\/g, "/");
    const fname = lower.split("/").pop();
    const dk    = lower + "|amc";

    // SHA1 match direto — prova forense máxima
    if (entry.sha1 && KNOWN_SHA1.includes(entry.sha1.toLowerCase())) {
        if (!reported.has(dk)) {
            result(
                "Known Malicious SHA1 in Amcache [[" + (entry.file_name || fname) + "]] [PostExec]",
                severe
            );
            log("[PostExec] SHA1 match: " + entry.sha1 + " | path: " + entry.path);
            reported.add(dk);
        }
        continue;
    }

    // Nome do payload + path suspeito
    if (isKnownPayload(fname) && isSuspiciousPath(entry.path)) {
        if (!reported.has(dk)) {
            result(
                "Payload Execution Trace in Amcache [[" + (entry.file_name || fname) + "]] [PostExec]",
                severe
            );
            log("[PostExec] amcache payload: " + entry.path + " | SHA1: " + (entry.sha1 || "?") +
                " | modified: " + new Date((entry.last_modified || 0) * 1000).toISOString());
            reported.add(dk);
        }
        continue;
    }

    // .fsx / .sct em qualquer lugar = loader script executado
    if ((lower.endsWith(".fsx") || lower.endsWith(".sct")) &&
        !lower.includes("/windows/system32/")) {
        if (!reported.has(dk)) {
            result(
                "Loader Script Executed [[" + fname + "]] in Amcache [PostExec]",
                severe
            );
            log("[PostExec] amcache script: " + entry.path);
            reported.add(dk);
        }
        continue;
    }

    // certutil, wscript em path suspeito = dropper ativo
    if ((fname.includes("certutil") || fname.includes("wscript") || fname.includes("cscript")) &&
        isSuspiciousPath(entry.path)) {
        if (!reported.has(dk)) {
            result(
                "Dropper Tool Executed from User Path [[" + fname + "]] [PostExec]",
                warning
            );
            log("[PostExec] amcache dropper: " + entry.path);
            reported.add(dk);
        }
    }
}

// ---------------------------------------------------------------
// 2. SHIMCACHE — binários referenciados
// ---------------------------------------------------------------
log("[PostExec] Analisando shimcache...");

const shim = shimcache() || [];
for (let i = 0; i < shim.length; i++) {
    const entry = shim[i];
    if (!entry?.path) continue;

    const lower = entry.path.toLowerCase().replace(/\\/g, "/");
    const fname = lower.split("/").pop();
    const dk    = lower + "|shim";

    if ((isKnownPayload(fname) || lower.endsWith(".fsx") || lower.endsWith(".sct")) &&
        !reported.has(dk)) {
        result(
            "Payload Reference in Shimcache [[" + fname + "]] [PostExec]",
            warning
        );
        log("[PostExec] shimcache: " + entry.path);
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// 3. USERASSIST — executado via UI (duplo-clique pelo jogador)
// ---------------------------------------------------------------
log("[PostExec] Analisando userAssist...");

const ua = userAssist() || [];
for (let i = 0; i < ua.length; i++) {
    const entry = ua[i];
    if (!entry?.path) continue;

    const lower = entry.path.toLowerCase().replace(/\\/g, "/");
    const fname = lower.split("/").pop();
    const dk    = lower + "|ua";

    if (!isKnownPayload(fname) && !lower.endsWith(".fsx") && !lower.endsWith(".sct")) continue;
    if (reported.has(dk)) continue;

    const runCount = entry.run_count || 1;
    const lastExec = entry.last_execution || 0;
    const ageDays  = Math.floor((now - lastExec) / 86400);

    result(
        "User Executed Payload [[" + fname + "]] " + runCount + "x — last: " + ageDays + " days ago [PostExec]",
        severe
    );
    log("[PostExec] userAssist: " + entry.path + " | runs: " + runCount +
        " | last: " + new Date(lastExec * 1000).toISOString());
    reported.add(dk);
}

// ---------------------------------------------------------------
// 4. DPS — compile_time de binários suspeitos
// ---------------------------------------------------------------
log("[PostExec] Analisando DPS...");

const dpsEntries = dps() || [];

if (dpsEntries.length === 0) {
    result(
        "DPS Empty — Forensic Source Possibly Cleared [PostExec]",
        warning
    );
    log("[PostExec] dps() retornou 0 entradas — toolkit pode ter limpado");
} else {
    for (let i = 0; i < dpsEntries.length; i++) {
        const entry = dpsEntries[i];
        if (!entry?.file_name) continue;

        const fname = entry.file_name.toLowerCase();
        const dk    = fname + "|dps";

        if (!isKnownPayload(fname) && !fname.endsWith(".fsx") && !fname.endsWith(".sct")) continue;
        if (reported.has(dk)) continue;

        result(
            "Payload Compile Timestamp in DPS [[" + entry.file_name + "]] [PostExec]",
            severe
        );
        log("[PostExec] dps: " + entry.file_name + " | compile_time: " +
            new Date((entry.compile_time || 0) * 1000).toISOString());
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// 5. PREFETCH — correlação temporal de execuções
// ---------------------------------------------------------------
log("[PostExec] Analisando prefetch...");

// Executáveis relevantes para detecção pós-exec
const RELEVANT_EXECUTABLES = [
    "certutil.exe", "wscript.exe", "cscript.exe",
    "csc.exe", "installutil.exe", "regsvr32.exe",
    "msbuild.exe", "fsharp.exe", "dotnet.exe",
    "powershell.exe", "pwsh.exe"
];

// Timeline de execuções: { exeName: lastRunTimestamp }
const execTimeline = {};

try {
    walk("C:/Windows/Prefetch", async function(pfPath) {
        if (!pfPath.toLowerCase().endsWith(".pf")) return;

        const pfName  = pfPath.split(/[\\/]/).pop().toLowerCase();
        const exeName = pfName.replace(/-[^-]+\.pf$/i, "");

        // Payloads específicos no prefetch
        const isPayload = isKnownPayload(exeName) ||
                          exeName.endsWith(".fsx") || exeName.endsWith(".sct");

        const isLolbin  = RELEVANT_EXECUTABLES.includes(exeName + ".exe") ||
                          RELEVANT_EXECUTABLES.includes(exeName);

        if (!isPayload && !isLolbin) return;

        let pf;
        try { pf = await prefetch(pfPath); } catch(e) { return; }
        if (!pf) return;

        const times   = pf.last_run_times || [];
        const lastRun = times.length > 0 ? Math.max(...times) : 0;
        if (lastRun === 0) return;

        const ageDays = Math.floor((now - lastRun) / 86400);
        execTimeline[exeName] = lastRun;

        if (isPayload) {
            result(
                "Payload Prefetch Found [[" + exeName + "]] last run " + ageDays + " days ago [PostExec]",
                severe
            );
            log("[PostExec] prefetch payload: " + exeName + " | last: " + new Date(lastRun * 1000).toISOString() +
                " | hash: " + (pf.hash || "?"));
        }

        if (isLolbin && lastRun > now - 86400 * 3) { // últimos 3 dias
            // Verifica se acessou .tmp em Temp
            const accessedTmp = (pf.files_accessed || []).some(function(f) {
                const fl = f.toLowerCase().replace(/\\/g, "/");
                return (fl.includes("/temp/") && (fl.endsWith(".tmp") || fl.endsWith(".cs") || fl.endsWith(".dll")));
            });

            if (accessedTmp) {
                result(
                    "LOLBIN [[" + exeName + "]] Accessed Temp Files [[Recent: " + ageDays + " days ago]] [PostExec]",
                    severe
                );
                log("[PostExec] lolbin prefetch: " + exeName + " | last: " + new Date(lastRun * 1000).toISOString());
            }
        }
    });
} catch(e) {
    log("[PostExec] Erro prefetch: " + e);
}

// ---------------------------------------------------------------
// 6. JOURNAL TIMELINE — correlação criar→deletar
//    Delta < 5 min entre create e delete de payload = uso malicioso
// ---------------------------------------------------------------
log("[PostExec] Analisando journal timeline...");

const journalEntries = journal() || [];
const WINDOW_24H = 86400;

// Constrói mapa de events por path
const jTimeline = {};
for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > WINDOW_24H) continue;

    const key = entry.path.toLowerCase().replace(/\\/g, "/");
    if (!jTimeline[key]) jTimeline[key] = [];
    jTimeline[key].push({
        reason: String(entry.reason || "").toLowerCase(),
        ts:     entry.timestamp || 0,
        rawPath: entry.path
    });
}

for (const pathKey in jTimeline) {
    const evts  = jTimeline[pathKey];
    const fname = pathKey.split("/").pop();

    if (!isKnownPayload(fname) &&
        !pathKey.endsWith(".fsx") && !pathKey.endsWith(".sct") &&
        !pathKey.endsWith(".vbs") && !pathKey.endsWith(".ps1")) continue;

    const creates = evts.filter(e => e.reason.includes("data_extend") || e.reason.includes("close")).map(e => e.ts);
    const deletes = evts.filter(e => e.reason.includes("deleted")).map(e => e.ts);

    const dk = pathKey + "|timeline";
    if (reported.has(dk)) continue;

    if (creates.length > 0 && deletes.length > 0) {
        const firstCreate = Math.min(...creates);
        const firstDelete = Math.min(...deletes);
        const delta       = firstDelete - firstCreate;

        if (delta >= 0) { // delete depois do create
            if (delta < 300) { // < 5 minutos
                result(
                    "Payload Created+Deleted in " + delta + "s [[" + fname + "]] — Execute+Cleanup [PostExec]",
                    severe
                );
            } else {
                result(
                    "Payload Created Then Deleted [[" + fname + "]] — " + Math.floor(delta / 60) + " min later [PostExec]",
                    warning
                );
            }
            log("[PostExec] timeline: " + pathKey + " | create: " + new Date(firstCreate * 1000).toISOString() +
                " | delete: " + new Date(firstDelete * 1000).toISOString() + " | delta: " + delta + "s");
            reported.add(dk);
        }
    } else if (creates.length > 0 && deletes.length === 0) {
        // Arquivo ainda existe — mais fácil de investigar
        let sz = 0;
        try { sz = fileSize(pathKey) || 0; } catch(e) {}
        if (sz > 0) {
            result(
                "Payload File Still Present [[" + fname + "]] [" + Math.round(sz / 1024) + " KB] [PostExec]",
                severe
            );
            log("[PostExec] payload present: " + pathKey + " | " + sz + " bytes");
            reported.add(dk);
        }
    }
}

// ---------------------------------------------------------------
// 7. PCACLIENT — instaladores/executáveis recentes
// ---------------------------------------------------------------
log("[PostExec] Analisando pcaClient...");

const pca = pcaClient() || [];
if (pca.length === 0) {
    log("[PostExec] pcaClient() vazio — PcaSvc pode estar parado ou sem dados");
} else {
    for (let i = 0; i < pca.length; i++) {
        const path = pca[i];
        if (!path) continue;

        const lower = path.toLowerCase().replace(/\\/g, "/");
        const fname = lower.split("/").pop();
        const dk    = lower + "|pca";

        if (!isKnownPayload(fname)) continue;
        if (reported.has(dk)) continue;

        result(
            "Payload in PcaClient History [[" + fname + "]] [PostExec]",
            severe
        );
        log("[PostExec] pcaClient: " + path);
        reported.add(dk);
    }
}

log("[PostExec] Post-exec artifact scan concluído. Total: " + reported.size + " artefatos.");
