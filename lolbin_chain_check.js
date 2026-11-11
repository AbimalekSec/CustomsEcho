// ============================================================
// CUSTOM: lolbin_chain_check
// TAG: [LOLBIN]
// Detecta o padrão LOLBIN do Astrohook:
//   csc.exe compila C# inline → InstallUtil.exe executa a DLL
// Via: prefetch, amcache, shimcache, journal e processo ativo
//
// Padrão identificado em: k543n.sct, opsec.sct, realtekaudio.sct
// O script compila inline em %TEMP%\<guid>.cs → <guid>.dll
// e executa via InstallUtil /logfile= /LogToConsole=false
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// DETECÇÃO 1 — Processo csc.exe ou InstallUtil.exe ATIVO
// com argumentos de temp file suspeitos
// ---------------------------------------------------------------
log("[LOLBIN] Verificando processos ativos...");

const lolbinNames = ["csc.exe", "installutil.exe", "msbuild.exe", "regsvr32.exe"];

for (let n = 0; n < lolbinNames.length; n++) {
    const procName = lolbinNames[n];
    const pids = processIDs(procName) || [];

    for (let i = 0; i < pids.length; i++) {
        const pid = pids[i];
        if (pid === 0 || pid === 4) continue;

        let info;
        try { info = processInfo(pid); } catch(e) { continue; }
        if (!info) continue;

        // Busca strings que indicam exec de payload .tmp
        let found = [];
        try {
            found = strings([pid], [
                "/LogToConsole=false",
                "/logfile=",
                ".tmp",
                "hugoleitevitor",
                "vendetta1533",
                "AmsiScanBuffer",
                "Assembly.Load",
                "RunInstaller"
            ], true) || [];
        } catch(e) {}

        if (found.length >= 2) {
            result(
                "LOLBIN [[" + procName + "]] Executing Payload In-Memory [PID: " + pid + "] [LOLBIN]",
                severe
            );
            log("[LOLBIN] " + procName + " PID " + pid + " strings: " + found.join(", "));
        } else if (found.length === 1) {
            result(
                "LOLBIN [[" + procName + "]] Suspicious Arguments [PID: " + pid + "] [LOLBIN]",
                warning
            );
            log("[LOLBIN] " + procName + " PID " + pid + " string: " + found.join(", "));
        }
    }
}

// ---------------------------------------------------------------
// DETECÇÃO 2 — regsvr32.exe chamando .sct remoto ou local
// (regsvr32 /s /n /u /i:<url>.sct scrobj.dll é o vetor)
// ---------------------------------------------------------------
const r32pids = processIDs("regsvr32.exe") || [];
for (let i = 0; i < r32pids.length; i++) {
    const pid = r32pids[i];
    let info;
    try { info = processInfo(pid); } catch(e) { continue; }
    if (!info) continue;

    let found = [];
    try {
        found = strings([pid], [
            ".sct", "scrobj.dll", "scriptlet",
            "hugoleitevitor", "vendetta1533",
            "k543n", "opsec", "realtekaudio"
        ], false) || [];
    } catch(e) {}

    if (found.length >= 1) {
        result(
            "regsvr32 SCT Scriptlet Execution [[PID: " + pid + "]] [LOLBIN]",
            severe
        );
        log("[LOLBIN] regsvr32 PID " + pid + " hit: " + found.join(", "));
    }
}

// ---------------------------------------------------------------
// DETECÇÃO 3 — Prefetch de csc.exe / installutil.exe
// com acesso a .tmp em TEMP (confirma cadeia LOLBIN)
// ---------------------------------------------------------------
log("[LOLBIN] Verificando prefetch de LOLBIN...");

const lolbinPrefixes = ["csc.exe", "installutil.exe", "regsvr32.exe", "msbuild.exe"];

try {
    walk("C:/Windows/Prefetch", async function(pfPath) {
        if (!pfPath.toLowerCase().endsWith(".pf")) return;

        const pfNameLow = pfPath.split(/[\\/]/).pop().toLowerCase();
        const isLolbin  = lolbinPrefixes.some(lb => pfNameLow.startsWith(lb));
        if (!isLolbin) return;

        let pf;
        try { pf = await prefetch(pfPath); } catch(e) { return; }
        if (!pf || !pf.files_accessed) return;

        const exeName = pfNameLow.replace(/-[^-]+\.pf$/i, "");
        const lastRun = (pf.last_run_times && pf.last_run_times.length > 0)
            ? Math.max(...pf.last_run_times) : 0;

        // Só interessante se rodou nos últimos 7 dias
        if (now - lastRun > 86400 * 7) return;
        const lastRunStr = new Date(lastRun * 1000).toISOString();

        let tempHits   = [];
        let guidHits   = [];
        let sctHits    = [];
        let c2Hits     = [];

        for (let i = 0; i < pf.files_accessed.length; i++) {
            const acc = pf.files_accessed[i];
            if (!acc) continue;
            const accL = acc.toLowerCase().replace(/\\/g, "/");

            if (accL.includes("/temp/") && (accL.endsWith(".tmp") || accL.endsWith(".cs") || accL.endsWith(".dll"))) {
                tempHits.push(acc.split(/[\\/]/).pop());
            }
            if (accL.includes("afa05005-0e1a-4291-b18d")) {
                guidHits.push(acc.split(/[\\/]/).pop());
            }
            if (accL.endsWith(".sct")) {
                sctHits.push(acc.split(/[\\/]/).pop());
            }
            if (accL.includes("hugoleitevitor") || accL.includes("vendetta1533")) {
                c2Hits.push(acc);
            }
        }

        if (c2Hits.length > 0) {
            result(
                "LOLBIN [[" + exeName + "]] Accessed Known C2 Path [LOLBIN]",
                severe
            );
            log("[LOLBIN] prefetch c2: " + exeName + " @ " + lastRunStr + " | path: " + c2Hits[0]);
        }

        if (guidHits.length > 0) {
            result(
                "LOLBIN [[" + exeName + "]] Accessed Certutil Dropper GUID File [LOLBIN]",
                severe
            );
            log("[LOLBIN] prefetch GUID: " + exeName + " @ " + lastRunStr + " | file: " + guidHits[0]);
        }

        if (sctHits.length > 0) {
            result(
                "LOLBIN [[" + exeName + "]] Accessed SCT Scriptlet File [LOLBIN]",
                severe
            );
            log("[LOLBIN] prefetch sct: " + exeName + " @ " + lastRunStr + " | file: " + sctHits[0]);
        }

        if (tempHits.length >= 2 && guidHits.length === 0 && sctHits.length === 0) {
            result(
                "LOLBIN [[" + exeName + "]] Ran With Multiple Temp Files [LOLBIN]",
                warning
            );
            log("[LOLBIN] prefetch temp: " + exeName + " @ " + lastRunStr + " | files: " + tempHits.slice(0, 5).join(", "));
        }
    });
} catch(e) {
    log("[LOLBIN] Erro prefetch scan: " + e);
}

// ---------------------------------------------------------------
// DETECÇÃO 4 — Journal: .cs e .dll em Temp criados e logo deletados
// (ciclo de vida de 3-30 segundos do LOLBIN chain)
// ---------------------------------------------------------------
log("[LOLBIN] Verificando journal para LOLBIN artifacts...");

const journalEntries = journal() || [];
const WINDOW_3D     = 86400 * 3;

// Agrupa por GUID de arquivo (para detectar create+delete do mesmo arquivo)
const tmpFiles = {};

for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > WINDOW_3D) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();
    const fname  = entry.path.split(/[\\/]/).pop();

    // .cs ou .dll em Temp = LOLBIN artfact
    if (lower.includes("/temp/") &&
        (lower.endsWith(".cs") || lower.endsWith(".dll")) &&
        !lower.includes("/windows/") && !lower.includes("/program files/")) {

        const dk = lower;
        if (!tmpFiles[dk]) tmpFiles[dk] = { name: fname, events: [] };
        tmpFiles[dk].events.push(reason);

        // Se deletado = ciclo LOLBIN completo
        if (reason.includes("deleted") || reason.includes("rename_old")) {
            if (!reported.has(dk)) {
                result(
                    "LOLBIN Artifact Created+Deleted in Temp [[" + fname + "]] [LOLBIN]",
                    severe
                );
                log("[LOLBIN] journal tmp cycle: " + entry.path + " | events: " + tmpFiles[dk].events.join(","));
                reported.add(dk);
            }
        }
    }

    // .sct em qualquer pasta de usuário
    if (lower.includes("/users/") && lower.endsWith(".sct")) {
        const dk = lower + "|sct";
        if (!reported.has(dk)) {
            result(
                "SCT Scriptlet File in User Folder [[" + fname + "]] [" + entry.reason + "] [LOLBIN]",
                severe
            );
            log("[LOLBIN] journal sct: " + entry.path + " | reason: " + entry.reason);
            reported.add(dk);
        }
    }

    // certutil rodando de journal (certutil.exe acessando URL = dropper ativo)
    if (lower.includes("certutil") && reason.includes("data_extend")) {
        const dk = lower + "|certutil";
        if (!reported.has(dk)) {
            result(
                "certutil Download Activity in Journal [[" + fname + "]] [LOLBIN]",
                warning
            );
            log("[LOLBIN] journal certutil: " + entry.path);
            reported.add(dk);
        }
    }
}

// Arquivos .cs/.dll em Temp que existem (ainda não deletados)
for (const dk in tmpFiles) {
    if (!reported.has(dk)) {
        const info = tmpFiles[dk];
        if (info.events.length >= 1 && !info.events.some(e => e.includes("deleted"))) {
            // Ainda existe — verifica tamanho
            let sz = 0;
            try { sz = fileSize(dk) || 0; } catch(e) {}
            if (sz > 0 && sz < 500 * 1024) { // < 500 KB — DLL compilada pequena = suspeito
                result(
                    "LOLBIN Compiled DLL Still Present in Temp [[" + info.name + "]] [" + Math.round(sz / 1024) + " KB] [LOLBIN]",
                    warning
                );
                log("[LOLBIN] tmp DLL present: " + dk + " | size: " + sz);
                reported.add(dk);
            }
        }
    }
}

// ---------------------------------------------------------------
// DETECÇÃO 5 — Amcache de LOLBIN com execuções recentes
// ---------------------------------------------------------------
log("[LOLBIN] Verificando amcache LOLBIN...");

const amc = amcache() || [];
for (let i = 0; i < amc.length; i++) {
    const entry = amc[i];
    if (!entry?.path) continue;

    const lower = entry.path.toLowerCase().replace(/\\/g, "/");
    // installutil em temp ou pasta de usuário = anormal
    if (lower.includes("installutil") && (lower.includes("/temp/") || lower.includes("/users/"))) {
        const dk = lower;
        if (!reported.has(dk)) {
            result(
                "InstallUtil.exe Executed From Non-Standard Path [[" + entry.path.split(/[\\/]/).pop() + "]] [LOLBIN]",
                severe
            );
            log("[LOLBIN] amcache installutil: " + entry.path + " | SHA1: " + (entry.sha1 || "?"));
            reported.add(dk);
        }
    }

    // csc.exe em temp
    if (lower.includes("/temp/") && lower.includes("csc.exe")) {
        const dk = lower;
        if (!reported.has(dk)) {
            result(
                "csc.exe Executed From Temp [[" + entry.path.split(/[\\/]/).pop() + "]] [LOLBIN]",
                warning
            );
            log("[LOLBIN] amcache csc temp: " + entry.path);
            reported.add(dk);
        }
    }
}

log("[LOLBIN] Check concluido. Total reports: " + reported.size);
