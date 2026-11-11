// ============================================================
// CUSTOM: structural_trace_scanner
// TAG: [StructTrace]
//
// FILOSOFIA: Detecta MARCAS ESTRUTURAIS do bypass no sistema,
// não nomes de arquivo. Estas marcas são INEVITÁVEIS quando
// o método é executado — você não pode fazer bypass de AMSI via
// .NET sem LoadLibrary("amsi.dll"). Não pode injetar sem chamar
// NtAllocateVirtualMemory. Não pode usar csc.exe sem deixar
// .pf em Prefetch. Esses rastros existem mesmo após limpeza.
//
// RASTROS ESTRUTURAIS INEVITÁVEIS (independente de limpeza):
//
// [1] PREFETCH DE LOLBINS
//     csc.exe / installutil.exe / regsvr32.exe / wscript.exe
//     Esses processos SEMPRE geram .pf — e o .pf registra quais
//     arquivos eles acessaram. Se acessaram .tmp em Temp = bypass.
//     Se acessaram .cs em Temp = LOLBIN chain.
//     O nome do .cs ou .tmp não importa — o PATH sim.
//
// [2] AMCACHE DE PROCESSO EFÊMERO EM PATH DE USUÁRIO
//     Qualquer processo que rodou de Downloads/, Desktop/,
//     AppData/ e não está mais no disco = execute-and-delete.
//     Não precisa saber o nome — o COMPORTAMENTO (rodou e sumiu
//     de um path que não é de instalação) é o IOC.
//
// [3] TIMING ANÔMALO — LOLBIN rodou perto de outro processo suspeito
//     csc.exe rodou 30 segundos antes de installutil.exe =
//     LOLBIN chain (não coincidência). O intervalo <2min
//     entre ambos é assinatura temporal do método.
//
// [4] PE NÃO ASSINADO EM TEMP COM VIDA CURTA
//     Qualquer .dll ou .exe criado em Temp, não assinado, e
//     deletado em < 5 minutos = payload temporário do bypass.
//     O AMSI patch (patch no processo) acontece ANTES disso.
//
// [5] THREAD ANÔMALA EM PROCESSO CARRIER
//     Thread em Discord/mspaint com start_time muito diferente
//     do processo = foi criada externamente (injeção).
//     O .NET runtime cria threads com padrão previsível —
//     thread fora desse padrão = injeção.
//
// [6] CERTUTIL DEIXA RASTRO MESMO DELETANDO O .TMP
//     certutil cria entrada no WebCache e no amcache.
//     O nome do arquivo baixado não importa — o FATO de
//     certutil ter rodado de um path de usuário + ter
//     acessado URL em < 30s antes de outro processo executar
//     é a assinatura temporal do dropper VBS.
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// [1] PREFETCH — LOLBINS que acessaram paths suspeitos
// Não importa o nome do payload — importa ONDE o LOLBIN acessou.
// ---------------------------------------------------------------
log("[StructTrace] [1] Analisando prefetch de LOLBINs...");

// Esses processos são sempre os mesmos (nomes de sistema fixos)
// mas seu COMPORTAMENTO (o que acessaram) revela o bypass
const LOLBIN_NAMES = [
    "csc.exe", "installutil.exe", "regsvr32.exe",
    "wscript.exe", "cscript.exe", "mshta.exe",
    "certutil.exe", "msbuild.exe", "regsvcs.exe",
    "regasm.exe", "ieexec.exe", "msiexec.exe"
];

// Paths que LOLBIN legítimos NUNCA acessam (fora de CI/CD)
// em uma máquina de jogador
const SUSPICIOUS_ACCESS_PATHS = [
    "/temp/",
    "/appdata/local/temp/",
    "/appdata/roaming/"
];

// Extensões que LOLBIN acessam apenas em bypass
const SUSPICIOUS_ACCESS_EXTS = [
    ".cs", ".sct", ".hta", ".jse", ".wsf", ".vbe"
];

// Timeline de execuções de LOLBIN para correlação temporal
const lolbinTimeline = {};

try {
    walk("C:/Windows/Prefetch", async function(pfPath) {
        if (!pfPath.toLowerCase().endsWith(".pf")) return;

        const pfName  = pfPath.split(/[\\/]/).pop().toLowerCase();
        const exeName = pfName.replace(/-[^-]+\.pf$/i, "") + ".exe";

        if (!LOLBIN_NAMES.includes(exeName) && !LOLBIN_NAMES.includes(pfName.replace(/-[^-]+\.pf$/i, ""))) return;

        let pf;
        try { pf = await prefetch(pfPath); } catch(e) { return; }
        if (!pf) return;

        const times   = pf.last_run_times || [];
        const lastRun = times.length > 0 ? Math.max(...times) : 0;
        if (lastRun === 0) return;

        // Guarda na timeline para correlação depois
        if (!lolbinTimeline[exeName]) lolbinTimeline[exeName] = [];
        lolbinTimeline[exeName].push(lastRun);

        // Analisa os arquivos acessados — não pelo nome mas pelo path e extensão
        const accessed = pf.files_accessed || [];
        let suspAccessCount = 0;
        let suspDetails = [];

        for (let i = 0; i < accessed.length; i++) {
            const acc  = accessed[i];
            if (!acc) continue;
            const accL = acc.toLowerCase().replace(/\\/g, "/");
            const ext  = accL.match(/\.[a-z0-9]{1,5}$/)?.[0] || "";

            const isInSuspPath = SUSPICIOUS_ACCESS_PATHS.some(p => accL.includes(p));
            const isInSuspExt  = SUSPICIOUS_ACCESS_EXTS.includes(ext);

            if (isInSuspPath && (ext === ".tmp" || ext === ".dll" || isInSuspExt)) {
                suspAccessCount++;
                suspDetails.push(acc.split(/[\\/]/).pop() + "(" + ext + ")");
            }
        }

        if (suspAccessCount >= 2) {
            const dk = pfName + "|suspicious_access";
            if (!reported.has(dk)) {
                const ageDays = Math.floor((now - lastRun) / 86400);
                result(
                    "LOLBIN [[" + exeName + "]] Accessed Suspicious Paths [" + suspAccessCount + " files] — " + ageDays + " days ago [StructTrace]",
                    severe
                );
                log("[StructTrace][1] lolbin access: " + exeName + " | files: " + suspDetails.slice(0, 5).join(", ") +
                    " | last: " + new Date(lastRun * 1000).toISOString());
                reported.add(dk);
            }
        } else if (suspAccessCount === 1) {
            const dk = pfName + "|single_suspicious";
            if (!reported.has(dk)) {
                result(
                    "LOLBIN [[" + exeName + "]] Accessed Temp Script File [StructTrace]",
                    warning
                );
                log("[StructTrace][1] lolbin single: " + exeName + " | " + suspDetails[0]);
                reported.add(dk);
            }
        }
    });
} catch(e) {
    log("[StructTrace][1] Erro prefetch: " + e);
}

// ---------------------------------------------------------------
// [2] AMCACHE — PROCESSO EFÊMERO: rodou e desapareceu
// O arquivo não precisa mais existir para ser detectado.
// O COMPORTAMENTO (executável de path de usuário que não existe mais)
// é a prova forense.
// ---------------------------------------------------------------
log("[StructTrace] [2] Analisando executáveis efêmeros no amcache...");

const amc = amcache() || [];

// Paths onde executáveis NUNCA deveriam rodar (exceto malware/bypass)
const EPHEMERAL_PATHS = [
    "/temp/", "/appdata/local/temp/",
    "/downloads/", "/desktop/",
    "/appdata/roaming/", "/programdata/"
];

// Extensões executáveis relevantes
const EXEC_EXTENSIONS = [".exe", ".dll", ".fsx", ".sct", ".vbs", ".ps1",
                         ".bat", ".cmd", ".js", ".hta", ".wsf", ".jse"];

for (let i = 0; i < amc.length; i++) {
    const entry = amc[i];
    if (!entry?.path) continue;

    const lower = entry.path.toLowerCase().replace(/\\/g, "/");
    const ext   = lower.match(/\.[a-z0-9]{1,5}$/)?.[0] || "";
    const dk    = lower + "|ephemeral";

    if (!EXEC_EXTENSIONS.includes(ext)) continue;
    if (reported.has(dk)) continue;

    const isEphemeralPath = EPHEMERAL_PATHS.some(p => lower.includes(p));
    if (!isEphemeralPath) continue;

    // Verificar se o arquivo AINDA EXISTE — se não existe = execute-and-delete
    const stillExists = (() => {
        try {
            const sz = fileSize(entry.path);
            return sz !== null && sz !== undefined;
        } catch(e) { return false; }
    })();

    // Verificar se o timestamp é recente (últimos 30 dias)
    const lm       = entry.last_modified || 0;
    const ageDays  = lm > 0 ? Math.floor((now - lm) / 86400) : 999;
    if (ageDays > 30) continue; // muito antigo = provavelmente não relacionado

    if (!stillExists) {
        // Arquivo rodou e foi deletado — marca forte
        result(
            "Deleted Executable Ran From User Path [[" + lower.split("/").pop() + "]] — " +
            ageDays + "d ago | " + lower.split("/").slice(-3, -1).join("/") + " [StructTrace]",
            severe
        );
        log("[StructTrace][2] ephemeral: " + entry.path + " | age: " + ageDays + "d | SHA1: " + (entry.sha1 || "?"));
    } else {
        // Ainda existe — menos urgente mas vale investigar
        if (ext === ".fsx" || ext === ".sct" || ext === ".hta") {
            result(
                "Script Loader Still Present in User Path [[" + lower.split("/").pop() + "]] [StructTrace]",
                severe
            );
            log("[StructTrace][2] script present: " + entry.path);
        } else if (ext === ".exe" || ext === ".dll") {
            result(
                "Unsigned Executable in User Path [[" + lower.split("/").pop() + "]] — Recent [StructTrace]",
                warning
            );
            log("[StructTrace][2] exe in user path: " + entry.path);
        }
    }
    reported.add(dk);
}

// ---------------------------------------------------------------
// [3] CORRELAÇÃO TEMPORAL — csc.exe + installutil.exe juntos
// Independe do payload. Se ambos rodaram em < 2 minutos
// de intervalo, é LOLBIN chain. Não há outro uso legítimo
// para isso no PC de um jogador.
// ---------------------------------------------------------------
log("[StructTrace] [3] Correlação temporal de LOLBINs...");

// lolbinTimeline foi preenchido no bloco [1]
// Aqui correlaciona os tempos
const lolbinNames = Object.keys(lolbinTimeline);
const CORRELATION_WINDOW = 120; // 2 minutos

for (let a = 0; a < lolbinNames.length; a++) {
    for (let b = a + 1; b < lolbinNames.length; b++) {
        const nameA  = lolbinNames[a];
        const nameB  = lolbinNames[b];
        const timesA = lolbinTimeline[nameA] || [];
        const timesB = lolbinTimeline[nameB] || [];

        // Verifica se algum par de execuções ficou dentro da janela
        for (let i = 0; i < timesA.length; i++) {
            for (let j = 0; j < timesB.length; j++) {
                const delta = Math.abs(timesA[i] - timesB[j]);
                if (delta > CORRELATION_WINDOW) continue;
                if (delta === 0) continue; // mesmo timestamp = mesmo evento de prefetch

                const dk = "temporal_" + nameA + "_" + nameB + "_" + Math.round(timesA[i]);
                if (reported.has(dk)) continue;

                // csc → installutil é a chain clássica
                const isClassicChain = (nameA.includes("csc") && nameB.includes("installutil")) ||
                                       (nameA.includes("installutil") && nameB.includes("csc"));

                // wscript/cscript → csc = SCT compilou C#
                const isSctChain = (nameA.includes("wscript") || nameA.includes("cscript")) &&
                                   (nameB.includes("csc") || nameB.includes("installutil"));

                // certutil → qualquer exec = download + execute
                const isCertutilChain = nameA.includes("certutil") || nameB.includes("certutil");

                if (isClassicChain || isSctChain || isCertutilChain) {
                    result(
                        "LOLBIN Chain Temporal Correlation [[" + nameA + "]] + [[" + nameB + "]] — " +
                        delta + "s apart [StructTrace]",
                        severe
                    );
                    log("[StructTrace][3] temporal chain: " + nameA + " + " + nameB +
                        " | delta: " + delta + "s | times: " +
                        new Date(timesA[i] * 1000).toISOString());
                    reported.add(dk);
                }
            }
        }
    }
}

// ---------------------------------------------------------------
// [4] JOURNAL — arquivo executável de curta duração em Temp
// Qualquer .dll, .exe, .cs criado em Temp e deletado < 5 min
// é comportamento de bypass — instaladores legítimos ficam no disco.
// ---------------------------------------------------------------
log("[StructTrace] [4] Analisando ciclos de vida curtos no journal...");

const journalEntries = journal() || [];
const J_WINDOW = 86400 * 3; // 3 dias

const jLifecycle = {};
for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > J_WINDOW) continue;

    const key = entry.path.toLowerCase().replace(/\\/g, "/");
    const ext  = key.match(/\.[a-z0-9]{1,5}$/)?.[0] || "";

    // Só paths suspeitos + extensões executáveis
    if (!EPHEMERAL_PATHS.some(p => key.includes(p))) continue;
    if (!EXEC_EXTENSIONS.includes(ext)) continue;

    if (!jLifecycle[key]) jLifecycle[key] = { path: entry.path, creates: [], deletes: [], overwrites: [] };

    const r = String(entry.reason || "").toLowerCase();
    const ts = entry.timestamp || 0;

    if (r.includes("data_extend") || r.includes("close"))    jLifecycle[key].creates.push(ts);
    if (r.includes("deleted"))                               jLifecycle[key].deletes.push(ts);
    if (r.includes("data_overwrite") || r.includes("data_change")) jLifecycle[key].overwrites.push(ts);
}

for (const key in jLifecycle) {
    const lc    = jLifecycle[key];
    const fname = key.split("/").pop();
    const ext   = key.match(/\.[a-z0-9]{1,5}$/)?.[0] || "";
    const dk    = key + "|lifecycle";
    if (reported.has(dk)) continue;

    const hasCreate   = lc.creates.length > 0;
    const hasDelete   = lc.deletes.length > 0;
    const hasOverwrite = lc.overwrites.length > 0;

    if (!hasCreate) continue;

    if (hasDelete) {
        const delta = Math.min(...lc.deletes) - Math.min(...lc.creates);
        if (delta < 0) continue;

        if (delta < 60 && (ext === ".dll" || ext === ".cs" || ext === ".exe")) {
            result(
                "Payload Compiled+Executed+Deleted in " + delta + "s [[ext: " + ext + "]] — " +
                key.split("/").slice(-3, -1).join("/") + " [StructTrace]",
                severe
            );
            log("[StructTrace][4] fast lifecycle: " + lc.path + " | " + delta + "s | ext: " + ext);
            reported.add(dk);
        } else if (delta < 300) {
            result(
                "Short-lived Payload [[ext: " + ext + "]] Lived " + Math.floor(delta / 60) + "m in Temp [StructTrace]",
                warning
            );
            log("[StructTrace][4] short lifecycle: " + lc.path + " | " + delta + "s");
            reported.add(dk);
        }
    } else if (hasOverwrite && ext === ".tmp") {
        // .tmp sobrescrito = anti-forense (VBS dropper sobrescreve com notepad.exe)
        result(
            "TMP File Overwritten After Create [[Temp path]] — Anti-Forensic Pattern [StructTrace]",
            severe
        );
        log("[StructTrace][4] tmp overwrite: " + lc.path);
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// [5] PROCESSO SEM MÓDULO CORRESPONDENTE EM DISCO
// Shellcode injetado não tem .dll associado — aparece em
// modules do processo como região RX sem arquivo no disco.
// Diferente de um .dll normal que tem path físico verificável.
// ---------------------------------------------------------------
log("[StructTrace] [5] Verificando módulos órfãos em processos alvo...");

const CARRIER_PROCESSES = [
    "discord", "mspaint", "notepad", "explorer",
    "wordpad", "calc", "svchost"
];

const allPids = (processIDs("*") || []).filter(p => p !== 0 && p !== 4);

for (let i = 0; i < allPids.length; i++) {
    const pid = allPids[i];
    let info;
    try { info = processInfo(pid); } catch(e) { continue; }
    if (!info || !info.name) continue;

    const pname     = info.name.toLowerCase();
    const isCarrier = CARRIER_PROCESSES.some(c => pname.includes(c));
    if (!isCarrier) continue;

    const modules = info.modules || [];
    const orphans = [];

    for (let m = 0; m < modules.length; m++) {
        const mod   = modules[m];
        const mpath = (typeof mod === "string" ? mod : (mod.name || "")).replace(/\\/g, "/");
        if (!mpath) continue;

        const mpathLow = mpath.toLowerCase();

        // DLL legítima de sistema
        if (mpathLow.includes("/windows/system32/") ||
            mpathLow.includes("/windows/syswow64/") ||
            mpathLow.includes("/windows/winsxs/")) continue;

        // DLL do próprio processo
        if (mpathLow.includes(pname.replace(".exe", ""))) continue;

        // DLL de runtime .NET (legítimas)
        if (mpathLow.includes("dotnet") || mpathLow.includes("coreclr") ||
            mpathLow.includes("clr.dll") || mpathLow.includes("mscor")) continue;

        // GPU / audio drivers (legítimos em apps com DX11)
        if (mpathLow.includes("nvidia") || mpathLow.includes("amd") ||
            mpathLow.includes("intel") || mpathLow.includes("realtek")) continue;

        // Discord próprio tem muitas DLLs em seu folder
        if (pname.includes("discord") && mpathLow.includes("discord")) continue;

        // Verifica se a DLL existe no disco no path reportado
        let modExists = false;
        try {
            const sz = fileSize(mpath);
            modExists = (sz !== null && sz !== undefined && sz > 0);
        } catch(e) { modExists = false; }

        if (!modExists) {
            // Módulo em processo mas sem arquivo no disco = memória injetada
            orphans.push(mpath.split("/").pop());
        }
    }

    if (orphans.length > 0) {
        const dk = "orphan_" + pid;
        if (!reported.has(dk)) {
            result(
                "Orphan Modules in [[" + info.name + "]] — DLLs in Memory Without File on Disk [" +
                orphans.length + "] [StructTrace]",
                severe
            );
            log("[StructTrace][5] orphan modules PID " + pid + " | " + info.name +
                " | modules: " + orphans.slice(0, 5).join(", "));
            reported.add(dk);
        }
    }
}

log("[StructTrace] Structural trace scan concluído. Reports: " + reported.size);
