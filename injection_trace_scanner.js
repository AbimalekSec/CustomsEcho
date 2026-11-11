// ============================================================
// CUSTOM: injection_trace_scanner
// TAG: [InjTrace]
// Detecta RASTROS PÓS-EXECUÇÃO de injeção de código:
//
// Modelo de injeção do Leviathan (confirmado em análise):
//   1. OpenProcess(PROCESS_ALL_ACCESS) → Discord
//   2. NtAllocateVirtualMemory (RW) → alloca stub de Sleep
//   3. NtWriteVirtualMemory     → escreve stub (loop Sleep)
//   4. NtProtectVirtualMemory   → muda para RX
//   5. CreateRemoteThread       → executa stub (sincronismo)
//   6. NtAllocateVirtualMemory  → alloca shellcode (RW)
//   7. NtWriteVirtualMemory em chunks de 512 bytes
//   8. NtProtectVirtualMemory   → RX
//   9. CreateRemoteThread       → executa shellcode
//  10. NtWriteVirtualMemory     → ZERA 4096 bytes (apaga header PE)
//  11. NtFreeVirtualMemory      → libera regiões
//  12. NtSetInformationThread(0x11) → HideFromDebugger em threads Discord
//
// O rastro que sobra:
//  - handles órfãos de thread no processo alvo
//  - regiões de memória RX sem módulo associado (shellcode sem loader)
//  - NtQuerySystemInformation(16) = handle scanning (cleanup)
//  - mspaint.exe como processo distractor (Astrohook cleaner)
//  - threads no Discord com start_address fora de módulo mapeado
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// ALVOS CONHECIDOS DE INJEÇÃO — confirmados em análise
// ---------------------------------------------------------------
const INJECTION_TARGETS = [
    "discord", "mspaint", "notepad", "explorer",
    "svchost", "taskmgr", "rundll32", "regsvr32",
    "dotnet", "powershell", "pwsh", "csc",
    "installutil", "msbuild"
];

// APIs que indicam injeção ATIVA em memória
const INJECTION_API_COMBOS = [
    // Combo clássico Leviathan: alloc + write + protect + thread
    ["NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtProtectVirtualMemory"],
    // Combo via kernel32 (variante)
    ["VirtualAllocEx", "WriteProcessMemory", "VirtualProtectEx"],
    // Thread creation variants
    ["NtCreateThreadEx", "NtAllocateVirtualMemory"],
    ["RtlCreateUserThread", "WriteProcessMemory"],
    // Thread context hijacking (SuspendThread + SetThreadContext)
    ["SuspendThread", "SetThreadContext", "ResumeThread"],
    ["SuspendThread", "NtSetContextThread"]
];

// APIs de cleanup pós-injeção (Leviathan FullCleanup)
const CLEANUP_APIS = [
    "NtFreeVirtualMemory",
    "NtTerminateThread",
    "NtSetInformationThread",
    "NtQuerySystemInformation",
    "CloseHandle"
];

// Sleep stub pattern: Leviathan injeta loop-stub antes do payload
const SLEEP_STUB_PATTERNS = [
    "Sleep",
    // Bytes do sleep stub: 48 C7 C1 FF FF FF FF FF 15 (mov rcx,-1; call [Sleep])
    "NtWaitForSingleObject"
];

// ---------------------------------------------------------------
// WHITELIST
// ---------------------------------------------------------------
const WLIST = [
    "fivem_gtaprocess", "fivem_b", "redm_", "parsecd", "echo-",
    "msmpeng", "windefend", "msseces", "searchfilterhost", "searchprotocolhost",
    // debuggers legítimos que naturalmente usam essas APIs
    "x64dbg", "x32dbg", "ollydbg", "windbg", "ida", "devenv"
];

function isWhitelisted(name) {
    const lower = name.toLowerCase();
    return WLIST.some(w => lower.includes(w));
}

function isKnownTarget(name) {
    const lower = name.toLowerCase();
    return INJECTION_TARGETS.some(t => lower.includes(t));
}

// ---------------------------------------------------------------
// ANÁLISE DE PROCESSO
// ---------------------------------------------------------------
const MAX_WORKERS = 20;

async function analyzeProcess(pid) {
    if (pid === 0 || pid === 4) return;

    let info;
    try { info = processInfo(pid); } catch(e) { return; }
    if (!info || !info.name) return;
    if (isWhitelisted(info.name)) return;

    const pname   = info.name.toLowerCase();
    const isTarget = isKnownTarget(pname);

    // ---- FASE 1: Busca por combos de APIs de injeção ----
    // Cada combo é buscado como um grupo — exige TODOS presentes
    for (let c = 0; c < INJECTION_API_COMBOS.length; c++) {
        const combo = INJECTION_API_COMBOS[c];
        let found = [];
        try { found = strings([pid], combo, true) || []; } catch(e) { continue; }

        const allPresent = combo.every(api => found.includes(api));
        if (!allPresent) continue;

        const comboName = combo.slice(0, 2).join(" + ");

        if (isTarget) {
            // Processo alvo com combo completo = injeção confirmada ou rastro ativo
            result(
                "Injection API Combo in Target [[" + info.name + "]] [[" + comboName + "]] [InjTrace]",
                severe
            );
        } else {
            // Qualquer outro processo com combo de injeção = suspeito
            result(
                "Injection API Combo in [[" + info.name + "]] [[" + comboName + "]] [InjTrace]",
                warning
            );
        }
        log("[InjTrace] PID " + pid + " | " + info.name + " | combo: " + combo.join(", "));
        break; // um combo é suficiente para reportar
    }

    // ---- FASE 2: Cleanup pós-injeção (Leviathan FullCleanup) ----
    // NtQuerySystemInformation(16) + NtFreeVirtualMemory = handle scan + memory cleanup
    if (isTarget) {
        let foundClean = [];
        try { foundClean = strings([pid], CLEANUP_APIS, true) || []; } catch(e) {}

        // HideFromDebugger confirma Leviathan cleanup ativo
        const hasHide = foundClean.includes("NtSetInformationThread");
        const hasFree = foundClean.includes("NtFreeVirtualMemory");
        const hasQuery = foundClean.includes("NtQuerySystemInformation");

        if (hasHide && (hasFree || hasQuery)) {
            result(
                "Post-Injection Cleanup Active in [[" + info.name + "]] — Leviathan Pattern [InjTrace]",
                severe
            );
            log("[InjTrace] cleanup: " + info.name + " PID " + pid + " | " +
                foundClean.filter(s => ["NtSetInformationThread","NtFreeVirtualMemory","NtQuerySystemInformation"].includes(s)).join(", "));
        }
    }

    // ---- FASE 3: Discord especificamente — alvo primário do Leviathan ----
    if (pname.includes("discord")) {
        // Sleep stub + alloc = injeção em progresso ou recém feita
        let foundStub = [];
        try { foundStub = strings([pid], [...SLEEP_STUB_PATTERNS, "NtAllocateVirtualMemory"], true) || []; } catch(e) {}

        if (foundStub.length >= 2 && foundStub.includes("NtAllocateVirtualMemory")) {
            result(
                "Sleep Stub Injection Pattern in Discord [[PID: " + pid + "]] [InjTrace]",
                severe
            );
            log("[InjTrace] Discord sleep stub PID " + pid + ": " + foundStub.join(", "));
        }

        // Módulos do Discord — detecta DLL injetada (aparece em modules sem ser esperada)
        const modules = info.modules || [];
        const suspModules = modules.filter(function(m) {
            if (!m) return false;
            const ml = (typeof m === "string" ? m : m.name || "").toLowerCase().replace(/\\/g, "/");
            // DLL fora de System32/SysWOW64/Windows não é normal no Discord
            if (ml.includes("/windows/system32/")) return false;
            if (ml.includes("/windows/syswow64/")) return false;
            if (ml.includes("/windows/winsxs/")) return false;
            if (ml.includes("/discord/")) return false;
            if (ml.includes("/nvidia/")) return false;
            if (ml.includes("/amd/")) return false;
            if (!ml.endsWith(".dll")) return false;
            return true;
        });

        if (suspModules.length > 0) {
            const names = suspModules.slice(0, 5).map(function(m) {
                return typeof m === "string" ? m.split(/[\\/]/).pop() : (m.name || "?").split(/[\\/]/).pop();
            });
            result(
                "Unexpected DLL in Discord [[" + names.join(", ") + "]] [InjTrace]",
                warning
            );
            log("[InjTrace] Discord unexpected modules PID " + pid + ": " + names.join(", "));
        }
    }

    // ---- FASE 4: mspaint.exe como distractor (Astrohook cleaner) ----
    // O Astrohook mata e reinicia mspaint — se mspaint estiver rodando
    // com tempo de inicialização muito recente, pode ser o distractor
    if (pname.includes("mspaint")) {
        const startTime    = info.start_time || 0;
        const runningFor   = now - startTime;

        // mspaint iniciado há menos de 60 segundos = possível distractor
        if (startTime > 0 && runningFor < 60) {
            // Confirma com strings de bypass
            let foundBypass = [];
            try {
                foundBypass = strings([pid], [
                    "AmsiScanBuffer", "Assembly.Load", "astrohook", "hugoleitevitor"
                ], false) || [];
            } catch(e) {}

            if (foundBypass.length > 0) {
                result(
                    "mspaint.exe Recently Started With Bypass Strings [[" + runningFor + "s ago]] [InjTrace]",
                    severe
                );
                log("[InjTrace] mspaint distractor PID " + pid + " started " + runningFor + "s ago | " + foundBypass.join(", "));
            } else {
                result(
                    "mspaint.exe Recently Restarted [[" + runningFor + "s ago]] — Possible Astrohook Cleaner [InjTrace]",
                    warning
                );
                log("[InjTrace] mspaint fresh start PID " + pid + " @ " + runningFor + "s ago");
            }
        }
    }
}

// ---------------------------------------------------------------
// PARALELISMO
// ---------------------------------------------------------------
async function scanParallel(pids) {
    const unique = [...new Set(pids)];
    const workers = [];
    for (let i = 0; i < MAX_WORKERS && i < unique.length; i++) {
        workers.push((async () => {
            for (let j = i; j < unique.length; j += MAX_WORKERS) {
                await analyzeProcess(unique[j]);
            }
        })());
    }
    await Promise.all(workers);
}

// ---------------------------------------------------------------
// JOURNAL: rastros pós-injeção no filesystem
// Leviathan zera headers PE → NtWriteVirtualMemory(zeros, 4096)
// Astrohook sobrescreve .tmp com notepad.exe
// Ambos deletam .cs/.dll após LOLBIN chain
// ---------------------------------------------------------------
log("[InjTrace] Iniciando análise de journal pós-injeção...");

const journalEntries = journal() || [];
const WINDOW_6H = 3600 * 6;

// Agrupa events por path para detectar ciclos create→delete
const pathEvents = {};

for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > WINDOW_6H) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();

    if (!pathEvents[lower]) pathEvents[lower] = [];
    pathEvents[lower].push({ reason: reason, ts: entry.timestamp || 0, raw: entry.path });
}

// Detectar ciclos suspeitos
for (const pathKey in pathEvents) {
    const evts = pathEvents[pathKey];
    const fname = pathKey.split("/").pop();

    // Pattern 1: arquivo em Temp com create + overwrite rápido (anti-forense VBS)
    if (pathKey.includes("/temp/") || pathKey.includes("\\temp\\")) {
        const hasExtend   = evts.some(e => e.reason.includes("data_extend"));
        const hasOverwrite = evts.some(e => e.reason.includes("data_overwrite"));
        const hasClose    = evts.some(e => e.reason.includes("close"));

        if (hasExtend && hasOverwrite && hasClose) {
            const dk = pathKey + "|cycle";
            if (!reported.has(dk)) {
                result(
                    "Temp File Overwritten After Write [[" + fname + "]] — Anti-Forensic Pattern [InjTrace]",
                    severe
                );
                log("[InjTrace] journal cycle: " + pathKey + " | events: " + evts.map(e => e.reason).join(","));
                reported.add(dk);
            }
        }
    }

    // Pattern 2: .dll em Temp deletado logo após create (LOLBIN cleanup)
    if ((fname.endsWith(".dll") || fname.endsWith(".cs")) &&
        (pathKey.includes("/temp/") || pathKey.includes("\\temp\\"))) {
        const hasCreate = evts.some(e => e.reason.includes("data_extend") || e.reason.includes("close"));
        const hasDelete = evts.some(e => e.reason.includes("deleted"));

        if (hasCreate && hasDelete) {
            // Calcula delta temporal entre create e delete
            const creates = evts.filter(e => e.reason.includes("data_extend") || e.reason.includes("close")).map(e => e.ts);
            const deletes = evts.filter(e => e.reason.includes("deleted")).map(e => e.ts);
            const minCreate = Math.min(...creates);
            const maxDelete = Math.max(...deletes);
            const deltaSeconds = maxDelete - minCreate;

            const dk = pathKey + "|lolbin";
            if (!reported.has(dk)) {
                if (deltaSeconds < 60) {
                    result(
                        "LOLBIN Artifact Created+Deleted in " + deltaSeconds + "s [[" + fname + "]] [InjTrace]",
                        severe
                    );
                } else {
                    result(
                        "LOLBIN Artifact Created+Deleted [[" + fname + "]] [InjTrace]",
                        warning
                    );
                }
                log("[InjTrace] lolbin cycle: " + pathKey + " delta: " + deltaSeconds + "s");
                reported.add(dk);
            }
        }
    }
}

// ---------------------------------------------------------------
// SCAN DE PROCESSOS
// ---------------------------------------------------------------
log("[InjTrace] Iniciando scan de processos...");
const allPids = (processIDs("*") || []).filter(p => p !== 0 && p !== 4);
scanParallel(allPids);
