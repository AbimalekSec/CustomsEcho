// ============================================================
// CUSTOM: c2_network_tracer
// TAG: [C2Net]
// Detecta RASTROS DE COMUNICAÇÃO COM C2 (GitHub) e indicadores
// de atividade de rede do toolkit:
//
// O Astrohook e Leviathan usam GitHub como C2:
//   github.com/hugoleitevitor-cyber/aaaaaaaaaaaaaaa
//   raw.githubusercontent.com (para download direto)
//   github.com/vendetta1533/quebrocamabox
//
// Métodos de download:
//   - WebClient.DownloadData() via .NET
//   - HttpClient.GetByteArrayAsync() via .NET
//   - certutil -urlcache -split -f <url>
//
// Rastros de rede que sobram:
//   1. DNS cache — hostname resolvido (certutil limpa, mas pode sobrar)
//   2. Conexões ativas — processo com conexão para GitHub
//   3. Hosts file modificado — bloqueio de domínios de AC (anti-detecção)
//   4. Journal do hosts file — modificação recente
//   5. Event log 4688 — processo criado com linha de comando contendo URL
//   6. PowerShell event 403 — sessão PS com download de URL suspeita
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// DOMÍNIOS C2 CONFIRMADOS
// ---------------------------------------------------------------
const C2_DOMAINS = [
    "hugoleitevitor-cyber",
    "hugoleitevitor",
    "aaaaaaaaaaaaaaa",
    "vendetta1533",
    "quebrocamabox",
    "raw.githubusercontent.com",
    "github.com/hugoleit",
    "github.com/vendetta"
];

// Domínios de anti-cheat bloqueados nos hosts — indica patch de host file
// (toolkit bloqueia AC domains para impedir updates de assinaturas)
const BLOCKED_AC_DOMAINS = [
    "easyanticheat.net",
    "battleye.com",
    "be.lol",
    "nexon.net",
    "vanguard.",
    "faceit.com",
    "esportal.com"
];

// Domínios de auth de cheat — se aparecem no hosts = toolkit bloqueando AC
// e também servindo como IOC de que a pessoa usa cheat
const CHEAT_AUTH_DOMAINS = [
    "keyauth.win", "keyauth.cc", "skript.gg",
    "licenseauth.cloud", "loader.cc", "keyauth.win"
];

function matchesC2(str) {
    const lower = (str || "").toLowerCase();
    return C2_DOMAINS.some(d => lower.includes(d));
}

// ---------------------------------------------------------------
// 1. CONEXÕES ATIVAS DE PROCESSO — GitHub C2 live
// ---------------------------------------------------------------
log("[C2Net] Verificando conexões ativas...");

const allPids = (processIDs("*") || []).filter(p => p !== 0 && p !== 4);

const CONN_WHITELIST = [
    "fivem_gtaprocess", "fivem_b", "redm_", "parsecd", "echo-",
    "msmpeng", "windefend", "searchfilterhost", "searchprotocolhost"
];

function isConnWhitelisted(name) {
    const lower = name.toLowerCase();
    return CONN_WHITELIST.some(w => lower.includes(w));
}

for (let i = 0; i < allPids.length; i++) {
    const pid = allPids[i];
    let info;
    try { info = processInfo(pid); } catch(e) { continue; }
    if (!info || !info.name) continue;
    if (isConnWhitelisted(info.name)) continue;

    const conns = info.connections || [];
    for (let c = 0; c < conns.length; c++) {
        const conn  = conns[c];
        const raddr = (conn.raddr || "").toLowerCase();
        const state = (conn.state || "").toUpperCase();

        if (!matchesC2(raddr)) continue;

        const isLive = state === "ESTABLISHED" || state === "CLOSE_WAIT";
        const dk     = "conn_" + pid + "_" + raddr;
        if (reported.has(dk)) continue;

        if (isLive) {
            result(
                "Live C2 Connection [[" + info.name + "]] → [[" + conn.raddr + "]] [C2Net]",
                severe
            );
        } else {
            result(
                "C2 Connection Trace [[" + info.name + "]] → [[" + conn.raddr + "]] [" + state + "] [C2Net]",
                warning
            );
        }
        log("[C2Net] PID " + pid + " | " + info.name + " | " + conn.raddr + " (" + state + ")");
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// 2. HOSTS FILE — modificado pelo toolkit para bloquear AC domains
//    Marcador confirmado em análise: "# System DNS optimization"
//    (esse comentário específico é inserido pelo toolkit)
// ---------------------------------------------------------------
log("[C2Net] Verificando hosts file...");

const HOSTS_PATH = "C:/Windows/System32/drivers/etc/hosts";

// YARA inline para o hosts file
const HOSTS_YARA = `
rule Hosts_Toolkit_Marker {
    meta:
        severity = "severe"
        name = "Astrohook Hosts File Marker"
    strings:
        $marker = "# System DNS optimization" ascii
        $kauth  = "keyauth.win" ascii nocase
        $eas    = "easyanticheat.net" ascii nocase
        $be     = "battleye.com" ascii nocase
        $sk     = "skript.gg" ascii nocase
    condition:
        $marker or
        ($kauth and $eas) or
        ($kauth and $be) or
        2 of ($kauth, $eas, $be, $sk)
}

rule Hosts_AC_Block_Pattern {
    meta:
        severity = "warning"
        name = "Anti-Cheat Domains Blocked in Hosts"
    strings:
        $eas  = "easyanticheat.net" ascii nocase
        $be   = "battleye.com"      ascii nocase
        $vg   = "vanguard."         ascii nocase
        $face = "faceit.com"        ascii nocase
    condition:
        2 of them
}

rule Hosts_CheatAuth_Domains {
    meta:
        severity = "severe"
        name = "Cheat Auth Domains in Hosts File"
    strings:
        $ka  = "keyauth.win"         ascii nocase
        $ka2 = "keyauth.cc"          ascii nocase
        $sk  = "skript.gg"           ascii nocase
        $lc  = "licenseauth.cloud"   ascii nocase
    condition:
        1 of them
}
`;

let hostsMatches = [];
try { hostsMatches = yara(HOSTS_PATH, HOSTS_YARA) || []; } catch(e) {
    log("[C2Net] hosts file inacessível: " + e);
}

if (hostsMatches.length > 0) {
    const sev2 = hostsMatches.some(m => m.includes("Marker") || m.includes("CheatAuth")) ? severe : warning;
    result(
        "Hosts File Tampered [[" + hostsMatches.join(", ") + "]] [C2Net]",
        sev2
    );
    log("[C2Net] hosts YARA: " + hostsMatches.join(", "));
}

// Modificação recente do hosts file
const hostsLW = lastWrite(HOSTS_PATH) || 0;
if (hostsLW > 0 && now - hostsLW < 86400 * 7) {
    const daysSince = Math.floor((now - hostsLW) / 86400);
    result(
        "Hosts File Modified [[" + daysSince + " days ago]] [C2Net]",
        hostsMatches.length > 0 ? severe : warning
    );
    log("[C2Net] hosts lastWrite: " + new Date(hostsLW * 1000).toISOString());
}

// ---------------------------------------------------------------
// 3. JOURNAL DO HOSTS FILE
// ---------------------------------------------------------------
log("[C2Net] Verificando journal do hosts file...");

const journalEntries = journal() || [];
for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (now - (entry.timestamp || 0) > 86400 * 7) continue;

    const lower  = entry.path.toLowerCase().replace(/\\/g, "/");
    const reason = String(entry.reason || "").toLowerCase();

    if (!lower.includes("drivers/etc/hosts") && !lower.endsWith("/hosts")) continue;

    const dk = "hosts_journal_" + entry.timestamp;
    if (reported.has(dk)) continue;

    const isWrite = reason.includes("data_extend") || reason.includes("data_overwrite") ||
                    reason.includes("data_change") || reason.includes("close");

    if (isWrite) {
        result(
            "Hosts File Written in Journal [[" + reason + "]] — " +
            new Date((entry.timestamp || 0) * 1000).toISOString().split("T")[0] + " [C2Net]",
            severe
        );
        log("[C2Net] hosts journal: " + entry.path + " | reason: " + entry.reason +
            " | ts: " + new Date((entry.timestamp || 0) * 1000).toISOString());
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// 4. POWERSHELL EVENT LOG — URL de download em Event 403/4688
// ---------------------------------------------------------------
log("[C2Net] Verificando event log por URLs de C2...");

const psEvents  = events("Windows PowerShell") || [];
const secEvents = events("security") || [];

for (let i = 0; i < psEvents.length; i++) {
    const ev = psEvents[i];
    if (ev.event_id !== 403) continue;
    if (now - (ev.timestamp || 0) > 86400 * 7) continue;

    const msg = (ev.message || "").toLowerCase();
    if (!matchesC2(msg) && !msg.includes("downloaddata") &&
        !msg.includes("webrequest") && !msg.includes("invoke-expression") &&
        !msg.includes("encodedcommand")) continue;

    const dk = "ps403_" + ev.timestamp;
    if (reported.has(dk)) continue;

    result(
        "PowerShell C2 Download Activity [[Event 403]] [C2Net]",
        severe
    );
    log("[C2Net] PS 403 @ " + new Date((ev.timestamp || 0) * 1000).toISOString() + " | " +
        (ev.message || "").substring(0, 200));
    reported.add(dk);
}

// Event 4688 = processo criado com command line (se auditoria habilitada)
for (let i = 0; i < secEvents.length; i++) {
    const ev = secEvents[i];
    if (ev.event_id !== 4688) continue;
    if (now - (ev.timestamp || 0) > 86400 * 3) continue;

    const msg = (ev.message || "").toLowerCase();
    if (!matchesC2(msg) && !msg.includes("certutil") &&
        !msg.includes("installutil") && !msg.includes("regsvr32")) continue;
    if (!msg.includes("http") && !msg.includes("github") && !msg.includes(".sct")) continue;

    const dk = "sec4688_" + ev.timestamp;
    if (reported.has(dk)) continue;

    result(
        "Process Created With C2 URL in CommandLine [[Event 4688]] [C2Net]",
        severe
    );
    log("[C2Net] Event 4688 @ " + new Date((ev.timestamp || 0) * 1000).toISOString() + " | " +
        (ev.message || "").substring(0, 300));
    reported.add(dk);
}

// ---------------------------------------------------------------
// 5. AMCACHE — certutil com histórico de download
//    certutil em path de sistema mas com parâmetros suspeitos = rastreável
// ---------------------------------------------------------------
log("[C2Net] Verificando amcache para certutil...");

const amc = amcache() || [];
for (let i = 0; i < amc.length; i++) {
    const entry = amc[i];
    if (!entry?.path) continue;

    const lower = entry.path.toLowerCase().replace(/\\/g, "/");
    if (!lower.includes("certutil")) continue;

    // certutil em path diferente de system32 = cópia usada como dropper
    if (!lower.includes("/windows/system32/") && !lower.includes("/windows/syswow64/")) {
        const dk = lower + "|certutil_nonstandard";
        if (!reported.has(dk)) {
            result(
                "certutil.exe Executed from Non-Standard Path [[" + entry.path + "]] [C2Net]",
                severe
            );
            log("[C2Net] certutil nonstandard: " + entry.path);
            reported.add(dk);
        }
    } else {
        // certutil em system32 — verificar execução recente (últimas 24h)
        const lm = entry.last_modified || 0;
        if (lm > 0 && now - lm < 86400) {
            log("[C2Net] certutil recent amcache entry: " + entry.path +
                " | last_modified: " + new Date(lm * 1000).toISOString());
        }
    }
}

// ---------------------------------------------------------------
// 6. TEMP FILE GUID — afa05005-0e1a-4291-b18d específico do a.vbs
// ---------------------------------------------------------------
log("[C2Net] Verificando artefato GUID do dropper VBS...");

const DROPPER_GUID = "afa05005-0e1a-4291-b18d";

for (let i = 0; i < journalEntries.length; i++) {
    const entry = journalEntries[i];
    if (!entry?.path) continue;
    if (!entry.path.toLowerCase().includes(DROPPER_GUID)) continue;
    if (now - (entry.timestamp || 0) > 86400 * 7) continue;

    const dk = "guid_" + entry.timestamp;
    if (reported.has(dk)) continue;

    const reason = String(entry.reason || "").toLowerCase();
    result(
        "Certutil Dropper GUID TMP File [[" + DROPPER_GUID + ".tmp]] [" + entry.reason + "] [C2Net]",
        severe
    );
    log("[C2Net] GUID tmp: " + entry.path + " | reason: " + reason +
        " | ts: " + new Date((entry.timestamp || 0) * 1000).toISOString());
    reported.add(dk);
}

log("[C2Net] C2 network trace scan concluído. Reports: " + reported.size);
