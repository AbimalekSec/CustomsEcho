// ============================================================
// CUSTOM: astrohook_file_scanner
// TAG: [AstroFile]
// Varre disco em busca de arquivos do Astrohook/Leviathan
// ainda presentes: .fsx, .sct, .bin, .h, e payloads .exe
//
// YARA inline — regras embutidas diretamente (sem recurso externo)
// para maior independência da custom.
//
// PASTAS VARRIDAS:
//   C:/Users (recursivo) — onde loaders são salvos pelo usuário
//   C:/Windows/Temp e C:/Temp — onde LOLBIN chain descarta .cs/.dll
//   C:/ProgramData — possível persistência
// ============================================================

if (platform !== "windows") return;

const now = time();
const reported = new Set();

// ---------------------------------------------------------------
// YARA INLINE — regras embutidas
// ---------------------------------------------------------------
const YARA_FSX_LOADER = `
rule Astrohook_FSX_Script {
    meta:
        severity = "severe"
        name = "Astrohook F# Script Loader"
    strings:
        $id1 = "astrohook" ascii nocase
        $id2 = "bypass mta" ascii nocase
        $id3 = "hugoleitevitor-cyber" ascii nocase
        $id4 = "downloadAndInject" ascii
        $id5 = "restartMSpaint" ascii
        $id6 = "LEVIATHAN BYPASS V2" ascii
        $id7 = "pyayload.bin" ascii nocase
        $id8 = "[inject] pid=" ascii
        $amsi = "AmsiScanBuffer" ascii
        $load = "Assembly.Load" ascii
        $refl = "DeMask" ascii
    condition:
        uint16(0) != 0x5A4D and
        (1 of ($id1, $id2, $id3, $id6, $id7, $id8) or
         (2 of ($id4, $id5, $refl) and $amsi and $load))
}
`;

const YARA_SCT_LOLBIN = `
rule Bypass_SCT_LOLBIN {
    meta:
        severity = "severe"
        name = "SCT LOLBIN InstallUtil Bypass"
    strings:
        $sct = "<scriptlet>" ascii nocase
        $run = "RunInstaller" ascii
        $iu  = "InstallUtil" ascii nocase
        $csc = "csc.exe" ascii nocase
        $ic  = "System.Configuration.Install" ascii
        $h1  = "hugoleitevitor-cyber" ascii nocase
        $h2  = "vendetta1533" ascii nocase
        $am  = "AmsiScanBuffer" ascii
        $rt  = "Realtek Audio" ascii nocase
    condition:
        uint16(0) != 0x5A4D and
        $sct and $run and $iu and $csc and $ic and
        (1 of ($h1, $h2, $am, $rt))
}
`;

const YARA_PE_C_ARRAY = `
rule PE_As_C_ByteArray {
    meta:
        severity = "warning"
        name = "PE Embedded as C Byte Array"
    strings:
        $mz1 = "0x4D, 0x5A, 0x90, 0x00" ascii
        $mz2 = "0x4d, 0x5a, 0x90, 0x00" ascii
        $raw = "rawData[" ascii
        $buf = "unsigned char" ascii
    condition:
        uint16(0) != 0x5A4D and
        (1 of ($mz1, $mz2)) and
        (1 of ($raw, $buf))
}
`;

const YARA_SHELLCODE_C = `
rule Shellcode_C_Array {
    meta:
        severity = "warning"
        name = "Shellcode as C Byte Array"
    strings:
        $sc1 = "unsigned char buf[]" ascii
        $sc2 = "unsigned char shellcode[]" ascii
        $sc3 = "\\xe8" ascii nocase
        $sc4 = "\\x90\\x90\\x90" ascii
    condition:
        uint16(0) != 0x5A4D and
        (1 of ($sc1, $sc2)) and
        1 of ($sc3, $sc4)
}
`;

// ---------------------------------------------------------------
// EXTENSÕES DE INTERESSE
// ---------------------------------------------------------------
const SCAN_EXTENSIONS = [
    ".fsx", ".sct", ".vbs", ".js", ".jse", ".wsf",
    ".ps1", ".bat", ".cmd", ".h", ".c", ".hex", ".txt"
];

const BINARY_EXTENSIONS = [".exe", ".dll", ".bin", ".dat"];

// Extensões suspeitas específicas encontradas
const EXOTIC_EXTENSIONS = [".dosexu", ".xyz"];

function shouldScanText(filePath) {
    const lower = filePath.toLowerCase();
    return SCAN_EXTENSIONS.some(ext => lower.endsWith(ext)) ||
           EXOTIC_EXTENSIONS.some(ext => lower.endsWith(ext));
}

function shouldScanBinary(filePath) {
    const lower = filePath.toLowerCase();
    return BINARY_EXTENSIONS.some(ext => lower.endsWith(ext));
}

// ---------------------------------------------------------------
// WHITELIST DE PATHS
// ---------------------------------------------------------------
const PATH_WHITELIST = [
    "/windows/system32/", "/windows/syswow64/",
    "/program files/", "/program files (x86)/",
    "/resources/app/out/vs/workbench/",
    "/antigravity ide/", "/cursor/",
    "\\microsoft\\", "/microsoft/"
];

function isWhitelistedPath(pathStr) {
    const lower = pathStr.toLowerCase().replace(/\\/g, "/");
    return PATH_WHITELIST.some(w => lower.includes(w));
}

// ---------------------------------------------------------------
// SCAN DE UM ARQUIVO
// ---------------------------------------------------------------
function scanFile(filePath, yara_rules, severity_label) {
    const dk = filePath.toLowerCase();
    if (reported.has(dk)) return;

    let matches = [];
    try { matches = yara(filePath, yara_rules) || []; } catch(e) {}

    if (matches.length > 0) {
        const fname = filePath.split(/[\\/]/).pop();
        result(
            severity_label + " [[" + fname + "]] [AstroFile]",
            matches.some(m => m.toLowerCase().includes("severe")) ? severe : warning
        );
        log("[AstroFile] YARA hit: " + filePath + " | rules: " + matches.join(", "));
        reported.add(dk);
    }
}

// ---------------------------------------------------------------
// SCAN DE NOME SUSPEITO (sem YARA — pelo nome/extensão)
// ---------------------------------------------------------------
const SUSPICIOUS_FILENAMES = [
    "astrohook", "leviathan", "bypassdo", "pyayload",
    "pintox", "fodasse", "hooker", "leviathanmta",
    "injectortest", "exudodiabo", "payyload", "paylad",
    "quebradordecamabox", "femboy.exe", "gordo.exe",
    "bucetapreta", "anticristododemonioencapetado",
    "afa05005-0e1a-4291-b18d"
];

function hasSuspiciousName(filePath) {
    const lower = filePath.toLowerCase();
    const fname = lower.split(/[\\/]/).pop();
    return SUSPICIOUS_FILENAMES.some(n => fname.includes(n));
}

// ---------------------------------------------------------------
// VARREDURA POR PASTA
// ---------------------------------------------------------------
const scanDirs = [
    currentUserFolder,
    "C:/Windows/Temp",
    "C:/Temp",
    "C:/ProgramData"
];

for (let d = 0; d < scanDirs.length; d++) {
    const dir = scanDirs[d];
    log("[AstroFile] Varrendo: " + dir);

    try {
        walk(dir, function(filePath) {
            if (isWhitelistedPath(filePath)) return;

            const lower  = filePath.toLowerCase();
            const fname  = filePath.split(/[\\/]/).pop();
            const dk     = lower;

            // Nome suspeito direto — alerta independente de YARA
            if (hasSuspiciousName(filePath) && !reported.has(dk)) {
                const sz = fileSize(filePath) || 0;
                const lw = lastWrite(filePath) || 0;
                const age = now - lw;
                const ageDays = Math.floor(age / 86400);

                result(
                    "Suspicious Bypass File Found [[" + fname + "]] [" + ageDays + " days old] [AstroFile]",
                    severe
                );
                log("[AstroFile] name match: " + filePath + " | size: " + sz + " | lastWrite: " +
                    new Date(lw * 1000).toISOString());
                reported.add(dk);
                return;
            }

            // Scripts/código-fonte com YARA
            if (shouldScanText(filePath)) {
                scanFile(filePath, YARA_FSX_LOADER,  "Astrohook Loader Script Detected");
                if (!reported.has(dk)) {
                    scanFile(filePath, YARA_SCT_LOLBIN, "SCT LOLBIN Bypass Script Detected");
                }
                if (!reported.has(dk) && (lower.endsWith(".c") || lower.endsWith(".h"))) {
                    scanFile(filePath, YARA_PE_C_ARRAY,  "PE Embedded as C Array Detected");
                    if (!reported.has(dk)) {
                        scanFile(filePath, YARA_SHELLCODE_C, "Shellcode C Array Detected");
                    }
                }
                return;
            }

            // Binários com YARA (só PE não assinados em locais suspeitos)
            if (shouldScanBinary(filePath) && !isWhitelistedPath(filePath)) {
                // firstBytes para confirmar PE antes de YARA
                let magic = "";
                try { magic = firstBytes(filePath) || ""; } catch(e) { return; }
                if (!magic.toLowerCase().startsWith("4d5a")) return; // não é PE

                // Checa assinatura
                let peData;
                try { peData = pe(filePath); } catch(e) { return; }

                // .exe ou .dll em pasta de usuário não assinado = suspeito
                if (peData && peData.is_signed === false &&
                    lower.includes("/users/") &&
                    !lower.includes("/program files/")) {

                    const sz     = fileSize(filePath) || 0;
                    const lw     = lastWrite(filePath) || 0;
                    const ageDays = Math.floor((now - lw) / 86400);

                    // Tamanho muito pequeno + não assinado em user folder = suspeito
                    if (sz < 2 * 1024 * 1024) { // < 2 MB
                        const dk2 = dk + "_bin";
                        if (!reported.has(dk2)) {
                            result(
                                "Unsigned Small PE in User Folder [[" + fname + "]] [" + Math.round(sz / 1024) + " KB] [AstroFile]",
                                warning
                            );
                            log("[AstroFile] unsigned PE: " + filePath + " | size: " + sz +
                                " | imphash: " + (peData.imphash || "?") +
                                " | compile: " + (peData.compile_time ? new Date(peData.compile_time * 1000).toISOString() : "?"));
                            reported.add(dk2);
                        }
                    }
                }
            }
        });
    } catch(e) {
        log("[AstroFile] Erro ao varrer " + dir + ": " + e);
    }
}

log("[AstroFile] File scan concluido. Total alerts: " + reported.size);
