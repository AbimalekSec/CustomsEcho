// ============================================================
// YARA: astrohook.yara
// Recurso para cadastrar no painel Echo.AC com nome: astrohook.yara
// Detecta: Astrohook bypass loader (F# .fsx variants) e Leviathan Bypass V2
// Baseado em análise estática dos arquivos do repositório
// hugoleitevitor-cyber/aaaaaaaaaaaaaaa
// ============================================================

// ---------------------------------------------------------------
// CAMADA 1 — Assinatura exata (severity: severe)
// ---------------------------------------------------------------

rule Astrohook_FSX_Loader
{
    meta:
        name        = "Astrohook Bypass Loader (F#)"
        severity    = "severe"
        description = "Loader F# do Astrohook: patcha AMSI, baixa payload via WebClient/HttpClient e injeta via Assembly.Load. String 'astrohook' + 'bypass mta' hardcoded no painel do console."
        author      = "Echo Custom Detection"

    strings:
        $s1 = "astrohook"      ascii nocase
        $s2 = "bypass mta"     ascii nocase
        $s3 = "AmsiScanBuffer" ascii
        $s4 = "Assembly.Load"  ascii
        $s5 = "VirtualProtect" ascii
        $s6 = "downloadAndInject" ascii
        $s7 = "restartMSpaint" ascii
        $s8 = "hugoleitevitor-cyber" ascii nocase

    condition:
        2 of ($s1, $s2, $s8) and
        2 of ($s3, $s4, $s5, $s6, $s7)
}

rule Astrohook_AMSI_XOR_Patch
{
    meta:
        name        = "Astrohook AMSI XOR Patch Signature"
        severity    = "severe"
        description = "Sequência de bytes de patch AMSI específica do Astrohook: 03 EC BB BC 3B 78 XOR 0xBB. Essa combinação de bytes codificados é hardcoded no código-fonte F#."
        author      = "Echo Custom Detection"

    strings:
        // DeMask: 03 EC BB BC 3B 78 com key BB (resulta em B8 57 00 07 80 C3 = mov eax, 0x80070057; ret)
        $patch_xor  = { 03 EC BB BC 3B 78 }
        // Patch direto B8 57 00 07 80 C3
        $patch_direct = { B8 57 00 07 80 C3 }
        // Patch variante Leviathan: 49 89 F8 48 C7 C0 57 00 07 80 C3 90
        $patch_lev  = { 49 89 F8 48 C7 C0 57 00 07 80 C3 90 }
        // Indicador de que é um script (não PE)
        $fsharp     = "#r \"System.Runtime.InteropServices.dll\"" ascii
        $vbscript   = "AmsiScanBuffer" ascii

    condition:
        uint16(0) != 0x5A4D and     // não é PE — é script/código-fonte
        (1 of ($patch_xor, $patch_direct, $patch_lev)) and
        1 of ($fsharp, $vbscript)
}

rule Leviathan_Bypass_V2
{
    meta:
        name        = "Leviathan Bypass V2 (F# Injector)"
        severity    = "severe"
        description = "Injetor F# chamado 'LEVIATHAN BYPASS V2'. Injeta shellcode no Discord via NtAllocateVirtualMemory + NtWriteVirtualMemory + CreateRemoteThread. Usa NtSetInformationThread(0x11) para HideFromDebugger."
        author      = "Echo Custom Detection"

    strings:
        $name       = "LEVIATHAN BYPASS V2" ascii
        $nt1        = "NtAllocateVirtualMemory" ascii
        $nt2        = "NtWriteVirtualMemory"    ascii
        $nt3        = "NtSetInformationThread"  ascii
        $nt4        = "NtQuerySystemInformation" ascii
        $discord    = "Discord" ascii
        $stub       = "[STUB] Criada"   ascii
        $clean      = "[CLEAN]"         ascii
        $inject_ok  = "[EXEC] Cheat rodando!" ascii
        $pyay       = "pyayload.bin"    ascii

    condition:
        $name or
        ($inject_ok and $stub) or
        ($nt1 and $nt2 and $nt3 and $discord and $pyay)
}

// ---------------------------------------------------------------
// CAMADA 2 — SCT Scriptlets / LOLBIN Chain (severity: severe)
// ---------------------------------------------------------------

rule Bypass_SCT_LOLBIN_InstallUtil
{
    meta:
        name        = "SCT Scriptlet + InstallUtil LOLBIN Chain"
        severity    = "severe"
        description = "Scriptlet SCT que compila C# inline via csc.exe e executa via InstallUtil.exe. Técnica LOLBIN para bypass de AV/EDR. Variantes detectadas: k543n.sct, opsec.sct, realtekaudio.sct."
        author      = "Echo Custom Detection"

    strings:
        $sct1       = "<scriptlet>"     ascii nocase
        $sct2       = "RunInstaller"    ascii
        $sct3       = "InstallUtil"     ascii nocase
        $sct4       = "csc.exe"         ascii nocase
        $amsi_patch = "AmsiScanBuffer"  ascii
        $lolbin_ref = "System.Configuration.Install" ascii
        $cleanup    = "DeleteFile"      ascii nocase
        $hugoleit   = "hugoleitevitor-cyber" ascii nocase
        $vendetta   = "vendetta1533"    ascii nocase

    condition:
        uint16(0) != 0x5A4D and
        $sct1 and $sct2 and $sct3 and $sct4 and $lolbin_ref and
        (1 of ($hugoleit, $vendetta, $amsi_patch))
}

rule Bypass_SCT_Realtek_SocialEngineering
{
    meta:
        name        = "SCT Realtek Fake Social Engineering Loader"
        severity    = "severe"
        description = "Scriptlet SCT que se disfarça de driver Realtek Audio para enganar o usuário a aceitar a execução. Mostra caixas de diálogo falsas enquanto injeta payload."
        author      = "Echo Custom Detection"

    strings:
        $fake1      = "Realtek Audio"           ascii nocase
        $fake2      = "Verificando drivers"     ascii nocase
        $fake3      = "Inicializando codecs"    ascii nocase
        $fake4      = "Realtek Semiconductor"   ascii nocase
        $lolbin     = "InstallUtil"             ascii nocase
        $amsi       = "AmsiScanBuffer"          ascii
        $drop       = "hugoleitevitor-cyber"    ascii nocase

    condition:
        uint16(0) != 0x5A4D and
        2 of ($fake1, $fake2, $fake3, $fake4) and
        1 of ($lolbin, $amsi, $drop)
}

// ---------------------------------------------------------------
// CAMADA 3 — Heurística estrutural genérica (severity: warning)
// ---------------------------------------------------------------

rule Generic_AMSI_Patch_Script
{
    meta:
        name        = "Generic AMSI Patch Pattern in Script"
        severity    = "warning"
        description = "Script (não-PE) contendo pattern de patch de AMSI junto com download/execução reflectiva. Indica loader de bypass independente do produto específico."
        author      = "Echo Custom Detection"

    strings:
        $amsi1      = "AmsiScanBuffer"  ascii
        $amsi2      = "amsi.dll"        ascii nocase
        $amsi3      = "AmsiInitialize"  ascii
        $refl1      = "Assembly.Load"   ascii
        $refl2      = "DownloadData"    ascii nocase
        $refl3      = "GetByteArrayAsync" ascii
        $protect    = "VirtualProtect"  ascii

    condition:
        uint16(0) != 0x5A4D and
        2 of ($amsi1, $amsi2, $amsi3) and
        1 of ($refl1, $refl2, $refl3) and
        $protect
}

rule Generic_Certutil_VBS_Dropper
{
    meta:
        name        = "Generic certutil VBS Dropper"
        severity    = "warning"
        description = "Script VBS usando certutil para download furtivo e sobrescrita do arquivo após execução para apagar rastros. Padrão de dropper anti-forense."
        author      = "Echo Custom Detection"

    strings:
        $certutil   = "certutil"        ascii nocase
        $urlcache   = "-urlcache"       ascii nocase
        $splitflag  = "-split"          ascii nocase
        $run        = "Shell.Run"       ascii nocase
        $overwrite  = "notepad.exe"     ascii nocase
        $tmpguid    = "afa05005-0e1a-4291-b18d" ascii

    condition:
        uint16(0) != 0x5A4D and
        $certutil and $urlcache and $splitflag and
        (1 of ($tmpguid, $overwrite, $run))
}

rule PE_Embedded_As_CArray
{
    meta:
        name        = "PE Embedded as C Byte Array"
        severity    = "warning"
        description = "Arquivo C/C++ de código-fonte contendo PE completo embutido como array de bytes (padrão pintox.h: rawData[] com 0x4D, 0x5A como primeiros bytes). Técnica de evasão: PE nunca toca o disco como arquivo separado."
        author      = "Echo Custom Detection"

    strings:
        // Padrão de PE header representado como array C
        $mz_c1      = "0x4D, 0x5A, 0x90, 0x00" ascii
        $mz_c2      = "0x4d, 0x5a, 0x90, 0x00" ascii
        $rawdata    = "rawData["               ascii
        $unsigned   = "unsigned char"          ascii

    condition:
        uint16(0) != 0x5A4D and
        1 of ($mz_c1, $mz_c2) and
        1 of ($rawdata, $unsigned)
}
