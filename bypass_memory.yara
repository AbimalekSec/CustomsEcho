// ============================================================
// YARA: bypass_memory.yara
// Recurso para cadastrar no painel Echo.AC com nome: bypass_memory.yara
// Detecta: Astrohook/Leviathan EM MEMÓRIA de processo
// Usado por: astrohook_memory_scanner (custom de varredura de processo)
// ============================================================

// ---------------------------------------------------------------
// CAMADA 1 — Strings confirmadas em produção (severity: severe)
// ---------------------------------------------------------------

rule Astrohook_Memory_Strings
{
    meta:
        name        = "Astrohook In-Memory Strings"
        severity    = "severe"
        description = "Strings do Astrohook encontradas na memória de um processo ativo. Indica que o loader está rodando ou o payload foi injetado."
        author      = "Echo Custom Detection"

    strings:
        $s1 = "astrohook"           ascii nocase
        $s2 = "bypass mta"          ascii nocase
        $s3 = "LEVIATHAN BYPASS V2" ascii
        $s4 = "[EXEC] Cheat rodando!" ascii
        $s5 = "[STUB] Criada"       ascii
        $s6 = "[CLEAN] Headers zerados" ascii
        $s7 = "[CLEAN] Memoria liberada" ascii
        $s8 = "[inject] pid="       ascii
        $s9 = "hugoleitevitor-cyber" ascii nocase
        $s10 = "pyayload.bin"       ascii nocase
        $s11 = "downloadAndInject"  ascii
        $s12 = "restartMSpaint"     ascii

    condition:
        1 of ($s1, $s2, $s3) or
        2 of ($s4, $s5, $s6, $s7, $s8) or
        ($s9 and 1 of ($s10, $s11, $s12))
}

rule Leviathan_Injection_Strings
{
    meta:
        name        = "Leviathan Injection Debug Strings In Memory"
        severity    = "severe"
        description = "Strings de debug do Leviathan V2 ativas na memória. Indica injetor rodando ou payload injetado em processo alvo."
        author      = "Echo Custom Detection"

    strings:
        $d1 = "Aguarde %d segundos"   ascii
        $d2 = "INJETANDO..."          ascii nocase
        $d3 = "INJETADO!"             ascii nocase
        $d4 = "LIMPANDO VESTIGIOS"    ascii nocase
        $d5 = "LIMPEZA COMPLETA"      ascii nocase
        $d6 = "FECHANDO CHEAT"        ascii nocase
        $d7 = "HideFromDebugger"      ascii
        $d8 = "HideFromKernel"        ascii
        $d9 = "Threads ocultadas"     ascii nocase
        $d10 = "Handles fechadas"     ascii nocase
        $d11 = "NtSetInformationThread" ascii

    condition:
        2 of ($d1, $d2, $d3, $d4, $d5) or
        2 of ($d6, $d7, $d8, $d9, $d10, $d11)
}

// ---------------------------------------------------------------
// CAMADA 2 — Injeção no Discord (severity: severe)
// ---------------------------------------------------------------

rule Discord_Injection_Pattern
{
    meta:
        name        = "Discord Process Injection Pattern"
        severity    = "severe"
        description = "Combinação de APIs de injeção em memória targeting Discord. NtAllocateVirtualMemory + NtWriteVirtualMemory + CreateRemoteThread são as únicas formas de injetar no Windows."
        author      = "Echo Custom Detection"

    strings:
        $api1  = "NtAllocateVirtualMemory" ascii
        $api2  = "NtWriteVirtualMemory"    ascii
        $api3  = "NtProtectVirtualMemory"  ascii
        $api4  = "CreateRemoteThread"      ascii
        $api5  = "NtFreeVirtualMemory"     ascii
        $api6  = "NtTerminateThread"       ascii
        $api7  = "NtSetInformationThread"  ascii
        $tgt   = "Discord"                 ascii

    condition:
        3 of ($api1, $api2, $api3, $api4, $api5, $api6, $api7) and $tgt
}

// ---------------------------------------------------------------
// CAMADA 3 — AMSI patches em binários compilados (severity: severe)
// ---------------------------------------------------------------

rule AMSI_Patch_Bytes_PE
{
    meta:
        name        = "AMSI Patch Bytes in PE"
        severity    = "severe"
        description = "Bytes de patch de AMSI encontrados em PE compilado. Indica injetor/loader que neutraliza o Windows Antimalware Scan Interface antes de executar payload."
        author      = "Echo Custom Detection"

    strings:
        // mov eax, AMSI_RESULT_CLEAN (0x80070057); ret
        $patch1 = { B8 57 00 07 80 C3 }
        // Variante com prefixo: mov r8, rcx; mov rax, 0x80070057; ret; nop
        $patch2 = { 49 89 F8 48 C7 C0 57 00 07 80 C3 90 }
        // Padrão XOR-encoded do Astrohook (key 0xBB)
        $patch3 = { 03 EC BB BC 3B 78 }
        // Combinação com AmsiScanBuffer string
        $amsi_str = "AmsiScanBuffer" ascii

    condition:
        uint16(0) == 0x5A4D and    // apenas em PE
        (1 of ($patch1, $patch2, $patch3)) and $amsi_str
}

// ---------------------------------------------------------------
// CAMADA 4 — Comportamento genérico de loader .NET (severity: warning)
// ---------------------------------------------------------------

rule DotNet_Reflective_Loader_Memory
{
    meta:
        name        = "Generic .NET Reflective Loader In Memory"
        severity    = "warning"
        description = "Padrão de loader .NET reflectivo em memória: download de assembly + Assembly.Load() + invoke de EntryPoint sem passar pelo loader normal do Windows."
        author      = "Echo Custom Detection"

    strings:
        $refl1  = "Assembly.Load"        ascii
        $refl2  = "EntryPoint.Invoke"    ascii
        $refl3  = "BindingFlags"         ascii
        $web1   = "DownloadData"         ascii nocase
        $web2   = "GetByteArrayAsync"    ascii
        $web3   = "WebClient"            ascii
        $web4   = "HttpClient"           ascii

    condition:
        2 of ($refl1, $refl2, $refl3) and
        2 of ($web1, $web2, $web3, $web4)
}
