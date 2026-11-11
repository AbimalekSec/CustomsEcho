/*
   Phantom Bypass Inject - regras de deteccao
   Amostra: WindowsUpdate.20261017.22322258.520.6.etl (DLL x64 disfarcada de .etl)
   SHA256 : 907fe2a2d4f8bf7d4c089b0f81e96492023779458145a38d5ae8f0d4c755bbff
   MD5    : d696056fe618cc01dd0b7097f3a4b592
   Imphash: 07ff4aaa0b4b16dbc662feae6be5e3db
*/

import "pe"

rule Phantom_Bypass_Inject_DLL
{
    meta:
        description = "Loader Phantom: indirect syscalls + Early Bird APC, shellcode lido de C_212*.NLS"
        sha256 = "907fe2a2d4f8bf7d4c089b0f81e96492023779458145a38d5ae8f0d4c755bbff"

    strings:
        // mov r10, rcx ; mov eax, [rip+SSN] ; jmp qword ptr [rip+AddrSyscall]
        $stub = { 4C 8B D1 8B 05 ?? ?? ?? ?? FF 25 ?? ?? ?? ?? }
        $exp  = "Rundll32Function" ascii

    condition:
        uint16(0) == 0x5A4D and
        pe.is_dll() and
        #stub >= 4 and
        $exp
}

rule Phantom_Imphash
{
    condition:
        uint16(0) == 0x5A4D and pe.imphash() == "07ff4aaa0b4b16dbc662feae6be5e3db"
}

rule Generic_Indirect_Syscall_Stubs_In_Fake_Extension
{
    meta:
        description = "PE com varios stubs de indirect syscall e extensao nao-executavel (.etl/.nls/.log/.dat)"
    strings:
        $stub = { 4C 8B D1 8B 05 ?? ?? ?? ?? FF 25 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and #stub >= 3
}

rule Phantom_Shellcode_Container_NLS
{
    meta:
        description = "Arquivo .NLS falso contendo shellcode em texto no formato \"\\xNN\\xNN...\" (NLS reais sao binarios)"
    strings:
        $hex = /"(\\x[0-9a-fA-F]{2}){64,}/
    condition:
        uint16(0) != 0x5A4D and $hex
}
