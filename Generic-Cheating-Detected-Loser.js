 const yaraRules = `import "pe"

import "math"

rule VM {
    strings: 
      $u2 = {68 2E 72 73 72 63}
      $u3 = {68 2E 72 65 6C 6F 63}
      $u4 = {40 2E 77 69 6E 6C 69 63 65}
      $u5 = {42 2E 69 64 61 74 61}
      $u6 = {2E 62 6F 6F 74}
      $u7 = {78 69 6E 70 75 74 31 5F 34 2E 64 6C 6C}
      $u8 = {40 2E 64 65 74 6F 75 72}
     
      $x1 = {61 6E 74 69 63 68 65 61 74 40 65 6D 61 63 6C 61 62 2E 63 6F 6D}
      $x2 = {40 2E 62 65 30}
      $x3 = {42 61 74 74 6C 45 79 65}
      $x4 = {52 00 69 00 6F 00 74 00 20 00 47 00 61 00 6D 00 65 00 73}
      $x5 = {5C 44 72 73 5C 6E 76 64 72 73 64 62 25 64 2E 62 69 6E}
      $x6 = {63 6C 6F 75 64 2E 62 6C 75 65 73 74 61 63 6B 73 2E 63 6F 6D}
      $x7 = {74 69 6B 74 6F 6B 76 2E 63 6F 6D}
      $x8 = {53 00 4B 00 6C 00 61 00 75 00 6E 00 63 00 68 00 65 00 72}
      $x9 = {41 00 4E 00 54 00 49 00 43 00 48 00 45 00 41 00 54 00 45 00 58 00 50 00 45 00 52 00 54 00 2E 00 43 00 4F 00 4D 00}
      $x10 = {54 00 6F 00 70 00 61 00 7A 00 20 00 4F 00 46 00 44}
      $x11 = {41 43 45 53 61 66 65}
      $x12 = {4D 54 41 3A 53 41}
      $x13 = {4B 52 41 46 54 4F 4E 2C 20 49 6E 63}
      $x14 = {4B 65 79 62 6F 61 72 64 20 53 70 6C 69 74 74 65 72}
      $x15 = {57 65 6C 6C 62 69 61 2E 63 6F 6D}
      $x16 = {55 42 49 53 4F 46 54 20 45 4E 54 45 52 54 41 49 4E 4D 45 4E 54 20 49 4E 43 2E 30}
      $x17 = {48 49 54 50 41 57 20 43 4F}
      $x18 = {53 6C 69 6D 44 58 2E 44 65 73 69 67 6E}
      $x19 = {67 65 74 5F 78 62 6F 78 43 6F 6E 74 72 6F 6C 6C 65 72 44 50 61 64}
      $x20 = {5C 52 65 6C 65 61 73 65 78 36 34 5C 54 53 34}
      $x21 = {54 65 6E 6F 72 73 68 61 72 65 20 28 48 6F 6E 67 6B 6F 6E 67 29}
      $x22 = {43 00 4F 00 47 00 4E 00 4F 00 53 00 50 00 48 00 45 00 52 00 45 00 20 00 50 00 54 00 45}
      $x23 = {4C 41 42 20 52 49 56 41 53}
      
    condition:
        uint16(0) == 0x5a4d and any of ($u*) and not any of ($x*) and filesize > 1MB and filesize < 65MB
        and math.entropy(0,filesize) > 7
        
}

    rule genious {
   strings:
      $s1 = {66 74 6E 6E 68 79 7A 6D 64 74 68 6C 6E 75 64 6F 6A 6E 69 6B 2E 70 64 62}
      
   condition:
      uint16(0) == 0x5a4d  and $s1
}

rule cafeina {
   strings:
      $s1 = {69 6D 67 75 69 5F 69 6D 70 6C 5F 64 78 31 31}
      $s2 = {69 6D 67 75 69 5F 69 6D 70 6C 5F 77 69 6E 33 32}
      $s3 = {69 6D 67 75 69 5F 69 6D 70 6C 5F 64 78 39}
      
   condition:
      uint16(0) == 0x5a4d and
      1 of ($s*) 
}

rule interlude {
   strings:
      $s1 = {40 2E 74 68 65 6D 69 64 61}
      $s2 = {40 2E 77 69 6E 6C 69 63 65}
      $s3 = {40 2E 74 61 67 67 61 6E 74}
      
   condition:
      uint16(0) == 0x5a4d and
      1 of ($s*)
}

rule hfsazx {
    strings:
        $x1 = {4B 65 79 41 75 74 68 41 70 70}
   condition:
      uint16(0) == 0x5a4d and not pe.is_signed and
      1 of ($x*)
}


rule luzazul {
   strings:
      $x1 = {73 6B 5F 6C 61 75 6E 63 68 65 72 2E 70 64 62}
   condition:
      uint16(0) == 0x5a4d and not pe.is_signed and
      1 of ($x*)
}

rule luzamarela {
   strings:
      $x1 = {73 6B 72 69 70 74 2E 64 6C 6C}
      $x2 = {2E 74 68 65 6D 69 64 61}
   condition:
      uint16(0) == 0x5a4d and
      all of them
}

rule finesse {
   strings:
      $x1 = {40 2E 6D 65 6D}
      $x2 = {62 63 72 79 70 74 2E 64 6C 6C}
   condition:
      uint16(0) == 0x5a4d and not pe.is_signed and
      all of them
}

rule piquezin {
    strings:
    $iu1 = "Normaliz.dll" nocase
    $iu2 = "d3dx9_43.dll" nocase
    $iu3 = "d3dx10_43.dll" nocase
    $iu4 = "D3DXCreateTextureFromFileInMemoryEx" nocase
    $iu5 = "VCRUNTIME140_1.dll" nocase
    $iu6 = "WININET.dll" nocase
    $iu7 = "grcWindow" nocase ascii wide
    $iu8 = "pistol_mk2" nocase ascii wide
    $iu9 = "d3d11.dll" nocase ascii wide
    $iu10 = "D3D11CreateDeviceAndSwapChain" nocase
    $iu11 = "d3dx11_43.dll" nocase
    $iu12 = "D3DX11CreateShaderResourceViewFromMemory" nocase
    $iu13 = "D3DCOMPILER_43.dll" nocase
    $iu14 = "B.idata" nocase
    $iu15 = "D3DXVec3Transform" nocase
    $iu16 = "requireAdministrator" nocase
    
    $x1 = {53 6C 69 6D 44 58 2E 44 65 73 69 67 6E}
    
    condition:
      uint16(0) == 0x5a4d and 7 of ($iu*) and not any of ($x*)
}

rule empirees {
    strings:
    $u1 = {44 69 72 65 63 74 33 44 43 72 65 61 74 65 39}
    $u2 = {53 74 72 69 6e 67 46 72 6f 6d 47 55 49 44 32}
    $u3 = {64 33 64 39 2e 64 6c 6c}
    $u4 = {50 52 4F 43 5F}
    $u5 = {48 69 64 44 5F 47 65 74 4D 61 6E 75 66 61 63 74 75 72 65 72 53 74 72 69 6E 67}
    $u6 = {43 46 47 4D 47 52 33 32 2E 64 6C 6C}
   condition:
      uint16(0) == 0x5a4d and
    6 of ($u*)
}

rule biririru {
   strings:
      $s1 = {5F 73 74 61 74 36 34 69 33 32}
      $s2 = {5F 5F 70 5F 5F 63 6F 6D 6D 6F 64 65}
      $s3 = {5F 5F 43 78 78 46 72 61 6D 65 48 61 6E 64 6C 65 72 34}
      $s4 = {5F 63 6F 6E 66 69 67 74 68 72 65 61 64 6C 6F 63 61 6C 65}
      $s5 = {56 43 52 55 4E 54 49 4D 45 31 34 30 2E 64 6C 6C}
      $s6 = {56 43 52 55 4E 54 49 4D 45 31 34 30 5F 31 2E 64 6C 6C}
      $s7 = {73 74 61 74 36 34 69 33 32}
      $s8 = {47 65 74 4D 6F 64 75 6C 65 48 61 6E 64 6C 65 41}
      $s9 = {56 35 69}
      $s10 = {68 2E 72 65 6C 6F 63}
      $s11 = {2E 62 6F 6F 74}
      $s12 = {40 2E 77 69 6E 6C 69 63 65}
      $s13 = {42 2E 69 64 61 74 61}
      $s14 = {57 72 69 74 65 50 72 6f 63 65 73 73 4d 65 6d 6f 72 79}
      
   condition:
      uint16(0) == 0x5a4d and
      10 of ($s*) and not pe.is_signed
}

rule biritinha {
    strings:
      $yiu1 = {48 65 61 70 41 6c 6c 6f 63}
      $yiu2 = {75 69 41 63 63 65 73 73}
      $yiu3 = {53 65 74 54 68 72 65 61 64 43 6f 6e 74 65 78 74}
      $yiu4 = {47 65 74 50 72 6f 63 41 64 64 72 65 73 73}
      $yiu5 = {55 6e 6c 6f 61 64 55 73 65 72 50 72 6f 66 69 6c 65}
      $yiu6 = {4c 6f 61 64 4c 69 62 72 61 72 79 41}
      $yiu7 = {68 2e 72 65 6c 6f 63}
      condition:
      all of them
}

rule abarth {
   strings:
      $s1 = {40 2E 70 65 64 72 69 6E 30}
      
   condition:
      uint16(0) == 0x5a4d and all of them and not pe.is_signed
}

rule fazom {
    strings:
        $b = {43 4F 44 45 5C 47 61 6D 65 5C 50 72 6F 6A 65 63 74 4C 6F 61 64 65 72 5C}
    condition:
        $b
}

rule digitaum {
    strings:
        $b = {42 00 6C 00 75 00 65 00 6C 00 61 00 6B 00 65 00 20 00 62 00 79 00 20 00 43 00 6F 00 6E 00 72 00 61 00 64 00 6F 00}
    condition:
        $b
}

rule trgff {
   strings:
      $s1 = {66 69 76 65 6D 2D 70 72 65 6D 69 75 6D 2E 64 6C 6C}
      $s2 = {43 6C 72 4C 6F 61 64 65 72 2E 64 6C 6C}
      
   condition:
      uint16(0) == 0x5a4d and all of them and not pe.is_signed
}

rule zotac {
   strings:
      $s1 = {40 2E 64 65 74 6F 75 72 63}
      $s2 = {63 00 68 00 72 00 6F 00 6D 00 65 00 2E 00 65 00 78 00 65 00}
      $s3 = {6F 62 73 36 34 2E 70 64 62}
      $s4 = {4D 00 53 00 43 00 4F 00 52 00 45 00 45 00 2E 00 44 00 4C 00 4C 00}
      
   condition:
      uint16(0) == 0x5a4d and all of them and not pe.is_signed
}

rule lookin {
   strings:
      $s1 = {2E 70 64 61 74 61}
      $s2 = {68 2E 72 65 6C 6F 63}
      $s3 = {6D 00 73 00 63 00 6F 00 72 00 65 00 65 00 2E 00 64 00 6C 00 6C 00}
      $s4 = {61 73 49 6e 76 6f 6b 65 72}
      $s5 = {43 72 65 61 74 65 50 72 6f 63 65 73 73}
      
      $d1 = {41 00 4E 00 54 00 49 00 43 00 48 00 45 00 41 00 54 00 45 00 58 00 50 00 45 00 52 00 54 00 2E 00 43 00 4F 00 4D 00}
      $d2 = {43 00 4F 00 47 00 4E 00 4F 00 53 00 50 00 48 00 45 00 52 00 45 00 20 00 50 00 54 00 45}
   condition:
      5 of ($s*) and not any of ($d*)
}

rule nyuyu {
   strings:
      $s1 = {2E 68 64 72 30}
      $s2 = {2E 68 64 72 31}
      $s3 = {2E 68 64 72 32}
      
   condition:
      uint16(0) == 0x5a4d and
      2 of ($s*) 
}

rule manorocheda {
  strings:
        $ok1 = {4C 6F 61 64 4C 69 62 72 61 72 79 41}
        $ok2 = {57 72 69 74 65 50 72 6F 63 65 73 73 4D 65 6D 6F 72 79}
        $ok3 = {47 65 74 4D 6F 64 75 6C 65 48 61 6E 64 6C 65 41}
        $ok4 = {56 43 52 55 4E 54 49 4D 45 31 34 30 2E 64 6C 6C}
        $ok5 = {61 73 49 6E 76 6F 6B 65 72}
        $ok6 = {68 2E 72 73 72 63}
    condition:
        all of them
}

rule flatline {
    strings:
        $br1 = {68 2E 72 65 6C 6F 63}
        $br2 = {79 00 64 00 77 00 72 00 69 00 74 00 65 00 2E 00 64 00 6C 00 6C 00}
        $br3 =
0x282cd3d0b81 (70): ": "Space RP",
    "[GERMAN] Narco City": "Narco City",
    "[BRASIL]ð
0x282cd3d0bca (14): LIVE ROLEPLAYð
0x282cd3d0bdb (92): ": "Live Roleplay",
    "011 RP": "011 Roleplay",
    "021 ROLEPLAY": "021 Roleplay",
    "ð
0x282cd3d0c3d (10): ·[BRASIL]ð
0x282cd3d0c49 (602): µ": "America Reborn",
    "ALEXANDRIA": "Alexandria Roleplay",
    "ALTO ASTRAL": "Alto Astral",
    "BAIXADA RJ": "Baixada RJ",
    "BAHAMAS OFC": "Bahamas Roleplay",
    "BAHAMAS ROLEPLAY": "Bahamas Roleplay",
    "BERLIM ROLEPLAY": "Berlim Roleplay",
    "BRASIL ROLEPLAY": "Brasil Roleplay",
    "CENTRAL RP": "Central RP",
    "CAPITAL ROLEPLAY": "Capital RJ",
    "CIDADE ALTA": "Cidade Alta RJ",
    "CIDADE BELA RJ": "Bela RJ",
    "CIDADE EUPHORIA": "Cidade Euphoria",
    "CIDADE NOBRE": "Cidade Nobre",
    "CIDADE SANTA": "Cidade Santa",
    "COLD ROLEPLAY": "Cold Roleplay",
    "[BRASIL]ð
0x282cd3d0ea6 (11): COMPLEXORJð
0x282cd3d0eb4 (1330): ": "Complexo RJ",
    "COMANDO RJ": "Comando RJ",
    "COMPLEXO RJ": "Complexo RJ",
    "Complexo": "Complexo",
    "DEATH FREEROAM PVP": "Death Freeroam PvP",
    "Factual": "Factual",
    "Fire Evolution": "Fire Evolution",
    "FFLOWW": "Flow RP",
    "FLUXO ROLEPLAY": "Fluxo Roleplay",
    "FOGUETE PVP": "Foguete PvP",
    "GOAT": "GOAT",
    "HAZE EVOLUTION": "Haze Evolution",
    "Hype RP": "Hype",
    "KUSH": "Kush Network",
    "Lado Leste": "Lado Leste",
    "LAPA RP": "Lapa Roleplay",
    "LAPA ROLEPLAY": "Lapa Roleplay",
    "LESTE ROLEPLAY": "Leste Roleplay",
    "Lado L": "Lado Leste",
    "LOTUS ROLEPLAY": "Lotus Roleplay",
    "Fronteira L": "Fronteira Leste",
    "Liberty City": "Liberty City",
    "LISBOA ROLEPLAY": "Lisboa Roleplay",
    "MARESIA RP": "Maresia Roleplay",
    "MARVEL ROLEPLAY": "Marvel Roleplay",
    "METROPOLE RJ": "Metropole RJ",
    "METROPOLERJ OFICIAL": "Metropole RJ",
    "NEO CITY": "Neo City",
    "NEXUS ROLEPLAY": "Nexus Roleplay",
    "Nobre RolePlay": "Cidade Nobre",
    "NOVA ERA RJ": "Nova Era RJ",
    "One ": "One Roleplay",
    "ORION": "Orion Roleplay",
    "PARAISOPOLIS OFICIAL": "Paraisopolis SP",
    "REPUBLICA RJ": "Republica RJ",
    "REVOADA RJ": "Revoada RJ",
    "REVOADA RIO DE JANEIRO WIPOU": "Revoada RJ",
    "RevoadaRJ": "Revoada RJ",
    "[BRASIL]ð
0x282cd3d13e9 (13): COMPLEXOOOOOð
0x282cd3d13f9 (118): ": "Complexo RJ",
    "RIO DE JANEIRO REVOADA WIPOU": "Revoada RJ",
    "Rolas Academy V3": "Rolas Academy V3",
    "â
0x282cd3d1471 (10): SATURNORPâ
0x282cd3d147c (4440): ¡": "Saturno RP",
    "Thug Life RJ": "Thug Life RJ",
    "TOKYO ROLEPLAY": "Tokyo RP",
    "OCEANIA ROLEPLAY": "Oceania Roleplay",
    "UNIVERSERP": "Universe RP",
    "UNIVERSE VI": "Universe Roleplay",
    "UNIVERSO ROLEPLAY": "Universo Roleplay",
    "VICE CITY": "Vice City RP",
    "VAPO-GROUP": "Vapo PvP",
    "VIDIGAL": "Vidigal RJ",
    "VILA ALTA": "Vila Alta",
    "VISAO ROLEPLAY": "Visao Roleplay",
    "WINSPVP": "Wins PvP",
    "ZK CHALLENGE": "ZK Challenge",
    "ZTK PVP": "ZTK PvP",
    "ZK PVP": "ZK PvP"
};

    let pid = processIDs("*_GTAProcess.exe");
    if (pid.length > 0) {
        const start = time();
        const fivem_info = processInfo(pid);
        let window_title = fivem_info.window_title;
        
        if (window_title) {
            window_title = window_title.replace('FiveMÂ® by Cfx.re - ', '');
        } else {
            window_title = 'Vazio';
            log(window_title)
        }
        let foundKey = Object.keys(nameMapping).find(key => window_title.includes(key));
        let server_name = foundKey ? nameMapping[foundKey] : window_title;
        const getName = filePath => filePath.split(/[/\\]/).pop().toLowerCase();
        log(server_name);
        if (server_name === "FiveMÂ® by Cfx.re") {
            server_name = "Nothing";
        }
        
        const fivem_start = calcTime(start - fivem_info.start_time);
        result(`bbojsd7gbkyq6xfkiw3r [[${fivem_start}]] pncmdzocyq5p77nspm6t [[${server_name}]]`, good);
        //log(`Connected in ${server_name} at ${fivem_start}`);

        let detectedModules = [];

        fivem_info.modules.forEach(module => {
            let moduleName = '';
            let pathMdl = '';
            if (module.includes('\x00')) {
                moduleName = module.toLowerCase().replace(/\x00/g, '');
                pathMdl = module.toLowerCase().replace(/\x00/g, '');
            } else {
                moduleName = module.toLowerCase();
                pathMdl = module.toLowerCase();
            }
            let wl = ["d3dcompiler_46e.dll", "steamclient64.dll", "tier0_s64.dll", "vstdlib_s64.dll", "gameoverlayrenderer64.dll", "bink2w64.dll", "gfsdk_txaa_alpharesolve.win64.dll", "medal-hook64.dll"]
            let fileName = moduleName.split('\\').pop();
            
            if (moduleName.endsWith('_gtaprocess.exe') || moduleName.endsWith(".nvph") || moduleName.endsWith(".toc") || moduleName.includes("\\local\\amd\\dxcache\\") || moduleName.includes("windows\\registration\\") || moduleName.includes("windowsapps") || moduleName.includes("\\windows\\caches\\") || moduleName.includes("\\driverstore\\filerepository\\") || moduleName.includes("\\appdata\\local\\fontcache\\") || moduleName.includes("winsxs")) {
                return;
            }
            
            if(wl.includes(fileName)){
                return;
            }
            
            if (moduleName.includes('fivem.app')) {
                moduleName = moduleName.split('\\').pop();
            }
            
            if (moduleName.includes("normaliz.dll")) {
                result("Generic Cheating has been Detected [[Loser]]", severe)
            }
            if (moduleName.includes("d3dx9_43.dll")) {
                result("Generic Cheating has been Detected [[2 Loser]]", severe)
            }
            
            });
        
            if (detectedModules.length > 0) {
                //result("Detected Attached not Permited", severe);
                detectedModules.forEach(pathMdl => {
                    let yaraResults = yara(pathMdl, yaraRules);
                    if (yaraResults.length > 0) {
                        let fileName = getName(pathMdl);
                        result(`Detected a Cheat Injected Instance [[${fileName}]]`, severe);
                        log(`found in ${fileName} @ -> ${yaraResults}`)
                        log(pathMdl)
                    }
                    else {
                        let sanitizedModuleName = pathMdl.replace(/\\/g, '\\\\');
                        log(sanitizedModuleName);
                    }
                    
                });
            }
    } else {
        result("ft2tf8fp8kkj9jhsjhjy", warning);
        log("FiveM not Opened");
    }

let dps = serviceInfo("dps");
if (dps && dps.pid) {
    let a = strings([dps.pid], ["FiveM"], true);
    if (a.length === 0) {
        result("g7zjfpccakx3zss2cqrw", severe);
    }
}S