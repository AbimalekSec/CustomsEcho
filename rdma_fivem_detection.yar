/*
    Deteccao para o cheat "rdma-driver" (RDMAFIVEMOMAGAUD)
    Driver de kernel (R/W de memoria) + cliente usermode com aimbot/ESP
    para FiveM/GTA V, com overlay ImGui e suporte a KMBox.

    Fonte das assinaturas: strings literais encontradas no codigo-fonte
    do proprio projeto (nomes de janela, mensagens de erro em PT-BR e
    formatos de debug de offsets/ponteiros do GTA V). Muitas outras
    strings do projeto sao ofuscadas em runtime (xorstr/spoof_call) e
    por isso NAO aparecem em texto puro no binario compilado - as
    strings abaixo sao justamente as que o autor esqueceu de ofuscar.

    IMPORTANTE:
    - Isso detecta esta variante/build especifica. Se o autor renomear
      janelas, remover os prints de debug ou trocar o wording, essas
      regras deixam de bater e precisam ser atualizadas.
    - A regra do driver de kernel (rule 2) e HEURISTICA GENERICA para
      a tecnica de thread-hijack usada para mapear drivers nao
      assinados (comum em varios cheats DMA/kernel, nao exclusiva
      deste projeto) - trate como sinal de pontuacao, nao bloqueio
      isolado, para evitar falso positivo em frameworks legitimos de
      manual mapping.
*/

rule RDMA_FiveM_Aimbot_ESP_Usermode
{
    meta:
        author      = "ss-scanner"
        description = "Cliente usermode do cheat rdma-driver (RDMAFIVEMOMAGAUD) - aimbot/ESP para FiveM com overlay ImGui"
        reference    = "github.com/chuc001/rdma-driver"
        confidence  = "alta"

    strings:
        // Janela/overlay do cheat (tambem detectavel ao vivo via EnumWindows,
        // sem precisar de scan de memoria - ver customs no rdma_fivem_signatures.js)
        $win_title   = "rdma fivem" ascii wide nocase
        $win_class   = "OverlayWindowClass" ascii wide
        $win_cfg     = "Configuracoes" ascii wide

        // Mensagens de erro (PT-BR) hardcoded do overlay
        $err1 = "Falha ao registrar classe da janela" wide
        $err2 = "Falha ao criar janela" wide
        $err3 = "Falha ao estender frame" wide

        // Prints de debug de offsets/ponteiros do GTA V - nomenclatura
        // exclusiva deste codebase (offsets::/pointers::)
        $off1 = "offsets::m_BlipList 0x" ascii
        $off2 = "offsets::m_CamGameplayDirector 0x" ascii
        $off3 = "offsets::m_ReplayInterFace 0x" ascii
        $off4 = "offsets::m_ViewPort 0x" ascii
        $off5 = "offsets::m_World 0x" ascii
        $ptr1 = "pointers::pCamGamePlayDirector 0x" ascii
        $ptr2 = "pointers::pLocalPlayer 0x" ascii
        $ptr3 = "pointers::pReplayInterFace 0x" ascii
        $ptr4 = "pointers::pViewPort 0x" ascii
        $ptr5 = "pointers::pWorld 0x" ascii

        // Caminho do PDB embutido (so aparece se o binario nao foi stripado)
        $pdb = "RDMAFIVEMOMAGAUD.pdb" ascii nocase

        // Prints de debug de conexao com o driver (fracos isoladamente -
        // formato comum a varios cheats de leitura de memoria via driver)
        $dbg1 = "Base: 0x" ascii
        $dbg2 = "DTB: 0x" ascii
        $dbg3 = "PID: " ascii

    condition:
        uint16(0) == 0x5A4D and
        (
            $pdb or
            2 of ($win_title, $win_class, $win_cfg, $err1, $err2, $err3) or
            2 of ($off1, $off2, $off3, $off4, $off5, $ptr1, $ptr2, $ptr3, $ptr4, $ptr5) or
            (1 of ($off1, $off2, $off3, $off4, $off5, $ptr1, $ptr2, $ptr3, $ptr4, $ptr5) and all of ($dbg1, $dbg2, $dbg3))
        )
}

rule RDMA_FiveM_Kernel_ThreadHijack_Heuristic
{
    meta:
        author      = "ss-scanner"
        description = "Heuristica generica: driver mapeado manualmente via hijack de thread do sistema (tecnica usada pelo rdma-driver e por outros cheats DMA/kernel) - usar como sinal de pontuacao, nao como bloqueio isolado"
        confidence  = "media - risco de falso positivo em frameworks legitimos de manual mapping"

    strings:
        $t1 = "ExpWorkerThread" ascii wide
        $t2 = "PspSystemThreadStartup" ascii wide

    condition:
        uint16(0) == 0x5A4D and all of them
}
