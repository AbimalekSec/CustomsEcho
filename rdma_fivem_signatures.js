/**
 * Assinaturas de deteccao do cheat "rdma-driver" (RDMAFIVEMOMAGAUD)
 * FiveM/GTA V - driver de kernel + cliente usermode (aimbot/ESP, overlay ImGui, KMBox)
 *
 * Extraidas do codigo-fonte real do projeto. Complementa o arquivo
 * rdma_fivem_detection.yar: "customs" sao checagens que podem rodar
 * ao vivo (sem YARA/scan de memoria), "strings" sao os mesmos padroes
 * de texto usados nas regras YARA, para quem quiser plugar num motor
 * de string-match proprio em vez do YARA.
 *
 * weight e uma sugestao de peso para o scoring do SS-Scanner
 * (0-100), nao um veredito. Combine varios hits antes de agir.
 */

module.exports = {
  meta: {
    target: "rdma-driver / RDMAFIVEMOMAGAUD",
    source: "github.com/chuc001/rdma-driver",
    notes:
      "Muitas strings do cliente sao ofuscadas em runtime (xorstr/spoof_call) " +
      "e por isso nao aparecem em texto puro no processo/binario. As entradas " +
      "abaixo sao as que o autor deixou em texto puro (janelas, erros PT-BR, " +
      "prints de debug de offsets/ponteiros do GTA V).",
  },

  // Checagens ao vivo via EnumWindows/GetClassName - nao precisam de
  // leitura de memoria nem YARA, rodam a qualquer momento no agente.
  customs: [
    {
      id: "rdma_fivem_overlay_window",
      type: "window",
      className: "OverlayWindowClass",
      title: "rdma fivem",
      weight: 95,
      description:
        "Janela/overlay principal do cheat. Classe + titulo juntos: sinal forte.",
    },
    {
      id: "rdma_fivem_config_window",
      type: "window",
      title: "Configuracoes",
      weight: 35,
      description:
        "Titulo generico em PT-BR usado pela segunda janela do menu. " +
        "Fraco isolado - so soma pontuacao se combinado com outro hit.",
    },
  ],

  // Padroes de string para scanner de memoria/binario proprio (ou para
  // referencia cruzada com o rdma_fivem_detection.yar).
  strings: [
    {
      id: "rdma_fivem_pdb_path",
      pattern: "RDMAFIVEMOMAGAUD.pdb",
      encoding: "ascii",
      weight: 100,
      description: "Caminho do PDB embutido no PE (so em builds nao stripados).",
    },
    {
      id: "rdma_fivem_err_classe",
      pattern: "Falha ao registrar classe da janela",
      encoding: "wide",
      weight: 85,
    },
    {
      id: "rdma_fivem_err_janela",
      pattern: "Falha ao criar janela",
      encoding: "wide",
      weight: 85,
    },
    {
      id: "rdma_fivem_err_frame",
      pattern: "Falha ao estender frame",
      encoding: "wide",
      weight: 85,
    },
    {
      id: "rdma_fivem_offset_bliplist",
      pattern: "offsets::m_BlipList 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_offset_camdirector",
      pattern: "offsets::m_CamGameplayDirector 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_offset_replayinterface",
      pattern: "offsets::m_ReplayInterFace 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_offset_viewport",
      pattern: "offsets::m_ViewPort 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_offset_world",
      pattern: "offsets::m_World 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_pointer_camdirector",
      pattern: "pointers::pCamGamePlayDirector 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_pointer_localplayer",
      pattern: "pointers::pLocalPlayer 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_pointer_replayinterface",
      pattern: "pointers::pReplayInterFace 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_pointer_viewport",
      pattern: "pointers::pViewPort 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      id: "rdma_fivem_pointer_world",
      pattern: "pointers::pWorld 0x",
      encoding: "ascii",
      weight: 90,
    },
    {
      // Formato comum a varios cheats de leitura via driver de kernel -
      // fraco isolado, so soma junto com os offsets/pointers acima.
      id: "rdma_fivem_debug_pid_base_dtb",
      pattern: ["PID: ", "Base: 0x", "DTB: 0x"],
      encoding: "ascii",
      weight: 30,
      description:
        "Formato generico de debug de driver de memoria (PID/Base/DTB). " +
        "Aparece em varios cheats DMA/kernel, nao e exclusivo deste.",
    },
  ],

  // Heuristica de tecnica (nao exclusiva deste cheat) - hijack de thread
  // do sistema para mapear driver nao assinado. Ver observacao no YARA.
  kernelHeuristics: [
    {
      id: "kernel_thread_hijack_generic",
      requiresAll: ["ExpWorkerThread", "PspSystemThreadStartup"],
      encoding: "ascii",
      weight: 25,
      description:
        "Tecnica generica de manual mapping via hijack de thread do sistema. " +
        "Risco de falso positivo em frameworks legitimos - usar so como " +
        "sinal adicional de pontuacao no driver, nunca como bloqueio isolado.",
    },
  ],
};
