<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BRN Wallet v3.23 (Web)</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: #0d1117; color: #e6edf3; padding: 16px; font-size: 14px;
    line-height: 1.5;
  }
  .wrap { max-width: 980px; margin: 0 auto; }

  header {
    display: flex; justify-content: space-between; align-items: flex-start;
    padding-bottom: 12px; border-bottom: 1px solid #30363d; margin-bottom: 14px;
    flex-wrap: wrap; gap: 12px;
  }
  h1 { font-size: 1.25rem; }
  h1 span { color: #58a6ff; }

  .topbar {
    display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
    font-size: .82rem;
  }
  .topbar-item { display: flex; align-items: center; gap: 6px; }
  .topbar-label { color: #8b949e; }
  .topbar-strong { font-weight: 600; }

  .dot { display:inline-block; width:9px; height:9px; border-radius:50%;
background:#8b949e; transition: background .3s; }
  .dot.on  { background:#3fb950; animation: pulse 2s infinite; }
  .dot.off { background:#f85149; }
  .dot.fork { background:#f85149; animation: pulse 1s infinite; }
  .dot.sync { background:#d29922; animation: pulse 1.5s infinite; }
  @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.35} }

  .sync-bar {
    width: 110px; height: 8px; background: #21262d; border-radius: 4px;
    overflow: hidden;
  }
  .sync-bar > div {
    height: 100%; width: 100%; background: #3fb950;
    transition: width .4s, background .4s;
  }

  .mode-badge {
    display: inline-block; padding: 2px 8px; border-radius: 10px;
    font-size: .68rem; font-weight: 700; text-transform: uppercase;
    letter-spacing: .05em;
  }
  .mode-badge.origin { background:#1f2d1f; color:#7ee787; border:1px solid #238636; }
  .mode-badge.client { background:#2d2200; color:#e3b341; border:1px solid #9e6a03; }
  .mode-badge.unknown { background:#21262d; color:#8b949e; }

  .gate-badge {
display: inline-block; padding: 2px 8px; border-radius: 10px;
    font-size: .68rem; font-weight: 700; text-transform: uppercase;
    letter-spacing: .05em;
  }
  .gate-badge.ok    { background:#0d2818; color:#7ee787; border:1px solid #238636; }
  .gate-badge.block { background:#2d1416; color:#ffa198; border:1px solid #8b2424; }

  .fork-banner {
    display: none; padding: 12px 16px; margin-bottom: 14px;
    background: linear-gradient(90deg, #8b2424 0%, #a52a2a 100%);
    border: 2px solid #f85149; border-radius: 8px;
    font-size: .9rem; font-weight: 600; color: #fff;
    animation: pulse 1.5s infinite;
  }
  .fork-banner.show { display: block; }

  .web-banner {
    display: block; padding: 10px 14px; margin-bottom: 14px;
    background: #0d1d2f; border: 1px solid #1f6feb; border-radius: 6px;
    font-size: .82rem; color: #79c0ff;
  }
  .web-banner b { color: #58a6ff; }

  .tabs { display:flex; gap:4px; margin-bottom:14px;
          border-bottom:1px solid #30363d; flex-wrap: wrap; }
.tab { background:transparent; border:none; color:#8b949e; padding:8px 14px;
         cursor:pointer; font-family:inherit; font-size:.9rem;
         border-bottom:2px solid transparent; }
  .tab:hover { color:#e6edf3; }
  .tab.active { color:#58a6ff; border-bottom-color:#58a6ff; }

  .panel { display:none; }
  .panel.active { display:block; }

  .card { background:#161b22; border:1px solid #30363d; border-radius:8px;
          padding:16px; margin-bottom:12px; }
  .card h2 { font-size:.82rem; color:#8b949e; text-transform:uppercase;
             letter-spacing:.05em; margin-bottom:10px;
             display: flex; justify-content: space-between; align-items: center; }

  .grid3 { display:grid; grid-template-columns:repeat(3,1fr); gap:10px; }
  @media (max-width: 640px) { .grid3 { grid-template-columns:1fr; } }
  .stat { background:#0d1117; border:1px solid #21262d; border-radius:6px;
          padding:10px 12px; }
  .stat .lbl { font-size:.7rem; color:#8b949e; text-transform:uppercase; }
.stat .val { font-size:1.15rem; font-weight:600; color:#58a6ff; margin-top:2px;
               word-break:break-all; }

  label { display:block; font-size:.8rem; color:#8b949e; margin:8px 0 4px; }
  input, select {
    width:100%; background:#0d1117; border:1px solid #30363d; border-radius:6px;
    color:#e6edf3; padding:8px 10px; font-family:inherit; font-size:.88rem;
  }
  input:focus, select:focus { outline:none; border-color:#58a6ff; }

  .row { display:flex; gap:8px; margin-top:12px; flex-wrap:wrap; }

  .btn { background:#21262d; color:#e6edf3; border:1px solid #30363d;
         padding:8px 14px; border-radius:6px; cursor:pointer; font-family:inherit;
         font-size:.85rem; }
  .btn:hover { background:#30363d; }
  .btn:disabled { opacity:.5; cursor:not-allowed; }
  .btn.p { background:#238636; border-color:#2ea043; color:#fff; }
  .btn.p:hover { background:#2ea043; }
  .btn.danger { background:#8b2424; border-color:#a52a2a; color:#fff; }
  .btn.danger:hover { background:#a52a2a; }
.btn.big { font-size:1rem; padding:12px 24px; font-weight:600; }
  .btn.sm { padding: 4px 10px; font-size: .78rem; }

  .addr { display:block; padding:8px 10px; margin-top:6px;
          background:#0d1117; border:1px solid #21262d; border-radius:6px;
          font-family:ui-monospace,Menlo,monospace; font-size:.78rem;
          color:#79c0ff; word-break:break-all; }

  .msg { margin-top:10px; padding:9px 11px; border-radius:6px;
         font-size:.83rem; display:none; }
  .msg.show { display:block; }
  .msg.ok   { background:#0d2818; border:1px solid #238636; color:#7ee787; }
  .msg.err  { background:#2d1416; border:1px solid #8b2424; color:#ffa198; }
  .msg.info { background:#0d1d2f; border:1px solid #1f6feb; color:#79c0ff; }
  .msg.warn { background:#2d2200; border:1px solid #9e6a03; color:#e3b341; }

  table { width:100%; border-collapse:collapse; font-size:.82rem; }
  th, td { padding:7px 8px; text-align:left; border-bottom:1px solid #21262d; }
  th { color:#8b949e; font-size:.72rem; text-transform:uppercase; font-weight:500; }
tr:hover { background:#1c2128; }
  tr.clickable { cursor:pointer; }
  code { font-family:ui-monospace,Menlo,monospace; font-size:.75rem;
         background:#0d1117; padding:2px 5px; border-radius:4px; color:#79c0ff; }

  .footer { text-align:center; margin-top:20px; padding-top:12px;
            border-top:1px solid #30363d; color:#8b949e; font-size:.75rem; }

  .spin { display:inline-block; width:11px; height:11px;
          border:2px solid #30363d; border-top-color:#58a6ff; border-radius:50%;
          animation:sp .8s linear infinite; margin-right:6px; vertical-align:middle; }
  @keyframes sp { to { transform:rotate(360deg) } }

  .mining-box {
    display:none; margin-top:10px; padding:10px;
    background:#0d2818; border:1px solid #238636; border-radius:6px;
    font-size:.82rem; color:#7ee787;
  }
  .mining-box.show { display:block; }

  .badge { display:inline-block; padding:2px 8px; border-radius:10px;
           font-size:.72rem; font-weight:600; }
  .badge.sent     { background:#2d1416; color:#ffa198; border:1px solid #8b2424; }
.badge.received { background:#0d2818; color:#7ee787; border:1px solid #238636; }
  .badge.self     { background:#2d2200; color:#e3b341; border:1px solid #9e6a03; }
  .badge.pending  { background:#2d2200; color:#e3b341; border:1px solid #9e6a03; }
  .badge.confirmed{ background:#0d2818; color:#7ee787; border:1px solid #238636; }
  .badge.behind   { background:#2d2200; color:#e3b341; border:1px solid #9e6a03; }
  .badge.trusted  { background:#1f2d1f; color:#7ee787; border:1px solid #238636; }
  .badge.banned   { background:#2d1416; color:#ffa198; border:1px solid #8b2424; }

  .sync-card {
    background: linear-gradient(135deg, #0d1d2f 0%, #161b22 100%);
    border: 2px solid #1f6feb;
    border-radius: 8px;
    padding: 18px;
    margin-bottom: 14px;
  }
  .sync-card h2 {
    font-size: .9rem; color: #58a6ff; text-transform: uppercase;
    letter-spacing: .05em; margin-bottom: 14px;
  }
  .sync-actions { display: flex; gap: 10px; flex-wrap: wrap; }
  .sync-progress { margin-top: 16px; display: none; }
.sync-progress.show { display: block; }
  .sync-stats {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px;
  }
  @media (max-width: 640px) { .sync-stats { grid-template-columns: 1fr; } }
  .sync-stat {
    background: #0d1117; border: 1px solid #21262d;
    border-radius: 6px; padding: 10px 12px;
  }
  .sync-stat .lbl { font-size: .7rem; color: #8b949e; text-transform: uppercase; }
  .sync-stat .val { font-size: 1.15rem; font-weight: 600;
                    color: #58a6ff; margin-top: 2px; }
  .sync-bar-big {
    margin-top: 16px; height: 18px;
    background: #21262d; border-radius: 9px; overflow: hidden;
  }
  .sync-bar-big > div {
    height: 100%; width: 0%; background: #58a6ff;
    transition: width .4s, background .4s;
  }
  .sync-status-line {
    text-align: center; margin-top: 10px;
    font-size: .9rem; color: #8b949e;
  }
  .sync-status-line b { color: #58a6ff; }

  .sync-badge-ok {
    display: none;
    margin-top: 16px; padding: 20px;
    background: linear-gradient(135deg, #0d2818 0%, #0d1d0f 100%);
border: 3px solid #238636;
    border-radius: 10px; text-align: center;
    animation: badgeAppear .6s ease-out;
  }
  .sync-badge-ok.show { display: block; }
  @keyframes badgeAppear {
    0% { opacity: 0; transform: scale(0.9); }
    100% { opacity: 1; transform: scale(1); }
  }
  .sync-badge-ok .icon { font-size: 2.5rem; }
  .sync-badge-ok .title {
    color: #7ee787; font-size: 1.3rem;
    font-weight: 700; margin-top: 8px;
    letter-spacing: .05em;
  }
  .sync-badge-ok .info {
    color: #8b949e; font-size: .85rem; margin-top: 8px;
  }

  .peers-summary {
    display: flex; gap: 6px; align-items: center;
    font-size: .75rem; color: #8b949e;
  }
  .peers-summary .pill {
    padding: 1px 6px; border-radius: 8px;
    background: #21262d;
  }
  .peers-summary .pill.warn { background: #2d2200; color: #e3b341; }
  .peers-summary .pill.err { background: #2d1416; color: #ffa198; }

  .wallet-hint {
    font-size: .72rem; color: #8b949e; margin-top: 4px;
    font-style: italic;
  }
.unavailable {
    background: #2d1416; border: 1px solid #8b2424; color: #ffa198;
    padding: 10px 14px; border-radius: 6px; font-size: .85rem;
    margin-top: 10px;
  }

  .miner-target {
    font-size:.78rem; transition: color .2s;
  }
  .miner-target.idle  { color: #8b949e; }
  .miner-target.solo  { color: #7ee787; }
  .miner-target.pool  { color: #79c0ff; }

  /* gate info box */
  .gate-info {
    background:#0d1117; border:1px solid #21262d; border-radius:6px;
    padding:10px 12px; margin-top:10px; font-size:.78rem;
  }
  .gate-info .gl { color:#8b949e; }
  .gate-info .gv { color:#e6edf3; font-weight:600; }
</style>
</head>
<body>
<div class="wrap">

  <div class="web-banner">
    🌐 <b>Versão Web</b> · A carteira fica apenas no seu navegador (criptografada).
    A SK nunca é armazenada no servidor. Faça backup em <b>💾 Arquivo</b>.
  </div>

  <div id="forkBanner" class="fork-banner">
    ⚠️ FORK DETECTADO — o nó está em reorg. Miner pausado até sincronizar.
  </div>

  <header>
<h1>🔷 <span>BRN</span> Wallet <span style="font-size:.7rem;color:#8b949e;">v3.23 web</span></h1>
    <div class="topbar">
      <div class="topbar-item">
        <span class="dot" id="dot"></span>
        <span id="statusTxt">Conectando…</span>
      </div>
      <div class="topbar-item">
        <span class="mode-badge unknown" id="modeBadge">—</span>
      </div>
      <div class="topbar-item" title="Gate de mineração do servidor">
        <span class="topbar-label">Miner:</span>
        <span class="gate-badge block" id="gateBadge">—</span>
      </div>
      <div class="topbar-item">
        <span class="topbar-label">Sync:</span>
        <div class="sync-bar"><div id="syncBar"></div></div>
        <span class="topbar-strong" id="syncPct" style="color:#3fb950;">100%</span>
      </div>
      <div class="topbar-item">
        <span class="topbar-label">Peers:</span>
        <span class="topbar-strong" id="peerCount">0</span>
        <span id="peerScoreSummary" class="peers-summary"></span>
</div>
      <div class="topbar-item" title="BTC → BRN (onramp)">
        <span class="topbar-label">BTC→BRN</span>
        <span id="brOnramp">⚪</span>
      </div>
      <div class="topbar-item" title="BRN → BTC (offramp)">
        <span class="topbar-label">BRN→BTC</span>
        <span id="brOfframp">⚪</span>
      </div>
    </div>
  </header>

  <div class="tabs">
    <button class="tab" data-tab="explorer">🔍 Explorador</button>
    <button class="tab" data-tab="carteira">💼 Carteira</button>
    <button class="tab" data-tab="enviar">📤 Enviar</button>
    <button class="tab" data-tab="verificar">🔎 Verificar</button>
    <button class="tab" data-tab="bridge">🌉 Bridge</button>
    <button class="tab" data-tab="arquivo">💾 Arquivo</button>
  </div>

  <!-- ============ EXPLORADOR ============ -->
  <div class="panel active" id="p-explorer">

    <div class="sync-card">
      <h2>🔄 Sincronização da Blockchain</h2>

      <div class="sync-actions">
        <button class="btn" id="bSyncCheck">🔍 Verificar Conexão</button>
<button class="btn p big" id="bSyncStart">▶️ Iniciar Sincronização</button>
        <button class="btn danger" id="bSyncStop" style="display:none;">⏹️ Parar</button>
      </div>

      <div class="msg" id="mSync"></div>

      <div class="sync-progress" id="syncProgress">
        <div class="sync-stats">
          <div class="sync-stat">
            <div class="lbl">Blocos baixados</div>
            <div class="val" id="syncHeight">0</div>
          </div>
          <div class="sync-stat">
            <div class="lbl">Alvo (peer)</div>
            <div class="val" id="syncTarget">0</div>
          </div>
          <div class="sync-stat">
            <div class="lbl">Peers</div>
            <div class="val" id="syncPeers">0</div>
          </div>
        </div>

        <div class="sync-bar-big">
          <div id="syncProgressBar"></div>
        </div>
        <div class="sync-status-line">
          <b id="syncPercent">0%</b>
          <span id="syncStatusText" style="margin-left:10px;">—</span>
</div>

        <div class="sync-badge-ok" id="syncBadgeOk">
          <div class="icon">✅</div>
          <div class="title">BLOCKCHAIN SINCRONIZADA</div>
          <div class="info" id="syncCompleteInfo">—</div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Estado do nó</h2>
      <div class="grid3">
        <div class="stat"><div class="lbl">Altura</div><div class="val" id="eHeight">—</div></div>
        <div class="stat"><div class="lbl">Mempool</div><div class="val" id="eMempool">—</div></div>
        <div class="stat"><div class="lbl">Dificuldade</div><div class="val" id="eDiff">—</div></div>
        <div class="stat"><div class="lbl">UTXOs</div><div class="val" id="eUtxos">—</div></div>
        <div class="stat"><div class="lbl">Recompensa</div><div class="val" id="eReward">—</div></div>
        <div class="stat"><div class="lbl">Peers</div><div class="val" id="ePeers">—</div></div>
      </div>
      <div class="gate-info" id="gateInfo" style="display:none;">
<div><span class="gl">Mineração liberada:</span> <span class="gv" id="giAllowed">—</span></div>
        <div><span class="gl">Motivo:</span> <span class="gv" id="giReason">—</span></div>
        <div><span class="gl">Fila bootstrap:</span> <span class="gv" id="giQueue">—</span></div>
      </div>
      <div class="row">
        <button class="btn p" id="bRefreshExp">🔄 Atualizar</button>
      </div>
      <div class="msg" id="mExp"></div>
    </div>

    <div class="card" id="peersCard" style="display:none;">
      <h2>
        👥 Peers conhecidos (<span id="peersTableCount">0</span>)
        <button class="btn sm" id="bRefreshPeers">🔄</button>
      </h2>
      <table>
        <thead>
          <tr>
            <th>Endereço</th>
            <th>Altura</th>
            <th>Δ local</th>
            <th>Última vez</th>
          </tr>
        </thead>
        <tbody id="tbodyPeers">
          <tr><td colspan="4" style="color:#8b949e;">—</td></tr>
        </tbody>
      </table>
</div>

    <div class="card">
      <h2>Últimos blocos (clique para detalhar)</h2>
      <table>
        <thead>
          <tr><th>#</th><th>Hash</th><th>Timestamp</th><th>Txs</th><th>Dif.</th></tr>
        </thead>
        <tbody id="tbodyBlocks">
          <tr><td colspan="5" style="color:#8b949e;font-style:italic;">Carregando…</td></tr>
        </tbody>
      </table>
      <div id="divBtnsBlocos" class="row" style="margin-top:10px;">
        <button class="btn" id="bVerMaisBlocos">⬇ Carregar mais 50 blocos</button>
        <button class="btn p" id="bVerTodosBlocos">Carregar TODOS os blocos</button>
      </div>
    </div>

    <div class="card" id="cardDetail" style="display:none;">
      <h2>Detalhes do bloco <span id="dHeight" style="color:#58a6ff;">#</span></h2>
      <div class="grid3">
        <div class="stat"><div class="lbl">Hash</div><div class="val" id="dHash" style="font-size:.75rem;"></div></div>
        <div class="stat"><div class="lbl">Prev hash</div><div class="val" id="dPrev" style="font-size:.75rem;"></div></div>
<div class="stat"><div class="lbl">Merkle</div><div class="val" id="dMerkle" style="font-size:.75rem;"></div></div>
        <div class="stat"><div class="lbl">Nonce</div><div class="val" id="dNonce">—</div></div>
        <div class="stat"><div class="lbl">Dificuldade</div><div class="val" id="dDiff">—</div></div>
        <div class="stat"><div class="lbl">Txs</div><div class="val" id="dTxs">—</div></div>
      </div>
      <h2 style="margin-top:14px;">Transações</h2>
      <table>
        <thead><tr><th>TXID</th><th>Outputs</th></tr></thead>
        <tbody id="tbodyTxs"><tr><td colspan="2" style="color:#8b949e;">—</td></tr></tbody>
      </table>
    </div>
  </div>

  <!-- ============ CARTEIRA ============ -->
  <div class="panel" id="p-carteira">
    <div class="card">
      <h2>Minha carteira</h2>
      <div class="row">
        <button class="btn p" id="bGerar">🎲 Gerar nova</button>
        <button class="btn" id="bAtualizar">🔄 Atualizar saldo</button>
      </div>

      <div id="walletBox" style="display:none;">
<label>Endereço</label>
        <span class="addr" id="wAddr">—</span>

        <label>Saldo</label>
        <div class="stat" style="margin-top:4px;">
          <div class="val" id="wSaldo">— BRN</div>
        </div>

        <label>Chave privada (clique para revelar)</label>
        <span class="addr" id="wPriv" style="cursor:pointer;filter:blur(4px);">—</span>

        <label>Chave pública</label>
        <span class="addr" id="wPub">—</span>

        <div class="stat" style="margin-top:12px;border-color:#238636;">
          <div class="lbl">⛏️ Minerando para</div>
          <div class="val miner-target idle" id="minerTarget">— (parado)</div>
        </div>
      </div>

      <div class="msg" id="mCart"></div>
    </div>

    <div class="card">
      <h2>
        Minhas transações
        <span style="display:flex;gap:6px;">
          <button class="btn sm" id="bMyTxs50">50</button>
          <button class="btn sm" id="bMyTxs200">200</button>
          <button class="btn sm" id="bMyTxs500">500</button>
</span>
      </h2>
      <table>
        <thead>
          <tr>
            <th>Direção</th>
            <th>TXID</th>
            <th>Valor (BRN)</th>
            <th>Status</th>
            <th>Bloco</th>
          </tr>
        </thead>
        <tbody id="tbodyMyTxs">
          <tr><td colspan="5" style="color:#8b949e;">—</td></tr>
        </tbody>
      </table>
      <div class="row"><button class="btn" id="bMyTxs">🔄 Atualizar</button></div>
    </div>
  </div>

  <!-- ============ ENVIAR ============ -->
  <div class="panel" id="p-enviar">
    <div class="card">
      <h2>Enviar BRN</h2>
      <label>De</label>
      <input id="txFrom" readonly placeholder="brn1...">
      <label>Para</label>
      <input id="txTo" placeholder="brn1...">
      <label>Valor (BRN) — até 8 casas decimais (ex: 0.29)</label>
      <input id="txAmount" type="text"
             inputmode="decimal"
             placeholder="1.5"
             autocomplete="off">
      <div class="row">
        <button class="btn p" id="bEnviar">📤 Enviar</button>
</div>
      <div class="msg" id="mEnviar"></div>
    </div>

    <div class="card">
      <h2>Mineração</h2>
      <div class="row">
        <button class="btn p" id="bMinerar">⛏️ Minerar Local</button>
        <button class="btn p" id="bMinerarPool" style="background:#1f6feb;border-color:#388bfd;">🌐 Minerar Pool</button>
      </div>

      <div class="mining-box" id="miningInfo">
        <div>⛏️ <b>Minerando LOCAL</b> para <code id="miningAddr" style="font-size:.72rem;"></code></div>
        <div style="margin-top:4px;">
          Blocos minerados: <b id="miningCount">0</b> ·
          Último: <b id="miningLast">—</b> ·
          Tempo: <b id="miningUptime">0s</b> ·
          <span style="color:#7ee787">⚡ <b id="miningHashrate">0.00</b> kH/s</span>
        </div>
      </div>

      <div class="mining-box" id="poolInfo" style="background:#0d1d2f;border-color:#1f6feb;color:#79c0ff;">
        <div>🌐 <b>Minerando no POOL</b> (<span id="poolUrl">—</span>)</div>
        <div style="margin-top:4px;">
Miner ID: <code id="poolMinerId" style="font-size:.72rem;">—</code> ·
          Job: <b id="poolJobH">—</b>
        </div>
        <div style="margin-top:4px;">
          Shares: <b style="color:#7ee787"><span id="poolSharesOk">0</span>/<span id="poolSharesTotal">0</span></b> ·
          Blocks: <b id="poolBlocks">0</b> ·
          <span style="color:#7ee787">⚡ <b id="poolHashrate">0.00</b> kH/s</span>
        </div>
        <div style="margin-top:4px;border-top:1px solid #21262d;padding-top:4px;font-size:0.75rem;">
          Dificuldade do Share (Vardiff): <b id="poolShareDiff" style="color:#e3b341;">—</b>
        </div>
      </div>

      <div class="msg" id="mMine"></div>
      <div class="msg" id="mPool"></div>
    </div>
  </div>

  <!-- ============ VERIFICAR ============ -->
  <div class="panel" id="p-verificar">
    <div class="card">
      <h2>🔎 Verificar se uma transação chegou</h2>
      <p style="color:#8b949e;font-size:.82rem;margin-bottom:8px;">
        Cole o TXID e o endereço de destino para confirmar se a transação chegou.
</p>

      <label>TXID da transação</label>
      <input id="verTxid" placeholder="ex: 3f4a5b6c7d8e...">

      <label>Endereço BRN de destino</label>
      <input id="verAddr" placeholder="brn1...">

      <div class="row">
        <button class="btn p" id="bVerificar">🔎 Verificar</button>
        <button class="btn" id="bVerificarMeu">👤 Usar meu endereço</button>
        <button class="btn" id="bVerificarUltimo">📋 Último TX enviado</button>
      </div>

      <div class="msg" id="mVerificar"></div>

      <div id="verResult" style="display:none;margin-top:14px;">
        <div class="grid3">
          <div class="stat"><div class="lbl">Chegou?</div><div class="val" id="vrChegou">—</div></div>
          <div class="stat"><div class="lbl">Status</div><div class="val" id="vrStatus">—</div></div>
          <div class="stat"><div class="lbl">Valor</div><div class="val" id="vrValor">—</div></div>
          <div class="stat"><div class="lbl">Confirmações</div><div class="val" id="vrConf">—</div></div>
<div class="stat"><div class="lbl">Bloco</div><div class="val" id="vrBloco">—</div></div>
          <div class="stat"><div class="lbl">Detalhe</div><div class="val" id="vrMsg" style="font-size:.75rem;">—</div></div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Consultar status por TXID</h2>
      <label>TXID</label>
      <input id="txStatusId" placeholder="Cole o TXID para ver pending/confirmed">
      <div class="row">
        <button class="btn" id="bTxStatus">🔍 Consultar status</button>
      </div>
      <div class="msg" id="mTxStatus"></div>
    </div>
  </div>

  <!-- ============ BRIDGE ============ -->
  <div class="panel" id="p-bridge">
    <div class="card">
      <h2>Status da bridge BTC ↔ BRN</h2>
      <div class="grid3">
        <div class="stat"><div class="lbl">Onramp (BTC→BRN)</div><div class="val" id="brOnState">—</div></div>
        <div class="stat"><div class="lbl">Offramp (BRN→BTC)</div><div class="val" id="brOffState">—</div></div>
<div class="stat"><div class="lbl">Taxa</div><div class="val" id="brRate">—</div></div>
        <div class="stat"><div class="lbl">Cofre BTC</div><div class="val" id="brCofreBtc" style="font-size:.75rem;">—</div></div>
        <div class="stat"><div class="lbl">Processados</div><div class="val" id="brProc">—</div></div>
        <div class="stat"><div class="lbl">Última sync</div><div class="val" id="brSync" style="font-size:.8rem;">—</div></div>
      </div>
      <div class="row">
        <button class="btn p" id="bBridgeRefresh">🔄 Atualizar</button>
      </div>
      <div class="msg" id="mBridge"></div>
    </div>

    <div class="card">
      <h2>Conversão BTC ↔ BRN</h2>
      <div class="unavailable" style="background:#0d1d2f;border-color:#1f6feb;color:#79c0ff;">
        ℹ️ Este nó <b>não expõe</b> os endpoints <code>/api/l2/quote</code> nem
        <code>/api/l2/list</code>. A bridge BTC→BRN está disponível somente
        via <b>GUI desktop</b> (<code>main.py</code>) ou via <code>bridge_manager.py</code>
embarcado no Origin. O status acima (onramp/offramp/taxa) é lido de
        <code>/api/sync-info</code>.
      </div>
    </div>
  </div>

  <!-- ============ ARQUIVO ============ -->
  <div class="panel" id="p-arquivo">
    <div class="card">
      <h2>💾 Salvar na sessão (localStorage)</h2>
      <p style="color:#8b949e;font-size:.82rem;margin-bottom:8px;">
        Criptografa a carteira com sua senha e guarda no navegador.
        <b>Não sincroniza entre navegadores.</b> Para backup portátil, use .json abaixo.
      </p>
      <label>Nome</label>
      <input id="svName" placeholder="minha_carteira">
      <label>Senha (mín. 8 caracteres)</label>
      <input id="svPass" type="password" placeholder="••••••••">
      <div class="row"><button class="btn p" id="bSalvar">💾 Salvar</button></div>
      <div class="msg" id="mSalvar"></div>
    </div>

    <div class="card">
      <h2>📂 Carregar da sessão</h2>
      <label>Arquivos salvos</label>
      <select id="ldList"><option value="">— carregando —</option></select>
<div class="wallet-hint">Ou digite o nome abaixo</div>
      <label>Nome</label>
      <input id="ldName" placeholder="minha_carteira">
      <label>Senha</label>
      <input id="ldPass" type="password" placeholder="••••••••">
      <div class="row">
        <button class="btn" id="bListar">🔄 Listar</button>
        <button class="btn p" id="bCarregar">📂 Carregar</button>
      </div>
      <div class="msg" id="mCarregar"></div>
    </div>

    <div class="card">
      <h2>📥 Backup em arquivo .json</h2>
      <p style="color:#8b949e;font-size:.82rem;margin-bottom:8px;">
        Baixe um arquivo criptografado. Use em qualquer navegador/máquina
        com a mesma senha. <b>Guarde bem</b> — sem ele, você perde a carteira
        se o navegador for limpo.
      </p>
      <div class="row">
        <button class="btn" id="bDownload">⬇️ Baixar .json</button>
        <button class="btn" id="bImportBtn">⬆️ Importar .json</button>
        <input type="file" id="bImportFile" accept=".json,application/json" style="display:none;">
</div>
      <div class="msg" id="mBackup"></div>
    </div>
  </div>

  <div class="footer">BRN Wallet v3.23 (web) · <span id="apiLbl">—</span></div>
</div>

<script>
"use strict";

// ============================================================
// ESTADO GLOBAL
// ============================================================
let wallet = { address:"", private_key:"", public_key:"" };
let miningRunning = false;
let miningBusy = false;
let lastSentTxid = "";
let syncTimer = null;
let syncMode = "idle";
let myTxsLimit = 50;

let _blockCursor = null;
let _allBlocksLoaded = false;
let _blocksLoading = false;

const TAB_KEY = "brn_wallet_last_tab";
const DEFAULT_TAB = "explorer";
const LS_LIST_KEY = "brn_wallet_list_v1";
const LS_WALLET_PREFIX = "brn_wallet_v1_";

// ============================================================
// HELPERS
// ============================================================
const $ = id => document.getElementById(id);

function msg(id, text, type = "info", autoHideMs = 0) {
const el = $(id);
  if (!el) return;
  el.textContent = text;
  el.className = "msg show " + type;
  if (autoHideMs) setTimeout(() => { el.className = "msg"; }, autoHideMs);
}
function clearMsg(id) { const el = $(id); if (el) el.className = "msg"; }

function fmtBRN(v) {
  const n = Number(v) || 0;
  return n.toFixed(8).replace(/\.?0+$/, "") + " BRN";
}
function shortHash(h, n = 14) { return (h || "").slice(0, n) + "…"; }
function fmtUptime(sec) {
  sec = Number(sec) || 0;
  if (sec < 60)   return sec + "s";
  if (sec < 3600) return Math.floor(sec / 60) + "m " + (sec % 60) + "s";
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h + "h " + m + "m";
}
function fmtAgo(ts) {
  if (!ts) return "—";
  const diff = Math.max(0, Date.now() / 1000 - ts);
  if (diff < 60) return Math.floor(diff) + "s";
  if (diff < 3600) return Math.floor(diff / 60) + "m";
  if (diff < 86400) return Math.floor(diff / 3600) + "h";
  return Math.floor(diff / 86400) + "d";
}
function esc(s) {
if (s == null) return "";
  return String(s).replace(/[&<>"']/g, c => ({
    "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"
  }[c]));
}

// ============================================================
// HTTP HELPERS
// ============================================================
async function _getJSONOnce(url, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, {signal: ctrl.signal});
    if (!r.ok) {
      let errMsg = `HTTP ${r.status}`;
      try {
        const e = await r.json();
        if (e.msg) errMsg = e.msg;
        else if (e.error) errMsg = e.error;
      } catch (_) {}
      throw new Error(errMsg);
    }
    return await r.json();
  } finally { clearTimeout(timer); }
}

async function _postJSONOnce(url, body, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, {
method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body || {}),
      signal: ctrl.signal,
    });
    let data;
    try { data = await r.json(); } catch { data = {}; }
    if (!r.ok) {
      throw new Error(data.msg || data.error || `HTTP ${r.status}`);
    }
    return data;
  } finally { clearTimeout(timer); }
}

async function getJSON(url, timeoutMs = 8000) {
  return _getJSONOnce(url, timeoutMs);
}
async function postJSON(url, body, timeoutMs = 20000) {
  return _postJSONOnce(url, body, timeoutMs);
}

// ============================================================
// CRIPTOGRAFIA (Web Crypto API)
// ============================================================
async function _deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]
  );
  return await crypto.subtle.deriveKey(
    {name: "PBKDF2", salt, iterations: 200000, hash: "SHA-256"},
keyMaterial,
    {name: "AES-GCM", length: 256},
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptWallet(data, password) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await _deriveKey(password, salt);
  const ct = await crypto.subtle.encrypt(
    {name: "AES-GCM", iv}, key, enc.encode(JSON.stringify(data))
  );
  return {
    v: 1,
    algo: "AES-256-GCM/PBKDF2-SHA256",
    salt: _b64(salt),
    iv: _b64(iv),
    ct: _b64(new Uint8Array(ct)),
  };
}

async function decryptWallet(encrypted, password) {
  if (encrypted.v !== 1) throw new Error("Formato desconhecido (v" + encrypted.v + ")");
  const salt = _unb64(encrypted.salt);
  const iv = _unb64(encrypted.iv);
  const ct = _unb64(encrypted.ct);
  const key = await _deriveKey(password, salt);
  const pt = await crypto.subtle.decrypt({name: "AES-GCM", iv}, key, ct);
  return JSON.parse(new TextDecoder().decode(pt));
}

function _b64(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s);
}
function _unb64(s) {
  const bin = atob(s);
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8;
}

// ============================================================
// LOCALSTORAGE WALLET MANAGEMENT
// ============================================================
function listWalletsLocal() {
  try {
    const arr = JSON.parse(localStorage.getItem(LS_LIST_KEY) || "[]");
    return Array.isArray(arr) ? arr.map(n => ({name: n})) : [];
  } catch { return []; }
}

function _saveWalletListLocal(names) {
  localStorage.setItem(LS_LIST_KEY, JSON.stringify(Array.from(new Set(names))));
}

async function saveWalletLocal(name, password, data) {
  if (!name || !password) return {ok: false, msg: "Nome/senha vazios"};
  if (password.length < 8) return {ok: false, msg: "Senha muito curta (min 8)"};
  try {
    const enc = await encryptWallet(data, password);
localStorage.setItem(LS_WALLET_PREFIX + name, JSON.stringify(enc));
    const list = listWalletsLocal().map(w => w.name);
    if (!list.includes(name)) {
      list.push(name);
      _saveWalletListLocal(list);
    }
    return {ok: true, name, msg: "Salvo localmente"};
  } catch (e) {
    return {ok: false, msg: "Erro ao criptografar: " + e.message};
  }
}

async function loadWalletLocal(name, password) {
  const raw = localStorage.getItem(LS_WALLET_PREFIX + name);
  if (!raw) return {ok: false, msg: "Carteira '" + name + "' não encontrada"};
  try {
    const enc = JSON.parse(raw);
    const data = await decryptWallet(enc, password);
    return {ok: true, address: data.address, private_key: data.private_key, public_key: data.public_key};
  } catch (e) {
    return {ok: false, msg: "Senha incorreta ou dados corrompidos"};
  }
}

// ============================================================
// SHIM — mapeia métodos para endpoints REAIS (testados 2026-11-22)
// ============================================================
async function api(method, ...args) {
  try {
    switch (method) {
      case "get_experiment_variant": return {variant: "A"};
      case "log_exposure": return {ok: true};

      case "node_status": {
        const r = await getJSON("/api/status");
        // server.py retorna {difficulty, fast_sync_active, ..., mining_allowed}
        // NÃO retorna `success`, então ok baseado em campos presentes
        const ok = typeof r.height === "number";
        return {...r, ok};
      }

      case "health":
        return await getJSON("/health");

      case "sync_info":
        return await getJSON("/api/sync-info");

      case "sync_status":
        return await getJSON("/api/sync/status");

      case "mine_gate":
        return await getJSON("/api/mine/gate");

      // [FIX v3.23] /api/peers retorna {ok, count, active, peers:[...]}
      case "peers_list":
        return await getJSON("/api/peers");

      case "generate_wallet": {
        const r = await postJSON("/api/nova-carteira", {});
if (r.success) {
          return {ok: true, address: r.address, private_key: r.private_key, public_key: r.public_key};
        }
        return {ok: false, erro: r.error || "falha"};
      }

      case "portfolio": {
        const r = await getJSON("/api/portfolio/" + encodeURIComponent(args[0]));
        const p = r.portfolio || {};
        return {ok: true, BRN: p.BRN || 0, KYC: p.KYC || 0};
      }

      case "minhas_txs": {
        const limit = args[1] || 50;
        return await getJSON("/api/minhas-txs/" + encodeURIComponent(args[0]) + "?limit=" + limit);
      }

      case "transfer": {
        return await postJSON("/api/transfer", {
          from: args[0],
          to: args[1],
          asset_id: args[2] || "BRN",
          amount: args[3],
          private_key: args[4],
          public_key: args[5] || "",
        });
      }

      case "mining_status":
        return await getJSON("/api/miner/status");

      case "start_mining": {
        return await postJSON("/api/miner/start", {
validator_address: args[0],
          address: args[0],
          miner_pubkey: args[1],
        });
      }

      case "stop_mining":
        return await postJSON("/api/miner/stop", {});

      // Pool local (cliente embutido)
      case "pool_status": {
        return await getJSON("/api/pool/local_status");
      }

      case "pool_start_mining": {
        return await postJSON("/api/pool/start_local", {
          address: args[0],
          pubkey: args[1],
        });
      }

      case "pool_stop_mining": {
        return await postJSON("/api/pool/stop_local", {});
      }

      case "verificar_recebimento": {
        const [addr, txid] = args;
        return await getJSON("/api/verificar-recebimento/"
          + encodeURIComponent(addr) + "/" + encodeURIComponent(txid));
      }

      case "tx_status":
        return await getJSON("/api/tx-status/" + encodeURIComponent(args[0]));

      case "save_wallet":
        return await saveWalletLocal(args[0], args[1], {
address: args[2], private_key: args[3], public_key: args[4],
        });

      case "load_wallet":
        return await loadWalletLocal(args[0], args[1]);

      case "list_wallets":
        return listWalletsLocal();

      // [CONFIRMADO 200] /api/blocks?start=&limit=
      case "list_blocks":
        return await getJSON("/api/blocks?start=" + args[0] + "&limit=" + args[1]);

      // [CONFIRMADO 200] /api/block/<h>
      case "get_block": {
        const r = await getJSON("/api/block/" + args[0]);
        return {ok: true, block: r};
      }

      // [CONFIRMADO 200] /api/latest (array de blocos)
      case "latest_blocks":
        return await getJSON("/api/latest");

      default:
        return {ok: false, msg: "Método não mapeado: " + method};
    }
  } catch (e) {
    return {ok: false, msg: e.message, erro: e.message};
  }
}

// ============================================================
// STATUS DO NÓ
// ============================================================
function setDotState(cls) { $("dot").className = "dot " + cls; }

function _setGateBadge(allowed, reason) {
  const el = $("gateBadge");
  if (!el) return;
  if (allowed) {
    el.className = "gate-badge ok";
    el.textContent = "OK";
    el.title = "Mineração liberada";
  } else {
    el.className = "gate-badge block";
    el.textContent = "BLOCK";
    el.title = reason || "Mineração bloqueada";
  }
}

async function refreshStatus() {
  try {
    const s = await api("node_status");
    if (!s.ok) throw new Error("offline");

    // Mode badge
    const badge = $("modeBadge");
    if (s.rede_descentralizada === true) {
      badge.className = "mode-badge origin";
      badge.textContent = "DESCENTRALIZADA";
    } else if (s.fila_tamanho > 0) {
      badge.className = "mode-badge origin";
      badge.textContent = "BOOTSTRAP (" + s.fila_tamanho + "/20)";
    } else {
      badge.className = "mode-badge client";
      badge.textContent = "CLIENTE";
    }

    $("eHeight").textContent  = s.height != null ? s.height : "—";
$("eMempool").textContent = s.mempool != null ? s.mempool : "—";
    $("eDiff").textContent    = s.difficulty != null ? s.difficulty : "—";
    $("eUtxos").textContent   = s.utxos != null ? s.utxos : "—";
    $("ePeers").textContent   = s.peers != null ? s.peers : "—";
    $("eReward").textContent  = s.reward ? fmtBRN(s.reward / 1e8) : "—";

    // Gate info
    _setGateBadge(!!s.mining_allowed, s.mining_gate_reason);
    const gi = $("gateInfo");
    if (gi) {
      gi.style.display = "block";
      $("giAllowed").textContent = s.mining_allowed ? "✅ SIM" : "❌ NÃO";
      $("giAllowed").style.color = s.mining_allowed ? "#7ee787" : "#ffa198";
      $("giReason").textContent = s.mining_gate_reason || "—";
      $("giQueue").textContent = (s.fila_tamanho || 0) + "/20" +
        (s.rede_descentralizada ? " (descentralizada)" : " (bootstrap)");
    }

    setDotState("on");
    $("statusTxt").textContent = "Nó online";
  } catch (e) {
    setDotState("off");
    $("statusTxt").textContent = "Nó offline";
}
}

// ============================================================
// SYNC INFO
// ============================================================
async function refreshSyncInfo() {
  try {
    const d = await api("sync_info");
    if (d.erro) throw new Error(d.erro);

    const sync = d.sync || {};
    const pct = Number(sync.percent != null ? sync.percent : 100);
    const peers = sync.peers || 0;

    $("syncBar").style.width = pct + "%";
    $("syncPct").textContent = pct.toFixed(2) + "%";
    let cor = "#3fb950";
    if (pct < 99) cor = "#d29922";
    if (pct < 50) cor = "#f95249";
    $("syncBar").style.background = cor;
    $("syncPct").style.color = cor;

    $("peerCount").textContent = peers;

    const onramp  = d.bridge && d.bridge.onramp_ativo;
    const offramp = d.bridge && d.bridge.offramp_ativo;
    $("brOnramp").textContent  = onramp  ? "🟢" : "🔴";
    $("brOfframp").textContent = offramp ? "🟢" : "🔴";

    if ($("brOnState")) {
      $("brOnState").textContent  = onramp  ? "🟢 Ativo"  : "🔴 Inativo";
$("brOffState").textContent = offramp ? "🟢 Ativo"  : "🔴 Falta WIF";
      $("brRate").textContent     = ((d.bridge && d.bridge.taxa) || 0).toLocaleString("pt-BR");
      $("brCofreBtc").textContent = d.bridge && d.bridge.btc_cofre
        ? d.bridge.btc_cofre.slice(0,20) + "…" : "—";
      $("brProc").textContent     = (d.bridge_onramp && d.bridge_onramp.processados) || 0;
      $("brSync").textContent     = (d.bridge_onramp && d.bridge_onramp.ultima_sync) || "—";
    }
  } catch (e) { /* silencioso */ }
}

// ============================================================
// PEERS  [FIX v3.23] usa /api/peers diretamente
// ============================================================
async function refreshPeers() {
  try {
    const s = await api("peers_list");
    const peers = (s && Array.isArray(s.peers)) ? s.peers : [];
    const active = s && s.active != null ? s.active : peers.length;

    const summary = $("peerScoreSummary");
    if (summary) {
      summary.innerHTML = `<span class="pill">${active}/${peers.length}</span>`;
}

    const card = $("peersCard");
    const tbody = $("tbodyPeers");
    $("peersTableCount").textContent = peers.length;

    if (peers.length === 0) { card.style.display = "none"; return; }

    const localH = parseInt($("eHeight").textContent, 10) || 0;
    tbody.innerHTML = "";
    for (const p of peers.slice(0, 100)) {
      const tr = document.createElement("tr");
      const addr = p.address || p.ip || "?";
      const ph = p.height != null ? p.height : 0;
      const delta = ph - localH;
      let deltaTxt = "0", deltaColor = "#8b949e";
      if (delta > 0) { deltaTxt = "+" + delta; deltaColor = "#79c0ff"; }
      else if (delta < 0) { deltaTxt = String(delta); deltaColor = "#e3b341"; }
      tr.innerHTML = `
        <td><code>${esc(addr)}</code></td>
        <td>${ph}</td>
        <td style="color:${deltaColor}"><b>${deltaTxt}</b></td>
        <td>${fmtAgo(p.last_seen)}</td>
      `;
      tbody.appendChild(tr);
    }
    card.style.display = "block";
  } catch (e) {
    $("peersCard").style.display = "none";
}
}

// ============================================================
// SINCRONIZAÇÃO MANUAL
// ============================================================
async function syncCheckConnection() {
  syncMode = "checking";
  msg("mSync", "🔍 Verificando conexão com o nó...", "info");
  try {
    const s = await api("node_status");
    if (!s.ok) throw new Error("nó offline");
    const peers = s.peers || 0;
    const height = s.height || 0;
    if (peers === 0) {
      msg("mSync", "⚠️ Nó online, mas sem peers.", "warn", 6000);
      syncMode = "error";
      return false;
    }
    msg("mSync", "✅ Nó online | altura=" + height + " | peers=" + peers, "ok", 5000);
    syncMode = "idle";
    return true;
  } catch (e) {
    msg("mSync", "❌ " + e.message, "err");
    syncMode = "error";
    return false;
  }
}

async function syncStart() {
  syncMode = "syncing";
  $("syncProgress").classList.add("show");
  $("syncBadgeOk").classList.remove("show");
  $("bSyncStop").style.display = "inline-block";
msg("mSync", "🔄 Verificando conexão com o nó...", "info");
  const connected = await syncCheckConnection();
  if (!connected) {
    $("syncStatusText").textContent = "Falha na conexão";
    $("syncProgressBar").style.background = "#f85149";
    $("bSyncStop").style.display = "none";
    return;
  }
  if (syncTimer) clearInterval(syncTimer);
  syncTimer = setInterval(syncUpdateProgress, 3000);
  await syncUpdateProgress();
}

async function syncUpdateProgress() {
  try {
    const d = await api("sync_status");
    if (!d.ok) throw new Error(d.msg || "sync_status falhou");
    const height = d.local_height || 0;
    const target = d.target_height || 0;
    const percent = d.progress || 0;
    const peers = d.peers_known || 0;

    $("syncHeight").textContent = height;
    $("syncTarget").textContent = target;
    $("syncPeers").textContent  = peers;

    const bar = $("syncProgressBar");
    const pctEl = $("syncPercent");
    const statusEl = $("syncStatusText");
    let statusText = "", barColor = "#58a6ff";
if (d.forking) {
      statusText = "⚠️ Fork detectado — reorg em andamento";
      barColor = "#f85149";
    } else if (d.synced || height >= target) {
      statusText = "✅ Sincronizado";
      barColor = "#3fb950";
      bar.style.width = "100%";
      pctEl.textContent = "100%";
      if (syncMode !== "synced") {
        syncMode = "synced";
        $("syncBadgeOk").classList.add("show");
        $("syncCompleteInfo").textContent = "Altura: " + height + " · " + peers + " peer(s)";
        msg("mSync", "✅ Blockchain sincronizada!", "ok", 8000);
        if (syncTimer) { clearInterval(syncTimer); syncTimer = null; }
      }
    } else {
      const falta = target - height;
      statusText = "📥 Sincronizando... faltam " + falta + " blocos";
      barColor = "#58a6ff";
      bar.style.width = percent + "%";
      pctEl.textContent = percent.toFixed(2) + "%";
    }

    bar.style.background = barColor;
    pctEl.style.color = barColor;
    statusEl.textContent = statusText;

    $("syncBar").style.width = percent + "%";
$("syncBar").style.background = barColor;
    $("syncPct").textContent = percent.toFixed(2) + "%";
    $("syncPct").style.color = barColor;
  } catch (e) {
    msg("mSync", "❌ " + e.message, "err");
    syncMode = "error";
  }
}

function syncStop() {
  if (syncTimer) { clearInterval(syncTimer); syncTimer = null; }
  syncMode = "idle";
  $("bSyncStop").style.display = "none";
  msg("mSync", "⏹️ Monitoramento parado.", "info", 3000);
}

// ============================================================
// EXPLORADOR — blocos paginados
// ============================================================
async function carregarBlocos(reset) {
  if (_blocksLoading) return;
  _blocksLoading = true;
  const tb = $("tbodyBlocks");
  if (reset) {
    tb.innerHTML = '<tr><td colspan="5" style="color:#8b949e;">Carregando…</td></tr>';
    _blockCursor = null;
    _allBlocksLoaded = false;
  }
  try {
    const _st = await api("node_status");
    if (!_st.ok) throw new Error("node offline");
    const _currentHeight = _st.height;
let _start, _end;
    if (reset || _blockCursor === null) {
      _end = _currentHeight + 1;
      _start = Math.max(0, _end - 50);
    } else {
      _end = _blockCursor;
      _start = Math.max(0, _end - 50);
    }
    if (_start >= _end) {
      _allBlocksLoaded = true;
      _renderBlockButtons();
      _blocksLoading = false;
      return;
    }
    const r = await api("list_blocks", _start, _end - _start);
    if (r.erro) throw new Error(r.erro);
    const blocos = (r.blocks || []).slice().sort((a,b) => b.height - a.height);
    if (reset) tb.innerHTML = "";
    if (!blocos.length && reset) {
      tb.innerHTML = '<tr><td colspan="5" style="color:#8b949e;">Sem blocos</td></tr>';
      _blocksLoading = false;
      return;
    }
    for (const b of blocos) {
      const tr = document.createElement("tr");
      tr.className = "clickable";
      const ts = b.timestamp ? new Date(b.timestamp * 1000).toLocaleString("pt-BR") : "—";
      const txs = Array.isArray(b.transactions) ? b.transactions.length : (b.txs || 0);
tr.innerHTML = '<td><b>' + b.height + '</b></td>' +
                     '<td><code>' + shortHash(b.hash, 16) + '</code></td>' +
                     '<td>' + ts + '</td>' +
                     '<td>' + txs + '</td>' +
                     '<td>' + (b.difficulty != null ? b.difficulty : "—") + '</td>';
      tr.onclick = function() { detalharBloco(b.height); };
      tb.appendChild(tr);
    }
    _blockCursor = _start;
    if (_start === 0) _allBlocksLoaded = true;
    _renderBlockButtons();
    clearMsg("mExp");
  } catch (e) {
    if (reset) {
      tb.innerHTML = '<tr><td colspan="5" style="color:#ffa198;">' + esc(e.message) + '</td></tr>';
    }
  } finally {
    _blocksLoading = false;
  }
}

function _renderBlockButtons() {
  const bm = document.getElementById("bVerMaisBlocos");
  const ba = document.getElementById("bVerTodosBlocos");
  if (!bm || !ba) return;
  if (_allBlocksLoaded) {
    bm.disabled = true; bm.textContent = "Todos carregados";
    ba.disabled = true; ba.textContent = "Todos carregados";
} else {
    bm.disabled = false; bm.textContent = "⬇ Carregar mais 50 blocos";
    ba.disabled = false; ba.textContent = "Carregar TODOS os blocos";
  }
}

async function carregarTodosBlocos() {
  const tb = $("tbodyBlocks");
  const BATCH = 1000;
  const st = await api("node_status");
  if (!st.ok) { alert("Node offline"); return; }
  const total = st.height + 1;
  if (total > 5000 && !confirm("Carregar TODOS os " + total + " blocos?")) return;
  tb.innerHTML = '<tr id="loadingRow"><td colspan="5" style="color:#8b949e;">Preparando...</td></tr>';
  let loaded = 0;
  for (let start = st.height; start >= 0; start -= BATCH) {
    const s = Math.max(0, start - BATCH + 1);
    const r = await api("list_blocks", s, start + 1 - s);
    if (r.erro) break;
    const blocos = (r.blocks || []).slice().sort((a,b) => b.height - a.height);
    for (const b of blocos) {
      const tr = document.createElement("tr");
      tr.className = "clickable";
      const ts = b.timestamp ? new Date(b.timestamp * 1000).toLocaleString("pt-BR") : "-";
const txs = Array.isArray(b.transactions) ? b.transactions.length : (b.txs || 0);
      tr.innerHTML = "<td><b>" + b.height + "</b></td>" +
                     "<td><code>" + shortHash(b.hash, 16) + "</code></td>" +
                     "<td>" + ts + "</td>" +
                     "<td>" + txs + "</td>" +
                     "<td>" + (b.difficulty != null ? b.difficulty : "-") + "</td>";
      tr.onclick = function() { detalharBloco(b.height); };
      tb.appendChild(tr);
    }
    loaded += blocos.length;
    const lr = document.getElementById("loadingRow");
    if (lr) lr.cells[0].textContent = "Carregando... " + loaded + "/" + total;
    if (blocos.length < BATCH) break;
  }
  const lr = document.getElementById("loadingRow");
  if (lr) lr.remove();
  _allBlocksLoaded = true;
  _blockCursor = 0;
  _renderBlockButtons();
}

async function detalharBloco(height) {
  try {
    const r = await api("get_block", height);
    if (!r.block) throw new Error("bloco não encontrado");
    const b = r.block;
$("cardDetail").style.display = "block";
    $("dHeight").textContent = "#" + b.height;
    $("dHash").textContent   = b.hash;
    $("dPrev").textContent   = b.prev_hash;
    $("dMerkle").textContent = b.merkle;
    $("dNonce").textContent  = b.nonce;
    $("dDiff").textContent   = b.difficulty;
    $("dTxs").textContent    = (b.transactions || []).length;
    const tb = $("tbodyTxs");
    tb.innerHTML = "";
    for (const t of (b.transactions || [])) {
      const tr = document.createElement("tr");
      const isCoinbase = t.inputs && t.inputs.length > 0 && t.inputs[0].txid === "0".repeat(64);
      const outStr = (t.outputs || []).map(function(o) {
        return ((o.address || "").slice(0,12)) + "… +" + ((o.amount / 1e8).toFixed(4));
      }).join("<br>");
      tr.innerHTML = '<td><code>' + shortHash(t.txid, 20) + '</code>' +
                     (isCoinbase ? ' <span class="badge received">COINBASE</span>' : '') +
                     '</td><td>' + (outStr || "—") + '</td>';
      tb.appendChild(tr);
}
  } catch (e) {
    msg("mExp", "❌ " + e.message, "err");
  }
}

// ============================================================
// CARTEIRA
// ============================================================
async function gerarCarteira() {
  clearMsg("mCart");
  if (!confirm("⚠️ Gerar uma carteira NOVA?\n\nSe você já tem uma, ANOTE a chave privada ANTES de continuar (botão 💾 Salvar).")) {
    return;
  }
  try {
    const w = await api("generate_wallet");
    if (w.erro || !w.address) throw new Error(w.erro || "falha ao gerar");
    wallet = { address: w.address, private_key: w.private_key, public_key: w.public_key };
    renderCarteira();
    msg("mCart", "✅ Carteira criada. ⚠️ SALVE IMEDIATAMENTE em 💾 Arquivo.", "warn", 10000);
    await atualizarSaldo();
    await carregarMinhasTxs();
    await refreshSyncInfo();
    await updateMiningUI();
  } catch (e) {
    msg("mCart", "❌ " + e.message, "err");
  }
}

function renderCarteira() {
  if (!wallet.address) return;
  $("walletBox").style.display = "block";
$("wAddr").textContent = wallet.address;
  $("wPriv").textContent = wallet.private_key;
  $("wPriv").style.filter = "blur(4px)";
  $("wPub").textContent  = wallet.public_key;
  $("txFrom").value = wallet.address;
}

async function atualizarSaldo() {
  if (!wallet.address) return;
  try {
    const p = await api("portfolio", wallet.address);
    if (p.erro) throw new Error(p.erro);
    $("wSaldo").textContent = fmtBRN(p.BRN || 0);
  } catch (e) {
    msg("mCart", "❌ " + e.message, "err");
  }
}

// ============================================================
// MINHAS TRANSAÇÕES
// ============================================================
async function carregarMinhasTxs(limit) {
  if (!wallet.address) return;
  if (limit != null) myTxsLimit = limit;

  const tb = $("tbodyMyTxs");
  tb.innerHTML = '<tr><td colspan="5" style="color:#8b949e;">Carregando…</td></tr>';

  let txs = [], ok = false;
  try {
    const r = await api("minhas_txs", wallet.address, myTxsLimit);
    if (r && r.ok) { txs = r.transactions || []; ok = true; }
} catch (e) { /* ignora */ }

  if (!ok) {
    tb.innerHTML = '<tr><td colspan="5" style="color:#8b949e;">Erro ao carregar (tente Atualizar)</td></tr>';
    return;
  }
  if (txs.length === 0) {
    tb.innerHTML = '<tr><td colspan="5" style="color:#8b949e;">Nenhuma transação recente</td></tr>';
    return;
  }

  tb.innerHTML = "";
  for (const t of txs) {
    const tr = document.createElement("tr");
    const dirBadge = t.direction === "sent"
      ? '<span class="badge sent">↑ Enviada</span>'
      : t.direction === "received"
        ? '<span class="badge received">↓ Recebida</span>'
        : '<span class="badge self">↻ Auto</span>';

    let statusBadge = "—";
    if (t.status === "pending") {
      statusBadge = '<span class="badge pending">⏳ mempool</span>';
    } else if (t.status === "confirmed") {
      const c = t.confirmations != null ? t.confirmations : "?";
      statusBadge = '<span class="badge confirmed">✅ ' + c + ' conf</span>';
    }

    const bloco = t.block_height != null ? "#" + t.block_height : "—";
const valor = ((t.amount || 0) / 1e8).toFixed(8);

    tr.innerHTML = '<td>' + dirBadge + '</td>' +
      '<td><code title="' + esc(t.txid) + '">' + shortHash(t.txid, 18) + '</code></td>' +
      '<td>' + valor + '</td>' +
      '<td>' + statusBadge + '</td>' +
      '<td>' + bloco + '</td>';
    tr.style.cursor = "pointer";
    tr.title = "Clique para verificar";
    tr.onclick = function() {
      $("verTxid").value = t.txid;
      $("verAddr").value = wallet.address;
      switchTab("verificar");
      verificarTx();
    };
    tb.appendChild(tr);
  }
}

// ============================================================
// ENVIO
// ============================================================
async function enviar() {
  clearMsg("mEnviar");
  if (!wallet.address) { msg("mEnviar", "❌ Gere/carregue uma carteira.", "err"); return; }
  const to = $("txTo").value.trim();
  const amtStr = $("txAmount").value.trim().replace(",", ".");
  if (!to) { msg("mEnviar", "❌ Informe o destinatário.", "err"); return; }
if (!amtStr) { msg("mEnviar", "❌ Informe o valor.", "err"); return; }
  const amtNum = Number(amtStr);
  if (!isFinite(amtNum) || amtNum <= 0) { msg("mEnviar", "❌ Valor inválido.", "err"); return; }
  if (!/^\d+(\.\d{1,8})?$/.test(amtStr)) {
    msg("mEnviar", "❌ Formato inválido (use ponto, até 8 casas).", "err");
    return;
  }
  const btn = $("bEnviar");
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span>Enviando…';
  try {
    const r = await api("transfer",
      wallet.address, to, "BRN", amtStr,
      wallet.private_key, wallet.public_key);
    if (r.ok) {
      lastSentTxid = r.txid || "";
      const enviado = r.amount_brn || amtStr;
      msg("mEnviar",
          "✅ " + enviado + " BRN aceite na mempool. TXID: " +
          shortHash(r.txid, 20) + " — veja em 🔎 Verificar",
          "ok", 8000);
      $("txTo").value = "";
      $("txAmount").value = "";
      await atualizarSaldo();
      await carregarMinhasTxs();
    } else {
      msg("mEnviar", "❌ " + (r.msg || "falha"), "err");
}
  } catch (e) {
    msg("mEnviar", "❌ " + e.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "📤 Enviar";
  }
}

// ============================================================
// MINERAÇÃO LOCAL
// ============================================================
async function minerar() {
  clearMsg("mMine");
  if (!wallet.address) { msg("mMine", "❌ Gere/carregue uma carteira.", "err"); return; }
  if (miningBusy) return;

  try {
    const st = await api("node_status");
    const height = st.height || 0;
    if (height <= 0) {
      msg("mMine", "⚠️ Nó sem blockchain local. Tentando pool...", "warn", 5000);
      setTimeout(() => minerarPool(), 1000);
      return;
    }
    if (!st.mining_allowed) {
      msg("mMine", "⚠️ Gate de mineração: " + (st.mining_gate_reason || "?"), "warn", 6000);
      return;
    }
  } catch (e) {
    msg("mMine", "⚠️ Falha ao checar rede.", "warn", 4000);
    return;
  }

  // Para pool se estiver ativo
  try {
    const poolSt = await api("pool_status");
if (poolSt && poolSt.running) {
      msg("mMine", "⏸️ Parando pool primeiro...", "info");
      await api("pool_stop_mining");
      await new Promise(r => setTimeout(r, 800));
    }
  } catch (e) { /* ignora */ }

  miningBusy = true;
  const btn = $("bMinerar");
  btn.disabled = true;

  if (miningRunning) {
    btn.innerHTML = '<span class="spin"></span>Parando…';
    try {
      const r = await api("stop_mining");
      const count = r && r.count != null ? r.count : 0;
      msg("mMine", "⏹️ Mineração local parada (" + count + " blocos).", "ok", 6000);
      miningRunning = false;
    } catch (e) {
      msg("mMine", "❌ " + e.message, "err");
    } finally {
      miningBusy = false;
      await updateMiningUI();
    }
  } else {
    btn.innerHTML = '<span class="spin"></span>Iniciando…';
    try {
      const r = await api("start_mining", wallet.address, wallet.public_key);
      if (r && r.ok) {
        msg("mMine", "⛏️ Mineração LOCAL (Solo) iniciada.", "ok", 6000);
        miningRunning = true;
} else {
        msg("mMine", "❌ " + ((r && r.msg) || "falha ao iniciar"), "err");
      }
    } catch (e) {
      msg("mMine", "❌ " + e.message, "err");
    } finally {
      miningBusy = false;
      await updateMiningUI();
    }
  }
}

// ============================================================
// MINERAÇÃO EM POOL (cliente local)
// ============================================================
async function minerarPool() {
  clearMsg("mPool");
  if (!wallet.address) { msg("mPool", "❌ Gere/carregue uma carteira.", "err"); return; }
  if (miningBusy) return;

  try {
    const localSt = await api("mining_status");
    if (localSt && localSt.running) {
      msg("mPool", "⏸️ Parando miner local primeiro...", "info");
      await api("stop_mining");
      await new Promise(r => setTimeout(r, 800));
    }
  } catch (e) { /* ignora */ }

  miningBusy = true;
  const btn = $("bMinerarPool");
  btn.disabled = true;

  let poolRunning = false;
  try {
    const st = await api("pool_status");
poolRunning = !!(st && st.running);
  } catch (e) { /* ignora */ }

  if (poolRunning) {
    btn.innerHTML = '<span class="spin"></span>Parando…';
    try {
      const r = await api("pool_stop_mining");
      msg("mPool", "⏹️ Pool parado. " + ((r && r.msg) || ""), "ok", 6000);
    } catch (e) {
      msg("mPool", "❌ " + e.message, "err");
    } finally {
      miningBusy = false;
      await updateMiningUI();
    }
  } else {
    btn.innerHTML = '<span class="spin"></span>Conectando…';
    try {
      const r = await api("pool_start_mining", wallet.address, wallet.public_key);
      if (r && r.ok) {
        msg("mPool", "🌐 Ligado ao pool! " + (r.msg || ""), "ok", 6000);
      } else {
        msg("mPool", "❌ " + ((r && r.msg) || "falha ao ligar ao pool"), "err");
      }
    } catch (e) {
      msg("mPool", "❌ " + e.message, "err");
    } finally {
      miningBusy = false;
      await updateMiningUI();
    }
  }
}

// ============================================================
// ATUALIZAR UI DE MINERAÇÃO
// ============================================================
function _setMinerTarget(state, addr) {
  const el = $("minerTarget");
  if (!el) return;
  if (state === "solo" && addr) {
    el.textContent = addr;
    el.className = "val miner-target solo";
  } else if (state === "pool" && addr) {
    el.textContent = addr + " (via pool)";
    el.className = "val miner-target pool";
  } else {
    el.textContent = "— (parado)";
    el.className = "val miner-target idle";
  }
}

async function updateMiningUI() {
  let soloRunning = false, soloAddr = "";
  let poolRunning = false, poolAddr = "";

  try {
    const st = await api("mining_status");
    const btn = $("bMinerar");
    const box = $("miningInfo");
    miningRunning = !!(st && st.running);
    soloRunning = miningRunning;
    soloAddr = st && st.address ? st.address : "";

    if (!miningBusy) {
      btn.disabled = false;
      if (miningRunning) {
        btn.className = "btn danger";
        btn.textContent = "⏹️ Parar Local";
} else {
        btn.className = "btn p";
        btn.textContent = "⛏️ Minerar Local";
      }
    }

    if (miningRunning) {
      box.classList.add("show");
      $("miningAddr").textContent   = (st.address || "—").slice(0, 20) + "…";
      $("miningCount").textContent  = st.count || 0;
      $("miningLast").textContent   = st.last_height != null ? "#" + st.last_height : "—";
      $("miningUptime").textContent = fmtUptime(st.uptime || 0);
      const hr = (st.hashrate_khs != null) ? st.hashrate_khs : ((st.hashrate || 0) / 1000);
      $("miningHashrate").textContent = Number(hr).toFixed(2);
    } else {
      box.classList.remove("show");
    }
  } catch (e) { /* silencioso */ }

  try {
    const pst = await api("pool_status");
    const btn = $("bMinerarPool");
    const box = $("poolInfo");
    poolRunning = !!(pst && pst.running);
    poolAddr = pst && pst.address ? pst.address : "";

    if (!miningBusy) {
      btn.disabled = false;
      if (poolRunning) {
        btn.className = "btn danger";
btn.style.background = "";
        btn.style.borderColor = "";
        btn.textContent = "⏹️ Parar Pool";
      } else {
        btn.className = "btn p";
        btn.style.background = "#1f6feb";
        btn.style.borderColor = "#388bfd";
        btn.textContent = "🌐 Minerar Pool";
      }
    }

    if (poolRunning) {
      box.classList.add("show");
      $("poolUrl").textContent        = pst.pool_url || "—";
      $("poolMinerId").textContent    = (pst.miner_id || "—").slice(0, 12);
      $("poolJobH").textContent       = pst.job_height != null ? "#" + pst.job_height : "—";
      $("poolSharesOk").textContent   = pst.shares_accepted || 0;
      $("poolSharesTotal").textContent = pst.shares_submitted || 0;
      $("poolBlocks").textContent     = pst.blocks_found || 0;
      $("poolShareDiff").textContent  = pst.job_share_diff != null ? pst.job_share_diff : "—";
      const hr = pst.hashrate_khs != null ? pst.hashrate_khs : ((pst.hashrate || 0) / 1000);
      $("poolHashrate").textContent   = Number(hr).toFixed(2);
} else {
      box.classList.remove("show");
    }
  } catch (e) { /* silencioso */ }

  if (soloRunning) {
    _setMinerTarget("solo", soloAddr || wallet.address);
  } else if (poolRunning) {
    _setMinerTarget("pool", poolAddr || wallet.address);
  } else {
    _setMinerTarget("idle", "");
  }
}

// ============================================================
// VERIFICAÇÃO
// ============================================================
async function verificarTx() {
  clearMsg("mVerificar");
  $("verResult").style.display = "none";
  const txid = $("verTxid").value.trim();
  const addr = $("verAddr").value.trim();
  if (!txid) { msg("mVerificar", "❌ Cole o TXID.", "err"); return; }
  if (!addr) { msg("mVerificar", "❌ Informe o endereço BRN.", "err"); return; }

  const btn = $("bVerificar");
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span>Verificando…';
  try {
    const r = await api("verificar_recebimento", addr, txid);
    if (!r.ok) throw new Error(r.msg || "falha");
$("verResult").style.display = "block";
    $("vrChegou").textContent = r.chegou ? "✅ SIM" : "❌ NÃO";
    $("vrChegou").style.color = r.chegou ? "#7ee787" : "#ffa198";
    $("vrStatus").textContent = r.status || "—";
    $("vrValor").textContent  = r.valor ? fmtBRN(r.valor / 1e8) : "0 BRN";
    $("vrConf").textContent   = r.confirmacoes != null ? r.confirmacoes : "—";
    $("vrBloco").textContent  = r.block_height != null ? "#" + r.block_height : "—";
    $("vrMsg").textContent    = r.msg || "—";

    if (r.chegou) {
      msg("mVerificar",
          "✅ CHEGOU! " + fmtBRN(r.valor / 1e8) +
          " · " + r.status + " · " + (r.confirmacoes || 0) + " confirmações",
          "ok", 8000);
    } else {
      const tipo = r.status === "pending" ? "info" : "err";
      msg("mVerificar", "❌ Não chegou ainda · status: " + r.status, tipo, 8000);
    }
  } catch (e) {
    msg("mVerificar", "❌ " + e.message, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "🔎 Verificar";
}
}

async function consultarTxStatus() {
  clearMsg("mTxStatus");
  const txid = $("txStatusId").value.trim();
  if (!txid) { msg("mTxStatus", "❌ Cole o TXID.", "err"); return; }
  const btn = $("bTxStatus");
  btn.disabled = true;
  try {
    const r = await api("tx_status", txid);
    if (!r.ok) throw new Error(r.msg || "falha");
    let txt = "Status: " + r.status;
    if (r.status === "confirmed") {
      txt += " · bloco #" + r.block_height + " · " + r.confirmations + " confirmações";
    } else if (r.status === "pending") {
      txt += " · aguardando mineração";
    }
    msg("mTxStatus", txt, r.status === "confirmed" ? "ok" : (r.status === "pending" ? "info" : "err"), 8000);
  } catch (e) {
    msg("mTxStatus", "❌ " + e.message, "err");
  } finally {
    btn.disabled = false;
  }
}

// ============================================================
// BRIDGE — [FIX v3.23] endpoints L2 NÃO existem neste server
// ============================================================
async function bridgeRefresh() {
clearMsg("mBridge");
  await refreshSyncInfo();
  msg("mBridge", "ℹ️ Status atualizado (dados de /api/sync-info).", "info", 3000);
}

// ============================================================
// SALVAR / CARREGAR (localStorage)
// ============================================================
async function salvar() {
  clearMsg("mSalvar");
  if (!wallet.address) { msg("mSalvar", "❌ Sem carteira.", "err"); return; }
  const name = $("svName").value.trim();
  const pass = $("svPass").value;
  if (!name) { msg("mSalvar", "❌ Informe o nome.", "err"); return; }
  if (!pass || pass.length < 8) { msg("mSalvar", "❌ Senha mín. 8 caracteres.", "err"); return; }
  try {
    const r = await api("save_wallet",
      name, pass, wallet.address, wallet.private_key, wallet.public_key);
    if (r.ok) {
      msg("mSalvar", "✅ " + (r.msg || "Salvo."), "ok", 5000);
      $("svPass").value = "";
      await listarWallets();
    } else {
      msg("mSalvar", "❌ " + (r.msg || "falha"), "err");
    }
  } catch (e) { msg("mSalvar", "❌ " + e.message, "err"); }
}

async function listarWallets() {
  try {
    const lista = await api("list_wallets");
    const sel = $("ldList");
    sel.innerHTML = '<option value="">— selecione —</option>';
    (lista || []).forEach(function(w) {
      const fname = w.name || "";
      if (!fname) return;
      const o = document.createElement("option");
      o.value = fname;
      o.textContent = fname;
      sel.appendChild(o);
    });
  } catch (e) { /* silencioso */ }
}

async function carregar() {
  clearMsg("mCarregar");
  let name = $("ldList").value || $("ldName").value.trim();
  const pass = $("ldPass").value;
  if (!name) { msg("mCarregar", "❌ Escolha/digite o nome.", "err"); return; }
  if (!pass) { msg("mCarregar", "❌ Informe a senha.", "err"); return; }
  try {
    const r = await api("load_wallet", name, pass);
    if (r.ok) {
      wallet = { address: r.address, private_key: r.private_key, public_key: r.public_key };
      renderCarteira();
      msg("mCarregar", "✅ Carteira carregada.", "ok", 5000);
await atualizarSaldo();
      await carregarMinhasTxs();
      await refreshSyncInfo();
      await updateMiningUI();
      $("ldPass").value = "";
    } else {
      msg("mCarregar", "❌ " + (r.msg || "falha"), "err");
    }
  } catch (e) { msg("mCarregar", "❌ " + e.message, "err"); }
}

// ============================================================
// BACKUP EM ARQUIVO
// ============================================================
async function downloadWallet() {
  clearMsg("mBackup");
  if (!wallet.address) { msg("mBackup", "❌ Sem carteira.", "err"); return; }
  const pass = $("svPass").value || prompt("Senha para criptografar o backup (mín. 8):");
  if (!pass || pass.length < 8) { msg("mBackup", "❌ Senha inválida.", "err"); return; }

  const ack = confirm(
    "⚠️ BACKUP CRIPTOGRAFADO\n\n" +
    "O arquivo .json que será baixado SÓ pode ser aberto com a senha que você acabou de digitar.\n\n" +
    "Se você perder essa senha, PERDE a carteira para sempre. Ninguém — nem o servidor — consegue recuperar.\n\n" +
"Você guardou a senha em local seguro?"
  );
  if (!ack) { msg("mBackup", "⏹️ Backup cancelado.", "info", 3000); return; }

  try {
    const enc = await encryptWallet({
      address: wallet.address,
      private_key: wallet.private_key,
      public_key: wallet.public_key,
    }, pass);
    const blob = new Blob([JSON.stringify(enc, null, 2)], {type: "application/json"});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "brn_wallet_" + wallet.address.slice(0, 12) + ".json";
    a.click();
    URL.revokeObjectURL(url);
    msg("mBackup", "✅ Backup baixado. Guarde em local seguro.", "ok", 5000);
  } catch (e) {
    msg("mBackup", "❌ " + e.message, "err");
  }
}

async function importWalletFile(file) {
  clearMsg("mBackup");
  if (!file) return;
  try {
    const text = await file.text();
    const enc = JSON.parse(text);
    const pass = $("ldPass").value || prompt("Senha do arquivo:");
    if (!pass) { msg("mBackup", "❌ Senha necessária.", "err"); return; }
const data = await decryptWallet(enc, pass);
    wallet = {
      address: data.address,
      private_key: data.private_key,
      public_key: data.public_key,
    };
    renderCarteira();
    msg("mBackup", "✅ Carteira importada do arquivo!", "ok", 5000);
    await atualizarSaldo();
    await carregarMinhasTxs();
    await refreshSyncInfo();
    await updateMiningUI();
  } catch (e) {
    msg("mBackup", "❌ Falha ao importar: " + e.message, "err");
  }
}

// ============================================================
// TABS
// ============================================================
function switchTab(tabName) {
  document.querySelectorAll(".tab").forEach(function(x) {
    x.classList.toggle("active", x.dataset.tab === tabName);
  });
  document.querySelectorAll(".panel").forEach(function(x) {
    x.classList.toggle("active", x.id === "p-" + tabName);
  });
  try { localStorage.setItem(TAB_KEY, tabName); } catch (_) {}
  if (tabName === "bridge") {
    refreshSyncInfo();
  }
}

function configTabs() {
  document.querySelectorAll(".tab").forEach(function(t) {
    t.addEventListener("click", function() { switchTab(t.dataset.tab); });
  });
  let initial = DEFAULT_TAB;
  try {
    const saved = localStorage.getItem(TAB_KEY);
    if (saved) initial = saved;
  } catch (_) {}
  switchTab(initial);
}

function configEventos() {
  $("bSyncCheck").onclick = syncCheckConnection;
  $("bSyncStart").onclick = syncStart;
  $("bSyncStop").onclick  = syncStop;

  $("bRefreshExp").onclick = () => { refreshStatus(); carregarBlocos(true); };
  $("bRefreshPeers").onclick = refreshPeers;

  $("bVerMaisBlocos").onclick = () => carregarBlocos(false);
  $("bVerTodosBlocos").onclick = carregarTodosBlocos;

  $("bGerar").onclick      = gerarCarteira;
  $("bAtualizar").onclick  = atualizarSaldo;
  $("bMyTxs").onclick      = () => carregarMinhasTxs();
  $("bMyTxs50").onclick    = () => carregarMinhasTxs(50);
  $("bMyTxs200").onclick   = () => carregarMinhasTxs(200);
  $("bMyTxs500").onclick   = () => carregarMinhasTxs(500);
$("bEnviar").onclick     = enviar;
  $("bMinerar").onclick    = minerar;
  $("bMinerarPool").onclick = minerarPool;
  $("bVerificar").onclick  = verificarTx;
  $("bVerificarMeu").onclick = function() {
    if (wallet.address) {
      $("verAddr").value = wallet.address;
      msg("mVerificar", "Endereço preenchido.", "info", 3000);
    } else {
      msg("mVerificar", "❌ Sem carteira carregada.", "err");
    }
  };
  $("bVerificarUltimo").onclick = function() {
    if (lastSentTxid) {
      $("verTxid").value = lastSentTxid;
      msg("mVerificar", "Último TXID preenchido.", "info", 3000);
    } else {
      msg("mVerificar", "Nenhum TX enviado nesta sessão.", "info", 4000);
    }
  };
  $("bTxStatus").onclick   = consultarTxStatus;
  $("bBridgeRefresh").onclick = bridgeRefresh;
  $("bSalvar").onclick     = salvar;
  $("bListar").onclick     = listarWallets;
  $("bCarregar").onclick   = carregar;
  $("bDownload").onclick   = downloadWallet;
  $("bImportBtn").onclick  = () => $("bImportFile").click();
$("bImportFile").onchange = (e) => importWalletFile(e.target.files[0]);

  $("wPriv").onclick = function() {
    const el = $("wPriv");
    el.style.filter = el.style.filter === "none" ? "blur(4px)" : "none";
  };
  $("ldList").onchange = function(e) {
    if (e.target.value) $("ldName").value = "";
  };
}

// ============================================================
// BOOTSTRAP
// ============================================================
async function boot() {
  configTabs();
  configEventos();
  $("apiLbl").textContent = window.location.host;

  await refreshStatus();
  await refreshSyncInfo();
  await refreshPeers();
  await carregarBlocos(true);
  await listarWallets();
  await updateMiningUI();

  setInterval(refreshStatus,     10000);
  setInterval(refreshSyncInfo,    6000);
  setInterval(refreshPeers,      15000);
  setInterval(() => carregarBlocos(true), 20000);
  setInterval(updateMiningUI,     2000);
  setInterval(function() { if (wallet.address) atualizarSaldo(); }, 20000);
  setInterval(function() { if (wallet.address) carregarMinhasTxs(); }, 30000);

  setInterval(async () => {
    try {
      const d = await api("sync_status");
      const forking = !!(d && d.forking);
      $("forkBanner").classList.toggle("show", forking);
      if (forking) {
        $("dot").className = "dot fork";
        $("statusTxt").textContent = "FORK";
      }
    } catch (_) {}
  }, 5000);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", boot);
} else {
  boot();
}
</script>
</body>
</html>