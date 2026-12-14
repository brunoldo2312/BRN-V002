<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BRN Wallet</title>
    <style>
        :root {
            --bg: #0d1117; --bg-card: #161b22; --bg-hover: #1c2128;
            --border: #30363d; --text: #e6edf3; --text-muted: #8b949e;
            --accent: #58a6ff; --green: #3fb950; --yellow: #d29922; --red: #f85149;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, sans-serif; }
        body { background: var(--bg); color: var(--text); padding: 16px; font-size: 14px; line-height: 1.5; }
        .container { max-width: 900px; margin: 0 auto; }
        
        header { display: flex; justify-content: space-between; align-items: center; padding-bottom: 12px; border-bottom: 1px solid var(--border); margin-bottom: 16px; }
        h1 { font-size: 1.4rem; color: var(--accent); }
        .status-bar { display: flex; gap: 12px; font-size: 0.85rem; }
        .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--red); }
        .dot.online { background: var(--green); }

        .tabs { display: flex; gap: 4px; border-bottom: 1px solid var(--border); margin-bottom: 16px; }
        .tab { padding: 10px 16px; cursor: pointer; border-bottom: 2px solid transparent; color: var(--text-muted); }
        .tab.active { color: var(--accent); border-bottom-color: var(--accent); font-weight: 600; }

        .tab-content { display: none; }
        .tab-content.active { display: block; animation: fadeIn 0.3s; }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(5px); } to { opacity: 1; transform: translateY(0); } }

        .card { background: var(--bg-card); border: 1px solid var(--border); border-radius: 8px; padding: 20px; margin-bottom: 16px; }
        .card h3 { margin-bottom: 12px; font-size: 1.1rem; color: var(--accent); }
        
        .btn { background: var(--bg-hover); color: var(--text); border: 1px solid var(--border); padding: 8px 16px; border-radius: 6px; cursor: pointer; font-size: 0.9rem; }
        .btn:hover { background: var(--border); }
        .btn:disabled { opacity: 0.5; cursor: not-allowed; }
        .btn-primary { background: #238636; border-color: #2ea043; color: white; }
        .btn-accent { background: #1f6feb; border-color: #388bfd; color: white; }

        input[type="text"], input[type="password"], input[type="number"] { width: 100%; padding: 10px; background: var(--bg); border: 1px solid var(--border); border-radius: 6px; color: var(--text); margin-bottom: 12px; }
        
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 16px; }
        .info-box { background: var(--bg); border: 1px solid var(--border); padding: 12px; border-radius: 6px; }
        .info-label { font-size: 0.75rem; text-transform: uppercase; color: var(--text-muted); margin-bottom: 4px; }
        .info-value { font-size: 1.1rem; font-weight: 600; color: var(--text); word-break: break-all; }

        .alert { padding: 12px; border-radius: 6px; margin-bottom: 16px; font-size: 0.9rem; display: none; }
        .alert.success { background: rgba(63, 185, 80, 0.1); border: 1px solid var(--green); color: var(--green); display: block; }
        .alert.error { background: rgba(248, 81, 73, 0.1); border: 1px solid var(--red); color: var(--red); display: block; }

        .mobile-link-box { background: rgba(88, 166, 255, 0.1); border: 1px solid var(--accent); border-radius: 8px; padding: 16px; margin-top: 16px; }
        .mobile-link-box input { margin-bottom: 0; background: var(--bg-card); color: var(--green); font-family: monospace; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>BRN Wallet</h1>
            <div class="status-bar">
                <div><span class="dot" id="nodeStatusDot"></span> <span id="nodeStatusText">Offline</span></div>
                <div>| <span>Peer: <b id="peerIdText">...</b></span></div>
            </div>
        </header>

        <div class="tabs">
            <div class="tab active" onclick="switchTab(event, 'tab-carteira')">Carteira</div>
            <div class="tab" onclick="switchTab(event, 'tab-enviar')">Enviar</div>
            <div class="tab" onclick="switchTab(event, 'tab-explorador')">Explorador</div>
        </div>

        <!-- ABA CARTEIRA -->
        <div id="tab-carteira" class="tab-content active">
            <div class="card">
                <h3>Minha Carteira</h3>
                <div id="walletStatusAlert" class="alert"></div>
                
                <div class="grid" id="walletInfo" style="display:none;">
                    <div class="info-box"><div class="info-label">Endereço</div><div class="info-value" id="walletAddress" style="font-size:0.8rem;"></div></div>
                    <div class="info-box"><div class="info-label">Saldo</div><div class="info-value" id="walletBalance">0.00 BRN</div></div>
                </div>

                <!-- 1. Desbloquear (se existir) -->
                <div id="unlockSection" style="display: none;">
                    <p style="color:var(--text-muted); margin-bottom:12px;">Uma carteira salva foi encontrada. Digite a senha para abrir:</p>
                    <input type="password" id="inputSenhaUnlock" placeholder="Senha da carteira">
                    <button class="btn btn-primary" id="btnUnlock" onclick="desbloquearCarteira()">Abrir Carteira</button>
                </div>

                <!-- 2. Criar ou Importar (se não existir) -->
                <div id="createOrImportSection" style="display: none;">
                    <p style="color:var(--text-muted); margin-bottom:12px;">Nenhuma carteira encontrada. Escolha uma opção:</p>
                    
                    <div style="border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 16px;">
                        <h4 style="margin-bottom: 8px;">Criar Nova</h4>
                        <input type="password" id="inputSenhaNova" placeholder="Crie uma senha forte (mínimo 8 caracteres)">
                        <button class="btn btn-primary" id="btnGenerate" onclick="gerarCarteira()">Gerar Nova Carteira</button>
                    </div>

                    <div>
                        <h4 style="margin-bottom: 8px;">Importar Existente</h4>
                        <input type="password" id="inputSenhaImport" placeholder="Crie uma senha para proteger (min 8 chars)">
                        <input type="text" id="inputPrivKey" placeholder="Cole a Chave Privada (64 caracteres hex)">
                        <button class="btn btn-accent" id="btnImport" onclick="importarCarteira()">Importar Carteira</button>
                    </div>
                </div>

                <div id="walletLoadedActions" style="display:none; margin-top: 16px;">
                    <button class="btn" onclick="bloquearCarteira()">Bloquear Carteira</button>
                </div>
            </div>

            <div class="card">
                <h3>📱 Acesso pelo Celular</h3>
                <p>Gere um link para acessar esta carteira pelo navegador.</p>
                <button class="btn btn-accent" onclick="gerarLinkAcesso()">Gerar Link Móvel</button>
                <div id="mobileLinkResult" style="display: none; margin-top: 12px;">
                    <input type="text" id="inputLinkAcesso" readonly style="font-family: monospace;">
                    <small style="color:var(--text-muted);">Dica: para funcionar no 3G, use um Túnel (Cloudflare/Ngrok) configurado no servidor.</small>
                </div>
            </div>
        </div>

        <!-- ABA ENVIAR -->
        <div id="tab-enviar" class="tab-content">
            <div class="card">
                <h3>Enviar BRN</h3>
                <input type="text" id="sendTo" placeholder="Endereço de destino (brn1...)">
                <input type="number" id="sendAmount" placeholder="Valor (ex: 1.5)" step="0.00000001">
                <button class="btn btn-primary" id="btnSend" onclick="enviarBRN()">Enviar Transação</button>
                <div id="sendStatus" class="alert" style="margin-top: 12px;"></div>
            </div>
        </div>

        <!-- ABA EXPLORADOR -->
        <div id="tab-explorador" class="tab-content">
            <div class="card">
                <h3>Status da Rede</h3>
                <div class="grid">
                    <div class="info-box"><div class="info-label">Altura</div><div class="info-value" id="netHeight">-</div></div>
                    <div class="info-box"><div class="info-label">Dificuldade</div><div class="info-value" id="netDiff">-</div></div>
                </div>
                <button class="btn" onclick="carregarExplorador()">Atualizar</button>
            </div>
        </div>
    </div>

    <script>
        function switchTab(evt, tabId) {
            document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
            document.getElementById(tabId).classList.add('active');
            if (evt && evt.currentTarget) evt.currentTarget.classList.add('active');
            if (tabId === 'tab-explorador') carregarExplorador();
        }

        function showAlert(msg, type) {
            const el = document.getElementById('walletStatusAlert');
            el.textContent = msg;
            el.className = `alert ${type}`;
            if (type === 'success') setTimeout(() => { el.className = 'alert'; }, 5000);
        }

        async function initApp() {
            if (!window.pywebview) { setTimeout(initApp, 100); return; }
            try {
                const peerId = await window.pywebview.api.get_peer_id();
                document.getElementById('nodeStatusDot').classList.add('online');
                document.getElementById('nodeStatusText').textContent = 'Online';
                document.getElementById('peerIdText').textContent = peerId ? peerId.substring(0,8) : 'N/A';

                const hasWallet = await window.pywebview.api.has_wallet();
                const active = await window.pywebview.api.get_active_wallet();

                if (active.ok) {
                    mostrarCarteiraAtiva(active.address);
                } else if (hasWallet.exists) {
                    // Mostra tela de desbloquear
                    document.getElementById('unlockSection').style.display = 'block';
                    document.getElementById('createOrImportSection').style.display = 'none';
                } else {
                    // Mostra tela de criar/importar
                    document.getElementById('unlockSection').style.display = 'none';
                    document.getElementById('createOrImportSection').style.display = 'block';
                }
            } catch (e) {
                console.error("Erro init:", e);
            }
        }

        function mostrarCarteiraAtiva(address) {
            document.getElementById('unlockSection').style.display = 'none';
            document.getElementById('createOrImportSection').style.display = 'none';
            document.getElementById('walletInfo').style.display = 'grid';
            document.getElementById('walletLoadedActions').style.display = 'block';
            document.getElementById('walletAddress').textContent = address;
            atualizarSaldo(address);
        }

        async function desbloquearCarteira() {
            const senha = document.getElementById('inputSenhaUnlock').value;
            if (!senha) return showAlert('Digite a senha.', 'error');

            const btn = document.getElementById('btnUnlock');
            btn.disabled = true; btn.textContent = 'Abrindo...';

            try {
                const res = await window.pywebview.api.unlock_wallet(senha);
                if (res.ok) {
                    showAlert('Carteira desbloqueada!', 'success');
                    mostrarCarteiraAtiva(res.address);
                } else {
                    showAlert(res.warnings?.[0] || 'Senha incorreta.', 'error');
                }
            } catch (e) { showAlert('Erro: ' + e, 'error'); } 
            finally { btn.disabled = false; btn.textContent = 'Abrir Carteira'; }
        }

        async function gerarCarteira() {
            const senha = document.getElementById('inputSenhaNova').value;
            if (senha.length < 8) return showAlert('A senha deve ter pelo menos 8 caracteres.', 'error');

            const btn = document.getElementById('btnGenerate');
            btn.disabled = true; btn.textContent = 'Gerando...';

            try {
                const res = await window.pywebview.api.generate_wallet(senha);
                if (res.ok) {
                    showAlert('Carteira criada e salva!', 'success');
                    mostrarCarteiraAtiva(res.address);
                } else {
                    showAlert(res.msg || 'Erro ao salvar.', 'error');
                }
            } catch (e) { showAlert('Erro: ' + e, 'error'); } 
            finally { btn.disabled = false; btn.textContent = 'Gerar Nova Carteira'; }
        }

        async function importarCarteira() {
            const senha = document.getElementById('inputSenhaImport').value;
            const privKey = document.getElementById('inputPrivKey').value.trim();
            if (senha.length < 8) return showAlert('A senha deve ter pelo menos 8 caracteres.', 'error');
            if (privKey.length !== 64) return showAlert('A chave privada deve ter 64 caracteres.', 'error');

            const btn = document.getElementById('btnImport');
            btn.disabled = true; btn.textContent = 'Importando...';

            try {
                const res = await window.pywebview.api.import_wallet(senha, privKey);
                if (res.ok) {
                    showAlert('Carteira importada com sucesso!', 'success');
                    mostrarCarteiraAtiva(res.address);
                } else {
                    showAlert(res.msg || 'Erro ao importar.', 'error');
                }
            } catch (e) { showAlert('Erro: ' + e, 'error'); } 
            finally { btn.disabled = false; btn.textContent = 'Importar Carteira'; }
        }

        async function bloquearCarteira() {
            await window.pywebview.api.lock_wallet();
            document.getElementById('walletInfo').style.display = 'none';
            document.getElementById('walletLoadedActions').style.display = 'none';
            document.getElementById('unlockSection').style.display = 'block';
            document.getElementById('inputSenhaUnlock').value = '';
        }

        async function atualizarSaldo(address) {
            try {
                const res = await window.pywebview.api.get_balance(address);
                if (res.success) document.getElementById('walletBalance').textContent = res.balance_brn.toFixed(8) + ' BRN';
            } catch (e) {}
        }

        async function gerarLinkAcesso() {
            const res = await window.pywebview.api.generate_access_link();
            if (res.ok) {
                document.getElementById('mobileLinkResult').style.display = 'block';
                document.getElementById('inputLinkAcesso').value = res.url;
                navigator.clipboard.writeText(res.url);
                alert("Link copiado!\n\n" + res.url);
            } else alert("Erro: " + res.msg);
        }

        async function enviarBRN() {
            const to = document.getElementById('sendTo').value.trim();
            const amountBRN = parseFloat(document.getElementById('sendAmount').value);
            if (!to || isNaN(amountBRN)) return showAlert('Preencha todos os campos.', 'error');

            const amountSats = Math.floor(amountBRN * 1e8);
            const btn = document.getElementById('btnSend');
            btn.disabled = true; btn.textContent = 'Enviando...';

            try {
                const res = await window.pywebview.api.send_transaction(to, amountSats);
                if (res.ok) {
                    showAlert('Enviado! TXID: ' + res.txid.substring(0,16) + '...', 'success');
                } else {
                    showAlert(res.msg || 'Erro ao enviar.', 'error');
                }
            } catch (e) { showAlert('Erro: ' + e, 'error'); } 
            finally { btn.disabled = false; btn.textContent = 'Enviar Transação'; }
        }

        async function carregarExplorador() {
            const res = await window.pywebview.api.get_network_status();
            if (res && res.height !== undefined) {
                document.getElementById('netHeight').textContent = res.height;
                document.getElementById('netDiff').textContent = res.difficulty;
            }
        }

        window.addEventListener('pywebviewready', initApp);
        if (window.pywebview) initApp();
    </script>
</body>
</html>
