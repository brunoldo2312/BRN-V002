#!/usr/bin/env bash
# ============================================================
#  iniciar.sh — BRN Node Linux/Ubuntu (v5.2)
#  Modo: WEB WALLET ONLY (sem pywebview)
#  v5.2 (2026-12-14): --no-gui para não abrir o pywebview antigo
#                     (HTML v2.1.1 quebrado). Só sobe a web wallet
#                     v3.23 no navegador via xdg-open.
# ============================================================
set -euo pipefail

cd "$(dirname "$0")"

echo "============================================================"
echo "  INICIANDO BRN NODE - WEB WALLET (v5.2 - Linux)"
echo "============================================================"
echo

# ============================================================
#  [0/9] VARIAVEIS DE AMBIENTE
# ============================================================
echo "[0/9] Carregando configuracoes de rede e senhas..."

export BRN_NETWORK_SECRET="088641fd110a36bcb3a1bd3d497d8cd68287bf10e49eedfc52d1fc0329ef8d12"
export BRN_MAX_VALIDATORS=3
export BRN_VALIDATOR_QUORUM=0.51
export BRN_REQUIRE_ALL_SIGS=0
export BRN_MIN_DIFFICULTY=3
export BRN_MAX_DIFFICULTY=6
export BRN_DIFF_INTERVAL=6
export BRN_P2P_PORT=6001
export BRN_SEU_ENDERECO="100.111.253.8:6001"
export BRN_SKIP_TAILSCALE=0
export BRN_UVICORN_WORKERS=1
export ANYIO_THREAD_LIMIT=200
export BRN_WEB_HOST=0.0.0.0
export BRN_WEB_PORT=5000
export BRN_EXPLORER_PORT=8080
export BRN_CORS_ORIGIN="*"
export BRN_CHECKPOINT_INTERVAL=100
export BRN_ORIGIN_PUBKEY="03c0f4604d5264b5eda409eac8212267bd76ff46973bb14e01a16c290f437e0e6e"
export BRN_TCP_TIMEOUT=30.0

# --- Bootstrap ---
export BRN_BOOTSTRAP_PEERS="100.111.253.8:6001,100.84.11.48:6001,100.70.107.15:6001"
export BRN_POOL_URL="http://100.111.253.8:5000"

# --- Este no e CLIENTE ---
export BRN_IS_ORIGIN=0
export BRN_POOL_ENABLED=0

# --- Senhas ---
export BRN_NODE_PASSWORD="senha-forte-windows-2026"
export BRN_WALLET_SESSION_PASS="carteira-windows-2026"
export BRN_WEB_PASS="web-windows-2026"

# --- Logging ---
export BRN_LOG_LEVEL=DEBUG

# --- Auto-wire ---
export BRN_AUTO_WIRE=1

# --- Multi-sig ---
export BRN_STRICT_MULTISIG=0

# --- DESTRAVAR MINERACAO ---
export BRN_FAST_SYNC_UNTIL=0
# 1 = permite que /api/nova-carteira troque a SK validadora
# 0 = protege a .validator_sk (recomendado se ela está minerando)
export BRN_WALLET_SK_OVERWRITE=1

# --- Fast-sync ---
export BRN_ASSUME_VALID_UNTIL=0
export BRN_BOOTSTRAP_SKIP_SIGS_UNTIL=4085

# --- CONSENSO ESTRITO A PARTIR DO BLOCO 6000 ---
export BRN_CONSENSUS_STRICT_FROM=6000
export BRN_MIN_PEERS_FOR_MINING=3
export BRN_PEER_SYNC_TOLERANCE=2

# --- Python unbuffered ---
export PYTHONUNBUFFERED=1
export PYTHONIOENCODING=utf-8

# --- PBFT off ---
export BRN_PBFT_ENABLED=0
export BRN_PBFT_ENFORCE=0

echo "OK."
echo

# ============================================================
#  [1/9] PYTHON
# ============================================================
echo "[1/9] Verificando Python..."
if ! command -v python3 >/dev/null 2>&1; then
    echo "ERRO: python3 nao encontrado. Instale com: sudo apt install python3 python3-pip"
    exit 1
fi
PY=$(command -v python3)
$PY --version
echo "OK."
echo

# ============================================================
#  [2/9] DEPENDENCIAS
# ============================================================
echo "[2/9] Verificando dependencias (pode demorar)..."
$PY -m pip install --upgrade pip --quiet 2>/dev/null || true

$PY -c "import anyio; print(anyio.__version__)" 2>/dev/null | grep -q "4.15" && {
    echo "Corrigindo versao do anyio..."
    $PY -m pip install "anyio<4.15.0" --quiet
    $PY -m pip install "starlette<0.40.0" --quiet
}

for PKG in cryptography argon2-cffi orjson requests fastapi flask flask-cors waitress mnemonic pymongo bitcoinlib zeroconf; do
    if $PY -c "import ${PKG//-/_}" >/dev/null 2>&1; then
        echo "[ok] $PKG"
    else
        echo "Instalando $PKG..."
        $PY -m pip install --quiet "$PKG" || echo "[WARN] falhou: $PKG"
    fi
done

$PY -c "import uvicorn" >/dev/null 2>&1 || {
    echo "Instalando uvicorn[standard]..."
    $PY -m pip install --quiet "uvicorn[standard]"
}
echo "OK."
echo

# ============================================================
#  [3/9] TAILSCALE
# ============================================================
echo "[3/9] Verificando Tailscale..."
if [ "${BRN_SKIP_TAILSCALE:-0}" = "1" ]; then
    echo "[skip] BRN_SKIP_TAILSCALE=1"
elif command -v tailscale >/dev/null 2>&1; then
    tailscale status >/dev/null 2>&1 || {
        echo "[WARN] Tailscale nao conectado - tentando up..."
        sudo tailscale up 2>/dev/null || echo "[WARN] falhou"
    }
    tailscale ip -4 2>/dev/null | head -1
else
    echo "[WARN] Tailscale nao encontrado - ignorando"
fi
echo "OK."
echo

# ============================================================
#  [4/9] PRE-FLIGHT
# ============================================================
echo "[4/9] PRE-FLIGHT: arquivos, carteira, SK..."
echo

echo "  --- Arquivos criticos ---"
for F in blockchain.py main.py server.py db.py wallet.py crypto.py auto_wire.py secure_store.py trust_network.py p2p_node.py miner_loop.py; do
    if [ -f "$F" ]; then
        echo "  [ok] $F"
    else
        echo "  [X]  $F AUSENTE - critico"
    fi
done
[ -f "brn_miner.so" ] && echo "  [ok] brn_miner.so" || echo "  [WARN] brn_miner.so ausente (PoW lento)"
echo

echo "  --- Versoes ---"
$PY -c "import blockchain; print('  blockchain.py v' + getattr(blockchain, '__version__', '?'))" 2>/dev/null || {
    echo "  [X] Nao consegui importar blockchain.py"
    exit 1
}
$PY -c "import trust_network; print('  trust_network.py v' + getattr(trust_network, '__version__', '?'))" 2>/dev/null || {
    echo "  [X] ERRO FATAL NO trust_network.py"
    exit 1
}
$PY -c "import db; print('  db.py v' + getattr(db, '__version__', '?'))" 2>/dev/null || true
$PY -c "import server; print('  server.py v' + getattr(server, '__version__', '?'))" 2>/dev/null || true
echo

echo "  --- Arquitetura multi-processos ---"
for F in p2p_node.py miner_loop.py; do
    if [ -f "$F" ]; then
        echo "  [ok] $F"
    else
        echo "  [X]  $F AUSENTE - orquestrador nao levanta P2P/miner"
    fi
done
if $PY main.py --help 2>&1 | grep -q -- "--no-p2p"; then
    echo "  [ok] main.py e o orquestrador multi-processos"
else
    echo "  [WARN] main.py nao parece o orquestrador (faltam flags --no-p2p etc.)"
fi
echo

echo "  --- Altura do DB ---"
$PY -c "
from db import ChainDB
d = ChainDB('brn_v2_chain.db')
h = d.height()
print('  Altura:', h)
print('  Tip:', d.tip_hash()[:32] + '...') if h >= 0 else print('  (vazio)')
d.close()
" 2>/dev/null
echo

# --- Carteira ---
if [ ! -f "current_wallet.enc" ] && [ ! -f "current_wallet.json" ]; then
    echo "  --- Nenhuma carteira em disco ---"
    if [ -f ".validator_sk" ]; then
        echo "  --- Importando .validator_sk como carteira (preserva endereco que minerou) ---"
        $PY -c "
import os
pw = os.environ.get('BRN_WALLET_SESSION_PASS', 'carteira-windows-2026')
from pathlib import Path
from wallet import Wallet
from secure_store import save_current_wallet
sk_hex = Path('.validator_sk').read_text().strip().split('|')[0].strip()
if len(sk_hex) != 64:
    print('  [X] .validator_sk invalido (len=' + str(len(sk_hex)) + ')')
else:
    w = Wallet(private_key_hex=sk_hex)
    r = save_current_wallet(pw, {'address': w.address, 'private_key': sk_hex, 'public_key': w.pub_hex})
    if r.get('ok'):
        print('  [ok] Carteira importada do .validator_sk')
        print('       endereco:', w.address)
    else:
        print('  [X] FALHA:', r.get('msg'))
"
    else
        echo "  --- Criando carteira nova (sem .validator_sk) ---"
        $PY -c "
import os
pw = os.environ.get('BRN_WALLET_SESSION_PASS', 'carteira-windows-2026')
from wallet import Wallet
from secure_store import save_current_wallet
w = Wallet()
r = save_current_wallet(pw, {'address': w.address, 'private_key': w.priv_hex, 'public_key': w.pub_hex})
if r.get('ok'):
    print('  [ok] Carteira criada')
    print('       endereco:', w.address)
else:
    print('  [X] FALHA:', r.get('msg'))
"
    fi
else
    echo "  --- Carteira ja existe em disco ---"
    $PY -c "
from pathlib import Path
for f in ('current_wallet.enc', 'current_wallet.json'):
    p = Path(f)
    if p.exists():
        print(f'  [ok] {f} ({p.stat().st_size} bytes)')
"
fi
echo

# --- .validator_sk ---
if [ ! -f ".validator_sk" ]; then
    echo "  --- Gerando .validator_sk ---"
    $PY -c "
from wallet import Wallet
w = Wallet()
open('.validator_sk', 'w').write(w.priv_hex)
print('  Endereco:', w.address)
print('  Pubkey  :', w.pub_hex[:16] + '...')
"
    chmod 600 .validator_sk
else
    echo "  --- .validator_sk ja existe ---"
    $PY -c "
from pathlib import Path
c = Path('.validator_sk').read_text().strip().split('\n')[0].split('|')[0].strip()
print('  .validator_sk OK (len=' + str(len(c)) + ')' if len(c) == 64 else '  [X] .validator_sk INVALIDO len=' + str(len(c)))
"
fi
echo

# --- Diagnostico wallet vs validator ---
echo "  --- Diagnostico: wallet vs .validator_sk ---"
$PY -c "
import os
from pathlib import Path
pw = os.environ.get('BRN_WALLET_SESSION_PASS', '')
wallet_addr = ''
if pw:
    try:
        from secure_store import load_current_wallet
        r = load_current_wallet(pw)
        if isinstance(r, dict) and r.get('address'):
            wallet_addr = r.get('address')
            print('  wallet       :', wallet_addr)
        else:
            print('  wallet       : (nao carregou:', r.get('msg', '?') if isinstance(r, dict) else 'sem senha', ')')
    except Exception as e:
        print('  wallet       : ERRO', e)
if Path('.validator_sk').exists():
    try:
        from wallet import Wallet
        sk = Path('.validator_sk').read_text().strip().split('|')[0].strip()
        if len(sk) == 64:
            w = Wallet(private_key_hex=sk)
            print('  validator_sk :', w.address)
            if wallet_addr and wallet_addr == w.address:
                print('  [ok] wallet == validator_sk (mesma chave)')
            elif wallet_addr:
                print('  [WARN] wallet != validator_sk — sao chaves diferentes')
                print('         O saldo de mineracao esta em .validator_sk (' + w.address[:16] + '...)')
    except Exception as e:
        print('  validator_sk : ERRO', e)
"
echo

# --- auto_wire ---
echo "  --- Verificando deteccao de SK pelo auto_wire ---"
$PY -c "
import os
os.environ['BRN_AUTO_WIRE'] = '1'
from auto_wire import _detect_sk
w, src = _detect_sk()
print('  auto_wire detecta:', src or 'NENHUMA SK') if w else print('  [X] NENHUMA SK ENCONTRADA')
" 2>/dev/null || echo "  [WARN] auto_wire nao disponivel"
echo

# --- rede descentralizada ---
echo "  --- Forcando rede descentralizada ---"
$PY -c "
from db import ChainDB
d = ChainDB('brn_v2_chain.db')
d.set_meta('rede_descentralizada', '1')
d.close()
print('  [ok] rede_descentralizada=1')
" 2>/dev/null
echo

# --- conectividade ---
echo "  --- Conectividade dos peers ---"
for PEER in 100.111.253.8:6001 100.84.11.48:6001 100.70.107.15:6001; do
    IP="${PEER%:*}"
    PORT="${PEER#*:}"
    if timeout 2 bash -c "cat < /dev/null > /dev/tcp/$IP/$PORT" 2>/dev/null; then
        echo "  [ok] $PEER"
    else
        echo "  [X]  $PEER timeout"
    fi
done
echo

echo "OK (pre-flight)."
echo

# ============================================================
#  [5/9] PORTA 5000
# ============================================================
echo "[5/9] Verificando porta 5000..."
if ss -ltn 2>/dev/null | grep -q ":5000 "; then
    echo "  [X] porta 5000 JA EM USO"
    ss -ltnp 2>/dev/null | grep ":5000 " || true
    echo
    echo "ERRO: porta 5000 ocupada. Feche o main.py anterior."
    exit 1
else
    echo "  [ok] porta 5000 livre"
fi
echo "OK."
echo

# ============================================================
#  [6/9] LOG + TIMESTAMP
# ============================================================
echo "[6/9] Preparando diretorio de logs..."
mkdir -p logs
TS=$(date +%Y%m%d_%H%M%S)
LOG_FILE="$PWD/logs/brn_node_${TS}.log"
echo "Arquivo de log: $LOG_FILE"
echo "OK."
echo

# ============================================================
#  [7/9] GUI OPENER — WEB WALLET NO NAVEGADOR
# ============================================================
echo "[7/9] GUI opener (aguarda :5000 e abre navegador)..."
(
    for i in $(seq 1 90); do
        if curl -s -o /dev/null -w "%{http_code}" --max-time 2 http://127.0.0.1:5000/health 2>/dev/null | grep -q "200"; then
            for j in $(seq 1 10); do
                if curl -s -o /dev/null -w "%{http_code}" --max-time 2 "http://127.0.0.1:5000/wallet" 2>/dev/null | grep -qE "^[23]"; then
                    break
                fi
                sleep 1
            done

            WALLET_URL="http://127.0.0.1:5000/wallet"
            echo ""
            echo "============================================================"
            echo "  [GUI] ABRINDO WALLET WEB:"
            echo "        $WALLET_URL"
            echo "============================================================"
            echo ""

            if command -v xdg-open >/dev/null 2>&1; then
                xdg-open "$WALLET_URL" >/dev/null 2>&1 &
                echo "  [ok] navegador aberto via xdg-open"
            elif command -v sensible-browser >/dev/null 2>&1; then
                sensible-browser "$WALLET_URL" >/dev/null 2>&1 &
                echo "  [ok] navegador aberto via sensible-browser"
            else
                echo "  [WARN] nenhum browser detectado — abra manualmente:"
                echo "         $WALLET_URL"
            fi
            exit 0
        fi
        sleep 2
    done
    echo "[GUI] timeout — abra manualmente: http://127.0.0.1:5000/wallet"
) &
echo "[ok] GUI opener iniciado em background"
echo

# ============================================================
#  [8/9] LOG TAIL EM BACKGROUND
# ============================================================
echo "[8/9] Log em tempo real (background)..."
( tail -F "$LOG_FILE" 2>/dev/null | sed --unbuffered 's/^/[LOG] /' ) &
TAIL_PID=$!
echo "[ok] tail PID=$TAIL_PID"
echo

# ============================================================
#  [9/9] INICIA NO (--no-gui)
# ============================================================
echo "[9/9] Iniciando no (Ctrl+C para parar)..."
echo "============================================================"
echo "  API    : http://127.0.0.1:5000"
echo "  WALLET : http://127.0.0.1:5000/wallet"
echo "  HEALTH : http://127.0.0.1:5000/health"
echo "  LOG    : $LOG_FILE"
echo "============================================================"
echo

# [v5.3] MULTI-PROCESSOS: main.py e o orquestrador.
# Ele sobe: api (server.py :5000), p2p (p2p_node.py :6001) e
# miner (miner_loop.py). Flags antigas --no-gui / --skip-verify
# nao existem mais neste main.py (pywebview removido da arquitetura).
MAIN_ARGS=""
[ "${BRN_ENABLE_TRACKER:-0}" = "1" ] && MAIN_ARGS="$MAIN_ARGS --enable-tracker"
[ "${BRN_NO_MINER:-0}"      = "1" ] && MAIN_ARGS="$MAIN_ARGS --no-miner"
[ "${BRN_NO_P2P:-0}"        = "1" ] && MAIN_ARGS="$MAIN_ARGS --no-p2p"
[ "${BRN_NO_API:-0}"        = "1" ] && MAIN_ARGS="$MAIN_ARGS --no-api"

echo "[sh] python3 main.py $MAIN_ARGS (orquestrador multi-processos)"
echo "     logs separados em logs/<api|p2p|miner|tracker>.log"
echo

cleanup() {
    echo
    echo "============================================================"
    echo "NO ENCERRADO em $(date +%H:%M:%S)"
    echo "============================================================"
    echo
    echo "Log salvo em: $LOG_FILE"
    echo
    kill "$TAIL_PID" 2>/dev/null || true
    exit 0
}
trap cleanup INT TERM

$PY main.py $MAIN_ARGS > "$LOG_FILE" 2>&1

cleanup