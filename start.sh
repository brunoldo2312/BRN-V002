#!/usr/bin/env bash
# ============================================================
# start.sh — Entrypoint do nó BRN em Render (v2.0)
# ============================================================
# Render expõe APENAS a porta PORT (10000) via HTTPS.
# O P2P (porta 6001) NÃO é acessível publicamente em Render.
# Este deploy é para:
#   - Origin HTTP (API + wallet web) — serve estado via /api/status
#   - Não serve como peer P2P real (porta 6001 fechada externamente)
#
# Se você quer o nó como peer P2P ativo, precisa de VPS/Tailscale
# ou usar o HTTP-Sync como cliente (BRN_IS_ORIGIN=0).
# ============================================================
set -euo pipefail

echo "[start.sh] iniciando..."

# Render: $PORT está setado (geralmente 10000)
export BRN_WEB_PORT="${PORT:-10000}"
export BRN_WEB_HOST="0.0.0.0"
export BRN_P2P_PORT="6001"

# Se for Origin, mantenha BRN_IS_ORIGIN=1 (default do Render)
# Se for cliente HTTP (sync via Origin), setar BRN_IS_ORIGIN=0
export BRN_IS_ORIGIN="${BRN_IS_ORIGIN:-1}"

# Se é Origin em Render (sem P2P público), o BRN_POOL_URL é
# inútil (o Origin não sincroniza com ninguém). Desative o
# HTTP-Sync fallback para não gerar loop contra si mesmo.
if [ "$BRN_IS_ORIGIN" = "1" ]; then
    unset BRN_POOL_URL
fi

# --no-p2p: em Render (sem Tailscale), P2P não consegue receber
# conexões externas. Desliga o servidor P2P para não tentar em vão.
# O server.py HTTP continua servindo /api/* normalmente.
# --headless: sem GUI (Render não tem display)
echo "[start.sh] executando: python main.py --headless --no-p2p"
exec python main.py --headless --no-p2p "$@"
