"""server_fastapi.py — Ponte FastAPI para o servidor Flask legado (v13.9.22)
================================================================================
v13.9.22 (2026-12-23) — CORREÇÕES DE ROBUSTEZ:
  [FIX] WSGIMiddleware importado com fallback para 'a2wsgi' (Starlette
        >= 0.36 removeu fastapi.middleware.wsgi). Antes o import direto
        quebrava o boot do FastAPI em ambientes com Starlette novo, e o
        main.py caía silenciosamente no Flask puro (perdendo /wallet,
        /wallet/{pid}, /peers).
  [FIX] peers_menu(): além de hex, aceita pubkey com prefixo "0x" e
        valida tamanho. Antes, se um peer tinha pubkey não-hex (dado
        legado), era ignorado — sem aviso. Agora loga o motivo.
  [FIX] Injeção de <meta name="brn-peer-id">: case-insensitive e
        tolera espaço em </head >. Antes, </HEAD> ou </head > não
        recebia o meta.
  [FIX] Adicionado middleware CORS para permitir node_panel.html e
        monitor.html (servidos em outras origens/portas) fazerem fetch
        contra /api/* via FastAPI.
  [NEW] /monitor e /node-panel como rotas FastAPI que servem os HTMLs
        (evita depender de file:// com CORS).
  [NEW] /health na ponte FastAPI (resposta rápida).
  [NEW] /peers ganha links para /wallet/{pid}, /monitor e /node-panel.
  [MELH] _wallet_html_path() também aceita monitor.html como fallback
        final (se nenhum index_wallet/panel existir).
  [MELH] Escapa HTML no /peers (defesa extra contra peer_id malformado).

v13.9.21 (2026-11-17) — [FIX CRÍTICO] Menu /peers mostrava 0 peers remotos:
  [FIX] peers_menu() importava 'chain' minúsculo de server.py...
  [FIX] listar_peers() expõe "public_key", não "pubkey"/"pub".
  [FIX] WSGIMiddleware com fallback.
  [FIX] _wallet_html_path() anotado como '-> Path | None'.

v13.9.20 (2026-11-13) — [NOVO] Rotas de carteira com peer_id único:
  - GET /wallet            → redireciona 307 pra /wallet/<peer_id>
  - GET /wallet/{peer_id}  → serve a carteira, valida que é ESTE peer
  - GET /peers             → menu HTML com os peers conhecidos
================================================================================
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse

# [FIX v13.9.22] WSGIMiddleware com fallback para a2wsgi
# (Starlette >= 0.36 removeu fastapi.middleware.wsgi)
try:
    from fastapi.middleware.wsgi import WSGIMiddleware  # type: ignore
    _WSGI_SOURCE = "starlette.wsgi"
except ImportError:
    try:
        from a2wsgi import WSGIMiddleware  # type: ignore
        _WSGI_SOURCE = "a2wsgi"
    except ImportError:
        # Último recurso: cria um wrapper mínimo (só para evitar crash)
        # Vai falhar em produção, mas o FastAPI sobe e loga o erro.
        def WSGIMiddleware(wsgi_app):  # type: ignore
            raise RuntimeError(
                "WSGIMiddleware indisponível (instale a2wsgi ou "
                "starlette<0.36)"
            )
        _WSGI_SOURCE = "none"

from server import app as flask_app

log = logging.getLogger("fastapi_bridge")

app = FastAPI(
    title="BRN Node API",
    description="API de produção BRN (FastAPI + Uvicorn + Flask WSGI)",
    version="13.9.22",
)


# ============================================================
# Helpers
# ============================================================
def _peer_id() -> str:
    """Lê o PEER_ID injetado pelo main.py via env."""
    return (os.environ.get("BRN_PEER_ID") or "").strip()


def _wallet_html_path() -> Optional[Path]:
    """Localiza o HTML da carteira no disco. Retorna None se ausente.

    [MELH v13.9.22] Fallback final para monitor.html — evita 500 se só
    o monitor existe.
    """
    base = Path(__file__).resolve().parent
    for name in ("index_wallet.html", "panel.html", "monitor.html"):
        p = base / name
        if p.exists():
            return p
    return None


def _panel_html_path(name: str) -> Optional[Path]:
    """[NEW v13.9.22] Localiza HTML específico (monitor, node_panel)."""
    base = Path(__file__).resolve().parent
    p = base / name
    return p if p.exists() else None


def _valid_peer_id(pid: str) -> bool:
    return (
        isinstance(pid, str)
        and len(pid) == 16
        and all(c in "0123456789abcdef" for c in pid)
    )


def _escape_html(s: str) -> str:
    """[MELH v13.9.22] Escapa HTML — defesa contra peer_id malformado."""
    if s is None:
        return ""
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _inject_peer_id_meta(html: str, peer_id: str) -> str:
    """[FIX v13.9.22] Injeta meta 'brn-peer-id' case-insensitive.

    Antes só casava '</head>' lowercase sem espaço. Agora aceita
    '</HEAD>', '</head >', '</head\n>' etc.
    """
    meta = f'<meta name="brn-peer-id" content="{_escape_html(peer_id)}">'
    new_html, n = re.subn(
        r"</head\s*>",
        f"\n{meta}\n</head>",
        html,
        count=1,
        flags=re.IGNORECASE,
    )
    if n > 0:
        return new_html
    # Sem </head> — prefixa ao final do arquivo (HTML mínimo)
    return html + f"\n{meta}\n"


# ============================================================
# MIDDLEWARE CORS
# [FIX v13.9.22] node_panel.html / monitor.html servidos de outra origem
# (ex.: file:// ou outra porta) fazem fetch cross-origin contra /api/*.
# Sem CORS, o browser bloqueia.
# ============================================================
try:
    from fastapi.middleware.cors import CORSMiddleware

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD"],
        allow_headers=["*"],
        allow_credentials=False,
    )
    log.info("[CORS] middleware adicionado (allow_origins=['*'])")
except Exception as e:
    log.warning("[CORS] middleware não instalado: %s", e)


# ============================================================
# HEALTH (rápido, não bate no Flask)
# ============================================================
@app.get("/health")
def health_bridge():
    """[NEW v13.9.22] Health check da ponte FastAPI (não do Flask)."""
    return {
        "ok": True,
        "service": "brn-fastapi-bridge",
        "version": "13.9.22",
        "wsgi_source": _WSGI_SOURCE,
        "peer_id": _peer_id() or None,
    }


# ============================================================
# ROTAS DE CARTEIRA — Solução 2 (caminho único por peer)
# ============================================================

@app.get("/wallet")
def wallet_root():
    """
    Quem abrir /wallet cai na carteira DESTE nó.
    Mantém compatibilidade com GUI/scripts antigos (que só chamam /wallet).
    """
    pid = _peer_id()
    if not pid:
        raise HTTPException(
            status_code=503,
            detail="peer_id não inicializado (main.py ainda não injetou)",
        )
    return RedirectResponse(url=f"/wallet/{pid}", status_code=307)


@app.get("/wallet/{peer_id}", response_class=HTMLResponse)
def wallet_by_peer(peer_id: str):
    """
    Abre a carteira DO PEER indicado no caminho.
    Só funciona se peer_id == ID deste nó (política estrita).
    """
    if not _valid_peer_id(peer_id):
        raise HTTPException(
            status_code=400,
            detail="peer_id inválido (16 hex chars)",
        )

    meu = _peer_id()
    if not meu:
        raise HTTPException(
            status_code=503,
            detail="peer_id não inicializado (main.py ainda não injetou)",
        )
    if peer_id != meu:
        raise HTTPException(
            status_code=404,
            detail=f"peer_id {peer_id} não é deste nó (é {meu})",
        )

    path = _wallet_html_path()
    if path is None:
        raise HTTPException(
            status_code=500,
            detail="index_wallet.html (ou panel.html / monitor.html) não encontrado",
        )
    html = path.read_text(encoding="utf-8", errors="replace")
    html = _inject_peer_id_meta(html, peer_id)
    return HTMLResponse(html)


# ============================================================
# [NEW v13.9.22] /monitor e /node-panel — servem os HTMLs via FastAPI
# (evita file:// + CORS quando o usuário abre pelo browser)
# ============================================================
@app.get("/monitor", response_class=HTMLResponse)
def monitor_page():
    p = _panel_html_path("monitor.html")
    if p is None:
        raise HTTPException(status_code=404, detail="monitor.html não encontrado")
    return HTMLResponse(p.read_text(encoding="utf-8", errors="replace"))


@app.get("/node-panel", response_class=HTMLResponse)
def node_panel_page():
    p = _panel_html_path("node_panel.html")
    if p is None:
        p = _panel_html_path("node_panel.html")  # idem, fallback abaixo
    if p is None:
        # Tenta nomes alternativos
        for alt in ("painel.html", "panel.html"):
            p = _panel_html_path(alt)
            if p is not None:
                break
    if p is None:
        raise HTTPException(
            status_code=404,
            detail="node_panel.html (ou painel.html / panel.html) não encontrado",
        )
    return HTMLResponse(p.read_text(encoding="utf-8", errors="replace"))


# ============================================================
# /peers — menu HTML com peers conhecidos
# ============================================================
def _compute_peer_id_from_pubkey(pub: str) -> Optional[str]:
    """[MELH v13.9.22] Deriva peer_id 16-hex de uma pubkey.

    Aceita:
      - Hex puro (64 ou 66 chars)
      - Com prefixo "0x"
    Retorna None se inválido.
    """
    if not pub or not isinstance(pub, str):
        return None
    s = pub.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    # secp256k1 comprimido (66), Ed25519 (64) ou outros pares hex
    if len(s) < 32 or len(s) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        return None
    return hashlib.sha256(raw).hexdigest()[:16]


@app.get("/peers", response_class=HTMLResponse)
def peers_menu():
    """
    Menu HTML com os peers conhecidos — prático para abrir no celular.

    [FIX v13.9.21] _get_chain() em vez de "import chain" inexistente.
    [FIX v13.9.21] listar_peers() expõe "public_key".
    [MELH v13.9.22] _compute_peer_id_from_pubkey aceita 0x e loga motivo
    de descarte; escapa HTML; adiciona links para /monitor e /node-panel.
    """
    meu = _peer_id()
    if not meu:
        return HTMLResponse(
            "<h1>peer_id não inicializado</h1>"
            "<p>O main.py ainda não injetou BRN_PEER_ID.</p>",
            status_code=503,
        )

    peers = [{"id": meu, "url": f"/wallet/{meu}", "local": True}]

    # Tenta ler peers remotos do Flask
    try:
        from server import _get_chain
        chain = _get_chain()
        if chain is not None:
            for p in (chain.db.listar_peers(apenas_ativos=False) or []):
                pub = (p.get("public_key") or "").strip()
                if not pub:
                    continue
                pid = _compute_peer_id_from_pubkey(pub)
                if pid is None:
                    log.debug(
                        "[peers] pubkey inválida de %s (len=%d) — ignorado",
                        p.get("address", "?"), len(pub),
                    )
                    continue
                if pid != meu:
                    # evita duplicar se dois peers têm a mesma pubkey
                    if not any(x["id"] == pid for x in peers):
                        peers.append({
                            "id": pid,
                            "url": f"/wallet/{pid}",
                            "local": False,
                        })
    except Exception as e:
        log.debug("[peers] não consegui ler peers do Flask: %s", e)

    # [MELH v13.9.22] Links adicionais
    linhas = "".join(
        f'<li><a href="{_escape_html(p["url"])}">'
        f'{_escape_html(p["id"])}</a>'
        f'{" 🏠 (este nó)" if p["local"] else ""}</li>'
        for p in peers
    )

    extras = ""
    if _panel_html_path("monitor.html") is not None:
        extras += '<a href="/monitor">📊 Monitor de Rede</a> · '
    if _panel_html_path("node_panel.html") is not None:
        extras += '<a href="/node-panel">⚙️ Painel do Nó</a> · '
    extras += f'<a href="/wallet/{_escape_html(meu)}">💼 Carteira</a>'

    return HTMLResponse(
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>Peers BRN</title>"
        "<style>body{font-family:sans-serif;padding:20px}"
        "li{margin:8px 0}a{color:#06c;text-decoration:none}"
        "a:hover{text-decoration:underline}"
        ".links{margin-top:20px;padding-top:12px;border-top:1px solid #ccc;}"
        "</style></head><body>"
        "<h1>Peers BRN</h1>"
        f"<ul>{linhas}</ul>"
        f"<p><small>Total: {len(peers)} peer(s)</small></p>"
        f"<div class='links'>{extras}</div>"
        "</body></html>"
    )


# ============================================================
# FLASK (compatibilidade retroativa)
# ============================================================
# Envolve TODO o Flask existente.
# Qualquer rota que NÃO seja /wallet, /wallet/{id}, /peers, /monitor,
# /node-panel, /health continua indo pro Flask como antes.
try:
    app.mount("/", WSGIMiddleware(flask_app))
    log.info(
        "FastAPI Bridge inicializado (WSGIMiddleware via %s). "
        "Flask montado em '/'. "
        "Rotas /wallet, /wallet/{peer_id}, /peers, /monitor, "
        "/node-panel e /health servidas pelo FastAPI.",
        _WSGI_SOURCE,
    )
except Exception as e:
    log.error(
        "[FATAL] Não consegui montar WSGIMiddleware(%s): %s — "
        "FastAPI sobe vazio, Flask não estará acessível.",
        _WSGI_SOURCE, e,
    )