#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
main.py — BRN Blockchain Node — ARQUIVO PRINCIPAL INTEGRADO
================================================================
v1.1 (2026-12-18) — FIX DO ENDPOINT COLLISION:
  [FIX] require_rate_limit() agora usa @functools.wraps(f).
        Sem isso, wrapper.__name__ = "wrapper" em todas as rotas,
        causando "View function mapping is overwriting an existing
        endpoint function: wrapper" no segundo @app.route.
================================================================
"""
from __future__ import annotations

import os
import sys
import time
import json
import threading
import logging
import hashlib
import urllib.request
from pathlib import Path
from functools import wraps                    # [FIX] import adicionado
from flask import Flask, jsonify, request

# ============================================================
# CONFIGURAÇÃO BÁSICA
# ============================================================
BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S"
)
log = logging.getLogger("main")

# Carrega variáveis do ambiente
if os.path.exists("brn_network.env"):
    for line in open("brn_network.env", encoding="utf-8").read().splitlines():
        if line.strip() and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

# ============================================================
# IMPORTAÇÕES DOS MÓDULOS
# ============================================================
try:
    from db import ChainDB
    from blockchain import Blockchain, sign_block_as_validator
    from trust_network import TrustNetwork
    from auto_wire import wire_all, make_default_collector
    from p2p_unified import P2PManager
    log.info("[main] Todos os módulos importados com sucesso")
except ImportError as e:
    log.error(f"[main] Erro de importação: {e}")
    sys.exit(1)

# ============================================================
# GLOBAIS
# ============================================================
app = Flask(__name__)
_chain_instance = None
_p2p_instance = None
_trust_instance = None
_shutdown = False

# ============================================================
# FUNÇÕES AUXILIARES
# ============================================================
def _get_chain():
    global _chain_instance
    return _chain_instance

def _get_p2p():
    global _p2p_instance
    return _p2p_instance

def _get_trust_network():
    global _trust_instance
    return _trust_instance

def require_rate_limit(name):
    """Decorator stub de rate limiting.

    [FIX] Usa @wraps(f) para preservar __name__ da função decorada.
    Sem isso, todas as rotas registram endpoint "wrapper" e Flask
    levanta AssertionError na segunda rota.
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            return f(*args, **kwargs)
        return wrapper
    return decorator

# ============================================================
# ========================= API FLASK =======================
# ============================================================

@app.route("/api/latest", methods=["GET"])
@require_rate_limit("status")
def api_latest():
    """Retorna os blocos mais recentes"""
    try:
        chain = _get_chain()
        db = chain.db
        latest = db.obter_blocos_mais_recentes(20)
        return jsonify({"ok": True, "blocks": latest})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/consensus/validators", methods=["GET"])
@require_rate_limit("status")
def consensus_validators():
    """Retorna validadores ativos e quórum exigido"""
    try:
        chain = _get_chain()
        trust = _get_trust_network()
        if trust is None:
            return jsonify({"ok": False, "msg": "TrustNetwork indisponível"}), 503

        top5 = trust.get_top_validators(count=5)
        nodes = list(trust.nodes.values())
        validators = [
            {
                "pubkey": n.public_key[:32] + "...",
                "pubkey_full": n.public_key,
                "node_id": n.node_id,
                "address": n.address,
                "trust_score": round(n.trust_score, 1),
                "trust_level": n.trust_level,
                "connected": n.connected,
            }
            for n in sorted(nodes, key=lambda n: -n.trust_score)
            if n.public_key and not n.banned
        ][:5]

        return jsonify({
            "ok": True,
            "required_sigs": len(top5),
            "all_required": True,
            "validators": validators,
        })
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)}), 500


@app.route("/api/trust/download", methods=["GET"])
@require_rate_limit("status")
def trust_download():
    """Download da trust network assinada (Origin)"""
    try:
        trust = _get_trust_network()
        if trust is None:
            return jsonify({"ok": False, "error": "Trust indisponível"}), 503
        return jsonify(trust.export())
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/p2p/peers", methods=["GET"])
@require_rate_limit("status")
def p2p_peers():
    """Lista peers conectados"""
    try:
        p2p = _get_p2p()
        if p2p is None:
            return jsonify({"ok": False, "peers": []})
        peers = p2p.listar_peers()
        return jsonify({"ok": True, "peers": peers})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

# ============================================================
# ===================== DAEMON DA TRUST ======================
# ============================================================
def trust_daemon_thread():
    """Thread leve que executa o auto_trust_daemon em loop"""
    global _chain_instance, _trust_instance
    log.info("[trust_daemon] Iniciado")
    intervalo = int(os.environ.get("BRN_TRUST_DAEMON_INTERVAL", "120"))
    while not _shutdown:
        try:
            if _chain_instance and _trust_instance:
                log.info("[trust_daemon] Ciclo de sincronização da Trust")
            time.sleep(intervalo)
        except Exception as e:
            log.error(f"[trust_daemon] Erro: {e}")
            time.sleep(30)

# ============================================================
# ===================== MINERAÇÃO ============================
# ============================================================
def mining_thread():
    """Thread de mineração"""
    global _chain_instance
    log.info("[mining] Iniciado")
    while not _shutdown:
        try:
            if _chain_instance:
                _chain_instance.tentar_minar_bloco()
            time.sleep(2)
        except Exception as e:
            log.error(f"[mining] Erro: {e}")
            time.sleep(5)

# ============================================================
# ===================== SERVIDOR FLASK =======================
# ============================================================
def flask_thread():
    """Thread do servidor API HTTP"""
    try:
        porta = int(os.environ.get("BRN_API_PORT", "5000"))
        app.run(host="0.0.0.0", port=porta, debug=False, use_reloader=False)
    except Exception as e:
        log.error(f"[flask] Erro no servidor: {e}")

# ============================================================
# ===================== INICIALIZAÇÃO ========================
# ============================================================
def inicializar():
    global _chain_instance, _p2p_instance, _trust_instance

    log.info("=" * 60)
    log.info(" BRN BLOCKCHAIN NODE — INICIALIZAÇÃO")
    log.info("=" * 60)

    # 1. Abre o banco e a blockchain
    _chain_instance = Blockchain("brn_v2_chain.db", auto_genesis=True)
    log.info(f"[init] Blockchain aberta. Altura atual: {_chain_instance.db.height()}")

    # 2. Auto-Wire (detecta SK, Trust, SignCollector)
    resultado_wire = wire_all(_chain_instance, verbose=True)
    log.info(f"[init] Resultado auto_wire: {resultado_wire}")

    # 3. Carrega a Trust Network
    try:
        _trust_instance = _chain_instance.trust_net
        log.info(f"[init] TrustNetwork carregada: {type(_trust_instance).__name__}")
    except Exception as e:
        log.warning(f"[init] TrustNetwork não carregou: {e}")

    # 4. Inicializa P2P
    try:
        _p2p_instance = P2PManager(port=int(os.environ.get("BRN_P2P_PORT", "6001")))
        _chain_instance.set_p2p(_p2p_instance)
        log.info("[init] P2P inicializado")
    except Exception as e:
        log.warning(f"[init] P2P falhou: {e}")

    # 5. Tenta UPnP (opcional)
    try:
        import upnpclient
        log.info("[init] UPnP disponível — você pode executar upnp_brn.py separadamente")
    except ImportError:
        log.info("[init] upnpclient não instalado — ignorando UPnP")

    # 6. Inicia as threads
    threading.Thread(target=flask_thread, daemon=True).start()
    threading.Thread(target=mining_thread, daemon=True).start()
    threading.Thread(target=trust_daemon_thread, daemon=True).start()

    log.info("=" * 60)
    log.info(" BRN NODE ONLINE!")
    log.info("=" * 60)

# ============================================================
# ===================== PROGRAMA PRINCIPAL ===================
# ============================================================
if __name__ == "__main__":
    try:
        inicializar()
        while not _shutdown:
            time.sleep(1)
    except KeyboardInterrupt:
        log.info("[main] Ctrl+C detectado — encerrando nó BRN")
        _shutdown = True
        time.sleep(2)
        sys.exit(0)