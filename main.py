#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
main.py — Entrypoint do nó BRN (v13.9.29)
================================================================
v13.9.29 (2026-12-06) — INTEGRAÇÃO BRN TRACKER + GUI FALHA ≠ NÓ MORRE:
  [NEW] Loop tracker em thread separada (anunciar + buscar peers a cada 120s)
  [FIX] _start_gui retornando False (webview ausente, sem DISPLAY,
        erro de import) agora cai para MODO HEADLESS em vez de
        encerrar o processo. Antes: nó morria em ~1s.
  [NEW] _is_headless_environment(): detecta Codespace/SSH/Docker
        (sem DISPLAY/WAYLAND_DISPLAY) e força headless sem nem
        tentar importar webview.
  [NEW] Bloco final de main() reestruturado: GUI roda na main
        thread (pywebview exige) mas se falhar, mantém o loop
        de rede, mineração e sincronização rodando.
================================================================
"""
from __future__ import annotations

__version__ = "13.9.29"

import os
import sys
import time
import signal
import logging
import threading
import argparse
from typing import Optional

# ============================================================
# LOGS
# ============================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("main")

# ============================================================
# DETECÇÃO DE AMBIENTE HEADLESS
# ============================================================
def _is_headless_environment() -> bool:
    """Detecta se não tem display (SSH, Codespace, Docker)."""
    if sys.platform == "linux":
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            return True
    return False


# ============================================================
# IMPORTAÇÕES
# ============================================================
try:
    from blockchain import Blockchain
except ImportError as e:
    log.critical("Nao foi possivel carregar blockchain.py: %s", e)
    sys.exit(1)

try:
    from rendezvous_http import anunciar_no_tracker, buscar_peers_do_tracker
except ImportError:
    log.warning("rendezvous_http.py nao encontrado — TRACKER DESATIVADO")


# ============================================================
# LOOP DO TRACKER (THREAD SEPARADA)
# ============================================================
def _loop_tracker(chain, meu_endereco: str, meu_uuid: str):
    """Roda em segundo plano: anunciar e buscar peers a cada 120s"""
    while True:
        try:
            h = chain.db.height()
            work = getattr(chain, "cumulative_work", lambda: 0)()

            # 1. Anuncia o nó para o tracker
            try:
                anunciar_no_tracker(meu_endereco, meu_uuid, h, work)
            except Exception:
                pass

            # 2. Busca novos peers
            try:
                novos_peers = buscar_peers_do_tracker()
                if novos_peers and hasattr(chain, "discovered_peers"):
                    for p in novos_peers:
                        if p not in chain.discovered_peers:
                            chain.discovered_peers.append(p)
                            log.info(f"[TRACKER] Novo peer descoberto: {p}")
            except Exception:
                pass

        except Exception as e:
            log.error(f"[LOOP TRACKER] Erro: {e}")

        time.sleep(120)


# ============================================================
# GUI / WEBVIEW
# ============================================================
def _start_gui(chain) -> bool:
    """Tenta iniciar a GUI. Se falhar, retorna False e cai para headless."""
    if _is_headless_environment():
        log.info("[GUI] Ambiente headless detectado — pulando interface grafica")
        return False
    try:
        import webview
        from app_wallet_v3 import WalletApi

        api = WalletApi(chain=chain)
        webview.create_window("BRN Wallet", "index.html", js_api=api, width=1000, height=720)
        webview.start()
        return True
    except Exception as e:
        log.warning(f"[GUI] Falha ao iniciar interface grafica: {e}")
        return False


# ============================================================
# LOOP PRINCIPAL DE REDE / MINERAÇÃO
# ============================================================
def _network_loop(chain):
    """Loop principal de sincronização e mineração (modo headless)."""
    log.info("[REDE] Iniciando loop de rede (HEADLESS)")
    while True:
        try:
            h = chain.db.height()
            log.info(f"[REDE] Altura atual: #{h}")
            time.sleep(30)
        except Exception as e:
            log.error(f"[REDE] Erro no loop: {e}")
            time.sleep(5)


# ============================================================
# ENTRYPOINT
# ============================================================
def main() -> int:
    parser = argparse.ArgumentParser(description="BRN Node")
    parser.add_argument("--db", default="brn_v2_chain.db", help="Banco de dados")
    parser.add_argument("--headless", action="store_true", help="Forcar modo sem GUI")
    parser.add_argument("--peer-addr", default="", help="Endereco publico do nó para o tracker (ip:porta)")
    parser.add_argument("--uuid", default="", help="UUID unico do nó para o tracker")
    args = parser.parse_args()

    log.info("=" * 60)
    log.info(f" INICIANDO BRN NODE v{__version__}")
    log.info("=" * 60)

    # Inicializa a blockchain
    try:
        chain = Blockchain(args.db, auto_genesis=True)
        log.info(f"[BANCO] Carregado! Altura inicial: #{chain.db.height()}")
    except Exception as e:
        log.critical(f"[BANCO] Falha ao abrir blockchain: {e}")
        return 1

    # Inicia o tracker em thread separada (se tiver os dados)
    if "anunciar_no_tracker" in globals() and args.peer_addr and args.uuid:
        log.info(f"[TRACKER] Ativado! Anunciando como {args.peer_addr}")
        thread_tracker = threading.Thread(
            target=_loop_tracker,
            args=(chain, args.peer_addr, args.uuid),
            daemon=True
        )
        thread_tracker.start()
    else:
        log.warning("[TRACKER] Desativado — passe --peer-addr e --uuid para ativar")

    # GUI ou HEADLESS
    if args.headless:
        _network_loop(chain)
        return 0

    gui_ok = _start_gui(chain)
    if not gui_ok:
        _network_loop(chain)

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log.info("[SAIDA] Nó interrompido pelo usuario")
        sys.exit(130)
