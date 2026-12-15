#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
p2p_node.py — Processo P2P dedicado do nó BRN (v1.0)
================================================================
Usado pela arquitetura multi-processos (main.py é o orquestrador):

  * abre o próprio Blockchain(BRN_DB) sobre o SQLite WAL compartilhado;
  * instancia P2PManager (server TCP em BRN_P2P_PORT, padrão 6001);
  * conecta os peers de bootstrap (BRN_BOOTSTRAP_PEERS / bootstrap_peers.json);
  * aplica blocos recebidos via chain.accept_block() (validação completa),
    em vez de gravar direto no DB;
  * (opcional) anuncia no tracker HTTP via RendezvousHTTP quando
    BRN_TRACKER_URL está definido.

Este arquivo NÃO serve HTTP e NÃO minera. Levante junto com:
  python3 server.py        (API :5000)
  python3 miner_loop.py   (PoW)
================================================================
"""
from __future__ import annotations

import json
import os
import signal
import socket
import threading
import time
import logging
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] p2p: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("p2p")


def _bootstrap_addrs() -> list[str]:
    """Lê peers de env (BRN_BOOTSTRAP_PEERS) e bootstrap_peers.json."""
    addrs: list[str] = []
    env = os.environ.get("BRN_BOOTSTRAP_PEERS", "").strip()
    if env:
        addrs += [a.strip() for a in env.split(",") if a.strip()]
    try:
        p = BASE_DIR / "bootstrap_peers.json"
        if p.exists():
            data = json.loads(p.read_text(encoding="utf-8"))
            items = data if isinstance(data, list) else data.get("peers", [])
            addrs += [str(x).strip() for x in items if str(x).strip()]
    except Exception as e:
        log.debug("bootstrap_peers.json indisponível: %s", e)

    seen: set[str] = set()
    out: list[str] = []
    for a in addrs:
        if a and a not in seen:
            seen.add(a)
            out.append(a)
    return out


def main() -> int:
    from blockchain import Blockchain
    from p2p_unified import P2PManager

    db_path = os.environ.get("BRN_DB", "brn_v2_chain.db")
    chain = Blockchain(db_path, auto_genesis=True)
    log.info("[P2P] chain aberta (altura=#%s)", chain.db.height())

    trust = None
    try:
        from trust_network import TrustNetwork
        trust = TrustNetwork(
            "trust_network.json",
            is_origin=os.environ.get("BRN_IS_ORIGIN", "0") == "1",
            node_sk=None,
        )
        chain.set_trust_net(trust)
        log.info("[P2P] trust_network carregado")
    except Exception as e:
        log.warning("[P2P] trust_network indisponível: %s", e)

    port = int(os.environ.get("BRN_P2P_PORT", "6001"))
    mgr = P2PManager(chain, trust, port=port)
    chain.set_p2p(mgr)

    # Substitui a aplicação direta em db.put_block (método inexistente
    # no db.py v9.9.x) pela validação completa de chain.accept_block.
    def _sync_incremental(block: dict) -> None:
        try:
            ok, msg = chain.accept_block(block)
            if ok:
                log.info("[SYNC] bloco #%s aceito via P2P",
                         block.get("height"))
            else:
                log.debug("[SYNC] bloco #%s rejeitado: %s",
                          block.get("height"), msg)
        except Exception as e:
            log.warning("[SYNC] falha ao aplicar bloco #%s: %s",
                        block.get("height"), e)

    mgr._sync_incremental = _sync_incremental

    mgr.start_server()
    threading.Thread(target=mgr.accept_loop, daemon=True,
                     name="P2PAccept").start()
    threading.Thread(target=mgr.discovery_loop, daemon=True,
                     name="P2PDiscovery").start()

    for addr in _bootstrap_addrs():
        mgr.connect_outbound(addr)

    # Tracker HTTP opcional (descoberta externa)
    tracker_url = os.environ.get("BRN_TRACKER_URL", "").strip()
    if tracker_url:
        try:
            from rendezvous_http import RendezvousHTTP
            node_uuid = (os.environ.get("BRN_NODE_UUID", "").strip()
                         or os.environ.get("BRN_PEER_ID", "").strip()
                         or socket.gethostname())
            rdv = RendezvousHTTP(
                base_url=tracker_url,
                tcp_port=port,
                node_uuid=node_uuid,
                on_peer=lambda ip, p: mgr.add_discovered_peer(f"{ip}:{p}"),
                running_flag=lambda: mgr.running,
                blockchain=chain,
            )
            rdv.start()
            log.info("[TRACKER] anunciando em %s (uuid=%s)",
                     tracker_url, node_uuid)
        except Exception as e:
            log.warning("[TRACKER] rendezvous_http indisponível: %s", e)

    log.info("[P2P] escutando :%d | bootstrap=%s",
             port, _bootstrap_addrs())

    stop_evt = threading.Event()

    def _stop(*_):
        stop_evt.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        while not stop_evt.wait(15):
            # Reconecta peers de bootstrap que caíram
            for addr in _bootstrap_addrs():
                if addr in mgr.peers:
                    continue
                if addr in mgr.discovered_peers:
                    continue
                mgr.connect_outbound(addr)
    finally:
        mgr.stop()
        log.info("[P2P] encerrado")
    return 0


if __name__ == "__main__":
    try:
        sys_exit = main()
    except KeyboardInterrupt:
        sys_exit = 0
    raise SystemExit(sys_exit)