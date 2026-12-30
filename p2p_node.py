#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
p2p_node.py — Processo P2P dedicado do nó BRN (v1.1)
================================================================
Usado pela arquitetura multi-processos (main.py é o orquestrador):

  * abre o próprio Blockchain(BRN_DB) sobre o SQLite WAL compartilhado;
  * instancia P2PManager (server TCP em BRN_P2P_PORT, padrão 6001);
  * conecta os peers de bootstrap (BRN_BOOTSTRAP_PEERS / bootstrap_peers.json);
  * aplica blocos recebidos via chain.accept_block() (validação completa),
    em vez de gravar direto no DB;
  * (opcional) anuncia no tracker HTTP via RendezvousHTTP quando
    BRN_TRACKER_URL está definido.

v1.1 (2026-12-23) — FIXES DE PRODUÇÃO:
  [FIX] Reconnect loop não usa mais `discovered_peers` para pular
        bootstrap. Antes, após a primeira falha, o peer ficava em
        discovered_peers e NUNCA mais era reconectado (peer morto
        permanentemente). Agora usa cooldown de 60s por endereço.
  [FIX] _bootstrap_addrs() normaliza endereços:
          - remove prefixo http:// / https:// / tcp://
          - converte :5000 (HTTP API) → :6001 (P2P port)
          - default = BRN_P2P_PORT se sem porta
  [FIX] P2PManager init tenta variantes de assinatura (igual main.py),
        não morre se p2p_unified mudar.
  [FIX] trust.shutdown() chamado no finally — não perde flush.
  [FIX] getattr() defensivo em mgr.peers / mgr.running.
  [NEW] --version CLI.

Este arquivo NÃO serve HTTP e NÃO minera. Levante junto com:
  python3 server.py        (API :5000)
  python3 miner_loop.py    (PoW)
================================================================
"""
from __future__ import annotations

__version__ = "1.1"

import argparse
import json
import os
import signal
import socket
import sys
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

# Cooldown entre tentativas de reconexão por endereço (segundos)
RECONNECT_COOLDOWN_S = 60


def _normalize_peer_addr(raw: str, default_port: int) -> str:
    """Converte 'http://ip:5000', 'ip:6001', 'ip' → 'ip:port' TCP.

    Regras:
      - Prefixos http://, https://, tcp:// são removidos
      - Path/query strings descartados
      - :5000 (HTTP API) → default_port (P2P é outro socket)
      - Sem porta → default_port
    """
    s = (raw or "").strip()
    if not s:
        return ""
    for pfx in ("http://", "https://", "tcp://"):
        if s.startswith(pfx):
            s = s[len(pfx):]
            break
    if "/" in s:
        s = s.split("/", 1)[0]
    if "?" in s:
        s = s.split("?", 1)[0]
    if not s:
        return ""
    if ":" not in s:
        return f"{s}:{default_port}"
    host, port_str = s.rsplit(":", 1)
    try:
        port = int(port_str)
    except ValueError:
        return f"{host}:{default_port}"
    # :5000 é a API HTTP, não o socket P2P — usa default
    if port == 5000:
        return f"{host}:{default_port}"
    return f"{host}:{port}"


def _bootstrap_addrs() -> list[str]:
    """Lê peers de env (BRN_BOOTSTRAP_PEERS) e bootstrap_peers.json.

    [FIX v1.1] Normaliza todos os endereços para formato TCP host:port.
    """
    try:
        default_port = int(os.environ.get("BRN_P2P_PORT", "6001") or "6001")
    except (ValueError, TypeError):
        default_port = 6001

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
        norm = _normalize_peer_addr(a, default_port)
        if not norm:
            continue
        # Rejeita loopback (peer é sempre remoto)
        host = norm.rsplit(":", 1)[0]
        if host in ("127.0.0.1", "0.0.0.0", "localhost", "::1"):
            continue
        if norm in seen:
            continue
        seen.add(norm)
        out.append(norm)
    return out


def _make_p2p_manager(chain, trust, port: int, logger):
    """Instancia P2PManager tentando variantes de assinatura.

    [FIX v1.1] Espelha o fallback do main.py _setup_p2p(). Antes,
    se p2p_unified.py mudasse a assinatura, o processo morria no boot.
    """
    try:
        from p2p_unified import P2PManager
    except ImportError as e:
        logger.error("[P2P] p2p_unified indisponível: %s", e)
        return None

    variants = [
        ("chain, trust, port", lambda: P2PManager(chain, trust, port)),
        ("chain, trust_net=, port=",
         lambda: P2PManager(chain, trust_net=trust, port=port)),
        ("chain, port=", lambda: P2PManager(chain, port=port)),
        ("chain only", lambda: P2PManager(chain)),
    ]
    for label, fn in variants:
        try:
            mgr = fn()
            logger.info("[P2P] P2PManager instanciado: %s", label)
            return mgr
        except TypeError as e:
            logger.debug("[P2P] %s falhou: %s", label, e)
        except Exception as e:
            logger.warning("[P2P] %s exception: %s", label, e)
    logger.error("[P2P] não consegui instanciar P2PManager")
    return None


def main() -> int:
    ap = argparse.ArgumentParser(prog="p2p_node.py")
    ap.add_argument("--version", action="store_true")
    ap.add_argument("--db", default=None)
    ap.add_argument("--p2p-port", type=int, default=None)
    args = ap.parse_args()

    if args.version:
        print(f"BRN p2p_node v{__version__}")
        return 0

    if args.db:
        os.environ["BRN_DB"] = args.db
    if args.p2p_port is not None:
        os.environ["BRN_P2P_PORT"] = str(args.p2p_port)

    from blockchain import Blockchain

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
    mgr = _make_p2p_manager(chain, trust, port, log)
    if mgr is None:
        log.error("[P2P] abortando — sem P2PManager")
        return 2

    try:
        chain.set_p2p(mgr)
    except Exception as e:
        log.warning("[P2P] chain.set_p2p falhou: %s", e)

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
    if hasattr(mgr, "discovery_loop"):
        threading.Thread(target=mgr.discovery_loop, daemon=True,
                         name="P2PDiscovery").start()

    bootstrap = _bootstrap_addrs()
    attempt_ts: dict[str, float] = {}
    now = time.time()
    for addr in bootstrap:
        attempt_ts[addr] = now
        try:
            mgr.connect_outbound(addr)
        except Exception as e:
            log.debug("[P2P] connect_outbound(%s): %s", addr, e)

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
                running_flag=lambda: bool(getattr(mgr, "running", True)),
                blockchain=chain,
            )
            rdv.start()
            log.info("[TRACKER] anunciando em %s (uuid=%s)",
                     tracker_url, node_uuid)
        except Exception as e:
            log.warning("[TRACKER] rendezvous_http indisponível: %s", e)

    log.info("[P2P] escutando :%d | bootstrap=%s", port, bootstrap)

    stop_evt = threading.Event()

    def _stop(*_):
        stop_evt.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        while not stop_evt.wait(15):
            # [FIX v1.1] Reconecta bootstrap com cooldown por endereço.
            # Antes, `if addr in mgr.discovered_peers: continue` impedia
            # reconexão permanente após a primeira falha.
            connected = getattr(mgr, "peers", {}) or {}
            try:
                connected_keys = set(connected.keys())
            except Exception:
                connected_keys = set()

            now = time.time()
            for addr in _bootstrap_addrs():
                if addr in connected_keys:
                    continue
                last = attempt_ts.get(addr, 0.0)
                if now - last < RECONNECT_COOLDOWN_S:
                    continue
                attempt_ts[addr] = now
                try:
                    mgr.connect_outbound(addr)
                    log.debug("[P2P] reconnect → %s", addr)
                except Exception as e:
                    log.debug("[P2P] reconnect(%s) falhou: %s", addr, e)
    finally:
        try:
            mgr.stop()
        except Exception as e:
            log.debug("[P2P] mgr.stop: %s", e)
        # [FIX v1.1] Persiste trust antes de sair
        if trust is not None:
            try:
                if hasattr(trust, "shutdown"):
                    trust.shutdown()
                elif hasattr(trust, "flush"):
                    trust.flush()
            except Exception as e:
                log.debug("[P2P] trust shutdown: %s", e)
        log.info("[P2P] encerrado")
    return 0


if __name__ == "__main__":
    try:
        sys_exit = main()
    except KeyboardInterrupt:
        sys_exit = 0
    raise SystemExit(sys_exit)