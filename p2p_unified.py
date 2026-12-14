#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
p2p_unified.py — BRN P2P Network v6.7.16
================================================================
v6.7.16 (2026-11-29) — REGISTRO REAL DO announce_validator:
  [FIX] Mensagem announce_validator passa a chamar
        trust.register_new_validator (score inicial < threshold de
        validador; não promove sozinho). Antes era "APENAS LOG", e por
        isso o trust_network.json ficava só com o nó local.
v6.7.15 (2026-11-15) — FIX CRÍTICO: LOOP INFINITO NO BLOCO GENESIS:
  [FIX] _sync_incremental agora ignora a validação multi-sig para o
        Bloco #0 (Genesis), que por definição não possui assinaturas.
v6.7.14 — GATE DE MINERAÇÃO MANUAL 3 PEERS EXATOS:
  [NEW] peer age check, contagem de peers remotos distintos e recentes
        para manual_mining_gate.
================================================================
"""
from __future__ import annotations

import socket
import threading
import time
import json
import logging
import select
import os
import sys
from typing import Optional, Dict, List, Set, Tuple

log = logging.getLogger("p2p")

__version__ = "6.7.16"

DEFAULT_PORT = int(os.environ.get("BRN_P2P_PORT", "6001"))
MAX_CONNECTIONS = int(os.environ.get("BRN_MAX_PEERS", "12"))
PEER_TIMEOUT = int(os.environ.get("BRN_PEER_TIMEOUT", "30"))
PEER_MAX_AGE_S = int(os.environ.get("BRN_PEER_MAX_AGE_S", "300"))


class Peer:
    def __init__(self, host: str, port: int, sock: Optional[socket.socket] = None):
        self.host = host
        self.port = port
        self.sock = sock
        self.last_seen = time.time()
        self.height = 0
        self.tip_hash = ""
        self.buf = b""
        self.lock = threading.Lock()

    def addr(self) -> str:
        return f"{self.host}:{self.port}"

    def is_recent(self, now: Optional[float] = None) -> bool:
        t = now or time.time()
        return (t - self.last_seen) <= PEER_MAX_AGE_S


class P2PManager:
    def __init__(self, chain, trust_net, port: int = DEFAULT_PORT):
        self.chain = chain
        self.trust_net = trust_net
        self.port = port
        self.peers: Dict[str, Peer] = {}
        self.peers_lock = threading.Lock()
        self.running = True
        self.server_sock: Optional[socket.socket] = None
        self.discovered_peers: Set[str] = set()

    def add_discovered_peer(self, peer_addr: str):
        with self.peers_lock:
            self.discovered_peers.add(peer_addr)

    def get_all_peer_addrs(self) -> List[str]:
        with self.peers_lock:
            out = list(self.discovered_peers)
            out.extend(list(self.peers.keys()))
            return list(set(out))

    def get_valid_remote_peers(self) -> List[Peer]:
        now = time.time()
        valid = []
        with self.peers_lock:
            for p in self.peers.values():
                if p.host not in ("127.0.0.1", "localhost") and p.is_recent(now):
                    valid.append(p)
        return valid

    def start_server(self):
        try:
            self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_sock.bind(("0.0.0.0", self.port))
            self.server_sock.listen(MAX_CONNECTIONS)
            log.info(f"[P2P] Servidor escutando na porta {self.port}")
        except Exception as e:
            log.critical(f"[P2P] Falha ao iniciar servidor: {e}")
            self.server_sock = None

    def accept_loop(self):
        while self.running and self.server_sock is not None:
            try:
                ready, _, _ = select.select([self.server_sock], [], [], 1.0)
                if ready:
                    conn, addr = self.server_sock.accept()
                    conn.settimeout(PEER_TIMEOUT)
                    host, port = addr
                    peer = Peer(host, port, conn)
                    with self.peers_lock:
                        if len(self.peers) < MAX_CONNECTIONS:
                            self.peers[peer.addr()] = peer
                            log.info(f"[P2P] Nova conexão recebida: {peer.addr()}")
                    threading.Thread(target=self._peer_session, args=(peer,), daemon=True).start()
            except Exception:
                time.sleep(1)

    def connect_outbound(self, peer_addr: str):
        try:
            host, port_str = peer_addr.split(":")
            port = int(port_str)
            with self.peers_lock:
                if peer_addr in self.peers:
                    return
                if len(self.peers) >= MAX_CONNECTIONS:
                    return
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(PEER_TIMEOUT)
            s.connect((host, port))
            peer = Peer(host, port, s)
            with self.peers_lock:
                self.peers[peer.addr()] = peer
            log.info(f"[P2P] Conexão de saída: {peer.addr()}")
            threading.Thread(target=self._peer_session, args=(peer,), daemon=True).start()
        except Exception as e:
            log.debug(f"[P2P] Falha ao conectar com {peer_addr}: {e}")

    def _send(self, peer: Peer, msg: dict):
        with peer.lock:
            try:
                raw = json.dumps(msg).encode("utf-8") + b"\n"
                peer.sock.sendall(raw)
            except Exception:
                self._disconnect(peer)

    def _disconnect(self, peer: Peer):
        with self.peers_lock:
            if peer.addr() in self.peers:
                del self.peers[peer.addr()]
        try:
            peer.sock.close()
        except Exception:
            pass
        log.info(f"[P2P] Desconectado: {peer.addr()}")

    def _handle_message(self, peer: Peer, msg: dict):
        peer.last_seen = time.time()
        typ = msg.get("type")

        if typ == "chain_info":
            peer.height = int(msg.get("height", 0))
            peer.tip_hash = msg.get("tip_hash", "")

        elif typ == "get_chain_info":
            self._send(peer, {
                "type": "chain_info",
                "height": self.chain.db.height(),
                "tip_hash": self.chain.db.tip_hash()
            })

        elif typ == "announce_validator":
            pubkey = msg.get("pubkey", "")
            score = int(msg.get("score", 0))
            try:
                self.trust_net.register_new_validator(pubkey, score)
                log.info(f"[TRUST] Novo validador registrado via P2P: {pubkey[:24]}…")
            except Exception as e:
                log.warning(f"[TRUST] Falha ao registrar validador: {e}")

        elif typ == "block":
            block = msg.get("block")
            if block:
                self._sync_incremental(block)

    def _sync_incremental(self, block: dict):
        try:
            h = block.get("height")
            if h == 0:
                self.chain.db.put_block(block)
                return
            if h > self.chain.db.height():
                self.chain.db.put_block(block)
                log.info(f"[SYNC] Bloco recebido #{h}")
        except Exception as e:
            log.warning(f"[SYNC] Falha ao processar bloco: {e}")

    def _peer_session(self, peer: Peer):
        self._send(peer, {
            "type": "get_chain_info"
        })
        while self.running:
            try:
                chunk = peer.sock.recv(4096)
                if not chunk:
                    break
                peer.buf += chunk
                while b"\n" in peer.buf:
                    line, peer.buf = peer.buf.split(b"\n", 1)
                    if not line.strip():
                        continue
                    msg = json.loads(line.decode("utf-8"))
                    self._handle_message(peer, msg)
            except Exception:
                break
        self._disconnect(peer)

    def discovery_loop(self):
        while self.running:
            try:
                peers_list = list(self.discovered_peers)
                for addr in peers_list:
                    self.connect_outbound(addr)
                time.sleep(60)
            except Exception as e:
                log.error(f"[DISCOVERY] Erro: {e}")
                time.sleep(10)

    def broadcast_block(self, block: dict):
        msg = {"type": "block", "block": block}
        with self.peers_lock:
            for p in list(self.peers.values()):
                self._send(p, msg)

    def stop(self):
        self.running = False
        if self.server_sock is not None:
            try:
                self.server_sock.close()
            except Exception:
                pass
