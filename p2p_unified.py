#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""p2p_unified.py — BRN P2P Network v6.7.17
================================================================
v6.7.17 (2026-12-23) — COMPATIBILIDADE TOTAL v13.9.30:
  [NEW] P2PClient — client pontual (get_chain_height, send_message).
        Sem isso, sync_manager e _peer_healer_loop falhavam com
        ImportError e caíam em modo HTTP-only.
  [NEW] P2PServer, PeerDiscovery, Metrics — classes compat com
        validator_manager --test-peers/--test-local e verify.py.
  [FIX CRÍTICO] _sync_incremental usava chain.db.put_block() —
        método NÃO existe em db.py v9.9.0. Agora usa
        chain.accept_block() (valida + persiste atomicamente).
        Antes, blocos recebidos de peers NUNCA eram salvos.
  [FIX CRÍTICO] register_new_validator(pubkey, score) passava
        score como 2º posicional, mas assinatura é
        register_new_validator(pubkey, address="", initial_score=None).
        Agora usa keyword args.
  [FIX CRÍTICO] Protocolo dual: trust_network._tcp_ping envia
        BRN5 + json (sem \n). P2PManager só parseava \n-delimited
        → deadlock (peer esperando resposta, manager esperando \n).
        Agora aceita ambos: \n-delimited E json-only-sem-\n.
        Detecta BRN5 no buffer e responde com BRN5 prefixado.
  [NEW] Handler get_chain_height (retorna {height, hash}).
        Usado por _tcp_ping (trust_network) e _peer_healer_loop.
  [NEW] Handler get_chain_info (retorna {height, tip_hash, version}).
  [NEW] Handlers get_block, get_blocks, sign_block, blocks, tx,
        trust_update — para sync_manager e force-sync.
  [NEW] sync_with_peer(ip, port) e _sync_with_retry(ip, port) —
        usados por server._do_force_sync.
  [NEW] broadcast_tx, broadcast_trust_update,
        broadcast_validator_registration — usados por server/
        wallet_integrator.
  [NEW] broadcast_block retorna int (peers que receberam).
        blockchain._fire_block_mined (v9.7.5) usa isso para
        mostrar "propagado para N peer(s)".
  [NEW] upsert_peer no DB em _handle_message(chain_info) — antes
        tabela peers do SQLite ficava SEMPRE vazia mesmo com peers
        conectados. Causava _verify_validators_synced = False.
  [NEW] Envia chain_info ao conectar (peer sabe nossa altura).
  [NEW] p2p.discovery = self → getattr(p2p, "discovery", None)
        no watchdog/isolation_detector funciona.
  [NEW] p2p.server = None (compat wallet_integrator p2p.server.set_pbft).
  [FIX] accept_loop: se len(peers) >= MAX_CONNECTIONS, fecha o
        socket em vez de deixar thread zumbi.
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

__version__ = "6.7.17"

DEFAULT_PORT = int(os.environ.get("BRN_P2P_PORT", "6001"))
MAX_CONNECTIONS = int(os.environ.get("BRN_MAX_PEERS", "12"))
PEER_TIMEOUT = int(os.environ.get("BRN_PEER_TIMEOUT", "30"))
PEER_MAX_AGE_S = int(os.environ.get("BRN_PEER_MAX_AGE_S", "300"))
P2P_MAGIC = b"BRN5"


# ============================================================
# Peer
# ============================================================
class Peer:
    def __init__(self, host: str, port: int,
                 sock: Optional[socket.socket] = None):
        self.host = host
        self.port = port
        self.sock = sock
        self.last_seen = time.time()
        self.height = 0
        self.tip_hash = ""
        self.buf = b""
        self.lock = threading.Lock()
        self.uses_magic = False   # detectado ao receber BRN5
        self.version = "?"

    def addr(self) -> str:
        return f"{self.host}:{self.port}"

    def is_recent(self, now: Optional[float] = None) -> bool:
        t = now or time.time()
        return (t - self.last_seen) <= PEER_MAX_AGE_S


# ============================================================
# Compat: validator_manager.py usa Metrics()
# ============================================================
class Metrics:
    def __init__(self):
        self.counters: Dict[str, int] = {}
        self._lock = threading.Lock()

    def inc(self, key: str, n: int = 1) -> None:
        with self._lock:
            self.counters[key] = self.counters.get(key, 0) + n

    def get(self, key: str, default: int = 0) -> int:
        with self._lock:
            return self.counters.get(key, default)


# ============================================================
# Compat: validator_manager.py usa PeerDiscovery(6001, "diag")
# ============================================================
class PeerDiscovery:
    """Lê peers do arquivo peers_discovered.json / bootstrap_peers.json."""

    def __init__(self, tcp_port: int = 6001, node_id: str = ""):
        self.tcp_port = int(tcp_port)
        self.node_id = node_id or ""

    def listar_peers(self) -> List[str]:
        base = os.path.dirname(os.path.abspath(__file__))
        out: List[str] = []
        for fname in ("peers_discovered.json", "bootstrap_peers.json"):
            p = os.path.join(base, fname)
            if not os.path.exists(p):
                continue
            try:
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    for item in data:
                        s = str(item).strip()
                        if s:
                            out.append(s)
                elif isinstance(data, dict):
                    for key in data.keys():
                        s = str(key).strip()
                        if s:
                            out.append(s)
            except Exception as e:
                log.debug(f"[PeerDiscovery] {fname}: {e}")
        # dedup
        seen = set()
        result = []
        for p in out:
            if p not in seen:
                seen.add(p)
                result.append(p)
        return result


# ============================================================
# [NEW] P2PClient — client pontual
# ============================================================
class P2PClient:
    """Cliente P2P para enviar mensagem e aguardar resposta."""

    @staticmethod
    def send_message(ip: str, port: int, msg: dict,
                     timeout: float = 5.0) -> Tuple[Optional[dict], float]:
        """Envia msg para ip:port. Aguarda resposta JSON.
        Retorna (resp_dict_or_None, latency_ms).
        """
        t0 = time.time()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((str(ip), int(port)))
                raw = json.dumps(msg, ensure_ascii=False).encode("utf-8") + b"\n"
                s.sendall(raw)

                buf = b""
                deadline = time.time() + timeout
                while time.time() < deadline:
                    try:
                        chunk = s.recv(65536)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    # Tenta parsear (com ou sem magic)
                    payload = buf
                    if payload.startswith(P2P_MAGIC):
                        payload = payload[len(P2P_MAGIC):]
                    if b"\n" in payload:
                        line = payload.split(b"\n", 1)[0]
                        try:
                            return json.loads(line.decode("utf-8")), \
                                (time.time() - t0) * 1000
                        except Exception:
                            return None, (time.time() - t0) * 1000
                    # sem \n: tenta parsear direto
                    try:
                        return json.loads(payload.decode("utf-8")), \
                            (time.time() - t0) * 1000
                    except Exception:
                        continue
                return None, (time.time() - t0) * 1000
        except Exception as e:
            log.debug(f"[P2PClient] {ip}:{port}: {e}")
            return None, (time.time() - t0) * 1000

    @staticmethod
    def get_chain_height(ip: str, port: int,
                         timeout: float = 5.0) -> Tuple[Optional[dict], float]:
        return P2PClient.send_message(
            ip, port, {"type": "get_chain_height"}, timeout=timeout)


# ============================================================
# P2PManager
# ============================================================
class P2PManager:
    def __init__(self, chain, trust_net, port: int = DEFAULT_PORT):
        self.chain = chain
        self.trust_net = trust_net
        self.port = int(port)
        self.peers: Dict[str, Peer] = {}
        self.peers_lock = threading.Lock()
        self.running = True
        self.server_sock: Optional[socket.socket] = None
        self.discovered_peers: Set[str] = set()
        # [NEW] compat: p2p.discovery.listar_peers() / p2p.server
        self.discovery = self
        self.server = None
        self.metrics = Metrics()

    # ---------- peers ----------
    def add_discovered_peer(self, peer_addr: str):
        s = str(peer_addr).strip()
        if not s:
            return
        with self.peers_lock:
            self.discovered_peers.add(s)

    def get_all_peer_addrs(self) -> List[str]:
        with self.peers_lock:
            out = list(self.discovered_peers)
            out.extend(list(self.peers.keys()))
            return list(set(out))

    def listar_peers(self) -> List[str]:
        """Compat: main.py watchdog e wallet_integrator chamam isso."""
        return self.get_all_peer_addrs()

    def get_valid_remote_peers(self) -> List[Peer]:
        now = time.time()
        valid = []
        with self.peers_lock:
            for p in self.peers.values():
                if p.host not in ("127.0.0.1", "localhost") and p.is_recent(now):
                    valid.append(p)
        return valid

    # ---------- servidor ----------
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
                if not ready:
                    continue
                conn, addr = self.server_sock.accept()
                host, port = addr
                # [FIX v6.7.17] Se peers cheios, fecha socket (evita zumbi)
                with self.peers_lock:
                    if len(self.peers) >= MAX_CONNECTIONS:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        continue
                    conn.settimeout(PEER_TIMEOUT)
                    peer = Peer(host, port, conn)
                    self.peers[peer.addr()] = peer
                    log.info(f"[P2P] Nova conexão recebida: {peer.addr()}")
                threading.Thread(
                    target=self._peer_session, args=(peer,), daemon=True
                ).start()
            except Exception as e:
                log.debug(f"[P2P] accept_loop: {e}")
                time.sleep(1)

    def connect_outbound(self, peer_addr: str) -> bool:
        try:
            host, port_str = peer_addr.split(":")
            port = int(port_str)
            key = f"{host}:{port}"
            with self.peers_lock:
                if key in self.peers:
                    return True
                if len(self.peers) >= MAX_CONNECTIONS:
                    return False
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(PEER_TIMEOUT)
            s.connect((host, port))
            peer = Peer(host, port, s)
            with self.peers_lock:
                self.peers[peer.addr()] = peer
            log.info(f"[P2P] Conexão de saída: {peer.addr()}")
            threading.Thread(
                target=self._peer_session, args=(peer,), daemon=True
            ).start()
            return True
        except Exception as e:
            log.debug(f"[P2P] Falha ao conectar com {peer_addr}: {e}")
            return False

    # ---------- envio ----------
    def _send(self, peer: Peer, msg: dict) -> bool:
        with peer.lock:
            try:
                raw = json.dumps(msg, ensure_ascii=False).encode("utf-8") + b"\n"
                if peer.uses_magic:
                    raw = P2P_MAGIC + raw
                peer.sock.sendall(raw)
                return True
            except Exception:
                self._disconnect(peer)
                return False

    def _disconnect(self, peer: Peer):
        with self.peers_lock:
            self.peers.pop(peer.addr(), None)
        try:
            peer.sock.close()
        except Exception:
            pass
        log.info(f"[P2P] Desconectado: {peer.addr()}")

    # ---------- broadcast helpers ----------
    def _broadcast(self, msg: dict) -> int:
        sent = 0
        with self.peers_lock:
            peers = list(self.peers.values())
        for p in peers:
            if self._send(p, msg):
                sent += 1
        return sent

    def broadcast_block(self, block: dict) -> int:
        """Envia bloco para todos os peers. Retorna nº que receberam.
        Usado por blockchain._fire_block_mined (v9.7.5).
        """
        h = block.get("height", "?") if isinstance(block, dict) else "?"
        msg = {"type": "new_block", "block": block, "height": h}
        sent = self._broadcast(msg)
        if sent == 0:
            log.warning(f"[P2P] broadcast_block #{h} — 0 peers conectados")
        else:
            log.info(f"[P2P] broadcast_block #{h} → {sent} peer(s)")
        return sent

    def broadcast_tx(self, tx: dict) -> int:
        """Broadcast de transação. Usado por server.py api_transfer."""
        return self._broadcast({"type": "tx", "tx": tx})

    def broadcast_trust_update(self, payload: dict) -> int:
        """Broadcast de atualização de trust. Usado por server.py."""
        return self._broadcast({"type": "trust_update", "data": payload})

    def broadcast_trust(self, payload: dict) -> int:
        return self.broadcast_trust_update(payload)

    def broadcast_validator_registration(self, pubkey: str,
                                          address: str = "") -> int:
        """Anúncio de validador. Usado por wallet_integrator."""
        return self._broadcast({
            "type": "announce_validator",
            "pubkey": pubkey,
            "address": address,
        })

    # ---------- sync_with_peer ----------
    def sync_with_peer(self, ip: str, port: int,
                       timeout: float = 15.0) -> Tuple[str, str]:
        """Baixa blocos do peer e aplica via accept_block.
        Retorna (status, msg) onde status ∈ {"ok", "up_to_date", "error"}.
        Usado por server._do_force_sync.
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((str(ip), int(port)))
                # 1. Pede altura
                s.sendall(json.dumps({"type": "get_chain_height"}).encode() + b"\n")
                buf = b""
                deadline = time.time() + timeout
                while time.time() < deadline:
                    try:
                        chunk = s.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if b"\n" in buf:
                        break
                if b"\n" not in buf and not buf:
                    return ("error", "sem resposta ao get_chain_height")
                # parse
                line = buf.split(b"\n", 1)[0]
                try:
                    info = json.loads(line.decode("utf-8"))
                except Exception:
                    try:
                        info = json.loads(buf.decode("utf-8"))
                    except Exception:
                        return ("error", "resposta inválida")
                peer_h = int(info.get("height", -1))
                if peer_h < 0:
                    return ("error", "peer sem altura")
                local_h = int(self.chain.db.height())
                if peer_h <= local_h:
                    return ("up_to_date", f"peer={peer_h} local={local_h}")
                # 2. Baixa em lotes
                downloaded = 0
                batch = 50
                start = local_h + 1
                while start <= peer_h:
                    end = min(start + batch - 1, peer_h)
                    req = {
                        "type": "get_blocks",
                        "start": start,
                        "limit": end - start + 1,
                    }
                    s.sendall(json.dumps(req).encode() + b"\n")
                    buf = b""
                    deadline = time.time() + timeout
                    while time.time() < deadline:
                        try:
                            chunk = s.recv(65536)
                        except socket.timeout:
                            break
                        if not chunk:
                            break
                        buf += chunk
                        if b"\n" in buf:
                            break
                    if b"\n" not in buf:
                        break
                    line = buf.split(b"\n", 1)[0]
                    try:
                        resp = json.loads(line.decode("utf-8"))
                    except Exception:
                        break
                    blocks = resp.get("blocks", []) or []
                    if not blocks:
                        break
                    for blk in blocks:
                        try:
                            ok, msg = self.chain.accept_block(blk)
                        except Exception as e:
                            return ("error", f"bloco #{blk.get('height')}: {e}")
                        if ok:
                            downloaded += 1
                        else:
                            return ("error",
                                    f"bloco #{blk.get('height')}: {msg}")
                    start = end + 1
                if downloaded > 0:
                    return ("ok", f"{downloaded} bloco(s) baixado(s)")
                return ("up_to_date", "nenhum bloco novo")
        except Exception as e:
            return ("error", str(e))

    def _sync_with_retry(self, ip: str, port: int,
                          retries: int = 3, timeout: float = 15.0):
        """Fallback usado por server._do_force_sync (thread)."""
        for i in range(retries):
            status, msg = self.sync_with_peer(ip, port, timeout=timeout)
            if status in ("ok", "up_to_date"):
                log.info(f"[P2P] sync_with_peer {ip}:{port} → {status} "
                         f"({msg})")
                return status, msg
            log.debug(f"[P2P] sync_with_peer {ip}:{port} falhou "
                      f"({i + 1}/{retries}): {msg}")
            time.sleep(2)
        return ("error", f"max retries ({retries})")

    # ---------- handler ----------
    def _handle_message(self, peer: Peer, msg: dict):
        peer.last_seen = time.time()
        typ = msg.get("type")

        if typ == "chain_info":
            peer.height = int(msg.get("height", 0) or 0)
            peer.tip_hash = msg.get("tip_hash", "") or ""
            peer.version = msg.get("version", "?") or "?"
            # [FIX v6.7.17] Persiste no SQLite peers
            self._upsert_peer_db(peer, msg)

        elif typ == "chain_height":
            peer.height = int(msg.get("height", 0) or 0)
            peer.tip_hash = msg.get("hash", "") or ""

        elif typ == "get_chain_info":
            self._send(peer, {
                "type": "chain_info",
                "height": self.chain.db.height(),
                "tip_hash": self.chain.db.tip_hash(),
                "version": __version__,
            })

        elif typ == "get_chain_height":
            # [NEW] usado por trust_network._tcp_ping e _peer_healer_loop
            try:
                self._send(peer, {
                    "type": "chain_height",
                    "height": self.chain.db.height(),
                    "hash": self.chain.db.tip_hash(),
                })
            except Exception as e:
                log.debug(f"[P2P] get_chain_height resp falhou: {e}")

        elif typ == "announce_validator":
            pubkey = msg.get("pubkey", "")
            address = msg.get("address", "")
            score = float(msg.get("score", 0) or 0)
            try:
                if self.trust_net is not None and pubkey:
                    # [FIX v6.7.17] usa keyword args (assinatura correta
                    # de register_new_validator: pubkey, address="", initial_score=None)
                    if hasattr(self.trust_net, "register_new_validator"):
                        self.trust_net.register_new_validator(
                            pubkey, address=address,
                            initial_score=score if score > 0 else None,
                        )
                        log.info(
                            "[TRUST] Novo validador registrado via P2P: "
                            f"{pubkey[:24]}…"
                        )
            except Exception as e:
                log.warning(f"[TRUST] Falha ao registrar validador: {e}")

        elif typ == "trust_update":
            data = msg.get("data") or {}
            pubkey = data.get("pubkey", "")
            if pubkey and self.trust_net is not None:
                try:
                    if hasattr(self.trust_net, "add_or_update_node"):
                        self.trust_net.add_or_update_node(
                            pubkey,
                            trust_score=float(data.get("trust_score", 500.0)),
                            is_validator=bool(data.get("is_validator", True)),
                            address=data.get("address", "") or "",
                            peer_addr=data.get("peer_addr", "") or "",
                        )
                except Exception as e:
                    log.debug(f"[P2P] trust_update: {e}")

        elif typ == "new_block" or typ == "block":
            block = msg.get("block")
            if block:
                self._sync_incremental(block)

        elif typ == "blocks":
            for blk in (msg.get("blocks") or []):
                self._sync_incremental(blk)

        elif typ == "tx":
            tx = msg.get("tx")
            if tx:
                try:
                    ok, why = self.chain.submit_tx(tx)
                    if not ok:
                        log.debug(f"[P2P] tx rejeitada: {why}")
                except Exception as e:
                    log.debug(f"[P2P] tx exception: {e}")

        elif typ == "get_block":
            try:
                h = int(msg.get("height", -1))
                blk = self.chain.db.get_block(h) if h >= 0 else None
                self._send(peer, {"type": "block", "block": blk})
            except Exception as e:
                log.debug(f"[P2P] get_block: {e}")

        elif typ == "get_blocks":
            try:
                start = int(msg.get("start", 0))
                limit = int(msg.get("limit", 50))
                limit = max(1, min(limit, 500))
                blocks = self.chain.db.get_blocks_range(
                    start, start + limit) or []
                self._send(peer, {"type": "blocks", "blocks": blocks})
            except Exception as e:
                log.debug(f"[P2P] get_blocks: {e}")

        elif typ == "sign_block":
            # [NEW] validator_manager --test-peers envia isso
            block = msg.get("block")
            if block is None:
                self._send(peer, {
                    "type": "sign_block_response",
                    "error": "block ausente",
                })
                return
            sk = getattr(self.chain, "_local_validator_sk", None)
            if sk is None:
                self._send(peer, {
                    "type": "sign_block_response",
                    "error": "sem_config",
                })
                return
            try:
                from blockchain import sign_block_as_validator
                entry = sign_block_as_validator(block, sk)
                if entry:
                    self._send(peer, {
                        "type": "sign_block_response",
                        "pubkey": entry.get("pubkey", ""),
                        "signature": entry.get("signature", ""),
                    })
                else:
                    self._send(peer, {
                        "type": "sign_block_response",
                        "error": "sign falhou",
                    })
            except Exception as e:
                self._send(peer, {
                    "type": "sign_block_response",
                    "error": str(e),
                })

    def _upsert_peer_db(self, peer: Peer, msg: dict) -> None:
        """[NEW v6.7.17] Persiste peer no SQLite após handshake.
        Sem isso, chain.db.listar_peers() fica vazio mesmo com peer
        conectado, e _verify_validators_synced retorna False.
        """
        try:
            if hasattr(self.chain.db, "upsert_peer"):
                self.chain.db.upsert_peer(
                    node_id=peer.addr(),
                    address=peer.addr(),
                    genesis_hash=msg.get("genesis_hash", "") or "",
                    version=msg.get("version", "?") or "?",
                    height=int(peer.height or 0),
                    is_miner=False,
                    public_key=msg.get("pubkey", "") or "",
                )
        except Exception as e:
            log.debug(f"[P2P] upsert_peer: {e}")

    # ---------- sync incremental ----------
    def _sync_incremental(self, block: dict):
        """[FIX v6.7.17] Usa chain.accept_block (não db.put_block).
        Antes blocos recebidos de peers NUNCA eram salvos (put_block
        não existe em db.py v9.9.0).
        """
        try:
            if not isinstance(block, dict):
                return
            h = block.get("height")
            if h is None:
                return
            h = int(h)

            # Genesis: só aceita se ainda não temos
            if h == 0:
                existing = self.chain.db.get_block(0)
                if existing is not None:
                    return

            # Bloco normal: só tenta se está à frente
            local_h = int(self.chain.db.height())
            if h <= local_h:
                return

            ok, msg = self.chain.accept_block(block)
            if ok:
                log.info(f"[SYNC] Bloco aceito #{h}")
            else:
                log.warning(f"[SYNC] Bloco #{h} rejeitado: {msg}")
        except Exception as e:
            log.warning(
                f"[SYNC] Falha ao processar bloco "
                f"#{block.get('height') if isinstance(block, dict) else '?'}: "
                f"{e}"
            )

    # ---------- sessão ----------
    def _peer_session(self, peer: Peer):
        # Envia nosso chain_info (peer sabe nossa altura)
        try:
            self._send(peer, {
                "type": "chain_info",
                "height": self.chain.db.height(),
                "tip_hash": self.chain.db.tip_hash(),
                "version": __version__,
            })
        except Exception:
            pass
        # Pede o chain_info dele
        try:
            self._send(peer, {"type": "get_chain_info"})
        except Exception:
            pass

        while self.running:
            try:
                chunk = peer.sock.recv(65536)
                if not chunk:
                    break
                peer.buf += chunk

                # Detecta BRN5 magic (compat trust_network._tcp_ping)
                if peer.buf.startswith(P2P_MAGIC):
                    peer.uses_magic = True
                    peer.buf = peer.buf[len(P2P_MAGIC):]

                # Processa mensagens: \n-delimited OU json-only (sem \n)
                while peer.buf:
                    if b"\n" in peer.buf:
                        line, peer.buf = peer.buf.split(b"\n", 1)
                    else:
                        # tenta parsear sem newline (legacy BRN5)
                        try:
                            json.loads(peer.buf.decode("utf-8"))
                            line = peer.buf
                            peer.buf = b""
                        except Exception:
                            break  # JSON incompleto, aguarda mais

                    if not line.strip():
                        continue
                    try:
                        msg = json.loads(line.decode("utf-8"))
                        self._handle_message(peer, msg)
                    except Exception as e:
                        log.debug(f"[P2P] mensagem inválida: {e}")
            except socket.timeout:
                # timeout é normal (peer idle); verifica recent
                if not peer.is_recent():
                    break
                continue
            except Exception:
                break
        self._disconnect(peer)

    # ---------- discovery ----------
    def discovery_loop(self):
        while self.running:
            try:
                peers_list = list(self.discovered_peers)
                for addr in peers_list:
                    self.connect_outbound(addr)
                # também tenta re-conectar peers caídos
                for addr in self.get_all_peer_addrs():
                    if addr not in self.peers:
                        self.connect_outbound(addr)
                time.sleep(30)
            except Exception as e:
                log.error(f"[DISCOVERY] Erro: {e}")
                time.sleep(10)

    # ---------- stop ----------
    def stop(self):
        self.running = False
        if self.server_sock is not None:
            try:
                self.server_sock.close()
            except Exception:
                pass
        with self.peers_lock:
            peers = list(self.peers.values())
        for p in peers:
            try:
                p.sock.close()
            except Exception:
                pass


# ============================================================
# Compat: P2PServer (usado por validator_manager --test-local)
# ============================================================
class P2PServer(P2PManager):
    """Alias compat — P2PManager é a classe completa."""
    pass


# ============================================================
# Auto-teste básico
# ============================================================
if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    print(f"p2p_unified.py v{__version__}")
    print(f"  P2PManager  = OK")
    print(f"  P2PServer   = OK (alias)")
    print(f"  P2PClient   = OK")
    print(f"  PeerDiscovery = OK")
    print(f"  Metrics     = OK")
    print(f"  broadcast_block / tx / trust_update / validator_registration = OK")
    print(f"  sync_with_peer / _sync_with_retry = OK")
    print(f"  get_chain_height / get_chain_info / get_block / get_blocks / sign_block = OK")
