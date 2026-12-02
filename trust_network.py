# trust_network.py — Rede de confiança e reputação do BRN (v3.15.0)
# ================================================================
# v3.15.0 (2026-12-01) — SINAL ATIVO + REMOÇÃO DE FANTASMAS:
#   [NEW] probe_and_prune(): ping ativo TCP (:6001) + HTTP (:5000
#         /api/trust/ping) em cada nó do trust. Quem responde tem
#         last_seen=now, connected=True. Quem falha N vezes seguidas
#         é REMOVIDO do trust — sai do get_top_validators() e
#         get_active_validators(), abrindo vaga para peers ativos.
#   [NEW] handle_ping(pubkey, ...): endpoint receptor chamado pelo
#         /api/trust/ping. Atualiza last_seen imediatamente.
#   [NEW] set_local_pubkey() / get_local_pubkey(): o próprio nó
#         nunca é removido pelo probe (auto-conexão).
#   [NEW] get_probe_state() / get_pruned_history(): diagnóstico.
#   [NEW] Configs: BRN_TRUST_PROBE_MAX_FAILS (3),
#         BRN_TRUST_PROBE_TCP_TIMEOUT (2s),
#         BRN_TRUST_PROBE_HTTP_TIMEOUT (2s),
#         BRN_TRUST_PROBE_ENABLED (1).
#   [KEEP] 100% do v3.14.1: pinagem de origin pubkey, Ed25519,
#          NEW_CLIENT_INITIAL_SCORE=100, get_active_validators sem
#          fallback, AUTO_PROMOTE 50 blocos, flush atômico.
# ================================================================
from __future__ import annotations

__version__ = "3.15.0"

import json
import logging
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional, Set

from crypto import Ed25519PrivateKey, Ed25519PublicKey

log = logging.getLogger("trust_network")

INITIAL_TRUST_SCORE = 100.0
MAX_TRUST_SCORE = 1000.0
MIN_TRUST_SCORE = 0.0
TRUST_THRESHOLD_VALIDATOR = 150.0
TRUST_THRESHOLD_ACTIVE = 120.0

GAIN_BLOCK_VALIDATED = 20.0
GAIN_BLOCK_SIGNED = 5.0
GAIN_ONLINE_HOUR = 0.5
GAIN_SHARE_SUBMITTED = 0.5
GAIN_REWARD_DISTRIBUTED = 5.0

PENALTY_INVALID_BLOCK = -50.0
PENALTY_OFFLINE_DROP = -2.0
PENALTY_LIE_DETECTED = -200.0
PENALTY_REORG_CAUSED = -100.0
PENALTY_SUSPICIOUS_RATE = -10.0

TRUST_DECAY_DAILY = 0.5
DECAY_INTERVAL_SECONDS = 86400

MAX_VALIDATORS = 21
VALIDATOR_ROTATION_BLOCKS = 100
DEFAULT_DATA_FILE = "trust_network.json"

FLUSH_INTERVAL_S = 15.0

NODE_TTL_SECONDS = int(os.environ.get("BRN_TRUST_NODE_TTL", "3600"))
ACTIVE_TTL_SECONDS = int(os.environ.get("BRN_TRUST_ACTIVE_TTL", "300"))
SCORE_PROTECTED = int(os.environ.get("BRN_TRUST_PROTECT_SCORE", "500"))
PRUNE_INTERVAL_S = 60.0

NEW_CLIENT_INITIAL_SCORE = float(os.environ.get("BRN_NEW_CLIENT_SCORE", "100"))
AUTO_PROMOTE_MIN_BLOCKS = int(os.environ.get("BRN_AUTO_PROMOTE_MIN_BLOCKS", "50"))
AUTO_PROMOTE_SCORE = float(os.environ.get("BRN_AUTO_PROMOTE_SCORE", "1000"))

# ============================================================
# [v3.15.0] Probe ativo
# ============================================================
PROBE_ENABLED = os.environ.get("BRN_TRUST_PROBE_ENABLED", "1") == "1"
PROBE_MAX_FAILS = int(os.environ.get("BRN_TRUST_PROBE_MAX_FAILS", "3"))
PROBE_TCP_TIMEOUT = float(os.environ.get("BRN_TRUST_PROBE_TCP_TIMEOUT", "2.0"))
PROBE_HTTP_TIMEOUT = float(os.environ.get("BRN_TRUST_PROBE_HTTP_TIMEOUT", "2.0"))
PROBE_HTTP_PORT = int(os.environ.get("BRN_TRUST_PING_PORT", "5000"))
PROBE_P2P_PORT_DEFAULT = int(os.environ.get("BRN_P2P_PORT", "6001"))
P2P_MAGIC = b"BRN5"


@dataclass
class NodeRecord:
    node_id: str
    address: str
    public_key: str
    peer_addr: str = ""

    trust_score: float = INITIAL_TRUST_SCORE
    trust_level: str = "new"

    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    connected: bool = False
    total_online_hours: float = 0.0
    last_connect_time: Optional[float] = None

    blocks_validated: int = 0
    blocks_signed: int = 0
    blocks_proposed: int = 0
    shares_submitted: int = 0
    valid_shares: int = 0
    invalid_shares: int = 0
    rewards_distributed: int = 0

    penalties: List[Dict] = field(default_factory=list)
    total_penalties: int = 0
    banned: bool = False
    ban_reason: str = ""

    is_validator: bool = False
    validator_since: Optional[float] = None
    votes_received: int = 0

    uptime_score: float = 100.0
    success_rate: float = 100.0

    def update_trust_level(self) -> None:
        if self.banned:
            self.trust_level = "banned"
            self.is_validator = False
        elif self.trust_score >= TRUST_THRESHOLD_VALIDATOR:
            self.trust_level = "validator"
        elif self.trust_score >= 400:
            self.trust_level = "trusted"
        elif self.trust_score >= TRUST_THRESHOLD_ACTIVE:
            self.trust_level = "active"
        else:
            self.trust_level = "new"

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict) -> "NodeRecord":
        campos = {
            "node_id", "address", "public_key", "peer_addr",
            "trust_score", "trust_level",
            "first_seen", "last_seen", "connected",
            "total_online_hours", "last_connect_time",
            "blocks_validated", "blocks_signed", "blocks_proposed",
            "shares_submitted", "valid_shares", "invalid_shares",
            "rewards_distributed", "penalties", "total_penalties",
            "banned", "ban_reason", "is_validator", "validator_since",
            "votes_received", "uptime_score", "success_rate",
        }
        return cls(**{k: v for k, v in data.items() if k in campos})


class TrustNetwork:
    def __init__(self, data_file: str = DEFAULT_DATA_FILE,
                 is_origin: bool = False, node_sk=None):
        self.data_file = Path(data_file)
        self.local_file = self.data_file.with_suffix(".local.json")
        self.is_origin = is_origin
        self.node_sk = self._normalize_origin_key(node_sk)

        self.nodes: Dict[str, NodeRecord] = {}
        self.active_validators: Set[str] = set()
        self.last_decay_time: float = time.time()
        self._last_rotation_height: int = 0

        self._origin_pubkey: str = ""
        self._local_pubkey: str = ""    # [v3.15.0]
        self._last_prune: float = 0.0

        self._lock = threading.RLock()
        self._dirty = False
        self._dirty_local = False
        self._last_flush = 0.0

        # [v3.15.0] Tracking de falhas por peer
        self._probe_state: Dict[str, Dict] = {}
        # [v3.15.0] Histórico de removidos (mantém 1h)
        self._pruned_history: List[Dict] = []

        self._stop_flush = threading.Event()
        self._flush_thread = threading.Thread(
            target=self._flush_loop, daemon=True, name="Trust-Flush"
        )
        self._flush_thread.start()

        self._load()
        log.info("[TrustNetwork] v%s Inicializada — %d nós, %d validadores "
                 "(origin=%s, local_file=%s)",
                 __version__, len(self.nodes), len(self.active_validators),
                 "sim" if is_origin else "não",
                 str(self.local_file) if not is_origin else "n/a")

    @staticmethod
    def _normalize_origin_key(node_sk):
        if node_sk is None:
            return None
        if isinstance(node_sk, Ed25519PrivateKey):
            return node_sk
        priv = getattr(node_sk, "priv", None)
        if isinstance(priv, (bytes, bytearray)) and len(priv) == 32:
            try:
                return Ed25519PrivateKey.from_private_bytes(bytes(priv))
            except Exception:
                pass
        try:
            if isinstance(node_sk, str):
                raw = bytes.fromhex(node_sk)
            else:
                raw = bytes(node_sk)
            if len(raw) == 32:
                return Ed25519PrivateKey.from_private_bytes(raw)
        except Exception:
            pass
        log.warning("[TrustNetwork] node_sk não é Ed25519/Wallet válido — Origin sem assinatura")
        return None

    def _flush_loop(self) -> None:
        while not self._stop_flush.wait(FLUSH_INTERVAL_S):
            self.flush()

    def set_origin_pubkey(self, pk: str) -> None:
        self._origin_pubkey = (pk or "").strip().lower()
        if self._origin_pubkey:
            log.info("[TrustNetwork] origin_pubkey=%s… (protegida)",
                     self._origin_pubkey[:16])

    # ============================================================
    # [v3.15.0] Local pubkey (próprio nó — protegido do probe)
    # ============================================================
    def set_local_pubkey(self, pk: str) -> None:
        self._local_pubkey = (pk or "").strip().lower()
        if self._local_pubkey:
            log.info("[TrustNetwork] local_pubkey=%s… (protegida do probe)",
                     self._local_pubkey[:16])

    def get_local_pubkey(self) -> str:
        return self._local_pubkey

    # ============================================================
    # [v3.15.0] Probe ativo — helpers
    # ============================================================
    @staticmethod
    def _split_addr(addr: str, default_port: int) -> tuple:
        """'ip:port' → (ip, port). Se não tiver ':', usa default_port."""
        if not addr:
            return ("", default_port)
        addr = addr.strip()
        if ":" in addr:
            try:
                ip, ps = addr.rsplit(":", 1)
                return (ip.strip(), int(ps))
            except (ValueError, TypeError):
                return (addr, default_port)
        return (addr, default_port)

    def _tcp_ping(self, ip: str, port: int, timeout: float) -> Optional[Dict]:
        """Faz get_chain_height via TCP. Retorna {'height', 'hash'} ou None."""
        if not ip:
            return None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            try:
                s.connect((ip, int(port)))
                msg = {"type": "get_chain_height"}
                msg["_chain"] = os.environ.get("BRN_CHAIN_ID", "mainnet")
                msg["_port"] = int(os.environ.get("BRN_P2P_PORT", "6001"))
                s.sendall(P2P_MAGIC + json.dumps(msg).encode())
                raw = b""
                deadline = time.time() + timeout
                while time.time() < deadline:
                    try:
                        chunk = s.recv(65536)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    raw += chunk
                    if raw.startswith(P2P_MAGIC):
                        try:
                            resp = json.loads(raw[len(P2P_MAGIC):].decode())
                            return {
                                "height": int(resp.get("height", -1)),
                                "hash": resp.get("hash", ""),
                            }
                        except Exception:
                            continue
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        except Exception:
            return None
        return None

    def _http_ping(self, ip: str, port: int, timeout: float) -> Optional[Dict]:
        """POST /api/trust/ping. Retorna {'pong', 'height', 'server_time'} ou None."""
        if not ip:
            return None
        url = f"http://{ip}:{int(port)}/api/trust/ping"
        try:
            body = json.dumps({
                "pubkey": self._local_pubkey,
                "from": os.environ.get("BRN_PEER_ID", ""),
            }).encode()
            req = urllib.request.Request(
                url, data=body,
                headers={"Content-Type": "application/json",
                         "User-Agent": "brn-trust-probe/3.15"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read().decode("utf-8", errors="replace"))
                return {
                    "pong": bool(data.get("pong", False)),
                    "height": int(data.get("height", -1) or -1),
                    "server_time": data.get("server_time"),
                }
        except urllib.error.HTTPError as e:
            # 404 é esperado se o peer é versão antiga — não conta como vivo
            if e.code == 404:
                return None
            return None
        except Exception:
            return None

    def _probe_one(self, pubkey: str, addr: str) -> Dict:
        """
        Tenta TCP :6001 e HTTP :5000.
        Retorna {'alive': bool, 'source': 'tcp'|'http'|'none',
                 'height': int, 'elapsed_ms': int}
        """
        t0 = time.time()
        ip, p2p_port = self._split_addr(addr, PROBE_P2P_PORT_DEFAULT)
        if not ip:
            return {"alive": False, "source": "none", "height": -1,
                    "elapsed_ms": 0}

        # 1) TCP (fonte canônica)
        r = self._tcp_ping(ip, p2p_port, PROBE_TCP_TIMEOUT)
        if r is not None and r.get("height", -1) >= 0:
            return {"alive": True, "source": "tcp",
                    "height": int(r["height"]),
                    "elapsed_ms": int((time.time() - t0) * 1000)}

        # 2) HTTP (fallback — peer pode ter P2P fechado)
        r2 = self._http_ping(ip, PROBE_HTTP_PORT, PROBE_HTTP_TIMEOUT)
        if r2 is not None and r2.get("pong"):
            return {"alive": True, "source": "http",
                    "height": int(r2.get("height", -1)),
                    "elapsed_ms": int((time.time() - t0) * 1000)}

        return {"alive": False, "source": "none", "height": -1,
                "elapsed_ms": int((time.time() - t0) * 1000)}

    # ============================================================
    # [v3.15.0] probe_and_prune — o método principal
    # ============================================================
    def probe_and_prune(self, p2p=None, chain=None,
                        http_timeout: Optional[float] = None,
                        tcp_timeout: Optional[float] = None,
                        max_fails: Optional[int] = None,
                        local_pubkey: Optional[str] = None) -> dict:
        """
        Sinal ativo: ping cada nó do trust, remove quem falha N vezes seguidas.

        Regras:
          - _local_pubkey (próprio nó): SEMPRE marcado como vivo (não faz ping).
          - _origin_pubkey (âncora bootstrap): NUNCA removido. Se TCP/HTTP
            falham, mantém como connected=False mas não incrementa falhas.
          - Qualquer outro: TCP :6001 (2s) → HTTP :5000/api/trust/ping (2s).
            Se ambos falham, fails += 1. Se fails >= max_fails → REMOVE.
            Se algum responde, fails = 0, last_seen = now, connected = True.

        Retorna:
          {
            "ok": True,
            "probed": N,
            "alive": M,
            "pruned": [{"pubkey", "reason", "fails"}],
            "still_dead": [{"pubkey", "fails"}],
            "elapsed_ms": X,
            "local_marked": True/False,
            "origin_marked": True/False,
          }
        """
        if not PROBE_ENABLED:
            return {"ok": False, "msg": "probe desabilitado por env",
                    "probed": 0, "alive": 0, "pruned": [], "still_dead": []}

        t_max_fails = int(max_fails if max_fails is not None else PROBE_MAX_FAILS)
        t_http = float(http_timeout if http_timeout is not None else PROBE_HTTP_TIMEOUT)
        t_tcp = float(tcp_timeout if tcp_timeout is not None else PROBE_TCP_TIMEOUT)
        # Ajusta global (usado por _probe_one) temporariamente
        global PROBE_TCP_TIMEOUT, PROBE_HTTP_TIMEOUT
        _prev_tcp, _prev_http = PROBE_TCP_TIMEOUT, PROBE_HTTP_TIMEOUT
        PROBE_TCP_TIMEOUT, PROBE_HTTP_TIMEOUT = t_tcp, t_http

        # Resolve local_pubkey
        if local_pubkey:
            local_pk = local_pubkey.strip().lower()
        elif self._local_pubkey:
            local_pk = self._local_pubkey
        elif chain is not None:
            sk = getattr(chain, "_local_validator_sk", None)
            if sk is not None:
                try:
                    local_pk = (sk.pub_hex or "").lower()
                except Exception:
                    local_pk = ""
            else:
                local_pk = ""
        else:
            local_pk = ""

        t_start = time.time()
        now = time.time()
        pruned: List[Dict] = []
        still_dead: List[Dict] = []
        alive_count = 0
        probed = 0
        local_marked = False
        origin_marked = False

        # Snapshot dos nós (para não segurar lock durante ping)
        with self._lock:
            snapshot = [
                (nid, n.public_key.lower() if n.public_key else "",
                 n.peer_addr or "", bool(n.is_validator))
                for nid, n in self.nodes.items()
            ]

        for nid, pk, peer_addr, is_val in snapshot:
            # 1) Próprio nó: sempre vivo
            if local_pk and (pk == local_pk or nid.lower() == local_pk):
                with self._lock:
                    n = self.nodes.get(nid)
                    if n is not None:
                        n.last_seen = now
                        n.connected = True
                        n.last_connect_time = now
                        self._probe_state[pk] = {
                            "fails": 0, "last_probe": now,
                            "last_alive": now, "source": "local",
                        }
                        self._mark_dirty()
                local_marked = True
                alive_count += 1
                continue

            # 2) Origin pinado: protege
            if self._origin_pubkey and pk == self._origin_pubkey:
                ip, p2p_port = self._split_addr(peer_addr, PROBE_P2P_PORT_DEFAULT)
                probe_res = {"alive": False, "source": "none"}
                if ip:
                    probed += 1
                    probe_res = self._probe_one(pk, peer_addr)
                with self._lock:
                    n = self.nodes.get(nid)
                    if n is not None:
                        if probe_res["alive"]:
                            n.last_seen = now
                            n.connected = True
                            alive_count += 1
                        else:
                            # Não remove, só marca desconectado
                            n.connected = False
                        self._probe_state[pk] = {
                            "fails": 0,
                            "last_probe": now,
                            "last_alive": (now if probe_res["alive"]
                                           else self._probe_state.get(pk, {})
                                                .get("last_alive", 0)),
                            "source": probe_res["source"],
                            "protected": True,
                            "reason": "origin",
                        }
                        self._mark_dirty()
                origin_marked = True
                continue

            # 3) Peers normais: ping direto
            probed += 1
            probe_res = self._probe_one(pk, peer_addr)
            with self._lock:
                n = self.nodes.get(nid)
                if n is None:
                    continue
                state = self._probe_state.setdefault(pk, {
                    "fails": 0, "last_probe": 0,
                    "last_alive": 0, "source": "none",
                })
                state["last_probe"] = now
                if probe_res["alive"]:
                    n.last_seen = now
                    n.connected = True
                    n.last_connect_time = now
                    state["fails"] = 0
                    state["last_alive"] = now
                    state["source"] = probe_res["source"]
                    alive_count += 1
                else:
                    state["fails"] = int(state.get("fails", 0)) + 1
                    state["source"] = "none"
                    n.connected = False
                    if state["fails"] >= t_max_fails:
                        # REMOVE
                        removed_reason = (
                            f"probe falhou {state['fails']}x "
                            f"(último alive: "
                            f"{int(now - state.get('last_alive', 0))}s atrás)"
                        )
                        del self.nodes[nid]
                        pruned.append({
                            "pubkey": pk,
                            "node_id": nid,
                            "reason": removed_reason,
                            "fails": state["fails"],
                            "peer_addr": peer_addr,
                            "was_validator": is_val,
                        })
                        self._pruned_history.append({
                            "ts": now,
                            "pubkey": pk,
                            "node_id": nid,
                            "reason": removed_reason,
                            "fails": state["fails"],
                        })
                        self._probe_state.pop(pk, None)
                        log.warning(
                            "[TrustNetwork] PROBE-REMOVE: %s… (%s) — %s",
                            nid[:12], pk[:16] if pk else "?",
                            removed_reason,
                        )
                    else:
                        still_dead.append({
                            "pubkey": pk,
                            "node_id": nid,
                            "fails": state["fails"],
                        })
                self._mark_dirty()

        # Poda o histórico de removidos (só últimos 1h)
        cutoff = now - 3600
        self._pruned_history = [
            h for h in self._pruned_history if h.get("ts", 0) >= cutoff
        ]

        PROBE_TCP_TIMEOUT, PROBE_HTTP_TIMEOUT = _prev_tcp, _prev_http

        elapsed = int((time.time() - t_start) * 1000)

        if pruned:
            # Marca dirty para flush
            self._mark_dirty()
            log.warning(
                "[TrustNetwork] probe_and_prune: %d removido(s), %d vivo(s), "
                "%d com falha pendente (%.0fms)",
                len(pruned), alive_count, len(still_dead), elapsed,
            )
        else:
            log.info(
                "[TrustNetwork] probe_and_prune: %d/%d vivo(s), "
                "%d dead (%.0fms)",
                alive_count, probed, len(still_dead), elapsed,
            )

        return {
            "ok": True,
            "probed": probed,
            "alive": alive_count,
            "pruned": pruned,
            "still_dead": still_dead,
            "elapsed_ms": elapsed,
            "local_marked": local_marked,
            "origin_marked": origin_marked,
            "total_nodes_after": len(self.nodes),
        }

    # ============================================================
    # [v3.15.0] Receptor de ping — chamado pelo /api/trust/ping
    # ============================================================
    def handle_ping(self, pubkey: str, address: str = "",
                    peer_addr: str = "", node_id: str = "") -> dict:
        """
        Registra que um peer mandou sinal. Atualiza last_seen e connected.

        Se a pubkey não existir no trust, registra com score inicial (100).
        NÃO promove para validador automaticamente — isso só via
        record_block_signed() ou register_new_validator() com score alto.
        """
        pk = (pubkey or "").strip().lower()
        if not pk:
            return {"ok": False, "msg": "pubkey vazia"}
        if len(pk) not in (64, 66):
            return {"ok": False, "msg": f"pubkey inválida (len={len(pk)})"}
        try:
            int(pk, 16)
        except ValueError:
            return {"ok": False, "msg": "pubkey não é hex"}

        now = time.time()
        with self._lock:
            n = self.nodes.get(pk)
            if n is None:
                n = NodeRecord(
                    node_id=node_id or pk,
                    address=address or pk[:16],
                    public_key=pk,
                    peer_addr=peer_addr or "",
                    trust_score=NEW_CLIENT_INITIAL_SCORE,
                    trust_level="new",
                    last_seen=now,
                    connected=True,
                    last_connect_time=now,
                )
                self.nodes[pk] = n
                log.info(
                    "[TrustNetwork] handle_ping: novo %s… score=%.0f (via ping)",
                    pk[:16], NEW_CLIENT_INITIAL_SCORE,
                )
            else:
                n.last_seen = now
                n.connected = True
                n.last_connect_time = now
                if peer_addr:
                    n.peer_addr = peer_addr
                if address:
                    n.address = address
                log.debug("[TrustNetwork] handle_ping: %s… atualizado",
                          pk[:16])
            # Reseta falhas do probe
            self._probe_state[pk] = {
                "fails": 0, "last_probe": now, "last_alive": now,
                "source": "http-ping",
            }
            self._mark_dirty()
            return {
                "ok": True,
                "pubkey": pk,
                "score": n.trust_score,
                "trust_level": n.trust_level,
                "is_validator": n.is_validator,
                "nodes_total": len(self.nodes),
            }

    # ============================================================
    # [v3.15.0] Diagnóstico
    # ============================================================
    def get_probe_state(self) -> dict:
        with self._lock:
            return {
                "enabled": PROBE_ENABLED,
                "max_fails": PROBE_MAX_FAILS,
                "tcp_timeout": PROBE_TCP_TIMEOUT,
                "http_timeout": PROBE_HTTP_TIMEOUT,
                "nodes": {
                    pk: dict(st) for pk, st in self._probe_state.items()
                },
            }

    def get_pruned_history(self) -> List[Dict]:
        cutoff = time.time() - 3600
        with self._lock:
            return [
                dict(h) for h in self._pruned_history
                if h.get("ts", 0) >= cutoff
            ]

    # ============================================================
    # Métodos herdados do v3.14.1 (sem mudança)
    # ============================================================
    def sync_local_validator(self, pubkey: str, address: str = "",
                             peer_addr: str = "") -> bool:
        if not pubkey:
            return False
        pk = pubkey.strip().lower()
        if not pk:
            return False
        self.set_local_pubkey(pk)
        with self._lock:
            self.register_node(pk, address or pk[:16], pk, peer_addr)
            n = self.nodes.get(pk)
            if n is not None:
                n.last_seen = time.time()
                n.connected = True
                n.last_connect_time = time.time()
                n.update_trust_level()
            self._mark_dirty()
        log.info("[TrustNetwork] sync_local_validator: %s… (origin=%s)",
                 pk[:16], "sim" if self.is_origin else "não")
        return True

    def register_new_validator(self, pubkey: str, address: str = "",
                               initial_score: float = None) -> dict:
        if not pubkey or len(pubkey) != 66:
            return {"ok": False, "msg": "pubkey inválida (66 hex esperado)"}
        try:
            int(pubkey, 16)
        except ValueError:
            return {"ok": False, "msg": "pubkey não é hex"}
        pk = pubkey.strip().lower()
        score = initial_score if initial_score is not None else NEW_CLIENT_INITIAL_SCORE
        score = min(score, TRUST_THRESHOLD_VALIDATOR - 1) if initial_score is None else score
        with self._lock:
            existing = self.nodes.get(pk)
            is_new = existing is None
            if is_new:
                self.nodes[pk] = NodeRecord(
                    node_id=pk,
                    address=address or pk[:16],
                    public_key=pk,
                    trust_score=score,
                    trust_level="new",
                    last_seen=time.time(),
                    connected=False,
                )
                log.info(
                    "[TrustNetwork] register_new_validator: NOVO %s… score=%.0f",
                    pk[:16], score,
                )
            else:
                if existing.trust_score < score and not existing.banned:
                    existing.trust_score = score
                    existing.update_trust_level()
                existing.last_seen = time.time()
                log.info(
                    "[TrustNetwork] register_new_validator: %s… já existe, last_seen atualizado",
                    pk[:16],
                )
            n = self.nodes[pk]
            self._mark_dirty()
            return {
                "ok": True,
                "is_new": is_new,
                "pubkey": pk,
                "score": n.trust_score,
                "trust_level": n.trust_level,
                "blocks_signed": n.blocks_signed,
                "will_promote_after": max(0, AUTO_PROMOTE_MIN_BLOCKS - n.blocks_signed),
            }

    def record_block_signed(self, node_id: str, block_height: int) -> None:
        if not node_id:
            return
        nid = node_id.strip().lower()
        with self._lock:
            n = self.nodes.get(nid)
            if n is None or n.banned:
                return
            n.blocks_signed += 1
            n.last_seen = time.time()
            self._adjust_score(nid, GAIN_BLOCK_SIGNED, f"co-assinou #{block_height}")
            if (n.blocks_signed >= AUTO_PROMOTE_MIN_BLOCKS
                    and n.trust_score < AUTO_PROMOTE_SCORE
                    and not n.banned):
                old = n.trust_score
                n.trust_score = AUTO_PROMOTE_SCORE
                n.update_trust_level()
                if not n.validator_since:
                    n.validator_since = time.time()
                n.is_validator = True
                log.warning(
                    "[TrustNetwork] AUTO-PROMOÇÃO: %s… %.0f → %.0f após "
                    "%d blocos assinados",
                    nid[:16], old, AUTO_PROMOTE_SCORE, n.blocks_signed,
                )
                self._mark_dirty()

    def heartbeat_self(self, pubkey: str) -> None:
        self.heartbeat(pubkey)

    def remove_ghosts(self, max_age_s: int = 300) -> int:
        now = time.time()
        to_remove = []
        with self._lock:
            for nid, n in list(self.nodes.items()):
                if self._origin_pubkey and n.public_key.lower() == self._origin_pubkey:
                    continue
                if self._local_pubkey and n.public_key.lower() == self._local_pubkey:
                    continue
                if n.trust_score >= SCORE_PROTECTED:
                    continue
                if (now - n.last_seen) > max_age_s:
                    to_remove.append((nid, now - n.last_seen))
            for nid, age in to_remove:
                log.info("[TrustNetwork] Auto-limpeza: removido %s… (inativo %ds)",
                         nid[:12], int(age))
                del self.nodes[nid]
            if to_remove:
                self._mark_dirty()
        return len(to_remove)

    def _prune_inactive(self) -> int:
        now = time.time()
        if now - self._last_prune < PRUNE_INTERVAL_S:
            return 0
        self._last_prune = now
        to_remove = []
        with self._lock:
            for nid, n in list(self.nodes.items()):
                pk = (n.public_key or "").strip().lower()
                if pk and pk == self._origin_pubkey:
                    continue
                if pk and pk == self._local_pubkey:
                    continue
                if n.trust_score >= SCORE_PROTECTED:
                    continue
                if (now - n.last_seen) > NODE_TTL_SECONDS:
                    to_remove.append(nid)
            for nid in to_remove:
                del self.nodes[nid]
            if to_remove:
                self._mark_dirty()
        return len(to_remove)

    def _mark_dirty(self) -> None:
        self._dirty = True
        if not self.is_origin:
            self._dirty_local = True

    def flush(self) -> None:
        with self._lock:
            if not self._dirty and not self._dirty_local:
                return
            self._prune_inactive()
            data = {
                "nodes": {nid: n.to_dict() for nid, n in self.nodes.items()},
                "last_decay_time": self.last_decay_time,
                "active_validators": list(self.active_validators),
                "last_rotation_height": self._last_rotation_height,
            }
            is_origin = self.is_origin
            node_sk = self.node_sk
            data_file = self.data_file
            local_file = self.local_file

        if not is_origin:
            try:
                data["saved_at"] = time.time()
                data["client_written"] = True
                tmp_local = local_file.with_suffix(f".tmp.{os.getpid()}")
                with open(tmp_local, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                os.replace(tmp_local, local_file)
                tmp_main = data_file.with_suffix(f".tmp.{os.getpid()}")
                with open(tmp_main, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                os.replace(tmp_main, data_file)
                with self._lock:
                    self._dirty_local = False
                    self._last_flush = time.time()
            except Exception as e:
                log.error("[TrustNetwork] flush local falhou: %s", e)
            return

        try:
            if node_sk is not None:
                payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
                sig = node_sk.sign(payload)
                data["signature"] = sig.hex()
                pub = node_sk.public_key().public_bytes_raw().hex()
                data["origin_pubkey"] = pub
            data["saved_at"] = time.time()
            tmp_main = data_file.with_suffix(f".tmp.{os.getpid()}")
            with open(tmp_main, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            os.replace(tmp_main, data_file)
            tmp_local = local_file.with_suffix(f".tmp.{os.getpid()}")
            try:
                with open(tmp_local, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                os.replace(tmp_local, local_file)
            except Exception:
                pass
            with self._lock:
                self._dirty = False
                self._dirty_local = False
                self._last_flush = time.time()
        except Exception as e:
            log.error("[TrustNetwork] flush falhou: %s", e)

    def shutdown(self) -> None:
        self._stop_flush.set()
        self.flush()

    def _load(self) -> None:
        if self.data_file.exists():
            try:
                with open(self.data_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                sig_hex = data.pop("signature", None)
                origin_pub_hex = data.pop("origin_pubkey", None)
                client_written = data.pop("client_written", None)
                data.pop("saved_at", None)

                if sig_hex and origin_pub_hex:
                    payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    try:
                        pinned = (os.environ.get("BRN_ORIGIN_PUBKEY") or "").strip().lower()
                        if pinned:
                            if origin_pub_hex.lower() != pinned:
                                log.warning(
                                    "[TrustNetwork] origin_pubkey do arquivo (%s…) "
                                    "diverge de BRN_ORIGIN_PUBKEY (%s…) — "
                                    "verificando com a pinada",
                                    origin_pub_hex[:16], pinned[:16],
                                )
                            pk_bytes = bytes.fromhex(pinned)
                        else:
                            log.warning(
                                "[TrustNetwork] BRN_ORIGIN_PUBKEY não setado — "
                                "verificando assinatura com a pubkey do próprio "
                                "arquivo (TOFU inseguro). Defina BRN_ORIGIN_PUBKEY "
                                "no brn_network.env para pinagem forte."
                            )
                            pk_bytes = bytes.fromhex(origin_pub_hex)
                        pk = Ed25519PublicKey.from_public_bytes(pk_bytes)
                        pk.verify(bytes.fromhex(sig_hex), payload)
                        log.info("[TrustNetwork] Assinatura do Origem VALIDADA%s.",
                                 " (pinada)" if pinned else " (TOFU)")
                    except Exception as e:
                        log.error(
                            "[TrustNetwork] ASSINATURA INVÁLIDA! O arquivo foi alterado. "
                            "(%s)", e,
                        )
                        if not self.is_origin:
                            data = {"nodes": {}}
                        else:
                            log.warning("[TrustNetwork] Origem ignorando falha de assinatura.")
                else:
                    if not self.is_origin:
                        if client_written:
                            log.info("[TrustNetwork] main carregado (escrito por cliente)")
                        else:
                            log.info("[TrustNetwork] main sem assinatura — cliente carrega só local")
                            data = {"nodes": {}}
                    else:
                        log.info("[TrustNetwork] Origin iniciando sem assinatura (normal)")

                with self._lock:
                    for nid, nd in data.get("nodes", {}).items():
                        try:
                            self.nodes[nid] = NodeRecord.from_dict(nd)
                        except Exception as e:
                            log.warning("[TrustNetwork] node %s inválido: %s", nid[:12], e)
                    self.last_decay_time = data.get("last_decay_time", time.time())
                    self.active_validators = set(data.get("active_validators", []))
                    self._last_rotation_height = int(data.get("last_rotation_height", 0))
                log.info("[TrustNetwork] main carregado — %d nós", len(self.nodes))
            except json.JSONDecodeError as e:
                log.error("[TrustNetwork] ARQUIVO CORROMPIDO (JSON): %s. Iniciando vazio.", e)
            except Exception as e:
                log.error("[TrustNetwork] load main falhou: %s", e)

        if not self.is_origin and self.local_file.exists():
            try:
                with open(self.local_file, "r", encoding="utf-8") as f:
                    local = json.load(f)
                local.pop("saved_at", None)
                local.pop("client_written", None)
                with self._lock:
                    merged = 0
                    for nid, nd in local.get("nodes", {}).items():
                        if nid not in self.nodes:
                            try:
                                self.nodes[nid] = NodeRecord.from_dict(nd)
                                merged += 1
                            except Exception:
                                pass
                        else:
                            try:
                                local_rec = NodeRecord.from_dict(nd)
                                if local_rec.last_seen > self.nodes[nid].last_seen:
                                    self.nodes[nid] = local_rec
                            except Exception:
                                pass
                log.info("[TrustNetwork] local merge — %d nós novos, total %d",
                         merged, len(self.nodes))
            except Exception as e:
                log.warning("[TrustNetwork] load local falhou: %s", e)
        log.info("[TrustNetwork] Carregada — %d nós, %d validadores",
                 len(self.nodes), len(self.active_validators))

    def register_node(self, node_id: str, address: str, public_key: str,
                      peer_addr: str = "") -> NodeRecord:
        with self._lock:
            if public_key:
                for existing_id, existing_node in list(self.nodes.items()):
                    if existing_node.public_key == public_key:
                        existing_node.last_seen = time.time()
                        if peer_addr:
                            existing_node.peer_addr = peer_addr
                        if existing_id != node_id:
                            self.nodes.pop(existing_id)
                            existing_node.node_id = node_id
                            self.nodes[node_id] = existing_node
                        self._mark_dirty()
                        return existing_node
            if node_id in self.nodes:
                n = self.nodes[node_id]
                n.last_seen = time.time()
                if peer_addr:
                    n.peer_addr = peer_addr
                if not n.public_key and public_key:
                    n.public_key = public_key
                    self._mark_dirty()
                return n
            n = NodeRecord(
                node_id=node_id,
                address=address,
                public_key=public_key,
                peer_addr=peer_addr,
            )
            self.nodes[node_id] = n
            self._mark_dirty()
            return n

    def mark_connected(self, node_id: str) -> None:
        with self._lock:
            n = self.nodes.get(node_id)
            if not n:
                return
            n.connected = True
            n.last_connect_time = time.time()
            n.last_seen = time.time()
            self._adjust_score(node_id, GAIN_ONLINE_HOUR * 2, "conexão")

    def mark_disconnected(self, node_id: str, unexpected: bool = False) -> None:
        with self._lock:
            n = self.nodes.get(node_id)
            if not n or not n.connected:
                return
            if n.last_connect_time:
                h = (time.time() - n.last_connect_time) / 3600.0
                n.total_online_hours += h
                gain = GAIN_ONLINE_HOUR * h
                if gain > 0:
                    self._adjust_score(node_id, gain, f"online {h:.1f}h")
            n.connected = False
            n.last_seen = time.time()
            if unexpected:
                self._adjust_score(node_id, PENALTY_OFFLINE_DROP, "drop inesperado")
            self._update_uptime(node_id)
            self._mark_dirty()

    def heartbeat(self, node_id: str) -> None:
        with self._lock:
            n = self.nodes.get(node_id)
            if not n:
                return
            n.last_seen = time.time()
            self._apply_decay()

    def record_block_validated(self, node_id: str, block_height: int) -> None:
        with self._lock:
            n = self.nodes.get(node_id)
            if not n:
                return
            n.blocks_validated += 1
            self._adjust_score(node_id, GAIN_BLOCK_VALIDATED,
                               f"validou #{block_height}")

    def record_block_rejected(self, node_id: str, block_height: int,
                              reason: str = "") -> None:
        with self._lock:
            n = self.nodes.get(node_id)
            if not n:
                return
            n.total_penalties += 1
            n.penalties.append({
                "time": time.time(),
                "reason": f"bloco #{block_height} rejeitado: {reason}",
                "severity": "high",
                "amount": PENALTY_INVALID_BLOCK,
            })
            self._adjust_score(node_id, PENALTY_INVALID_BLOCK,
                               f"bloco inválido #{block_height}")
            if n.trust_score < MIN_TRUST_SCORE:
                self.ban_node(node_id, "pontuação mínima atingida")

    def record_share_submitted(self, node_id: str, valid: bool = True) -> None:
        with self._lock:
            n = self.nodes.get(node_id)
            if not n:
                return
            n.shares_submitted += 1
            if valid:
                n.valid_shares += 1
                self._adjust_score(node_id, GAIN_SHARE_SUBMITTED, "share válida")
            else:
                n.invalid_shares += 1
                self._adjust_score(node_id, PENALTY_SUSPICIOUS_RATE, "share inválida")
            if n.shares_submitted > 0:
                n.success_rate = round(
                    (n.valid_shares / n.shares_submitted) * 100.0, 1
                )

    def penalize(self, node_id: str, reason: str,
                 severity: str = "medium",
                 auto_ban_threshold: Optional[float] = None) -> float:
        penalties = {
            "low": -5.0, "medium": -50.0,
            "high": -200.0, "critical": -1000.0,
        }
        amount = penalties.get(severity, -50.0)
        with self._lock:
            n = self.nodes.get(node_id)
            if not n:
                return 0.0
            n.penalties.append({
                "time": time.time(),
                "reason": reason,
                "severity": severity,
                "amount": amount,
            })
            n.total_penalties += 1
            new_score = self._adjust_score(node_id, amount, reason)
            if auto_ban_threshold and new_score < auto_ban_threshold:
                self.ban_node(node_id, f"score {new_score:.1f} < {auto_ban_threshold}")
            return amount

    def ban_node(self, node_id: str, reason: str) -> bool:
        with self._lock:
            n = self.nodes.get(node_id)
            if not n:
                return False
            n.banned = True
            n.ban_reason = reason
            n.is_validator = False
            self.active_validators.discard(node_id)
            log.warning("[TrustNetwork] %s banido: %s",
                        node_id[:12] + "…", reason)
            self._mark_dirty()
            return True

    def _adjust_score(self, node_id: str, delta: float, reason: str = "") -> float:
        n = self.nodes.get(node_id)
        if not n or n.banned:
            return 0.0
        old = n.trust_score
        n.trust_score = max(MIN_TRUST_SCORE, min(MAX_TRUST_SCORE, old + delta))
        n.update_trust_level()
        if abs(delta) > 0.1:
            log.debug("[TrustNetwork] %s %.1f→%.1f (%+0.1f) %s",
                      node_id[:12] + "…", old, n.trust_score, delta, reason)
            self._mark_dirty()
        return n.trust_score

    def _update_uptime(self, node_id: str) -> None:
        n = self.nodes.get(node_id)
        if not n:
            return
        recent = [
            p for p in n.penalties
            if "drop" in p.get("reason", "")
            and time.time() - p.get("time", 0) < 86400 * 7
        ]
        n.uptime_score = max(0.0, 100.0 - len(recent) * 5.0)

    def _apply_decay(self) -> None:
        now = time.time()
        if now - self.last_decay_time < DECAY_INTERVAL_SECONDS:
            return
        self.last_decay_time = now
        for node_id, n in self.nodes.items():
            if n.banned or n.connected:
                continue
            dias = (now - n.last_seen) / 86400.0
            if dias >= 1:
                fator = 1.0 - (TRUST_DECAY_DAILY / 100.0)
                n.trust_score = max(MIN_TRUST_SCORE, n.trust_score * fator)
                n.update_trust_level()
        log.info("[TrustNetwork] decaimento aplicado")
        self._mark_dirty()

    def select_validators(self, current_block_height: int) -> List[str]:
        with self._lock:
            if (current_block_height - self._last_rotation_height
                    < VALIDATOR_ROTATION_BLOCKS):
                return list(self.active_validators)
            self._last_rotation_height = current_block_height
            candidates = [
                n for n in self.nodes.values()
                if not n.banned and n.trust_score >= TRUST_THRESHOLD_VALIDATOR
            ]
            if not candidates:
                self.active_validators.clear()
                self._mark_dirty()
                return []
            candidates.sort(key=lambda n: (-n.trust_score, n.node_id))
            selected = candidates[:MAX_VALIDATORS]
            ids = [n.node_id for n in selected]
            self.active_validators = set(ids)
            for n in self.nodes.values():
                n.is_validator = (n.node_id in ids)
                if n.is_validator and not n.validator_since:
                    n.validator_since = time.time()
            log.info("[TrustNetwork] validadores: %d/%d",
                     len(ids), len(candidates))
            self._mark_dirty()
            return ids

    def is_validator(self, node_id: str) -> bool:
        with self._lock:
            return node_id in self.active_validators

    def get_top_validators(self, count: int = 5) -> List[str]:
        try:
            n_target = max(1, int(count))
        except (TypeError, ValueError):
            n_target = 5
        with self._lock:
            cands = [
                n for n in self.nodes.values()
                if not n.banned and n.public_key
            ]
            cands.sort(key=lambda n: (-n.trust_score, n.public_key))
            out: List[str] = []
            seen_pk: Set[str] = set()
            for n in cands:
                pk = (n.public_key or "").strip().lower()
                if not pk or pk in seen_pk:
                    continue
                seen_pk.add(pk)
                out.append(pk)
                if len(out) >= n_target:
                    break
            return out

    def get_active_validators(self, count: int = 5) -> List[str]:
        try:
            n_target = max(1, int(count))
        except (TypeError, ValueError):
            n_target = 5
        now = time.time()
        with self._lock:
            cands = [
                n for n in self.nodes.values()
                if not n.banned and n.public_key
            ]
            active = [n for n in cands
                      if (now - n.last_seen) < ACTIVE_TTL_SECONDS]
            if self._origin_pubkey:
                origin = next(
                    (n for n in cands
                     if (n.public_key or "").strip().lower() == self._origin_pubkey),
                    None,
                )
                if origin is not None and origin not in active:
                    active.append(origin)
            if self._local_pubkey:
                local = next(
                    (n for n in cands
                     if (n.public_key or "").strip().lower() == self._local_pubkey),
                    None,
                )
                if local is not None and local not in active:
                    active.append(local)
            if not active:
                log.warning(
                    "[TrustNetwork] get_active_validators: nenhum nó ativo — retornando []"
                )
                return []
            active.sort(key=lambda n: (-n.trust_score, n.public_key))
            out: List[str] = []
            seen_pk: Set[str] = set()
            for n in active:
                pk = (n.public_key or "").strip().lower()
                if not pk or pk in seen_pk:
                    continue
                seen_pk.add(pk)
                out.append(pk)
                if len(out) >= n_target:
                    break
            log.info("[TrustNetwork] get_active_validators: %d/%d (total=%d, origin=%s)",
                     len(out), len(active), len(cands),
                     "sim" if self._origin_pubkey else "não")
            return out

    def get_validator_list(self) -> List[Dict]:
        with self._lock:
            ids = [nid for nid in self.active_validators if nid in self.nodes]
            return [
                {
                    "node_id": nid,
                    "address": self.nodes[nid].address,
                    "public_key": self.nodes[nid].public_key,
                    "trust_score": round(self.nodes[nid].trust_score, 1),
                    "trust_level": self.nodes[nid].trust_level,
                    "uptime_score": round(self.nodes[nid].uptime_score, 1),
                    "blocks_validated": self.nodes[nid].blocks_validated,
                    "blocks_signed": self.nodes[nid].blocks_signed,
                }
                for nid in sorted(ids,
                                  key=lambda x: -self.nodes[x].trust_score)
            ]

    def get_node_info(self, node_id: str) -> Optional[Dict]:
        with self._lock:
            n = self.nodes.get(node_id)
            if not n:
                return None
            return {
                **n.to_dict(),
                "is_validator": node_id in self.active_validators,
                "threshold_validator": TRUST_THRESHOLD_VALIDATOR,
                "percentile": self._get_percentile(node_id),
            }

    def list_all_nodes(self, min_level: str = "new") -> List[Dict]:
        with self._lock:
            levels = ["new", "active", "trusted", "validator", "banned"]
            if min_level not in levels:
                min_idx = 0
            else:
                min_idx = levels.index(min_level)
            out = []
            for n in sorted(self.nodes.values(), key=lambda x: -x.trust_score):
                if (not n.banned or min_level == "banned") and \
                   levels.index(n.trust_level) >= min_idx:
                    out.append({
                        "node_id": n.node_id,
                        "address": n.address,
                        "public_key": n.public_key,
                        "peer_addr": n.peer_addr,
                        "trust_score": round(n.trust_score, 1),
                        "trust_level": n.trust_level,
                        "connected": n.connected,
                        "is_validator": n.is_validator,
                        "uptime_hours": round(n.total_online_hours, 1),
                        "blocks_signed": n.blocks_signed,
                        "last_seen_ago": round((time.time() - n.last_seen) / 60, 1),
                    })
            return out

    def _get_percentile(self, node_id: str) -> float:
        n = self.nodes.get(node_id)
        if not n:
            return 0.0
        scores = sorted(s for s in (x.trust_score for x in self.nodes.values()
                                    if not x.banned))
        if not scores:
            return 0.0
        pos = sum(1 for s in scores if s <= n.trust_score)
        return round((pos / len(scores)) * 100.0, 1)

    def get_network_stats(self) -> Dict:
        with self._lock:
            ativos = [n for n in self.nodes.values() if not n.banned and n.connected]
            validos = [n for n in self.nodes.values() if not n.banned]
            avg = (sum(n.trust_score for n in validos) / max(1, len(validos)))
            n_with_pk = sum(1 for n in validos if n.public_key)
            return {
                "total_nodes": len(self.nodes),
                "connected_nodes": len(ativos),
                "banned_nodes": sum(1 for n in self.nodes.values() if n.banned),
                "validators_count": len(self.active_validators),
                "nodes_with_pk": n_with_pk,
                "avg_trust": round(avg, 1),
                "top_validators": self.get_validator_list()[:5],
            }
