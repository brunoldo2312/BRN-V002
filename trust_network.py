# trust_network.py — Rede de confiança e reputação do BRN (v3.15.4)
# ================================================================
# v3.15.4 (2026-12-23) — FIXES DE PERSISTÊNCIA E VALIDADOR:
#   [FIX] flush() agora retorna bool (True se persistiu, False se
#         falhou). Antes retornava None e save() sempre retornava
#         True mesmo quando flush falhava silenciosamente — enganava
#         main.py::_ensure_local_validator_promoted e
#         validator_manager::mode_promote, marcando persisted=True
#         sem ter gravado o JSON (admin reiniciava, promoção perdida).
#   [FIX] remove_ghosts() guarda n.public_key contra None. Antes,
#         um nó legado com "public_key": null em trust_network.json
#         causava AttributeError: 'NoneType' object has no attribute
#         'lower' — crashava remove_ghosts() inteiro.
#   [FIX] get_top_validators() e get_active_validators() NÃO caem
#         mais para o dict key (pk) quando n.public_key é vazio/None.
#         Antes, um validator sem public_key vazava o dict key (IP
#         ou node_id) na lista de validadores, inflando o quórum:
#         blockchain._required_signatures() exigia N+1 sigs quando
#         só N peers reais existiam → bloco rejeitado para sempre.
#         Agora: skip com log.debug.
#   [KEEP] 100% do v3.15.3: add_or_update_node, flush com reset de
#         _dirty, dedup por n.public_key, register_node com isinstance,
#         save() como alias, probe_and_prune, handle_ping,
#         register_new_validator, record_block_signed (auto-promote),
#         apply_decay, remove_ghosts (com fix), _prune_inactive,
#         flush com assinatura Ed25519 do Origin, pin
#         BRN_ORIGIN_PUBKEY, merge local para clientes.
#
# v3.15.3 (2026-12-21) — FIXES CRÍTICOS DO PIPELINE MULTI-SIG:
#   [FIX CRÍTICO] Adicionado método add_or_update_node(...)
#   [FIX] flush() para clientes agora reseta _dirty=False
#   [FIX] get_top_validators() e get_active_validators() dedup por n.public_key
#   [FIX] register_node() valida tipos antes de .strip()
#   [NEW] save() como alias de flush()
#   [KEEP] 100% do v3.15.2
# ================================================================
from __future__ import annotations

__version__ = "3.15.4"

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
# Probe ativo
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
        self._local_pubkey: str = ""
        self._last_prune: float = 0.0

        self._lock = threading.RLock()
        self._dirty = False
        self._dirty_local = False
        self._last_flush = 0.0

        self._probe_state: Dict[str, Dict] = {}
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

    def set_local_pubkey(self, pk: str) -> None:
        self._local_pubkey = (pk or "").strip().lower()
        if self._local_pubkey:
            log.info("[TrustNetwork] local_pubkey=%s… (protegida do probe)",
                     self._local_pubkey[:16])

    def get_local_pubkey(self) -> str:
        return self._local_pubkey

    @staticmethod
    def _split_addr(addr: str, default_port: int) -> tuple:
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
            if e.code == 404:
                return None
            return None
        except Exception:
            return None

    def _probe_one(self, pubkey: str, addr: str) -> Dict:
        t0 = time.time()
        ip, p2p_port = self._split_addr(addr, PROBE_P2P_PORT_DEFAULT)
        if not ip:
            return {"alive": False, "source": "none", "height": -1,
                    "elapsed_ms": 0}

        r = self._tcp_ping(ip, p2p_port, PROBE_TCP_TIMEOUT)
        if r is not None and r.get("height", -1) >= 0:
            return {"alive": True, "source": "tcp",
                    "height": int(r["height"]),
                    "elapsed_ms": int((time.time() - t0) * 1000)}

        r2 = self._http_ping(ip, PROBE_HTTP_PORT, PROBE_HTTP_TIMEOUT)
        if r2 is not None and r2.get("pong"):
            return {"alive": True, "source": "http",
                    "height": int(r2.get("height", -1)),
                    "elapsed_ms": int((time.time() - t0) * 1000)}

        return {"alive": False, "source": "none", "height": -1,
                "elapsed_ms": int((time.time() - t0) * 1000)}

    def probe_and_prune(self, p2p=None, chain=None,
                        http_timeout: Optional[float] = None,
                        tcp_timeout: Optional[float] = None,
                        max_fails: Optional[int] = None,
                        local_pubkey: Optional[str] = None) -> dict:
        global PROBE_TCP_TIMEOUT, PROBE_HTTP_TIMEOUT

        if not PROBE_ENABLED:
            return {"ok": False, "msg": "probe desabilitado por env",
                    "probed": 0, "alive": 0, "pruned": [], "still_dead": []}

        t_max_fails = int(max_fails if max_fails is not None else PROBE_MAX_FAILS)
        t_http = float(http_timeout if http_timeout is not None else PROBE_HTTP_TIMEOUT)
        t_tcp = float(tcp_timeout if tcp_timeout is not None else PROBE_TCP_TIMEOUT)

        _prev_tcp, _prev_http = PROBE_TCP_TIMEOUT, PROBE_HTTP_TIMEOUT
        PROBE_TCP_TIMEOUT, PROBE_HTTP_TIMEOUT = t_tcp, t_http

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

        with self._lock:
            snapshot = [
                (nid, (n.public_key or "").lower(),
                 n.peer_addr or "", bool(n.is_validator))
                for nid, n in self.nodes.items()
            ]

        for nid, pk, peer_addr, is_val in snapshot:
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

        cutoff = now - 3600
        self._pruned_history = [
            h for h in self._pruned_history if h.get("ts", 0) >= cutoff
        ]

        PROBE_TCP_TIMEOUT, PROBE_HTTP_TIMEOUT = _prev_tcp, _prev_http

        elapsed = int((time.time() - t_start) * 1000)

        if pruned:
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

    def handle_ping(self, pubkey: str, address: str = "",
                    peer_addr: str = "", node_id: str = "") -> dict:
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

    # ============================================================
    # add_or_update_node — API de alto nível
    # ============================================================
    def add_or_update_node(self, pubkey: str, trust_score: float = 500.0,
                           is_validator: bool = False, address: str = "",
                           peer_addr: str = "", node_id: str = "") -> NodeRecord:
        """Adiciona ou atualiza um nó no trust (API de alto nível)."""
        pk = (pubkey or "").strip().lower() if isinstance(pubkey, str) else ""
        if not pk:
            raise ValueError("add_or_update_node: pubkey vazia")
        if len(pk) not in (64, 66):
            raise ValueError(
                f"add_or_update_node: pubkey len inválido "
                f"({len(pk)}, esperado 64 ou 66)")
        try:
            int(pk, 16)
        except ValueError:
            raise ValueError(
                f"add_or_update_node: pubkey não é hex ({pk[:16]}...)")

        try:
            trust_score = float(trust_score)
        except (ValueError, TypeError):
            trust_score = 500.0
        trust_score = max(MIN_TRUST_SCORE, min(MAX_TRUST_SCORE, trust_score))

        is_val = bool(is_validator)
        addr = address.strip() if isinstance(address, str) else ""
        peer = peer_addr.strip() if isinstance(peer_addr, str) else ""
        nid_hint = node_id.strip() if isinstance(node_id, str) else ""

        now = time.time()
        with self._lock:
            existing = self.nodes.get(pk)
            if existing is not None:
                if addr:
                    existing.address = addr
                if peer:
                    existing.peer_addr = peer
                if nid_hint and not existing.node_id:
                    existing.node_id = nid_hint
                existing.trust_score = trust_score
                existing.last_seen = now
                if is_val:
                    existing.is_validator = True
                    if not existing.validator_since:
                        existing.validator_since = now
                if (existing.trust_score >= TRUST_THRESHOLD_VALIDATOR
                        and not existing.banned
                        and not existing.is_validator):
                    existing.is_validator = True
                    if not existing.validator_since:
                        existing.validator_since = now
                existing.update_trust_level()
                self._mark_dirty()
                log.info(
                    "[TrustNetwork] add_or_update_node: %s… atualizado "
                    "(score=%.0f, is_validator=%s)",
                    pk[:16], existing.trust_score, existing.is_validator,
                )
                return existing

            n = NodeRecord(
                node_id=nid_hint or pk,
                address=addr or pk[:16],
                public_key=pk,
                peer_addr=peer,
                trust_score=trust_score,
                trust_level="new",
                first_seen=now,
                last_seen=now,
                is_validator=is_val,
                validator_since=(now if is_val else None),
            )
            if (trust_score >= TRUST_THRESHOLD_VALIDATOR
                    and not is_val and not n.banned):
                n.is_validator = True
                n.validator_since = now
            n.update_trust_level()
            self.nodes[pk] = n
            if n.node_id and n.node_id != pk and n.node_id not in self.nodes:
                self.nodes[n.node_id] = n
            self._mark_dirty()
            log.info(
                "[TrustNetwork] add_or_update_node: NOVO %s… "
                "(score=%.0f, is_validator=%s)",
                pk[:16], trust_score, n.is_validator,
            )
            return n

    def register_node(self, node_id: str, address: str = "",
                      public_key: str = "",
                      peer_addr: str = "") -> NodeRecord:
        """Registra (ou atualiza) um nó no trust."""
        nid = (node_id or "").strip() if isinstance(node_id, str) else ""
        if not nid:
            raise ValueError("register_node: node_id vazio")

        if not isinstance(public_key, str):
            raise ValueError(
                f"register_node: public_key deve ser str "
                f"(recebido {type(public_key).__name__})")
        if not isinstance(address, str):
            raise ValueError(
                f"register_node: address deve ser str "
                f"(recebido {type(address).__name__})")
        if not isinstance(peer_addr, str):
            raise ValueError(
                f"register_node: peer_addr deve ser str "
                f"(recebido {type(peer_addr).__name__})")

        pk = (public_key or nid).strip().lower()
        addr = address.strip()
        peer = peer_addr.strip()
        now = time.time()

        with self._lock:
            existing = self.nodes.get(nid) or self.nodes.get(pk)
            if existing is not None:
                if addr:
                    existing.address = addr
                if pk:
                    existing.public_key = pk
                if peer:
                    existing.peer_addr = peer
                existing.last_seen = now
                self._mark_dirty()
                return existing

            n = NodeRecord(
                node_id=nid,
                address=addr or (pk[:16] if pk else nid[:16]),
                public_key=pk,
                peer_addr=peer,
                trust_score=INITIAL_TRUST_SCORE,
                trust_level="new",
                first_seen=now,
                last_seen=now,
            )
            n.update_trust_level()
            self.nodes[nid] = n
            if pk and pk != nid:
                self.nodes[pk] = n  # alias por pubkey
            self._mark_dirty()
            log.info(
                "[TrustNetwork] register_node: novo %s… (pk=%s…, addr=%s)",
                nid[:12], pk[:16] if pk else "?",
                peer or addr or "?",
            )
            return n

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

    def heartbeat(self, pubkey: str) -> None:
        pk = (pubkey or "").strip().lower()
        if not pk:
            return
        now = time.time()
        with self._lock:
            n = self.nodes.get(pk)
            if n is None:
                return
            if n.connected and n.last_seen:
                delta_h = (now - n.last_seen) / 3600.0
                if 0 < delta_h < 24:
                    n.total_online_hours += delta_h
            n.last_seen = now
            n.connected = True
            n.last_connect_time = now
            self._mark_dirty()

    def heartbeat_self(self, pubkey: str) -> None:
        self.heartbeat(pubkey)

    def _adjust_score(self, pubkey: str, delta: float,
                      reason: str = "") -> None:
        pk = (pubkey or "").strip().lower()
        if not pk:
            return
        with self._lock:
            n = self.nodes.get(pk)
            if n is None or n.banned:
                return
            old = n.trust_score
            new = max(MIN_TRUST_SCORE, min(MAX_TRUST_SCORE, old + float(delta)))
            if new == old:
                return
            n.trust_score = new
            n.update_trust_level()
            if n.trust_score <= MIN_TRUST_SCORE and old > MIN_TRUST_SCORE:
                n.banned = True
                n.ban_reason = reason or f"score atingiu {MIN_TRUST_SCORE}"
                n.update_trust_level()
                log.warning(
                    "[TrustNetwork] BAN: %s… score=%.0f (%s)",
                    pk[:16], n.trust_score, n.ban_reason,
                )
            self._mark_dirty()

    # ============================================================
    # get_top_validators / get_active_validators
    # [FIX v3.15.4] skip empty public_key — não cai para dict key
    # ============================================================
    def get_top_validators(self, count: int = MAX_VALIDATORS) -> List[str]:
        """Top N validadores por trust_score. Não exige connected.

        [FIX v3.15.4] NÃO cai mais para o dict key (pk) quando
        n.public_key é vazio/None. Antes, um validator sem public_key
        vazava o dict key (IP/node_id) na lista, inflando o quórum
        exigido por blockchain._required_signatures() → bloco
        rejeitado para sempre.
        """
        try:
            count = max(1, int(count))
        except (TypeError, ValueError):
            count = MAX_VALIDATORS
        with self._lock:
            seen: Set[str] = set()
            candidates: List = []
            for pk, n in self.nodes.items():
                if not n.is_validator or n.banned:
                    continue
                # [FIX v3.15.4] Só considera public_key real — nunca dict key
                real_pk = (n.public_key or "").strip().lower()
                if not real_pk:
                    log.debug(
                        "[TrustNetwork] get_top_validators: nó %s sem "
                        "public_key — ignorado",
                        (n.node_id or pk)[:16],
                    )
                    continue
                if real_pk in seen:
                    continue
                seen.add(real_pk)
                candidates.append((real_pk, n.trust_score))
        candidates.sort(key=lambda x: x[1], reverse=True)
        return [pk for pk, _ in candidates[:count]]

    def get_active_validators(self, count: int = MAX_VALIDATORS) -> List[str]:
        """Top N validadores ATIVOS (connected ou last_seen recente).

        [FIX v3.15.4] Mesma correção: skip empty public_key.
        """
        try:
            count = max(1, int(count))
        except (TypeError, ValueError):
            count = MAX_VALIDATORS
        now = time.time()
        cutoff = now - ACTIVE_TTL_SECONDS
        with self._lock:
            seen: Set[str] = set()
            candidates: List = []
            for pk, n in self.nodes.items():
                if not n.is_validator or n.banned:
                    continue
                if not (n.connected or n.last_seen >= cutoff):
                    continue
                # [FIX v3.15.4] Só considera public_key real
                real_pk = (n.public_key or "").strip().lower()
                if not real_pk:
                    log.debug(
                        "[TrustNetwork] get_active_validators: nó %s sem "
                        "public_key — ignorado",
                        (n.node_id or pk)[:16],
                    )
                    continue
                if real_pk in seen:
                    continue
                seen.add(real_pk)
                candidates.append((real_pk, n.trust_score))
        candidates.sort(key=lambda x: x[1], reverse=True)
        return [pk for pk, _ in candidates[:count]]

    def get_node(self, pubkey: str) -> Optional[NodeRecord]:
        pk = (pubkey or "").strip().lower()
        if not pk:
            return None
        with self._lock:
            return self.nodes.get(pk)

    def status(self) -> dict:
        with self._lock:
            nodes = len(self.nodes)
            validators = sum(1 for n in self.nodes.values() if n.is_validator)
            connected = sum(1 for n in self.nodes.values() if n.connected)
            banned = sum(1 for n in self.nodes.values() if n.banned)
            active_set = len(self.active_validators)
            local = self._local_pubkey
            origin = self._origin_pubkey
            is_origin = self.is_origin
        return {
            "version": __version__,
            "is_origin": is_origin,
            "nodes_total": nodes,
            "nodes_validators": validators,
            "nodes_connected": connected,
            "nodes_banned": banned,
            "active_validators_set": active_set,
            "local_pubkey": (local[:16] + "...") if local else "",
            "origin_pubkey": (origin[:16] + "...") if origin else "",
            "probe_enabled": PROBE_ENABLED,
            "probe_max_fails": PROBE_MAX_FAILS,
            "active_ttl_s": ACTIVE_TTL_SECONDS,
            "node_ttl_s": NODE_TTL_SECONDS,
            "protect_score": SCORE_PROTECTED,
        }

    def add_penalty(self, pubkey: str, reason: str,
                    value: float = 0.0) -> None:
        pk = (pubkey or "").strip().lower()
        if not pk:
            return
        with self._lock:
            n = self.nodes.get(pk)
            if n is None:
                return
            n.penalties.append({
                "ts": time.time(),
                "reason": str(reason)[:200],
                "value": float(value),
            })
            n.total_penalties += 1
            if value > 0:
                self._adjust_score(pk, -abs(float(value)),
                                   f"penalty: {reason}")
            self._mark_dirty()

    def record_block_validated(self, pubkey: str,
                               block_height: int = 0) -> None:
        pk = (pubkey or "").strip().lower()
        if not pk:
            return
        with self._lock:
            n = self.nodes.get(pk)
            if n is None or n.banned:
                return
            n.blocks_validated += 1
            n.last_seen = time.time()
            self._adjust_score(
                pk, GAIN_BLOCK_VALIDATED,
                f"validou bloco #{block_height}",
            )

    def record_share_submitted(self, pubkey: str,
                               valid: bool = True) -> None:
        pk = (pubkey or "").strip().lower()
        if not pk:
            return
        with self._lock:
            n = self.nodes.get(pk)
            if n is None or n.banned:
                return
            n.shares_submitted += 1
            if valid:
                n.valid_shares += 1
                self._adjust_score(pk, GAIN_SHARE_SUBMITTED,
                                   "share válido submetido")
            else:
                n.invalid_shares += 1
                try:
                    total = n.valid_shares + n.invalid_shares
                    n.success_rate = (n.valid_shares / total * 100.0
                                      if total > 0 else 100.0)
                except Exception:
                    pass
            self._mark_dirty()

    def record_reward_distributed(self, pubkey: str) -> None:
        pk = (pubkey or "").strip().lower()
        if not pk:
            return
        with self._lock:
            n = self.nodes.get(pk)
            if n is None or n.banned:
                return
            n.rewards_distributed += 1
            self._adjust_score(pk, GAIN_REWARD_DISTRIBUTED,
                               "recompensa distribuída")

    def apply_decay(self) -> int:
        now = time.time()
        with self._lock:
            elapsed = now - self.last_decay_time
            if elapsed < DECAY_INTERVAL_SECONDS:
                return 0
            days = int(elapsed // DECAY_INTERVAL_SECONDS)
            if days <= 0:
                return 0
            decay = days * TRUST_DECAY_DAILY
            n_affected = 0
            for n in self.nodes.values():
                if n.banned or n.trust_score <= MIN_TRUST_SCORE:
                    continue
                if (self._origin_pubkey
                        and (n.public_key or "").lower() == self._origin_pubkey):
                    continue
                old = n.trust_score
                n.trust_score = max(MIN_TRUST_SCORE, old - decay)
                if n.trust_score != old:
                    n_affected += 1
                    n.update_trust_level()
            self.last_decay_time = now
            if n_affected:
                self._mark_dirty()
                log.info(
                    "[TrustNetwork] decay: %.2f pts/dia × %d dia(s) → "
                    "%d nó(s) afetado(s)",
                    TRUST_DECAY_DAILY, days, n_affected,
                )
            return n_affected

    def remove_ghosts(self, max_age_s: int = 300) -> int:
        """Remove nós inativos de baixo score.

        [FIX v3.15.4] Guarda n.public_key contra None — antes,
        um nó legado com "public_key": null causava AttributeError
        no .lower() e crashava o método inteiro.
        """
        now = time.time()
        to_remove = []
        with self._lock:
            for nid, n in list(self.nodes.items()):
                # [FIX v3.15.4] guard contra None
                pub = (n.public_key or "").strip().lower()
                if self._origin_pubkey and pub == self._origin_pubkey:
                    continue
                if self._local_pubkey and pub == self._local_pubkey:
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

    # ============================================================
    # [FIX v3.15.4] flush retorna bool; save() propaga
    # ============================================================
    def flush(self) -> bool:
        """Persiste o estado em disco.

        Retorna:
          - True: persistiu (ou não havia nada a persistir)
          - False: falha real de I/O

        [FIX v3.15.4] Antes retornava None e save() não conseguia
        distinguir sucesso de falha (sempre retornava True).
        Agora main.py::_ensure_local_validator_promoted e
        validator_manager::mode_promote podem detectar a falha.
        """
        with self._lock:
            if not self._dirty and not self._dirty_local:
                return True  # nada a fazer = sucesso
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
                    self._dirty = False
                    self._dirty_local = False
                    self._last_flush = time.time()
                return True
            except Exception as e:
                log.error("[TrustNetwork] flush local falhou: %s", e)
                return False

        try:
            if node_sk is not None:
                payload = json.dumps(
                    data, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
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
            return True
        except Exception as e:
            log.error("[TrustNetwork] flush falhou: %s", e)
            return False

    def save(self) -> bool:
        """[FIX v3.15.4] Propaga o resultado real de flush().

        Antes sempre retornava True mesmo quando flush() falhava
        silenciosamente — enganando main.py e validator_manager
        que marcavam persisted=True sem gravação real.
        """
        return self.flush()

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
                    payload = json.dumps(
                        data, sort_keys=True, separators=(",", ":")
                    ).encode("utf-8")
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

        # Finalização: pin do origin via env var.
        pinned = (os.environ.get("BRN_ORIGIN_PUBKEY") or "").strip().lower()
        if pinned and len(pinned) == 64:
            self._origin_pubkey = pinned
            log.info("[TrustNetwork] origin_pubkey pinada via env: %s…",
                     pinned[:16])
        elif pinned:
            log.warning(
                "[TrustNetwork] BRN_ORIGIN_PUBKEY inválida (len=%d, esperado 64)",
                len(pinned),
            )

        local_pinned = (os.environ.get("BRN_LOCAL_PUBKEY") or "").strip().lower()
        if local_pinned and len(local_pinned) == 64:
            self._local_pubkey = local_pinned
            log.info("[TrustNetwork] local_pubkey pinada via env: %s…",
                     local_pinned[:16])
                    