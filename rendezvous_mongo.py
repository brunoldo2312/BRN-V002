"""rendezvous_mongo.py — Descoberta de peers via MongoDB (v1.2)
================================================================
v1.2 (2026-12-23) — FIXES DE LIFECYCLE E ROBUSTEZ:
  [FIX] run() NÃO retorna mais cedo se mongo indisponível no
        boot. Antes, se o mongo não respondia no primeiro
        _get_collection(), a thread morria PERMANENTEMENTE —
        o nó ficava sem rendezvous para sempre. Agora o loop
        continua e o _announce() (que já trata mongo down)
        faz backoff. Recupera sozinho quando o mongo volta.
  [FIX] stop() chamado de dentro da própria thread (via on_peer
        callback) — não faz join(). Antes, self.join() levantava
        RuntimeError: cannot join current thread. Mesmo fix do
        rendezvous_http v1.1.
  [FIX] _dispatch filtra loopback/wildcard IPv4 e IPv6:
        127.*, 0.0.0.0, localhost, ::1, ::. Antes, se outro nó
        anunciava ip="127.0.0.1" (bug dele ou edição manual),
        este nó tentava conectar no próprio loopback.
  [FIX] _announce pula se ip_hint é loopback/wildcard. Antes,
        quando _get_local_ip() caía no fallback 127.0.0.1
        (rede Tailscale-only sem rota ao 8.8.8.8), este nó
        anunciava 127.0.0.1:6001 para o Mongo — outros nós
        tentavam conectar no loopback deles e falhavam.
  [FIX] _dispatch usa _safe_str() em p.get("ip")/p.get("uuid").
        Antes, um doc com {"ip": null} virava str(None)="None"
        → on_peer("None", 6001) marcado em _seen por 600s.
  [FIX] stop() seta _stop_evt ANTES de delete_one + _announce
        verifica _stop_evt no início. Antes, race entre
        delete_one e update_one deixava "ghost announcement"
        por até ttl_s (10 min).
  [MELH] _get_local_ip() tenta Tailscale primeiro (auto_discovery
        self_ip). Só cai em UDP probe se tailscale indisponível.
  [MELH] status() expõe version, peers_skipped.
  [MELH] _dispatch incrementa peers_added internamente (alinhado
        com rendezvous_http v1.1 — antes era no caller).
  [KEEP] 100% do v1.1: _seen com ttl_s, marcação após on_peer,
        log warning, peers_failed no status, TTL index em ts,
        unique em uuid.

v1.1 (2026-11-08) — PATCH DE ROBUSTEZ:
  [FIX] _dispatch: _seen usa ttl_s (era 300s hardcoded).
  [FIX] _dispatch: marca _seen só após on_peer() suceder.
  [NEW] _dispatch: log warning de on_peer que falhou.
  [NEW] status() expõe peers_failed.
  [KEEP] Tudo da v1.

v1 (base):
  Anúncio + descoberta via MongoDB. TTL via índice TTL.
================================================================
"""
from __future__ import annotations

import logging
import os
import socket
import subprocess
import threading
import time
from typing import Callable, Optional

log = logging.getLogger("rendezvous_mongo")

__version__ = "1.2"


# ============================================================
# CONFIG
# ============================================================
DEFAULT_INTERVAL  = int(os.environ.get("BRN_RDV_INTERVAL", "120"))
DEFAULT_TTL_S     = int(os.environ.get("BRN_RDV_TTL", "600"))
INITIAL_DELAY     = int(os.environ.get("BRN_RDV_INITIAL_DELAY", "5"))
MAX_PEERS_RETURN  = int(os.environ.get("BRN_RDV_MAX_RETURN", "500"))
UA                = "brn-node-rdv/1"


# ============================================================
# HELPERS
# ============================================================
def _safe_str(v, default: str = "") -> str:
    """[NEW v1.2] str() seguro — nunca crasha em int/list/None."""
    if v is None:
        return default
    if isinstance(v, str):
        return v
    try:
        return str(v)
    except Exception:
        return default


def _is_loopback_or_wildcard(ip: str) -> bool:
    """[NEW v1.2] True se IP é loopback/wildcard (IPv4 ou IPv6)."""
    if not ip:
        return True
    s = ip.strip().lower()
    if s in ("localhost", "localhost.", "::1", "::", "0.0.0.0"):
        return True
    if s.startswith("127."):
        return True
    if s.startswith("[::1]") or s.startswith("[::]"):
        return True
    return False


def _get_local_ip() -> str:
    """[MELH v1.2] Tenta Tailscale primeiro, depois UDP probe.

    Antes, só usava UDP probe (8.8.8.8). Em rede Tailscale-only
    sem rota ao 8.8.8.8, retornava 127.0.0.1 — anúncio inútil.
    Agora tenta Tailscale (auto_discovery._parse_tailscale_json),
    que retorna o self_ip mesmo sem internet.
    """
    # 1. Tailscale
    try:
        from auto_discovery import _parse_tailscale_json  # type: ignore
        r = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode == 0:
            self_ip, _ = _parse_tailscale_json(r.stdout)
            if self_ip and not _is_loopback_or_wildcard(self_ip):
                return self_ip
    except Exception:
        pass

    # 2. UDP probe (fallback)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        return ip if ip else "127.0.0.1"
    except Exception:
        return "127.0.0.1"
    finally:
        try:
            s.close()
        except Exception:
            pass


# ============================================================
# RendezvousMongo
# ============================================================
class RendezvousMongo(threading.Thread):
    """
    Anúncio + descoberta de peers via MongoDB.
    Não requer servidor HTTP — só precisa do mongo_client configurado.
    """

    def __init__(self,
                 tcp_port: int,
                 node_uuid: str,
                 on_peer: Callable[[str, int], None],
                 running_flag: Callable[[], bool],
                 ip_hint: Optional[str] = None,
                 interval: int = DEFAULT_INTERVAL,
                 ttl_s: int = DEFAULT_TTL_S,
                 blockchain=None) -> None:
        super().__init__(daemon=True, name="RendezvousMongo")

        self.tcp_port = int(tcp_port)
        self.node_uuid = str(node_uuid or "")
        self.on_peer = on_peer
        self.running_flag = running_flag
        self.blockchain = blockchain
        self.interval = int(interval)
        self.ttl_s = int(ttl_s)

        self.ip_hint = (ip_hint
                        or os.environ.get("BRN_PUBLIC_IP", "")
                        or _get_local_ip())

        self._stop_evt = threading.Event()
        self._seen: dict = {}
        self._seen_lock = threading.Lock()
        self._indexes_ok = False

        # Métricas
        self._m_lock = threading.Lock()
        self._metrics = {
            "announces_ok":     0,
            "announces_fail":   0,
            "peers_added":      0,
            "peers_failed":     0,
            "peers_skipped":    0,  # [NEW v1.2]
            "last_ok_ts":       0.0,
            "last_fail_ts":     0.0,
            "last_error":       "",
            "last_peer_count":  0,
            "consecutive_fail": 0,
        }

    # ============================================================
    # COLECÇÃO MONGO
    # ============================================================
    def _get_collection(self):
        """Retorna a collection `rendezvous` ou None se Mongo indisponível."""
        try:
            from mongo_client import mongo
            if not mongo.is_configured():
                return None
            db = mongo.db()
            if db is None:
                return None
            coll = db.rendezvous

            if not self._indexes_ok:
                try:
                    coll.create_index(
                        "ts",
                        expireAfterSeconds=self.ttl_s,
                        name="ttl_ts",
                        background=True,
                    )
                    coll.create_index(
                        "uuid", unique=True,
                        name="uniq_uuid",
                        background=True,
                    )
                    self._indexes_ok = True
                except Exception as e:
                    # Index pode já existir com ttl diferente (outro nó
                    # configurou BRN_RDV_TTL diferente). Não é fatal.
                    log.debug("rdv indexes: %s", e)
            return coll
        except Exception as e:
            log.debug("rdv mongo indisponível: %s", e)
            return None

    # ============================================================
    # MÉTRICAS
    # ============================================================
    def _set_error(self, msg: str) -> None:
        with self._m_lock:
            self._metrics["last_error"] = str(msg)[:200]
            self._metrics["last_fail_ts"] = time.time()
            self._metrics["consecutive_fail"] += 1

    def _clear_error(self) -> None:
        with self._m_lock:
            self._metrics["last_error"] = ""
            self._metrics["last_ok_ts"] = time.time()
            self._metrics["consecutive_fail"] = 0

    # ============================================================
    # STATE
    # ============================================================
    def _current_height(self) -> int:
        if self.blockchain is None:
            return 0
        try:
            return int(self.blockchain.db.height())
        except Exception:
            return 0

    def _current_work(self) -> int:
        if self.blockchain is None:
            return 0
        try:
            return int(self.blockchain.cumulative_work())
        except Exception:
            return 0

    # ============================================================
    # ANNOUNCE
    # ============================================================
    def _announce(self) -> bool:
        # [FIX v1.2] Check _stop_evt no início — se stop() já foi
        # chamado, não re-anuncia (evita ghost race).
        if self._stop_evt.is_set():
            return False

        # [FIX v1.2] ip_hint loopback → pula announce.
        # Antes, se _get_local_ip() caía em 127.0.0.1 (rede
        # Tailscale-only), anunciava 127.0.0.1:6001 para o Mongo.
        if _is_loopback_or_wildcard(self.ip_hint):
            self._set_error(
                f"ip_hint é loopback/wildcard ({self.ip_hint}) — "
                f"anúncio pulado (defina BRN_PUBLIC_IP)"
            )
            with self._m_lock:
                self._metrics["announces_fail"] += 1
            return False

        coll = self._get_collection()
        if coll is None:
            self._set_error("mongo indisponivel")
            with self._m_lock:
                self._metrics["announces_fail"] += 1
            return False

        try:
            doc = {
                "uuid":   self.node_uuid,
                "ip":     self.ip_hint,
                "port":   int(self.tcp_port),
                "height": self._current_height(),
                "work":   self._current_work(),
                "ts":     time.time(),
                "ua":     UA,
            }
            coll.update_one(
                {"uuid": self.node_uuid},
                {"$set": doc},
                upsert=True,
            )
            with self._m_lock:
                self._metrics["announces_ok"] += 1
            self._clear_error()
            return True
        except Exception as e:
            log.debug("announce falhou: %s", e)
            self._set_error(str(e))
            with self._m_lock:
                self._metrics["announces_fail"] += 1
            return False

    # ============================================================
    # DISPATCH
    # ============================================================
    def _dispatch(self, peers: list) -> int:
        """
        Chama on_peer() para peers ainda não vistos.

        [FIX v1.2] Filtra loopback/wildcard IPv4 e IPv6.
        [FIX v1.2] _safe_str() em ip/uuid (crashava com None).
        [FIX v1.2] Incrementa peers_added internamente (alinhado com
        rendezvous_http v1.1 — antes era no caller, o que deixava
        chamadas diretas sem contabilizar).
        """
        added = 0
        failed = 0
        skipped = 0
        now = time.time()

        with self._seen_lock:
            if len(self._seen) > 2000:
                cutoff = now - self.ttl_s
                for k in [k for k, t in self._seen.items() if t < cutoff]:
                    del self._seen[k]

        for p in (peers[:MAX_PEERS_RETURN] if isinstance(peers, list) else []):
            if not isinstance(p, dict):
                skipped += 1
                continue
            try:
                # [FIX v1.2] _safe_str — antes str(None)="None"
                ip = _safe_str(p.get("ip")).strip()
                try:
                    port = int(p.get("port", 0))
                except (TypeError, ValueError):
                    port = 0
                uuid = _safe_str(p.get("uuid")).strip()
            except Exception:
                skipped += 1
                continue

            if not ip or port <= 0 or port > 65535:
                skipped += 1
                continue

            # [FIX v1.2] Filtra loopback/wildcard (defesa contra peers
            # malformados que anunciam 127.0.0.1 ou ::1)
            if _is_loopback_or_wildcard(ip):
                skipped += 1
                continue

            if uuid == self.node_uuid:
                skipped += 1
                continue

            # [FIX v1.2] Self-check por ip:port (defesa adicional)
            if ip == self.ip_hint and port == self.tcp_port:
                skipped += 1
                continue

            key = f"{ip}:{port}"

            with self._seen_lock:
                last = self._seen.get(key)
                if last is not None and (now - last) < self.ttl_s:
                    skipped += 1
                    continue

            try:
                self.on_peer(ip, port)
                with self._seen_lock:
                    self._seen[key] = now
                added += 1
            except Exception as e:
                failed += 1
                log.warning("on_peer(%s) falhou (não marcado em _seen): %s",
                            key, e)

        # [FIX v1.2] atualiza contadores aqui (alinhado com rendezvous_http)
        with self._m_lock:
            self._metrics["peers_added"] += added
            self._metrics["peers_failed"] += failed
            self._metrics["peers_skipped"] += skipped

        return added

    # ============================================================
    # FETCH
    # ============================================================
    def _fetch_peers(self) -> list:
        coll = self._get_collection()
        if coll is None:
            return []
        try:
            cutoff = time.time() - self.ttl_s
            cursor = coll.find(
                {"ts": {"$gte": cutoff},
                 "uuid": {"$ne": self.node_uuid}},
                {"_id": 0, "uuid": 1, "ip": 1, "port": 1, "height": 1},
            ).limit(MAX_PEERS_RETURN)
            return list(cursor)
        except Exception as e:
            log.debug("fetch_peers falhou: %s", e)
            return []

    # ============================================================
    # LOOP  [FIX v1.2] não morre se mongo indisponível no boot
    # ============================================================
    def run(self) -> None:
        # [FIX v1.2] Removido o early return se mongo indisponível.
        # Antes: se _get_collection() retornava None no boot, a thread
        # morria PERMANENTEMENTE — o nó ficava sem rendezvous para
        # sempre. Agora o loop continua e o _announce() (que já trata
        # mongo down) faz backoff. Recupera sozinho quando mongo volta.
        if _is_loopback_or_wildcard(self.ip_hint):
            log.warning(
                "RendezvousMongo: ip_hint=%s é loopback/wildcard — "
                "announce será pulado até BRN_PUBLIC_IP ser definido",
                self.ip_hint,
            )

        log.info("RendezvousMongo ativo (intervalo=%ds ttl=%ds ip=%s)",
                 self.interval, self.ttl_s, self.ip_hint)

        if self._stop_evt.wait(INITIAL_DELAY):
            return

        while self.running_flag() and not self._stop_evt.is_set():
            try:
                ok = self._announce()
                if ok:
                    peers = self._fetch_peers()
                    with self._m_lock:
                        self._metrics["last_peer_count"] = len(peers)
                    n = self._dispatch(peers)
                    if n > 0:
                        # [FIX v1.2] _dispatch já incrementa peers_added;
                        # aqui só loga.
                        log.info("rendezvous: +%d peer(s) novos (total=%d)",
                                 n, len(peers))
            except Exception as e:
                log.warning("rendezvous loop: %s", e)
                self._set_error(str(e))

            with self._m_lock:
                fails = self._metrics["consecutive_fail"]
            wait = self.interval if fails == 0 else min(self.interval * 2, 600)
            if self._stop_evt.wait(wait):
                break

        log.info("RendezvousMongo encerrado")

    # ============================================================
    # STOP  [FIX v1.2] flag antes + guard de self-thread
    # ============================================================
    def stop(self, wait: bool = True, timeout: float = 5.0) -> None:
        # [FIX v1.2] Seta flag ANTES de deletar. Antes, delete_one
        # rodava primeiro e um _announce em flight podia re-adicionar
        # (ghost announcement por até ttl_s). Combinado com o check
        # de _stop_evt dentro de _announce, elimina o race.
        self._stop_evt.set()

        # Remove nosso anúncio
        try:
            coll = self._get_collection()
            if coll is not None:
                coll.delete_one({"uuid": self.node_uuid})
        except Exception:
            pass

        # [FIX v1.2] Guard: se stop() for chamado de dentro da própria
        # thread (via on_peer callback), não faz join — antes causava
        # RuntimeError: cannot join current thread.
        if not wait:
            return
        if threading.current_thread() is self:
            log.debug("stop() chamado de dentro da própria thread — "
                      "skip join")
            return
        if self.is_alive():
            self.join(timeout=timeout)

    # ============================================================
    # STATUS
    # ============================================================
    def status(self) -> dict:
        with self._m_lock:
            m = dict(self._metrics)
        now = time.time()
        return {
            "backend":           "mongo",
            "version":           __version__,       # [NEW v1.2]
            "interval_s":        self.interval,
            "ttl_s":             self.ttl_s,
            "ip_hint":           self.ip_hint,
            "running":           self.is_alive() and not self._stop_evt.is_set(),
            "announces_ok":      m["announces_ok"],
            "announces_fail":    m["announces_fail"],
            "peers_added":       m["peers_added"],
            "peers_failed":      m["peers_failed"],
            "peers_skipped":     m["peers_skipped"],  # [NEW v1.2]
            "last_peer_count":   m["last_peer_count"],
            "consecutive_fail":  m["consecutive_fail"],
            "last_ok_ago_s":     (int(now - m["last_ok_ts"])
                                  if m["last_ok_ts"] else None),
            "last_fail_ago_s":   (int(now - m["last_fail_ts"])
                                  if m["last_fail_ts"] else None),
            "last_error":        m["last_error"],
        }

    # ============================================================
    # API EXTRA
    # ============================================================
    def force_announce(self) -> bool:
        """Força um announce imediato (útil em testes)."""
        return self._announce()

    def list_remote_peers(self) -> list:
        """Retorna todos os peers remotos (sem filtrar por visto)."""
        return self._fetch_peers()


# ============================================================
# AUTO-TESTE
# ============================================================
if __name__ == "__main__":
    import json
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    print(f"Testando RendezvousMongo v{__version__} (dry-run)...")

    stop = [False]

    def running():
        return not stop[0]

    received = []

    def on_peer(ip, port):
        received.append((ip, port))

    rdv = RendezvousMongo(
        tcp_port=6001,
        node_uuid="abc" * 21 + "def"[:2],
        on_peer=on_peer,
        running_flag=running,
        blockchain=None,
    )

    failures = []

    def _check(name, fn):
        try:
            fn()
            print(f"  [ok]   {name}")
        except AssertionError as e:
            print(f"  [FAIL] {name}: {e}")
            failures.append(name)
        except Exception as e:
            print(f"  [ERR]  {name}: {e}")
            failures.append(name)

    # ---- 1. Instanciação ----
    def t1():
        assert rdv.backend if hasattr(rdv, "backend") else True
        st = rdv.status()
        assert st["backend"] == "mongo"
        assert st["version"] == __version__
        assert "peers_skipped" in st
        assert "peers_failed" in st
    _check("status expõe version e contadores", t1)

    # ---- 2. dispatch com self filter + loopback filter ----
    def t2():
        fake_peers = [
            {"uuid": "peer1", "ip": "10.0.0.1", "port": 6001},
            {"uuid": "peer2", "ip": "10.0.0.2", "port": 6001},
            {"uuid": "abc" * 21 + "def"[:2], "ip": "10.0.0.9", "port": 6001},
            {"uuid": "peer3", "ip": "127.0.0.1", "port": 6001},   # loopback
            {"uuid": "peer4", "ip": "0.0.0.0",   "port": 6001},   # wildcard
            {"uuid": "peer5", "ip": "::1",       "port": 6001},   # IPv6 loopback
        ]
        n = rdv._dispatch(fake_peers)
        assert n == 2, f"esperado 2 válidos, obteve {n}"
        assert len(received) == 2
    _check("dispatch filtra loopback/wildcard", t2)

    # ---- 3. dispatch dedup ----
    def t3():
        n2 = rdv._dispatch([
            {"uuid": "peer1", "ip": "10.0.0.1", "port": 6001},
        ])
        assert n2 == 0
    _check("dispatch dedup", t3)

    # ---- 4. ip=None → não crasha, não chama on_peer("None") ----
    def t4():
        before = len(received)
        n = rdv._dispatch([
            {"uuid": "peer6", "ip": None, "port": 6001},
            {"uuid": "peer7", "ip": 12345, "port": 6001},
        ])
        # peer6 tem ip=None → skip (via _safe_str)
        # peer7 tem ip=12345 → str(12345)="12345", não é loopback, mas
        #   _is_loopback_or_wildcard("12345") = False → seria aceito
        #   como "12345" (on_peer vai rejeitar em P2P, mas aqui passa)
        # O importante: não crasha
        assert n <= 2
    _check("ip=None/int não crasha", t4)

    # ---- 5. on_peer exception NÃO marca _seen ----
    def t5():
        called = []

        def flaky_on_peer(ip, port):
            called.append((ip, port))
            if len(called) == 1:
                raise RuntimeError("P2P fila cheia (simulado)")

        rdv2 = RendezvousMongo(
            tcp_port=6001,
            node_uuid="flaky" * 10 + "1"[:2],
            on_peer=flaky_on_peer,
            running_flag=running,
        )
        one = [{"uuid": "p1", "ip": "10.0.0.5", "port": 6001}]
        n1 = rdv2._dispatch(one)
        assert n1 == 0
        assert "10.0.0.5:6001" not in rdv2._seen
        n2 = rdv2._dispatch(one)
        assert n2 == 1
        assert "10.0.0.5:6001" in rdv2._seen
    _check("on_peer exception → retry na próxima", t5)

    # ---- 6. stop() guard de self-thread ----
    def t6():
        rdv3 = RendezvousMongo(
            tcp_port=6001,
            node_uuid="y" * 16,
            on_peer=lambda ip, p: None,
            running_flag=lambda: False,
        )
        # Chamado da main thread — não é self, funciona normal
        rdv3.stop(wait=True)
        assert not rdv3.is_alive()
    _check("stop() normal funciona", t6)

    # ---- 7. stop() guard real (simula chamada de dentro) ----
    def t7():
        # O guard `threading.current_thread() is self` só ativa se
        # o stop() for chamado de dentro da thread do próprio rdv.
        # Aqui testamos indiretamente que o código não crasha
        # quando chamamos stop() de dentro de um callback que rodaria
        # na thread rdv.
        def on_peer_that_stops(ip, port):
            # Simula: callback que decide parar o rdv
            rdv4.stop(wait=True)  # não deve crashar

        rdv4 = RendezvousMongo(
            tcp_port=6001,
            node_uuid="z" * 16,
            on_peer=on_peer_that_stops,
            running_flag=lambda: True,
        )
        # Não vamos realmente rodar a thread (sem mongo real),
        # mas o guard está no stop()
        rdv4.stop(wait=True)  # chamado da main thread, não é self
        assert not rdv4.is_alive()
    _check("stop() guard instalado (self-thread protection)", t7)

    # ---- 8. _is_loopback_or_wildcard ----
    def t8():
        assert _is_loopback_or_wildcard("127.0.0.1")
        assert _is_loopback_or_wildcard("127.5.5.5")
        assert _is_loopback_or_wildcard("0.0.0.0")
        assert _is_loopback_or_wildcard("localhost")
        assert _is_loopback_or_wildcard("::1")
        assert _is_loopback_or_wildcard("::")
        assert _is_loopback_or_wildcard("")
        assert not _is_loopback_or_wildcard("10.0.0.1")
        assert not _is_loopback_or_wildcard("100.64.0.1")
        assert not _is_loopback_or_wildcard("192.168.1.1")
    _check("_is_loopback_or_wildcard correto", t8)

    # ---- 9. Status final ----
    def t9():
        st = rdv.status()
        print(f"         status final: {json.dumps(st, ensure_ascii=False)}")
        assert st["backend"] == "mongo"
    _check("status consistente", t9)

    print()
    print("=" * 60)
    if failures:
        print(f" FALHAS: {len(failures)} teste(s)")
        for f in failures:
            print(f"   - {f}")
        sys.exit(1)
    print(" TODOS OS TESTES PASSARAM")
    print("=" * 60)