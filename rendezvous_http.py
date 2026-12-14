"""rendezvous_http.py — Descoberta de peers via HTTP tracker (v1.0)
================================================================
Fala com `tracker.py` (Flask) via HTTP.

Endpoints usados:
  POST /anunciar       body {address, uuid, node_id, height, work}
  GET  /peers?full=1   retorna {peers:[{address,uuid,height,work,last_seen,hits}],...}
  GET  /health         healthcheck (opcional, chamado 1x no boot)

Compatível com trackers antigos que retornam {peers: ["ip:port"]}
ou lista simples.

Interface idêntica a RendezvousMongo:
  rdv = RendezvousHTTP(base_url="http://host:10000", tcp_port=6001,
                       node_uuid=..., on_peer=..., running_flag=...,
                       blockchain=chain)
  rdv.start()
  ...
  rdv.stop()
  rdv.status()

Env:
    BRN_HTTP_RDV_INTERVAL       default 60s
    BRN_HTTP_RDV_TTL            default 600s (janela de dedup)
    BRN_HTTP_RDV_INITIAL_DELAY  default 5s
    BRN_HTTP_RDV_TIMEOUT        default 8s
    BRN_PUBLIC_IP               (opcional — sobrescreve o IP anunciado)
"""
from __future__ import annotations

import logging
import os
import socket
import threading
import time
from typing import Callable, Optional

log = logging.getLogger("rendezvous_http")

DEFAULT_INTERVAL = int(os.environ.get("BRN_HTTP_RDV_INTERVAL", "60"))
DEFAULT_TTL_S    = int(os.environ.get("BRN_HTTP_RDV_TTL", "600"))
INITIAL_DELAY    = int(os.environ.get("BRN_HTTP_RDV_INITIAL_DELAY", "5"))
HTTP_TIMEOUT     = float(os.environ.get("BRN_HTTP_RDV_TIMEOUT", "8.0"))
UA               = "brn-node-http-rdv/1"

try:
    import requests as _requests
    _HAS_REQUESTS = True
except ImportError:
    _requests = None
    _HAS_REQUESTS = False


def _get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        try:
            s.close()
        except Exception:
            pass


def _split_addr(addr: str) -> tuple:
    """Parses 'ip:port', '[ipv6]:port' or 'host:port'. Returns (ip, port)."""
    if not addr:
        return ("", 0)
    addr = str(addr).strip()
    if addr.startswith("["):
        end = addr.find("]")
        if end > 0:
            ip = addr[1:end]
            rest = addr[end + 1:]
            if rest.startswith(":"):
                try:
                    return (ip, int(rest[1:]))
                except ValueError:
                    return ("", 0)
    if ":" in addr:
        try:
            ip, port_s = addr.rsplit(":", 1)
            return (ip, int(port_s))
        except ValueError:
            return ("", 0)
    return (addr, 0)


class RendezvousHTTP(threading.Thread):
    def __init__(self,
                 base_url: str,
                 tcp_port: int,
                 node_uuid: str,
                 on_peer: Callable[[str, int], None],
                 running_flag: Callable[[], bool],
                 ip_hint: Optional[str] = None,
                 interval: int = DEFAULT_INTERVAL,
                 ttl_s: int = DEFAULT_TTL_S,
                 blockchain=None) -> None:
        super().__init__(daemon=True, name="RendezvousHTTP")

        self.base_url = (base_url or "").strip().rstrip("/")
        self.tcp_port = int(tcp_port)
        self.node_uuid = str(node_uuid or "")
        self.on_peer = on_peer
        self.running_flag = running_flag
        self.blockchain = blockchain
        self.interval = max(5, int(interval))
        self.ttl_s = max(30, int(ttl_s))
        self.ip_hint = (ip_hint
                        or os.environ.get("BRN_PUBLIC_IP", "")
                        or _get_local_ip())

        self._stop_evt = threading.Event()
        self._seen: dict = {}
        self._seen_lock = threading.Lock()

        self._m_lock = threading.Lock()
        self._metrics = {
            "announces_ok":     0,
            "announces_fail":   0,
            "fetches_ok":       0,
            "fetches_fail":     0,
            "peers_added":      0,
            "peers_failed":     0,
            "last_ok_ts":       0.0,
            "last_fail_ts":     0.0,
            "last_error":       "",
            "last_peer_count":  0,
            "consecutive_fail": 0,
        }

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

    def _http_post_json(self, path: str, payload: dict) -> Optional[dict]:
        url = f"{self.base_url}{path}"
        if _HAS_REQUESTS:
            try:
                r = _requests.post(url, json=payload, timeout=HTTP_TIMEOUT,
                                   headers={"User-Agent": UA})
                if r.status_code >= 400:
                    return {"_error": f"HTTP {r.status_code}",
                            "_body": r.text[:200]}
                try:
                    return r.json()
                except Exception:
                    return {"_error": "resposta não-JSON",
                            "_body": r.text[:200]}
            except Exception as e:
                return {"_error": str(e)}
        try:
            import urllib.request
            import json as _json
            data = _json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url, data=data,
                headers={"Content-Type": "application/json",
                         "User-Agent": UA},
                method="POST")
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
                return _json.loads(r.read().decode("utf-8"))
        except Exception as e:
            return {"_error": str(e)}

    def _http_get_json(self, path: str) -> Optional[dict]:
        url = f"{self.base_url}{path}"
        if _HAS_REQUESTS:
            try:
                r = _requests.get(url, timeout=HTTP_TIMEOUT,
                                  headers={"User-Agent": UA})
                if r.status_code >= 400:
                    return {"_error": f"HTTP {r.status_code}",
                            "_body": r.text[:200]}
                try:
                    return r.json()
                except Exception:
                    return {"_error": "resposta não-JSON",
                            "_body": r.text[:200]}
            except Exception as e:
                return {"_error": str(e)}
        try:
            import urllib.request
            import json as _json
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
                return _json.loads(r.read().decode("utf-8"))
        except Exception as e:
            return {"_error": str(e)}

    def _announce(self) -> bool:
        if not self.base_url:
            self._set_error("base_url vazio")
            return False
        address = f"{self.ip_hint}:{self.tcp_port}"
        payload = {
            "address": address,
            "uuid":    self.node_uuid,
            "node_id": self.node_uuid,
            "height":  self._current_height(),
            "work":    self._current_work(),
        }
        resp = self._http_post_json("/anunciar", payload)
        if resp and resp.get("ok"):
            with self._m_lock:
                self._metrics["announces_ok"] += 1
            self._clear_error()
            return True
        err = ((resp or {}).get("_error")
               or (resp or {}).get("msg")
               or "resposta sem ok")
        self._set_error(f"announce: {err}")
        with self._m_lock:
            self._metrics["announces_fail"] += 1
        return False

    def _fetch_peers(self) -> list:
        resp = self._http_get_json("/peers?full=1")
        if not resp:
            self._set_error("fetch: resposta vazia")
            with self._m_lock:
                self._metrics["fetches_fail"] += 1
            return []
        if isinstance(resp, dict) and resp.get("_error"):
            self._set_error(f"fetch: {resp['_error']}")
            with self._m_lock:
                self._metrics["fetches_fail"] += 1
            return []
        peers = resp.get("peers") if isinstance(resp, dict) else None
        if peers is None:
            if isinstance(resp, list):
                peers = resp
            else:
                self._set_error("fetch: resposta sem campo 'peers'")
                with self._m_lock:
                    self._metrics["fetches_fail"] += 1
                return []
        with self._m_lock:
            self._metrics["fetches_ok"] += 1
        return peers

    def _dispatch(self, peers: list) -> int:
        added = 0
        failed = 0
        now = time.time()

        with self._seen_lock:
            if len(self._seen) > 2000:
                cutoff = now - self.ttl_s
                for k in [k for k, t in self._seen.items() if t < cutoff]:
                    del self._seen[k]

        for p in (peers or []):
            ip = ""
            port = 0
            uuid = ""

            if isinstance(p, dict):
                addr = (p.get("address") or "").strip()
                if addr:
                    ip, port = _split_addr(addr)
                else:
                    ip = str(p.get("ip", "")).strip()
                    try:
                        port = int(p.get("port", 0))
                    except (TypeError, ValueError):
                        port = 0
                uuid = str(p.get("uuid") or p.get("node_id") or "").strip()
            elif isinstance(p, str):
                ip, port = _split_addr(p)
            else:
                continue

            if not ip or port <= 0:
                continue
            if uuid and uuid == self.node_uuid:
                continue
            if ip == self.ip_hint and port == self.tcp_port:
                continue

            key = f"{ip}:{port}"
            with self._seen_lock:
                last = self._seen.get(key)
                if last is not None and (now - last) < self.ttl_s:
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

        if failed:
            with self._m_lock:
                self._metrics["peers_failed"] += failed
        return added

    def run(self) -> None:
        if not self.base_url:
            log.warning("RendezvousHTTP: base_url vazio — não inicia")
            return

        log.info("RendezvousHTTP ativo (url=%s interval=%ds ttl=%ds ip=%s)",
                 self.base_url, self.interval, self.ttl_s, self.ip_hint)

        if self._stop_evt.wait(INITIAL_DELAY):
            return

        try:
            h = self._http_get_json("/health")
            if isinstance(h, dict) and h.get("ok"):
                log.info("RendezvousHTTP: tracker OK (uptime=%ss)",
                         h.get("uptime_s", "?"))
            elif isinstance(h, dict) and h.get("_error"):
                log.warning("RendezvousHTTP: tracker indisponível: %s",
                            h.get("_error"))
        except Exception:
            pass

        while self.running_flag() and not self._stop_evt.is_set():
            try:
                ok = self._announce()
                if ok:
                    peers = self._fetch_peers()
                    with self._m_lock:
                        self._metrics["last_peer_count"] = len(peers)
                    n = self._dispatch(peers)
                    if n > 0:
                        with self._m_lock:
                            self._metrics["peers_added"] += n
                        log.info("rendezvous-HTTP: +%d peer(s) novos (total=%d)",
                                 n, len(peers))
            except Exception as e:
                log.warning("RendezvousHTTP loop: %s", e)
                self._set_error(str(e))

            with self._m_lock:
                fails = self._metrics["consecutive_fail"]
            wait = self.interval if fails == 0 else min(self.interval * 2, 600)
            if self._stop_evt.wait(wait):
                break

        log.info("RendezvousHTTP encerrado")

    def stop(self, wait: bool = True, timeout: float = 5.0) -> None:
        self._stop_evt.set()
        if wait and self.is_alive():
            self.join(timeout=timeout)

    def status(self) -> dict:
        with self._m_lock:
            m = dict(self._metrics)
        now = time.time()
        return {
            "backend":           "http",
            "base_url":          self.base_url,
            "interval_s":        self.interval,
            "ttl_s":             self.ttl_s,
            "ip_hint":           self.ip_hint,
            "running":           self.is_alive() and not self._stop_evt.is_set(),
            "announces_ok":      m["announces_ok"],
            "announces_fail":    m["announces_fail"],
            "fetches_ok":        m["fetches_ok"],
            "fetches_fail":      m["fetches_fail"],
            "peers_added":       m["peers_added"],
            "peers_failed":      m["peers_failed"],
            "last_peer_count":   m["last_peer_count"],
            "consecutive_fail":  m["consecutive_fail"],
            "last_ok_ago_s":     (int(now - m["last_ok_ts"])
                                  if m["last_ok_ts"] else None),
            "last_fail_ago_s":   (int(now - m["last_fail_ts"])
                                  if m["last_fail_ts"] else None),
            "last_error":        m["last_error"],
        }

    def force_announce(self) -> bool:
        return self._announce()

    def list_remote_peers(self) -> list:
        return self._fetch_peers()


if __name__ == "__main__":
    import json
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    print("Teste dry-run do RendezvousHTTP (sem tracker real)")
    received = []
    stop_flag = [False]

    rdv = RendezvousHTTP(
        base_url="http://127.0.0.1:10000",
        tcp_port=6001,
        node_uuid="abc123def456",
        on_peer=lambda ip, port: received.append((ip, port)),
        running_flag=lambda: not stop_flag[0],
        blockchain=None,
    )
    print(f"  base_url: {rdv.base_url}")
    print(f"  ip_hint:  {rdv.ip_hint}")
    print(f"  interval: {rdv.interval}s  ttl: {rdv.ttl_s}s")

    fake_peers = [
        {"address": "10.0.0.1:6001", "uuid": "p1"},
        {"address": "10.0.0.2:6001", "uuid": "p2"},
        {"ip": "10.0.0.3", "port": 6001, "uuid": "p3"},
        "10.0.0.4:6001",
        "[::1]:6001",
        {"address": "abc123def456:9999", "uuid": "abc123def456"},  # self
    ]
    n = rdv._dispatch(fake_peers)
    print(f"  dispatch: +{n} peer(s) (esperado 5; filtrou self)")
    print(f"  recebidos: {received}")
    print(f"  status: {json.dumps(rdv.status(), ensure_ascii=False)}")
    print("OK")
