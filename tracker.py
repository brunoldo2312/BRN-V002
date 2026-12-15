"""
tracker.py — Tracker HTTP para descoberta de peers BRN (v3.1.0)
================================================================
v3.1.0 (2026-12-14) — Hardening e deploy:
  [SEC] Validação IPv4/IPv6 via `ipaddress`; rejeita loopback,
        link-local, unspecified e reserved. IPs privados (LAN/Tailscale)
        só aceitos com BRN_TRACKER_ALLOW_PRIVATE=1.
  [SEC] Rate limit usa IP real atrás de proxy confiável (BRN_TRUSTED_PROXIES),
        com ProxyFix opcional; não confia em X-Forwarded-For sem proxy.
  [SEC] Tamanho máximo do corpo (64 KiB) e teto de peers por IP anunciante.
  [NEW] Persistência JSON atômica em data/peers.json (sobrevive a restart
        em hosts efêmeros como Render free).
  [NEW] GET /version; versão exposta em /stats e na raiz.
  [NEW] Rate limit leve também em GET /peers (anti-scraping).
v3 (base):
  [FIX] Thread-safe (Lock em PEERS); cleanup thread própria; TTL por peer;
        rate limit por IP; porta 1-65535; JSON inválido → 400 explícito;
        uuid/height/work opcionais; /peers?full=1; /stats; CORS.
================================================================
"""
from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import re
import time
import json
import ipaddress
import threading
import logging
from pathlib import Path
from collections import defaultdict

__version__ = "3.1.0"
APP_SERVICE = "brn-tracker"

# ============================================================
# CONFIG
# ============================================================
PORT = int(os.environ.get("BRN_TRACKER_PORT")
           or os.environ.get("PORT", "10000"))
TTL = int(os.environ.get("BRN_TRACKER_TTL", "600"))          # 10 min
CLEANUP_INTERVAL = int(os.environ.get("BRN_TRACKER_CLEANUP", "60"))
MAX_PEERS = int(os.environ.get("BRN_TRACKER_MAX_PEERS", "5000"))
RATE_LIMIT = int(os.environ.get("BRN_TRACKER_RATE", "30"))   # req/min
RATE_WINDOW = 60
MAX_PER_IP = int(os.environ.get("BRN_TRACKER_MAX_PER_IP", "8"))
MAX_BODY_BYTES = 64 * 1024

# Tracker público rejeita IPs privados por padrão. Em rede LAN/Tailscale
# (100.64.0.0/10 etc.) rode com BRN_TRACKER_ALLOW_PRIVATE=1.
ALLOW_PRIVATE = os.environ.get("BRN_TRACKER_ALLOW_PRIVATE", "0") == "1"

DATA_FILE = Path(os.environ.get("BRN_TRACKER_DATA", "data/peers.json"))

ADDR_RE = re.compile(
    r"^("
    r"(?:\d{1,3}\.){3}\d{1,3}"                    # IPv4
    r"|"
    r"\[[0-9a-fA-F:]{2,45}\]"                     # IPv6 em brackets
    r"|"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-\.]*[a-zA-Z0-9])?"  # hostname
    r")"
    r":(\d{1,5})$"
)

# ============================================================
# APP / ESTADO
# ============================================================
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
CORS(app, resources={
    r"/*": {
        "origins": "*",
        "methods": ["GET", "POST"],
        "allow_headers": ["Content-Type"],
    }
})

_START_TS = time.time()

PEERS: dict = {}              # addr -> dict
PEERS_LOCK = threading.Lock()

_rate_buckets: dict = defaultdict(list)
_rate_lock = threading.Lock()
_rate_last_cleanup = [time.time()]

_cleanup_started = [False]
_cleanup_lock = threading.Lock()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("tracker")


# ============================================================
# PROXY CONFIÁVEL (X-Forwarded-For só se o proxy for conhecido)
# ============================================================
def _parse_trusted_proxies(raw: str):
    ips: set = set()
    nets: list = []
    for item in (raw or "").split(","):
        s = item.strip()
        if not s:
            continue
        if "/" in s:
            try:
                nets.append(ipaddress.ip_network(s, strict=False))
            except ValueError:
                log.warning("BRN_TRUSTED_PROXIES: CIDR inválido '%s'", s)
        else:
            try:
                ipaddress.ip_address(s)
                ips.add(s)
            except ValueError:
                log.warning("BRN_TRUSTED_PROXIES: IP inválido '%s'", s)
    return ips, nets


_TRUSTED_IPS, _TRUSTED_NETS = _parse_trusted_proxies(
    os.environ.get("BRN_TRUSTED_PROXIES", "")
)

if _TRUSTED_IPS or _TRUSTED_NETS:
    try:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_real_ip=1)
        log.info("ProxyFix ativo (proxies confiáveis configurados)")
    except Exception as e:
        log.warning("ProxyFix não carregado: %s", e)


def _get_client_ip() -> str:
    """IP do cliente; usa X-Forwarded-For apenas atrás de proxy confiável."""
    direct = request.remote_addr or "unknown"
    if not (_TRUSTED_IPS or _TRUSTED_NETS):
        return direct
    if direct in _TRUSTED_IPS:
        return direct
    try:
        direct_ip = ipaddress.ip_address(direct)
        if any(direct_ip in net for net in _TRUSTED_NETS):
            xff = request.headers.get("X-Forwarded-For", "")
            if xff:
                candidate = xff.split(",")[0].strip()
                try:
                    ipaddress.ip_address(candidate)
                    return candidate
                except ValueError:
                    pass
            real = request.headers.get("X-Real-IP", "").strip()
            if real:
                try:
                    ipaddress.ip_address(real)
                    return real
                except ValueError:
                    pass
    except ValueError:
        pass
    return direct


# ============================================================
# VALIDAÇÃO DE ENDEREÇO
# ============================================================
def _validar_endereco(addr: str) -> bool:
    """Valida 'host:port'. Rejeita loopback/link-local/unspecified/reserved."""
    if not addr or len(addr) > 255:
        return False
    m = ADDR_RE.match(addr)
    if not m:
        return False
    host, port_s = m.group(1), m.group(2)
    try:
        porta = int(port_s)
        if porta < 1 or porta > 65535:
            return False
    except (ValueError, IndexError):
        return False

    host_clean = host.strip("[]").lower()
    if host_clean in ("localhost", "0.0.0.0", "::", ""):
        return False

    try:
        ip = ipaddress.ip_address(host_clean)
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_reserved:
            return False
        if ip.is_private and not ALLOW_PRIVATE:
            return False
        return True
    except ValueError:
        # Hostname (DNS) — formato já validado pelo regex.
        return bool(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9\-\.]*[a-zA-Z0-9])?",
                                 host_clean))


# ============================================================
# RATE LIMIT
# ============================================================
def _rate_cleanup(now: float) -> None:
    if now - _rate_last_cleanup[0] < 300:
        return
    with _rate_lock:
        for ip in list(_rate_buckets.keys()):
            b = _rate_buckets[ip]
            if not b or (now - b[-1]) > 3600:
                del _rate_buckets[ip]
        _rate_last_cleanup[0] = now


def _rate_ok(ip: str) -> bool:
    agora = time.time()
    with _rate_lock:
        bucket = _rate_buckets[ip]
        bucket[:] = [t for t in bucket if agora - t < RATE_WINDOW]
        if len(bucket) >= RATE_LIMIT:
            return False
        bucket.append(agora)
    _rate_cleanup(agora)
    return True


# ============================================================
# PERSISTÊNCIA (snapshot JSON atômico)
# ============================================================
def _save_snapshot() -> None:
    try:
        DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = DATA_FILE.with_suffix(".tmp")
        payload = {
            "version": 1,
            "saved_ts": int(time.time()),
            "peers": PEERS,
        }
        tmp.write_text(json.dumps(payload, ensure_ascii=False),
                       encoding="utf-8")
        tmp.replace(DATA_FILE)
    except Exception as e:
        log.warning("snapshot não salvo: %s", e)


def _load_snapshot() -> None:
    if not DATA_FILE.exists():
        return
    try:
        data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
        peers = data.get("peers", {}) if isinstance(data, dict) else {}
        agora = time.time()
        carregados = 0
        for addr, entry in peers.items():
            if not isinstance(entry, dict):
                continue
            if agora - entry.get("last_seen", 0) <= TTL:
                PEERS[addr] = entry
                carregados += 1
        if carregados:
            log.info("snapshot: %d peers carregados de %s",
                     carregados, DATA_FILE)
    except Exception as e:
        log.warning("snapshot não carregado (%s): %s", DATA_FILE, e)


# ============================================================
# CLEANUP
# ============================================================
def _cleanup_loop():
    while True:
        time.sleep(CLEANUP_INTERVAL)
        try:
            agora = time.time()
            with PEERS_LOCK:
                expirados = [k for k, v in PEERS.items()
                             if agora - v["last_seen"] > TTL]
                for k in expirados:
                    del PEERS[k]
                restantes = len(PEERS)
            if expirados:
                log.info("cleanup: removidos %d peers (restam %d)",
                         len(expirados), restantes)
            if restantes:
                _save_snapshot()
        except Exception as e:
            log.error("cleanup erro: %s", e)


def _ensure_cleanup_started() -> None:
    with _cleanup_lock:
        if _cleanup_started[0]:
            return
        _cleanup_started[0] = True
    threading.Thread(target=_cleanup_loop, daemon=True,
                     name="TrackerCleanup").start()
    log.info("cleanup thread iniciada (TTL=%ds, intervalo=%ds)",
             TTL, CLEANUP_INTERVAL)


_load_snapshot()
_ensure_cleanup_started()


def _short(s: str, n: int = 8) -> str:
    if not s:
        return ""
    return s[:n] + "..." if len(s) > n else s


# ============================================================
# ROTAS
# ============================================================
@app.route("/anunciar", methods=["POST"])
def anunciar():
    ip = _get_client_ip()

    if not _rate_ok(ip):
        return jsonify({"ok": False, "msg": "rate limit"}), 429

    try:
        data = request.get_json(force=True, silent=False) or {}
    except Exception as e:
        return jsonify({"ok": False, "msg": f"JSON invalido: {e}"}), 400

    if not isinstance(data, dict):
        return jsonify({"ok": False, "msg": "body deve ser objeto JSON"}), 400

    addr = (data.get("address") or "").strip()
    if not _validar_endereco(addr):
        return jsonify({
            "ok": False,
            "msg": "address invalido (host:port publico; sem loopback/privado)",
        }), 400

    uuid = (data.get("uuid") or data.get("node_id") or "").strip()[:64]
    try:
        height = int(data.get("height") or data.get("h") or 0)
    except (TypeError, ValueError):
        height = 0
    try:
        work = int(data.get("work") or data.get("cumulative_work") or 0)
    except (TypeError, ValueError):
        work = 0

    agora = time.time()
    with PEERS_LOCK:
        if len(PEERS) >= MAX_PEERS and addr not in PEERS:
            return jsonify({"ok": False, "msg": "tracker cheio"}), 503

        entry = PEERS.get(addr)
        novo = entry is None
        if entry is None:
            # Teto de peers distintos por IP anunciante (anti-spam).
            em_uso = sum(1 for v in PEERS.values()
                         if v.get("announced_by") == ip)
            if em_uso >= MAX_PER_IP:
                return jsonify({
                    "ok": False,
                    "msg": f"limite de {MAX_PER_IP} peers por IP excedido",
                }), 429
            PEERS[addr] = {
                "last_seen":   agora,
                "first_seen":  agora,
                "hits":        1,
                "uuid":        uuid,
                "height":      height,
                "work":        work,
                "announced_by": ip,
            }
        else:
            entry["last_seen"] = agora
            entry["hits"] = entry.get("hits", 0) + 1
            entry["announced_by"] = ip
            if uuid:
                entry["uuid"] = uuid
            if height > 0:
                entry["height"] = height
            if work > 0:
                entry["work"] = work
        total = len(PEERS)

    # Persiste imediatamente quando um peer novo entra (sobrevive a crash).
    if novo:
        _save_snapshot()

    log.info("anunciar: %s uuid=%s h=%d (de %s) — total=%d",
             addr, _short(uuid) or "-", height, ip, total)

    return jsonify({"ok": True, "total": total, "ttl": TTL,
                    "server_ts": int(agora)})


@app.route("/peers", methods=["GET"])
def peers():
    ip = _get_client_ip()
    _rate_ok(ip)  # limite leve de leitura; não bloqueia client legítimo

    agora = time.time()
    with PEERS_LOCK:
        ativos = {k: dict(v) for k, v in PEERS.items()
                  if agora - v["last_seen"] <= TTL}

    full = request.args.get("full", "0") == "1"
    if full:
        peers_out = [
            {
                "address":   addr,
                "uuid":      v.get("uuid", ""),
                "height":    v.get("height", 0),
                "work":      v.get("work", 0),
                "last_seen": int(v.get("last_seen", 0)),
                "hits":      v.get("hits", 0),
            }
            for addr, v in ativos.items()
        ]
    else:
        peers_out = list(ativos.keys())

    return jsonify({
        "peers": peers_out,
        "count": len(ativos),
        "ttl": TTL,
        "server_ts": int(agora),
    })


@app.route("/stats", methods=["GET"])
def stats():
    agora = time.time()
    with PEERS_LOCK:
        total = len(PEERS)
        ativos = sum(1 for v in PEERS.values()
                     if agora - v["last_seen"] <= TTL)
    with _rate_lock:
        n_buckets = len(_rate_buckets)
    return jsonify({
        "service":          APP_SERVICE,
        "version":          __version__,
        "total_registrados": total,
        "ativos":           ativos,
        "ttl":              TTL,
        "max_peers":        MAX_PEERS,
        "max_per_ip":       MAX_PER_IP,
        "rate_limit":       RATE_LIMIT,
        "rate_buckets":     n_buckets,
        "allow_private":    ALLOW_PRIVATE,
        "uptime_s":         int(agora - _START_TS),
        "server_ts":        int(agora),
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "service": APP_SERVICE,
        "version": __version__,
        "ts": time.time(),
        "uptime_s": int(time.time() - _START_TS),
    })


@app.route("/version", methods=["GET"])
def version():
    return jsonify({
        "service": APP_SERVICE,
        "version": __version__,
        "uptime_s": int(time.time() - _START_TS),
    })


@app.route("/", methods=["GET"])
def raiz():
    agora = time.time()
    with PEERS_LOCK:
        ativos = sum(1 for v in PEERS.values()
                     if agora - v["last_seen"] <= TTL)
    return (
        f"BRN Tracker v{__version__} — {ativos} peers ativos (TTL={TTL}s)\n"
        f"Endpoints:\n"
        f"  POST /anunciar      {{\"address\": \"ip:porta\", \"uuid\": \"...\", \"height\": N}}\n"
        f"  GET  /peers         lista de strings\n"
        f"  GET  /peers?full=1  lista com metadados\n"
        f"  GET  /stats         estatísticas\n"
        f"  GET  /health        healthcheck\n"
        f"  GET  /version       versão do serviço\n"
    ), 200, {"Content-Type": "text/plain; charset=utf-8"}


# ============================================================
# MAIN (dev local; prod = gunicorn/waitress, ver Dockerfile)
# ============================================================
if __name__ == "__main__":
    log.info("BRN Tracker v%s — http://0.0.0.0:%d", __version__, PORT)
    log.info("   TTL=%ds | Cleanup=%ds | Max=%d | Max/IP=%d | Rate=%d/min | "
             "allow_private=%s",
             TTL, CLEANUP_INTERVAL, MAX_PEERS, MAX_PER_IP, RATE_LIMIT,
             ALLOW_PRIVATE)
    app.run(host="0.0.0.0", port=PORT, debug=False, threaded=True)1