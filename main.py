"""main.py — Entrypoint do nó BRN (v13.9.34)
================================================================
v13.9.34 (2027-01-01) — SHUTDOWN E GUARD DE ENV:
  [FIX CRÍTICO] _shutdown(): adicionado os._exit(0) no fim (removido
        por engano no v13.9.33). Sem isso, SIGTERM durante o GUI
        (webview.start() bloqueia o main thread) fazia o signal
        handler retornar para dentro do webview — o processo NÃO
        saía até o usuário fechar a janela manualmente. systemd
        stop travava 90s e caía em SIGKILL (WAL não flushed, trust
        não persistido). Regressão do v13.9.32.
  [FIX] _shutdown(): logging.shutdown() antes do os._exit(0) —
        os._exit pula atexit handlers; sem flush, logs em buffer
        podem ser perdidos.
  [FIX] _peer_healer_loop: parse de BRN_PEER_HTTP_PORT/BRN_WEB_PORT
        agora tem try/except + validação de range. Antes, typo
        ("abc") no .env crashava a thread Peer-Healer silenciosamente
        no startup (sem log explicando).
  [KEEP] 100% do v13.9.33: _STATE_LOCK, _read_json_peers,
        env port no healer, Wallet instance em _install_sk_local_only,
        res-is-False check em _ensure_local_validator_promoted,
        os._exit via atexit fix do v13.9.32.

v13.9.33 (2027-01-01) — ROBUSTEZ DE SK, HEALER E SHUTDOWN:
  [FIX] _install_sk_local_only(): instancia Wallet quando disponível
        antes de passar para chain.set_local_validator_sk().
  [FIX] _peer_healer_loop(): porta HTTP configurável via env.
  [FIX] _shutdown(): sinaliza _stop_bg, persiste TrustNetwork e
        fecha DB antes de sair.
  [KEEP] 100% do v13.9.32.

v13.9.32 (2026-12-23) — COMPAT COM auto_discovery v2.1:
  [FIX] _read_all_peer_sources(): reconhece peers_discovered.json
        em formato dict novo {"peers": [...], "active": [...], "ts": ...}.
  [NEW] --with-monitor: propaga para app_wallet_v3.launch_gui.
  [KEEP] 100% do v13.9.31.

v13.9.31 (2026-12-23) — INTEGRAÇÃO OPCIONAL DE MÓDULOS CLI:
  [NEW] _verify_reorg_integration(), _validator_diagnostics_loop(),
        _sync_global_fallback_loop().

v13.9.30 (2026-12-23) — AUTO-PROMOTE SK + PEER DISCOVERY MULTI-SOURCE:
  [NEW] _ensure_local_validator_promoted(), _read_all_peer_sources(),
        --auto-mine, _peer_healer_loop fallback HTTP.
================================================================
"""
from __future__ import annotations

__version__ = "13.9.34"

import argparse
import hashlib
import json
import logging
import os
import secrets
import signal
import sqlite3
import sys
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

try:
    from version import VERSION, BUILD_DATE
except ImportError:
    VERSION = "13.9.34"
    BUILD_DATE = "2027-01-01"

try:
    from isolation_detector import IsolationDetector
    _HAS_ISOLATION = True
except ImportError:
    IsolationDetector = None
    _HAS_ISOLATION = False

try:
    import wallet_integrator as _wi
    _HAS_WI = True
except ImportError:
    _wi = None
    _HAS_WI = False

try:
    import requests as _requests
    _HAS_REQUESTS = True
except ImportError:
    _requests = None
    _HAS_REQUESTS = False

try:
    from wallet import Wallet as _Wallet
    _HAS_WALLET = True
except ImportError:
    _Wallet = None
    _HAS_WALLET = False


SK_VALIDATION_STATE = {
    "checked": False, "ok": False, "error": "", "source": "",
    "address_configured": "", "address_derived": "",
    "pubkey_configured": "", "pubkey_derived": "",
    "origin_online": None, "auto_mine_status": "idle", "gui_wallet_source": "",
    "local_height": -1,
    "fast_sync_active": False,
    "fast_sync_until": 0,
    "validators_ready": False,
    "validators_reason": "",
    "validators_detail": {},
}

HTTP_SYNC_PROGRESS = {
    "syncing": False, "local_height": -1,
    "target_height": 0, "percent": 0.0, "best_peer": "",
}

_STATE_LOCK = threading.RLock()


def _update_sk_state(**kwargs) -> None:
    with _STATE_LOCK:
        SK_VALIDATION_STATE.update(kwargs)


def _update_sync_state(**kwargs) -> None:
    with _STATE_LOCK:
        HTTP_SYNC_PROGRESS.update(kwargs)


def parse_args():
    p = argparse.ArgumentParser(prog="main.py")
    p.add_argument("--headless", action="store_true")
    p.add_argument("--no-gui", action="store_true")
    p.add_argument("--web", action="store_true")
    p.add_argument("--open-browser", action="store_true")
    p.add_argument("--client-mode", action="store_true")
    p.add_argument("--origem", action="store_true")
    p.add_argument("--no-pool-client", action="store_true")
    p.add_argument("--no-auto-config", action="store_true")
    p.add_argument("--no-interactive", action="store_true")
    p.add_argument("--no-p2p", action="store_true")
    p.add_argument("--no-explorer", action="store_true")
    p.add_argument("--auto-mine", action="store_true",
                   help="Força auto-mine mesmo sem ser origin")
    p.add_argument("--db", metavar="PATH", default=None)
    p.add_argument("--web-port", type=int, default=None)
    p.add_argument("--p2p-port", type=int, default=None)
    p.add_argument("--version", action="store_true")
    p.add_argument("--skip-verify", action="store_true")
    p.add_argument("--force-http-resync", action="store_true")
    p.add_argument("--fast-sync-until", type=int, default=None)
    p.add_argument("--no-fast-sync", action="store_true")
    p.add_argument("--with-monitor", action="store_true",
                   help="Com pywebview: abre monitor.html em janela extra")
    return p.parse_args()


def _load_env_file():
    env_file = BASE_DIR / "brn_network.env"
    if not env_file.exists():
        return 0
    loaded = 0
    try:
        text = env_file.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v
            loaded += 1
    return loaded


def _read_json_peers(path: Path) -> list:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [str(x).strip() for x in data if str(x).strip()]
        if isinstance(data, dict):
            peers = data.get("peers")
            if isinstance(peers, list):
                return [str(x).strip() for x in peers if str(x).strip()]
            out = []
            for k in data.keys():
                if isinstance(k, str) and (k[0].isdigit() or k.startswith("http")):
                    out.append(k.strip())
            return out
    except Exception:
        pass
    return []


def _read_bootstrap_json() -> str:
    peers = _read_json_peers(BASE_DIR / "bootstrap_peers.json")
    return ",".join(peers)


def _setup_logging(level: str = "INFO") -> logging.Logger:
    try:
        from brn_logger import setup_logger, get_logger
        setup_logger(level=level, quiet=False)
        lg = get_logger("main")
        if lg is not None:
            return lg
    except Exception:
        pass
    try:
        logging.basicConfig(
            level=getattr(logging, level, logging.INFO),
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        )
    except Exception:
        pass
    return logging.getLogger("main")


# ============================================================
# FAST-SYNC
# ============================================================
def _get_current_db_height(db_path: str) -> int:
    if not os.path.isabs(db_path):
        db_path = str(BASE_DIR / db_path)
    if not os.path.exists(db_path):
        return -1
    try:
        conn = sqlite3.connect(db_path, timeout=5)
        try:
            row = conn.execute("SELECT MAX(height) FROM blocks").fetchone()
            return int(row[0]) if row and row[0] is not None else -1
        finally:
            conn.close()
    except Exception:
        return -1


def _resolve_fast_sync_until(args) -> int:
    if getattr(args, "no_fast_sync", False):
        return 0
    if getattr(args, "fast_sync_until", None) is not None:
        try:
            return max(0, int(args.fast_sync_until))
        except (ValueError, TypeError):
            pass
    try:
        return max(0, int(os.environ.get("BRN_FAST_SYNC_UNTIL", "4084")))
    except (ValueError, TypeError):
        return 4084


def _maybe_enable_fast_sync(fast_sync_until: int, args) -> None:
    log = logging.getLogger("main")
    os.environ["BRN_FAST_SYNC_UNTIL"] = str(fast_sync_until)

    if getattr(args, "no_fast_sync", False):
        log.info("[FAST-SYNC] --no-fast-sync ativo")
        return
    if fast_sync_until <= 0:
        log.info("[FAST-SYNC] desativado (fast_sync_until=%d)", fast_sync_until)
        return

    db_path = os.environ.get("BRN_DB", "brn_v2_chain.db")
    current_h = _get_current_db_height(db_path)
    if current_h >= fast_sync_until:
        log.info("[FAST-SYNC] DB em %d (>= %d) — fast-sync NÃO ativado.",
                 current_h, fast_sync_until)
        return

    cli_explicit = getattr(args, "fast_sync_until", None) is not None

    def _should_set(key: str) -> bool:
        if cli_explicit:
            return True
        return not os.environ.get(key)

    if _should_set("BRN_ASSUME_VALID_UNTIL"):
        os.environ["BRN_ASSUME_VALID_UNTIL"] = str(fast_sync_until)
    if _should_set("BRN_BOOTSTRAP_SKIP_SIGS_UNTIL"):
        os.environ["BRN_BOOTSTRAP_SKIP_SIGS_UNTIL"] = str(fast_sync_until)

    log.warning("=" * 64)
    log.warning(" [FAST-SYNC] ATIVADO")
    log.warning("  altura atual    : %d", current_h)
    log.warning("  sync rápido até : %d", fast_sync_until)
    log.warning("=" * 64)


def _verify_validators_synced(chain, min_validators: int = 1,
                              tolerance: int = 1,
                              max_age_s: int = 300) -> tuple:
    our_h = int(chain.db.height())
    now = time.time()
    details = {
        "our_height": our_h, "min_validators": min_validators,
        "tolerance": tolerance, "max_age_s": max_age_s,
        "synced_peers": [], "ahead_peers": [], "behind_peers": [],
        "stale_peers": [], "total_peers": 0,
    }
    if our_h < 0:
        return False, f"nosso DB está vazio (height={our_h})", details
    try:
        peers = chain.db.listar_peers(apenas_ativos=False)
    except Exception as e:
        return False, f"falha ao listar peers do DB: {e}", details
    peers = peers or []
    details["total_peers"] = len(peers)
    for p in peers:
        if not isinstance(p, dict):
            continue
        addr = (p.get("address") or "").strip()
        if not addr:
            continue
        ip = addr.rsplit(":", 1)[0] if ":" in addr else addr
        if not ip or ip.startswith("127.") or ip == "0.0.0.0":
            continue
        try:
            peer_h = int(p.get("height", 0) or 0)
        except (ValueError, TypeError):
            peer_h = 0
        try:
            last_seen = float(p.get("last_seen", 0) or 0)
        except (ValueError, TypeError):
            last_seen = 0.0
        age_s = int(now - last_seen) if last_seen > 0 else -1
        entry = {"ip": ip, "height": peer_h, "age_s": age_s}
        if age_s < 0 or age_s > max_age_s:
            details["stale_peers"].append(entry)
            continue
        delta = peer_h - our_h
        if abs(delta) <= tolerance:
            details["synced_peers"].append({**entry, "delta": delta})
        elif delta > 0:
            details["ahead_peers"].append({**entry, "delta": delta})
        else:
            details["behind_peers"].append({**entry, "delta": delta})
    if len(details["synced_peers"]) >= min_validators:
        return True, (f"{len(details['synced_peers'])} validador(es) em altura "
                      f"~{our_h} (tolerância ±{tolerance})"), details
    return False, (f"apenas {len(details['synced_peers'])}/{min_validators} "
                   f"validador(es) em altura ~{our_h} "
                   f"(à frente={len(details['ahead_peers'])}, "
                   f"atrás={len(details['behind_peers'])}, "
                   f"stale={len(details['stale_peers'])}, "
                   f"total={details['total_peers']})"), details


# ============================================================
# AUTO-PROMOTE SK
# ============================================================
def _ensure_local_validator_promoted(chain, trust, log) -> dict:
    out = {"promoted": False, "already": False,
           "pubkey": "", "reason": "", "persisted": False}

    if chain is None:
        out["reason"] = "chain ausente"
        return out
    if trust is None:
        out["reason"] = "trust ausente"
        return out

    sk = getattr(chain, "_local_validator_sk", None)
    if sk is None:
        out["reason"] = "SK local não instalada em chain._local_validator_sk"
        return out

    try:
        local_pk = (getattr(sk, "pub_hex", "") or "").lower()
        local_addr = getattr(sk, "address", "") or ""
    except Exception as e:
        out["reason"] = f"SK inválida: {e}"
        return out

    if not local_pk:
        out["reason"] = "pubkey local vazia"
        return out
    out["pubkey"] = local_pk

    now = time.time()
    nodes = getattr(trust, "nodes", None)
    if nodes is None:
        out["reason"] = "trust.nodes ausente"
        return out

    node = nodes.get(local_pk) or nodes.get(local_pk.upper())
    if node is None:
        for v in nodes.values():
            if (getattr(v, "public_key", "") or "").lower() == local_pk:
                node = v
                break

    if node is None:
        try:
            if hasattr(trust, "sync_local_validator"):
                trust.sync_local_validator(local_pk, local_addr, "")
            elif hasattr(trust, "register_node"):
                trust.register_node(local_pk, local_addr, local_pk, "")
            node = nodes.get(local_pk) or nodes.get(local_pk.upper())
            if node is None:
                for v in nodes.values():
                    if (getattr(v, "public_key", "") or "").lower() == local_pk:
                        node = v
                        break
        except Exception as e:
            out["reason"] = f"sync_local_validator falhou: {e}"
            return out

    if node is None:
        out["reason"] = "nó não ficou no trust após register"
        return out

    already_val = bool(getattr(node, "is_validator", False))
    current_score = float(getattr(node, "trust_score", 0) or 0)

    if already_val and current_score >= 500:
        try:
            node.last_seen = now
            node.connected = True
            node.last_connect_time = now
        except Exception:
            pass
        out["already"] = True
        out["reason"] = "já era validator"
        return out

    try:
        node.is_validator = True
        node.trust_score = max(current_score, 1000.0)
        node.trust_level = "validator"
        node.connected = True
        node.last_seen = now
        node.last_connect_time = now
        if not getattr(node, "validator_since", None):
            node.validator_since = now
    except Exception as e:
        out["reason"] = f"promote falhou: {e}"
        return out

    out["promoted"] = True
    out["reason"] = "promovido"
    log.info("[AUTO-PROMOTE] SK %s… promovida no trust: "
             "is_validator=True score=1000.0 trust_level=validator",
             local_pk[:16])

    for name in ("flush", "save", "save_to_disk", "persist", "_save"):
        m = getattr(trust, name, None)
        if not callable(m):
            continue
        try:
            res = m()
            if res is False:
                continue
            out["persisted"] = True
            log.info("[AUTO-PROMOTE] trust.%s() OK — persistido", name)
            break
        except Exception as e:
            log.debug("[AUTO-PROMOTE] trust.%s: %s", name, e)

    if not out["persisted"]:
        log.warning("[AUTO-PROMOTE] trust não persistiu — "
                    "is_validator=True vale só em memória até reiniciar")

    return out


# ============================================================
# PEER DISCOVERY MULTI-SOURCE
# ============================================================
def _read_all_peer_sources() -> list:
    seen = set()
    out = []
    default_p2p_port = int(os.environ.get("BRN_P2P_PORT", "6001") or "6001")

    def _add(item):
        if item is None:
            return
        s = str(item).strip()
        if not s:
            return
        for pfx in ("http://", "https://"):
            if s.startswith(pfx):
                s = s[len(pfx):]
                break
        if "?" in s:
            s = s.split("?", 1)[0]
        if "/" in s:
            s = s.split("/", 1)[0]
        if ":" not in s:
            s = f"{s}:{default_p2p_port}"
        s = s.strip()
        try:
            ip = s.rsplit(":", 1)[0]
        except Exception:
            return
        if ip in ("127.0.0.1", "0.0.0.0", "localhost", "::1"):
            return
        if not ip or len(ip) > 255:
            return
        if s not in seen:
            seen.add(s)
            out.append(s)

    env_bp = os.environ.get("BRN_BOOTSTRAP_PEERS", "").strip()
    if env_bp:
        for item in env_bp.split(","):
            _add(item)

    for item in _read_json_peers(BASE_DIR / "bootstrap_peers.json"):
        _add(item)

    for item in _read_json_peers(BASE_DIR / "peers_discovered.json"):
        _add(item)

    try:
        from auto_discovery import get_tailscale_peers
        for item in (get_tailscale_peers() or []):
            _add(item)
    except Exception:
        pass

    return out


# ============================================================
# Integração opcional de módulos CLI
# ============================================================
def _verify_reorg_integration(log) -> dict:
    out = {"blockchain_reorg_to": False, "reorg_module": False}
    try:
        from blockchain import Blockchain
        out["blockchain_reorg_to"] = hasattr(Blockchain, "reorg_to")
    except Exception:
        pass
    try:
        import reorg as _rg  # noqa: F401
        out["reorg_module"] = True
    except ImportError:
        pass

    if out["blockchain_reorg_to"]:
        log.info("[reorg] blockchain.reorg_to disponível — reorgs automáticas OK")
    elif out["reorg_module"]:
        log.warning("[reorg] reorg.py presente mas blockchain.reorg_to ausente — "
                    "reorgs NÃO rodarão automaticamente")
    return out


def _validator_diagnostics_loop(stop_evt: threading.Event,
                                interval: int = 600) -> None:
    log = logging.getLogger("main")
    try:
        import validator_manager as _vm
    except Exception as e:
        log.debug("[validator-mgr] indisponível: %s", e)
        return

    if stop_evt.wait(30):
        return
    while not stop_evt.is_set():
        try:
            _vm.mode_check()
        except SystemExit:
            pass
        except Exception as e:
            log.debug("[validator-diag] %s", e)
        if stop_evt.wait(interval):
            return


def _sync_global_fallback_loop(peers: list, db_path: str,
                               stop_evt: threading.Event,
                               interval: int = 300) -> None:
    log = logging.getLogger("main")
    if not peers:
        return
    try:
        import sync_global as _sg
    except Exception as e:
        log.debug("[sync-global] indisponível: %s", e)
        return

    log.info("[sync-global] fallback ATIVO (peers=%d, intervalo=%ds)",
             len(peers), interval)
    if stop_evt.wait(60):
        return
    while not stop_evt.is_set():
        try:
            saved_argv = sys.argv
            argv = ["sync_global.py", "--only", "--db", db_path]
            for p in peers:
                argv.extend(["--peer", p])
            sys.argv = argv
            try:
                _sg.main()
            except SystemExit:
                pass
            finally:
                sys.argv = saved_argv
        except Exception as e:
            log.warning("[sync-global] ciclo falhou: %s", e)
        if stop_evt.wait(interval):
            return


# ============================================================
# PEER HEALER  [FIX v13.9.34] guard no parse de BRN_PEER_HTTP_PORT
# ============================================================
def _peer_healer_loop(chain, p2p, stop_evt: threading.Event, interval: int = 15):
    log = logging.getLogger("main")
    log.info("[Peer-Healer] iniciado (interval=%ds)", interval)
    if not p2p:
        log.info("[Peer-Healer] P2P ausente — healer inativo")
        return
    if not hasattr(chain.db, "upsert_peer"):
        log.info("[Peer-Healer] db sem upsert_peer — inativo")
        return

    _has_client = False
    try:
        from p2p_unified import P2PClient  # noqa: F401
        _has_client = True
        log.info("[Peer-Healer] usando P2PClient (p2p_unified)")
    except ImportError:
        log.info("[Peer-Healer] p2p_unified sem P2PClient — "
                 "usando HTTP GET /api/status como fallback")

    # [FIX v13.9.34] Guard contra env malformado (typo "abc" no .env
    # crashava a thread Peer-Healer silenciosamente no startup).
    _raw_http_port = (
        os.environ.get("BRN_PEER_HTTP_PORT")
        or os.environ.get("BRN_WEB_PORT")
        or "5000"
    )
    try:
        http_port = int(_raw_http_port)
        if not (1 <= http_port <= 65535):
            raise ValueError(f"fora do range 1-65535: {http_port}")
    except (ValueError, TypeError):
        log.warning(
            "[Peer-Healer] BRN_PEER_HTTP_PORT inválido (%r) — usando 5000",
            _raw_http_port,
        )
        http_port = 5000

    def _probe_via_http(ip: str, timeout: float = 2.0):
        if not _HAS_REQUESTS:
            return None
        try:
            r = _requests.get(f"http://{ip}:{http_port}/api/status",
                               timeout=timeout)
            if r.status_code == 200:
                data = r.json()
                return {
                    "height": int(data.get("height", 0) or 0),
                    "tip_hash": data.get("tip_hash", ""),
                    "version": data.get("version", ""),
                }
        except Exception:
            return None
        return None

    while not stop_evt.wait(interval):
        try:
            local_h = int(chain.db.height())
            if local_h < 0:
                continue
            peers = chain.db.listar_peers(apenas_ativos=False)
            for p in peers:
                if stop_evt.is_set():
                    break
                addr = (p.get("address") or "").strip()
                if not addr or ":" not in addr:
                    continue
                ip, port_s = addr.rsplit(":", 1)
                if ip.startswith("127.") or ip == "0.0.0.0":
                    continue
                try:
                    port = int(port_s)
                    h_val = None
                    ver = p.get("version", "?") or "?"

                    if _has_client:
                        try:
                            from p2p_unified import P2PClient
                            resp, _ = P2PClient.send_message(
                                ip, port,
                                {"type": "get_chain_height"},
                                timeout=3.0)
                            if resp:
                                h_val = int(resp.get("height", 0) or 0)
                        except Exception:
                            h_val = None

                    if h_val is None:
                        h_resp = _probe_via_http(ip, timeout=2.0)
                        if h_resp:
                            h_val = h_resp.get("height", 0)
                            ver = h_resp.get("version", ver) or ver

                    if h_val is not None and h_val >= 0:
                        chain.db.upsert_peer(
                            node_id=p.get("node_id") or addr,
                            address=addr,
                            genesis_hash=p.get("genesis_hash") or "",
                            version=ver,
                            height=h_val,
                            is_miner=bool(p.get("is_miner", False)),
                            public_key=p.get("public_key") or "",
                        )
                except Exception as e:
                    log.debug("[Peer-Healer] ping %s: %s", addr, e)
        except Exception as e:
            log.debug("[Peer-Healer] loop: %s", e)


# ============================================================
# Identity
# ============================================================
def _get_identity_password() -> str:
    log = logging.getLogger("main")
    pw = (os.environ.get("BRN_NODE_PASSWORD", "").strip()
          or os.environ.get("BRN_WALLET_SESSION_PASS", "").strip())
    if pw:
        return pw
    local_file = BASE_DIR / ".node_password"
    if local_file.exists():
        try:
            pw = local_file.read_text(encoding="utf-8").strip()
            if pw:
                return pw
        except Exception:
            pass
    pw = secrets.token_hex(16)
    try:
        local_file.write_text(pw + "\n", encoding="utf-8")
        try:
            os.chmod(local_file, 0o600)
        except Exception:
            pass
        return pw
    except Exception as e:
        log.warning("[identity] não gravei .node_password: %s", e)
        return ""


def _load_or_create_node_identity():
    log = logging.getLogger("main")
    try:
        from secure_store import load_node_identity, save_node_identity
        from crypto import Ed25519PrivateKey
    except Exception as e:
        raise RuntimeError(f"crypto/secure_store indisponíveis: {e}") from e

    pw_env = (os.environ.get("BRN_NODE_PASSWORD", "").strip()
              or os.environ.get("BRN_WALLET_SESSION_PASS", "").strip())
    pw = _get_identity_password()
    p = BASE_DIR / "node_identity.enc"

    if p.exists():
        if not pw:
            raise RuntimeError(f"[identity] {p.name} sem senha resolvível")
        try:
            data = load_node_identity(pw, str(p))
            if not data or not data.get("sk"):
                raise ValueError("arquivo sem 'sk'")
            priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data["sk"]))
            pub = priv.public_key().public_bytes_raw().hex()
            log.info("[identity] carregada pub=%s…", pub[:16])
            return priv, pub
        except Exception as e:
            if pw_env:
                raise RuntimeError(
                    f"[identity] {p.name} não abriu com senha do ambiente: {e}"
                ) from e
            backup = p.with_suffix(f".enc.bak.{int(time.time())}")
            try:
                p.rename(backup)
            except Exception as e2:
                raise RuntimeError(f"[identity] não renomeei {p.name}: {e2}") from e2

    if not pw:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes_raw().hex()
        log.warning("[identity] VOLÁTIL pub=%s…", pub[:16])
        return priv, pub

    priv = Ed25519PrivateKey.generate()
    sk_hex = priv.private_bytes_raw().hex()
    pub = priv.public_key().public_bytes_raw().hex()
    try:
        save_node_identity(
            {"sk": sk_hex, "pub": pub, "created_at": int(time.time())},
            pw, str(p))
        log.info("[identity] CRIADA pub=%s…", pub[:16])
    except Exception as e:
        raise RuntimeError(f"[identity] não salvei {p.name}: {e}") from e
    return priv, pub


def _check_blockchain_version() -> bool:
    log = logging.getLogger("main")
    try:
        import blockchain as _bc
        ver = getattr(_bc, "__version__", "")
    except Exception as e:
        log.error("[version] não importei blockchain: %s", e)
        return os.environ.get("BRN_STRICT_MULTISIG") != "1"
    ok = (ver.startswith("9.4") or (ver >= "9.4.10")
          or ver.startswith("9.5") or ver.startswith("9.6")
          or ver.startswith("9.7"))
    if ok:
        log.info("[version] blockchain.py v%s (multi-sig OK)", ver)
        return True
    log.warning("[version] blockchain.py v%s — multi-sig NÃO enforçado",
                ver or "desconhecida")
    return os.environ.get("BRN_STRICT_MULTISIG") != "1"


# ============================================================
# Setup componentes
# ============================================================
def _setup_trust(chain, node_id_priv, is_origin: bool):
    try:
        from trust_network import TrustNetwork
        trust = TrustNetwork("trust_network.json", is_origin=is_origin,
                             node_sk=node_id_priv)
        chain.set_trust_net(trust)
        return trust
    except Exception as e:
        logging.getLogger("main").error("[trust] init falhou: %s", e)
        return None


def _setup_p2p(chain, node_id_priv, p2p_port: int):
    log = logging.getLogger("main")
    try:
        from p2p_unified import P2PManager
    except ImportError as e:
        log.error("[p2p] p2p_unified indisponível: %s", e)
        return None

    trust = getattr(chain, "trust_net", None)
    p2p = None

    variants = [
        ("chain, trust, port", lambda: P2PManager(chain, trust, p2p_port)),
        ("chain, trust_net=, port=", lambda: P2PManager(chain, trust_net=trust, port=p2p_port)),
        ("chain, trust", lambda: P2PManager(chain, trust)),
        ("chain, port=", lambda: P2PManager(chain, port=p2p_port)),
    ]
    for label, fn in variants:
        try:
            p2p = fn()
            log.info("[p2p] P2PManager instanciado: %s", label)
            break
        except TypeError:
            continue
        except Exception as e:
            log.warning("[p2p] %s exception: %s", label, e)
            continue

    if p2p is None:
        log.error("[p2p] não consegui instanciar P2PManager")
        return None

    try:
        chain.set_p2p(p2p)
    except Exception as e:
        log.warning("[p2p] chain.set_p2p falhou: %s", e)

    peer_list = _read_all_peer_sources()
    if peer_list and hasattr(p2p, "add_discovered_peer"):
        n = 0
        for addr in peer_list:
            try:
                p2p.add_discovered_peer(addr)
                n += 1
            except Exception:
                pass
        log.info("[p2p] %d peer(s) adicionados do bootstrap multi-source", n)

    if hasattr(p2p, "start_server"):
        try:
            p2p.start_server()
            log.info("[p2p] start_server() OK (porta %d)", p2p_port)
        except Exception as e:
            log.error("[p2p] start_server falhou: %s", e)
            return None
        if hasattr(p2p, "accept_loop"):
            threading.Thread(target=p2p.accept_loop, daemon=True,
                              name="P2P-Accept").start()
    elif hasattr(p2p, "start"):
        try:
            p2p.start()
        except Exception as e:
            log.error("[p2p] start falhou: %s", e)
            return None
    else:
        return None

    if hasattr(p2p, "discovery_loop"):
        threading.Thread(target=p2p.discovery_loop, daemon=True,
                          name="P2P-Discovery").start()

    return p2p


def _setup_sync(chain, p2p, stop_evt):
    log = logging.getLogger("main")
    try:
        from sync_manager import ChainSyncManager
    except ImportError as e:
        log.warning("[sync] sync_manager indisponível: %s", e)
        return None

    sync_mgr = None
    try:
        sync_mgr = ChainSyncManager(chain, p2p=p2p, stop_event=stop_evt)
    except TypeError:
        try:
            sync_mgr = ChainSyncManager(chain, chain.db, p2p)
        except Exception as e2:
            log.warning("[sync] init falhou: %s", e2)
            return None
    except Exception as e:
        log.warning("[sync] init falhou: %s", e)
        return None

    if sync_mgr is None:
        return None

    for meth in ("start_sync_loop", "start"):
        fn = getattr(sync_mgr, meth, None)
        if callable(fn):
            try:
                fn()
                return sync_mgr
            except Exception as e:
                log.warning("[sync] %s falhou: %s", meth, e)
    return None


def _setup_broadcast(chain, p2p):
    if not p2p:
        return False
    try:
        chain.on_block_mined = p2p.broadcast_block
        return True
    except Exception as e:
        logging.getLogger("main").warning("[P2P] broadcast falhou: %s", e)
        return False


def _setup_pool(chain, is_origin: bool):
    if not is_origin:
        return None
    try:
        from mining_pool import PoolManager
        return PoolManager(chain)
    except Exception as e:
        logging.getLogger("main").warning("[pool] init falhou: %s", e)
        return None


def _wallet_watchdog_loop(chain, p2p, trust, stop_evt: threading.Event,
                          interval: int = 30):
    log = logging.getLogger("main")
    detector = IsolationDetector() if _HAS_ISOLATION else None
    while not stop_evt.wait(interval):
        if detector is not None and p2p is not None:
            try:
                disc = getattr(p2p, "discovery", None)
                peers = []
                if disc is not None and hasattr(disc, "listar_peers"):
                    peers = disc.listar_peers() or []
                elif hasattr(p2p, "get_all_peer_addrs"):
                    peers = p2p.get_all_peer_addrs() or []
                if peers:
                    for addr in peers:
                        try:
                            detector.on_peer_seen(addr)
                        except Exception:
                            pass
                    alert = detector.check(chain.db.height(), peers)
                    if alert is not None:
                        log.warning("[ISOLATION] %s: %s",
                                    alert.severity.upper(), alert.reason)
            except Exception:
                pass
        try:
            sk = getattr(chain, "_local_validator_sk", None)
            if sk is None:
                if not getattr(chain, "_watchdog_sk_warned", False):
                    chain._watchdog_sk_warned = True
                    log.warning("[watchdog] SK=None — nó NÃO assina")
            elif getattr(chain, "_watchdog_sk_warned", False):
                chain._watchdog_sk_warned = False
                log.info("[watchdog] SK detectada pk=%s…", sk.pub_hex[:16])
        except Exception as e:
            log.warning("[watchdog] loop: %s", e)


def _setup_trust_daemon(chain, trust, p2p, password: str, is_origin: bool,
                        stop_evt: threading.Event, interval: int = 30):
    log = logging.getLogger("main")
    if trust is None:
        return None
    try:
        from trust_daemon import start_daemon
        t = start_daemon(chain, trust, p2p, password, is_origin, stop_evt)
        log.info("[TrustDaemon] start_daemon ativado")
        return t
    except ImportError:
        pass
    except Exception as e:
        log.warning("[TrustDaemon] start_daemon falhou: %s", e)

    def _loop():
        while not stop_evt.wait(interval):
            try:
                sk = getattr(chain, "_local_validator_sk", None)
                if sk is not None and hasattr(trust, "heartbeat_self"):
                    trust.heartbeat_self(sk.pub_hex.lower())
            except Exception:
                pass
    t = threading.Thread(target=_loop, daemon=True, name="TrustDaemon")
    t.start()
    return t


def _start_web_server(chain, p2p, pool, sync_mgr, trust, web_port: int,
                      stop_evt: threading.Event = None):
    log = logging.getLogger("main")
    try:
        import server as srv
    except Exception as e:
        log.error("[server] import falhou: %s", e)
        return False

    srv.set_chain(chain)
    if hasattr(srv, "set_peer_id"):
        srv.set_peer_id(os.environ.get("BRN_PEER_ID", ""))

    for fn_name, obj in (
        ("set_p2p_manager", p2p),
        ("set_pool_manager", pool),
        ("set_sync_manager", sync_mgr),
        ("set_trust_network", trust),
    ):
        if obj is not None and callable(getattr(srv, fn_name, None)):
            try:
                getattr(srv, fn_name)(obj)
            except Exception as e:
                log.error("[server] %s falhou: %s", fn_name, e)

    try:
        with _STATE_LOCK:
            sk_snap = dict(SK_VALIDATION_STATE)
            sync_snap = dict(HTTP_SYNC_PROGRESS)
        if hasattr(srv, "set_sk_validation_state"):
            srv.set_sk_validation_state(sk_snap)
        if hasattr(srv, "set_http_sync_state"):
            srv.set_http_sync_state(sync_snap)
    except Exception:
        pass

    if stop_evt is not None and hasattr(srv, "set_sk_validation_state"):
        def _refresh():
            while not stop_evt.wait(5):
                try:
                    with _STATE_LOCK:
                        sk_snap = dict(SK_VALIDATION_STATE)
                        sync_snap = dict(HTTP_SYNC_PROGRESS)
                    srv.set_sk_validation_state(sk_snap)
                    if hasattr(srv, "set_http_sync_state"):
                        srv.set_http_sync_state(sync_snap)
                except Exception:
                    pass
        threading.Thread(target=_refresh, daemon=True,
                         name="StateRefresh").start()

    def _run():
        try:
            import uvicorn
            from server_fastapi import app as fastapi_app
            uvicorn.run(fastapi_app,
                        host=os.environ.get("BRN_WEB_HOST", "127.0.0.1"),
                        port=web_port, log_level="warning", access_log=False)
            return
        except Exception:
            pass
        try:
            srv.app.run(host=os.environ.get("BRN_WEB_HOST", "127.0.0.1"),
                        port=web_port, threaded=True, use_reloader=False)
        except Exception as e2:
            log.error("[server] app.run morreu: %s", e2)

    threading.Thread(target=_run, daemon=True, name="HTTP").start()
    log.info("[server] HTTP ativo na porta %d", web_port)
    return True


def _start_explorer(chain):
    try:
        import explorer as exp
        if hasattr(exp, "set_chain"):
            exp.set_chain(chain)

        def _run():
            exp.app.run(host="0.0.0.0",
                        port=int(os.environ.get("BRN_EXPLORER_PORT", "8080")),
                        threaded=True, use_reloader=False)
        threading.Thread(target=_run, daemon=True, name="EXP").start()
    except Exception as e:
        logging.getLogger("main").debug("[explorer] não iniciou: %s", e)


def _wallet_url(web_port: int, peer_id: str) -> str:
    host = os.environ.get("BRN_WEB_HOST", "127.0.0.1")
    if host == "0.0.0.0":
        host = "127.0.0.1"
    if peer_id:
        return f"http://{host}:{web_port}/wallet/{peer_id}"
    return f"http://{host}:{web_port}/wallet"


def _open_browser_later(url: str, delay: float = 2.5,
                         logger: logging.Logger | None = None):
    log = logger or logging.getLogger("main")

    def _do():
        time.sleep(delay)
        try:
            import webbrowser
            if webbrowser.open(url, new=2):
                log.info("[browser] aberto em %s", url)
            else:
                log.info("[browser] abra manualmente: %s", url)
        except Exception as e:
            log.warning("[browser] falha: %s — abra: %s", e, url)

    threading.Thread(target=_do, daemon=True, name="OpenBrowser").start()


def _start_gui(allow_interactive: bool = True,
               with_monitor: bool = False) -> bool:
    try:
        import webview
        from app_wallet_v3 import WalletApi
        log = logging.getLogger("main")
        api = WalletApi()
        web_port = int(os.environ.get("BRN_WEB_PORT")
                       or os.environ.get("PORT") or "5000")
        url = _wallet_url(web_port, os.environ.get("BRN_PEER_ID", ""))
        log.info("[gui] pywebview abrindo %s (with_monitor=%s)",
                 url, with_monitor)
        webview.create_window("BRN Wallet", url=url,
                              width=1100, height=780, js_api=api)
        if with_monitor:
            try:
                from app_wallet_v3 import _monitor_http_url, _monitor_file_path
                mon_url = _monitor_http_url()
                if mon_url is None:
                    mf = _monitor_file_path()
                    if mf is not None:
                        mon_url = mf.as_uri()
                if mon_url:
                    webview.create_window("BRN — Monitor de Rede",
                                          mon_url,
                                          width=1400, height=900)
            except Exception as e:
                log.debug("[gui] monitor window: %s", e)
        webview.start()
        return True
    except ImportError:
        return False
    except Exception as e:
        logging.getLogger("main").warning("[gui] pywebview falhou: %s", e)
        return False


def _resolve_validator_sk() -> tuple:
    log = logging.getLogger("main")
    if not _HAS_WALLET:
        log.error("[SK] wallet.Wallet indisponível")
        return "", "", "", "error"

    sk_env = os.environ.get("BRN_VALIDATOR_SK_HEX", "").strip()
    if sk_env and len(sk_env) == 64 and all(c in "0123456789abcdefABCDEF" for c in sk_env):
        try:
            w = _Wallet(private_key_hex=sk_env)
            return sk_env, w.address, w.pub_hex, "env:sk_hex"
        except Exception as e:
            log.warning("[SK] Wallet(sk_env): %s", e)

    seed = os.environ.get("BRN_VALIDATOR_SEED", "").strip()
    if seed:
        try:
            sk_hex = hashlib.sha256(seed.encode("utf-8")).hexdigest()
            w = _Wallet(private_key_hex=sk_hex)
            return sk_hex, w.address, w.pub_hex, "env:seed"
        except Exception as e:
            log.warning("[SK] derivação de seed: %s", e)

    sk_file = BASE_DIR / ".validator_sk"
    if sk_file.exists():
        try:
            content = sk_file.read_text(encoding="utf-8").strip()
            sk_hex = content.split("|")[0].strip()
            if len(sk_hex) == 64 and all(c in "0123456789abcdefABCDEF" for c in sk_hex):
                w = _Wallet(private_key_hex=sk_hex)
                return sk_hex, w.address, w.pub_hex, "file"
        except Exception as e:
            log.warning("[SK] leitura .validator_sk: %s", e)

    try:
        w = _Wallet()
        sk_hex, address, pubkey = w.priv_hex, w.address, w.pub_hex
        source = "generated:volatile"
        try:
            sk_file.write_text(sk_hex + "\n", encoding="utf-8")
            try:
                os.chmod(sk_file, 0o600)
            except Exception:
                pass
            source = "generated:file"
        except Exception:
            pass
        return sk_hex, address, pubkey, source
    except Exception as e:
        log.error("[SK] geração: %s", e)
        return "", "", "", "error"


def _ping_origin(timeout: float = 3.0) -> bool:
    if os.environ.get("BRN_IS_ORIGIN", "0") == "1":
        return True
    pool_url = os.environ.get("BRN_POOL_URL", "").strip().rstrip("/")
    if not pool_url:
        return False
    if not _HAS_REQUESTS:
        try:
            import urllib.request
            req = urllib.request.Request(f"{pool_url}/api/status",
                                         headers={"User-Agent": "brn-main/13.9.34"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status == 200
        except Exception:
            return False
    try:
        return _requests.get(f"{pool_url}/api/status", timeout=timeout).status_code == 200
    except Exception:
        return False


def _install_sk_local_only(chain, sk_hex: str, address: str, pubkey: str) -> bool:
    log = logging.getLogger("main")
    try:
        payload = sk_hex
        if _HAS_WALLET and sk_hex:
            try:
                payload = _Wallet(private_key_hex=sk_hex)
            except Exception:
                payload = sk_hex
        chain.set_local_validator_sk(payload)
        log.info("[SK] instalada localmente pk=%s…", (pubkey or "")[:16])
        return True
    except Exception as e:
        log.exception("[SK] set_local_validator_sk falhou: %s", e)
        return False


def _try_truncate_chain_in_place(chain, target_height: int, log) -> bool:
    db = chain.db
    for meth_name in ("remove_blocks_above", "truncate_to",
                      "prune_above", "truncate", "reset_to_height"):
        if not hasattr(db, meth_name):
            continue
        try:
            result = getattr(db, meth_name)(target_height)
            log.warning("[HTTP-SYNC] truncado via db.%s(%d) → %r",
                        meth_name, target_height, result)
            if int(db.height()) <= target_height:
                return True
        except Exception as e:
            log.debug("[HTTP-SYNC] db.%s: %s", meth_name, e)
    return False


def _force_http_sync_loop(chain, pool_url, stop_evt):
    log = logging.getLogger("main")
    if not _HAS_REQUESTS:
        log.warning("[HTTP-SYNC] requests indisponível — encerrando thread")
        return
    log.info("[HTTP-SYNC] thread iniciada (peer=%s)", pool_url)

    TRUNCATE_ON_REJECT = os.environ.get("BRN_HTTP_SYNC_TRUNCATE_ON_REJECT", "0") == "1"
    try:
        TRUNCATE_HEIGHT = int(os.environ.get("BRN_HTTP_SYNC_TRUNCATE_HEIGHT", "0"))
    except (ValueError, TypeError):
        TRUNCATE_HEIGHT = 0
    try:
        POLL_INTERVAL = max(10.0, float(os.environ.get("BRN_HTTP_SYNC_POLL_INTERVAL", "60")))
    except (ValueError, TypeError):
        POLL_INTERVAL = 60.0

    if stop_evt.wait(15):
        return
    while not stop_evt.is_set():
        try:
            try:
                r = _requests.get(f"{pool_url}/api/status", timeout=10)
                target_h = int(r.json().get("height", 0) or 0)
            except Exception as e:
                log.warning("[HTTP-SYNC] Origin inacessível: %s", e)
                _update_sync_state(syncing=False)
                if stop_evt.wait(POLL_INTERVAL * 0.5):
                    break
                continue

            local_h = int(chain.db.height())
            _update_sync_state(target_height=target_h, local_height=local_h, best_peer=pool_url)
            _update_sk_state(local_height=local_h)

            if target_h <= 0 or local_h >= target_h:
                _update_sync_state(syncing=False, percent=100.0 if target_h > 0 else 0.0)
                if stop_evt.wait(POLL_INTERVAL):
                    break
                continue

            _update_sync_state(syncing=True, percent=round((max(local_h, 0) / max(target_h, 1)) * 100.0, 1))
            start = max(0, local_h + 1)
            batch = 100
            reject_info = None
            while start <= target_h and not stop_evt.is_set():
                try:
                    r = _requests.get(f"{pool_url}/api/blocks?start={start}&limit={batch}", timeout=30)
                    blocks = r.json().get("blocks", []) or []
                    if not blocks:
                        break
                    for blk in blocks:
                        ok, msg = chain.accept_block(blk)
                        if not ok:
                            reject_info = {"height": int(blk.get("height", -1)), "msg": msg}
                            break
                    if reject_info:
                        break
                    start += len(blocks)
                    local_h = int(chain.db.height())
                    _update_sync_state(local_height=local_h, percent=min(100.0, round((max(local_h, 0) / target_h) * 100.0, 1)))
                    _update_sk_state(local_height=local_h)
                except Exception as e:
                    log.warning("[HTTP-SYNC] lote start=%d: %s", start, e)
                    break

            if reject_info and TRUNCATE_ON_REJECT:
                if _try_truncate_chain_in_place(chain, TRUNCATE_HEIGHT, log):
                    if stop_evt.wait(5):
                        break
                    continue
            _update_sync_state(syncing=False)
            if stop_evt.wait(POLL_INTERVAL * (5 if reject_info else 1)):
                break
        except Exception as e:
            log.error("[HTTP-SYNC] loop: %s", e)
            _update_sync_state(syncing=False)
            if stop_evt.wait(30):
                break


def _auto_mine_loop(chain, address: str, pubkey: str, web_port: int,
                    stop_evt: threading.Event, fast_sync_until: int = 4084):
    log = logging.getLogger("main")
    try:
        MIN_VALIDATORS = max(1, int(os.environ.get("BRN_MIN_VALIDATORS_FOR_MINING", "1")))
        TOLERANCE = max(0, int(os.environ.get("BRN_VALIDATOR_HEIGHT_TOLERANCE", "1")))
        MAX_AGE_S = max(30, int(os.environ.get("BRN_VALIDATOR_MAX_AGE_S", "300")))
    except (ValueError, TypeError):
        MIN_VALIDATORS, TOLERANCE, MAX_AGE_S = 1, 1, 300

    _update_sk_state(auto_mine_status="starting", fast_sync_until=fast_sync_until)
    if os.environ.get("BRN_IS_ORIGIN", "0") == "1":
        return

    pool_url = os.environ.get("BRN_POOL_URL", "").strip()
    currently_running = False

    while not stop_evt.is_set():
        try:
            local_h = int(chain.db.height())
            _update_sk_state(
                local_height=local_h,
                fast_sync_active=(fast_sync_until > 0 and local_h < fast_sync_until),
            )
            if getattr(chain, "_local_validator_sk", None) is None:
                _update_sk_state(auto_mine_status="waiting_sk")
                if currently_running and _HAS_REQUESTS:
                    try:
                        _requests.post(f"http://127.0.0.1:{web_port}/api/pool/stop_local", json={}, timeout=10)
                    except Exception:
                        pass
                    currently_running = False
                if stop_evt.wait(10):
                    break
                continue

            if fast_sync_until > 0 and local_h < fast_sync_until:
                _update_sk_state(auto_mine_status="fast_sync")
                if stop_evt.wait(15):
                    break
                continue

            pool_already = False
            if _HAS_REQUESTS:
                try:
                    r = _requests.get(f"http://127.0.0.1:{web_port}/api/pool/local_status", timeout=5)
                    if r.status_code == 200 and r.json().get("running"):
                        pool_already = True
                except Exception:
                    pass

            origin_online = _ping_origin(timeout=3.0)
            _update_sk_state(origin_online=origin_online)
            if not origin_online or not _HAS_REQUESTS:
                _update_sk_state(auto_mine_status="waiting_origin")
                if stop_evt.wait(30):
                    break
                continue

            if pool_url:
                try:
                    r = _requests.get(f"{pool_url}/api/status", timeout=10)
                    remote_h = int(r.json().get("height", 0) or 0)
                    if local_h < remote_h - TOLERANCE:
                        _update_sk_state(auto_mine_status="waiting_sync")
                        if stop_evt.wait(15):
                            break
                        continue
                except Exception:
                    if stop_evt.wait(15):
                        break
                    continue

            ok_val, reason_val, detail_val = _verify_validators_synced(
                chain, min_validators=MIN_VALIDATORS, tolerance=TOLERANCE, max_age_s=MAX_AGE_S
            )
            _update_sk_state(validators_ready=ok_val, validators_reason=reason_val, validators_detail=detail_val)
            if not ok_val:
                _update_sk_state(auto_mine_status="waiting_validators")
                if stop_evt.wait(30):
                    break
                continue

            if pool_already:
                _update_sk_state(auto_mine_status="running")
                currently_running = True
                if stop_evt.wait(30):
                    break
                continue

            _update_sk_state(auto_mine_status="starting_pool")
            try:
                r = _requests.post(
                    f"http://127.0.0.1:{web_port}/api/pool/start_local",
                    json={"address": address, "pubkey": pubkey, "auto_mine": True},
                    timeout=15,
                )
                data = r.json() if r.content else {}
                if data.get("ok"):
                    currently_running = True
                    _update_sk_state(auto_mine_status="running")
                else:
                    _update_sk_state(auto_mine_status=f"failed:{str(data.get('msg', '?'))[:60]}")
            except Exception as e:
                _update_sk_state(auto_mine_status=f"error:{type(e).__name__}")
        except Exception as e:
            log.exception("[AUTO-MINE] exceção: %s", e)
        if stop_evt.wait(30):
            break
    _update_sk_state(auto_mine_status="stopped")


def _status_reporter_loop(chain, stop_evt: threading.Event, interval: int = 30):
    log = logging.getLogger("main")
    try:
        interval = max(10, int(os.environ.get("BRN_STATUS_LOG_INTERVAL", str(interval))))
    except (ValueError, TypeError):
        interval = 30
    if stop_evt.wait(5):
        return
    while not stop_evt.wait(interval):
        try:
            h = int(chain.db.height())
            try:
                peers = chain.db.listar_peers(apenas_ativos=False) or []
            except Exception:
                peers = []
            now = time.time()
            target_h = h
            fresh = 0
            for p in peers:
                if not isinstance(p, dict):
                    continue
                addr = (p.get("address") or "").strip()
                ip = addr.rsplit(":", 1)[0] if ":" in addr else addr
                if not ip or ip.startswith("127.") or ip == "0.0.0.0":
                    continue
                ph = int(p.get("height", 0) or 0)
                ls = float(p.get("last_seen", 0) or 0)
                if ls > 0 and (now - ls) > 300:
                    continue
                fresh += 1
                if ph > target_h:
                    target_h = ph
            pct = 100.0 if target_h == 0 else min(100.0, round((max(h, 0) / target_h) * 100.0, 1))
            ok_val, _, detail_val = _verify_validators_synced(chain, min_validators=1, tolerance=1, max_age_s=300)
            n_synced = len(detail_val.get("synced_peers", []))
            sk = getattr(chain, "_local_validator_sk", None)
            pk_s = (getattr(sk, "pub_hex", "") or "")[:16] if sk else "-"
            log.info("[STATUS %s] h=%d/%d sync=%.0f%% peers=%d val=%s synced=%d sign=%s pk=%s",
                     time.strftime("%H:%M:%S"), h, target_h, pct, fresh,
                     "YES" if ok_val else "NO", n_synced, "YES" if sk else "NO", pk_s)
        except Exception as e:
            log.debug("[STATUS] reporter: %s", e)


def _auto_configure(chain, p2p, trust, web_port: int, is_origin: bool,
                    stop_evt: threading.Event, force_auto_mine: bool = False,
                    fast_sync_until: int = 4084):
    log = logging.getLogger("main")
    sk_hex, address, pubkey, source = _resolve_validator_sk()
    _update_sk_state(
        checked=True, ok=bool(sk_hex), source=source,
        address_configured=address[:40] if address else "",
        address_derived=address,
        pubkey_configured=pubkey[:40] if pubkey else "",
        pubkey_derived=pubkey,
        error="" if sk_hex else "não foi possível resolver SK",
    )
    if not sk_hex:
        return

    _install_sk_local_only(chain, sk_hex, address, pubkey)
    if trust is not None:
        try:
            _ensure_local_validator_promoted(chain, trust, log)
        except Exception as e:
            log.warning("[AUTO-CONFIG] auto-promote exception: %s", e)

    origin_online = _ping_origin(timeout=3.0)
    _update_sk_state(origin_online=origin_online)
    if origin_online and _HAS_WI:
        try:
            _wi.integrate_and_propagate(chain, sk_hex, address=address, pubkey=pubkey, p2p=p2p, trust=trust, logger=log)
        except Exception as e:
            log.exception("[AUTO-CONFIG] propagate: %s", e)

    env_auto_mine = os.environ.get("BRN_AUTO_MINE", "").strip()
    should_mine = (env_auto_mine == "1") or (env_auto_mine != "0" and (force_auto_mine or is_origin))
    if not should_mine or not address or not pubkey:
        _update_sk_state(auto_mine_status="disabled")
        return

    threading.Thread(
        target=_auto_mine_loop,
        args=(chain, address, pubkey, web_port, stop_evt, fast_sync_until),
        daemon=True, name="AutoMine",
    ).start()


def _delayed_auto_configure(chain, p2p, trust, web_port: int, is_origin: bool,
                            stop_evt: threading.Event,
                            force_auto_mine: bool = False,
                            fast_sync_until: int = 4084):
    if stop_evt.wait(3):
        return
    try:
        _auto_configure(chain, p2p, trust, web_port, is_origin, stop_evt,
                        force_auto_mine=force_auto_mine, fast_sync_until=fast_sync_until)
    except Exception as e:
        logging.getLogger("main").exception("[AUTO-CONFIG] falhou: %s", e)


def _resolve_config(log) -> dict:
    cfg = {"bootstrap": "", "bootstrap_source": "(vazio)",
           "pool_url": "", "pool_url_source": "(vazio)"}
    env_bootstrap = os.environ.get("BRN_BOOTSTRAP_PEERS", "").strip()
    if env_bootstrap:
        cfg["bootstrap"] = env_bootstrap
        cfg["bootstrap_source"] = "env:BRN_BOOTSTRAP_PEERS"
    else:
        jb = _read_bootstrap_json()
        if jb:
            cfg["bootstrap"] = jb
            cfg["bootstrap_source"] = "file:bootstrap_peers.json"
            os.environ["BRN_BOOTSTRAP_PEERS"] = jb

    env_pool = os.environ.get("BRN_POOL_URL", "").strip()
    if env_pool:
        cfg["pool_url"] = env_pool
        cfg["pool_url_source"] = "env:BRN_POOL_URL"
    elif cfg["bootstrap"]:
        first = cfg["bootstrap"].split(",")[0].strip()
        if ":" in first:
            host = first.rsplit(":", 1)[0]
            cfg["pool_url"] = f"http://{host}:5000"
            cfg["pool_url_source"] = "inferido do bootstrap"
            os.environ["BRN_POOL_URL"] = cfg["pool_url"]
    return cfg


def _do_force_http_resync(db_path: str, headless: bool = False) -> int:
    if not os.path.isabs(db_path):
        db_path = str(BASE_DIR / db_path)
    if not os.path.exists(db_path):
        print(f"[main] DB não existe: {db_path}")
        return 0
    backup = f"{db_path}.bak.{int(time.time())}"
    os.rename(db_path, backup)
    for ext in ("-wal", "-shm"):
        src = db_path + ext
        if os.path.exists(src):
            os.rename(src, backup + ext)
    print(f"[main] DB renomeado: {db_path} → {backup}")
    return 0


def main() -> int:
    args = parse_args()
    if args.version:
        print(f"BRN Node v{VERSION} (build {BUILD_DATE})")
        return 0

    loaded = _load_env_file()
    if args.client_mode:
        os.environ["BRN_IS_ORIGIN"] = "0"
    if args.origem:
        os.environ["BRN_IS_ORIGIN"] = "1"
    if args.web_port is not None:
        os.environ["BRN_WEB_PORT"] = str(args.web_port)
    if args.p2p_port is not None:
        os.environ["BRN_P2P_PORT"] = str(args.p2p_port)

    is_origin = os.environ.get("BRN_IS_ORIGIN", "0") == "1"
    web_port = int(os.environ.get("BRN_WEB_PORT") or os.environ.get("PORT") or "5000")
    os.environ["BRN_WEB_PORT"] = str(web_port)
    p2p_port = int(os.environ.get("BRN_P2P_PORT", "6001"))
    db_path = args.db or os.environ.get("BRN_DB", "brn_v2_chain.db")

    if args.force_http_resync:
        return _do_force_http_resync(db_path, headless=args.headless)

    log = _setup_logging()
    try:
        import auto_discovery
        auto_discovery.auto_configure_bootstrap()
    except Exception:
        pass

    fast_sync_until = _resolve_fast_sync_until(args)
    _maybe_enable_fast_sync(fast_sync_until, args)
    _update_sk_state(fast_sync_until=fast_sync_until)

    cfg = _resolve_config(log)
    if not _check_blockchain_version():
        return 6

    try:
        import port_guard
        port_guard.check_brn_ports(checar_explorer=not args.no_explorer)
    except SystemExit:
        raise
    except Exception:
        pass

    try:
        node_id_priv, node_id_pub = _load_or_create_node_identity()
    except RuntimeError as e:
        log.error(str(e))
        return 3

    try:
        PEER_ID = hashlib.sha256(bytes.fromhex(node_id_pub)).hexdigest()[:16]
    except ValueError:
        PEER_ID = hashlib.sha256(node_id_pub.encode()).hexdigest()[:16]
    os.environ["BRN_PEER_ID"] = PEER_ID

    try:
        from blockchain import Blockchain, set_checkpoints, set_checkpoint_priv
        from checkpoints import load_checkpoints
        set_checkpoints(load_checkpoints())
        set_checkpoint_priv(node_id_priv)
    except Exception:
        pass

    try:
        from blockchain import Blockchain
        chain = Blockchain(db_path, auto_genesis=False)
        chain.is_origin = is_origin
        h_now = int(chain.db.height())
        _update_sk_state(local_height=h_now, fast_sync_active=(fast_sync_until > 0 and h_now < fast_sync_until))
    except Exception as e:
        log.error("[chain] fatal: %s", e)
        return 2

    trust = _setup_trust(chain, node_id_priv, is_origin)
    if trust is None and os.environ.get("BRN_STRICT_MULTISIG") == "1":
        return 7

    p2p = _setup_p2p(chain, node_id_priv, p2p_port) if not args.no_p2p else None
    _stop_bg = threading.Event()
    sync_mgr = _setup_sync(chain, p2p, _stop_bg) if p2p else None

    if not is_origin and cfg["pool_url"] and _HAS_REQUESTS:
        threading.Thread(target=_force_http_sync_loop, args=(chain, cfg["pool_url"], _stop_bg),
                         daemon=True, name="HttpSyncFallback").start()

    if p2p:
        _setup_broadcast(chain, p2p)
    _verify_reorg_integration(log)

    _setup_trust_daemon(chain, trust, p2p, password=_get_identity_password(),
                        is_origin=is_origin, stop_evt=_stop_bg, interval=30)
    threading.Thread(target=_wallet_watchdog_loop, args=(chain, p2p, trust, _stop_bg, 30),
                     daemon=True, name="Wallet-Watchdog").start()
    threading.Thread(target=_peer_healer_loop, args=(chain, p2p, _stop_bg, 15),
                     daemon=True, name="Peer-Healer").start()
    threading.Thread(target=_status_reporter_loop, args=(chain, _stop_bg, 30),
                     daemon=True, name="StatusReporter").start()

    pool = _setup_pool(chain, is_origin)
    _start_web_server(chain, p2p, pool, sync_mgr, trust, web_port, stop_evt=_stop_bg)

    if not args.no_auto_config and not args.no_pool_client:
        threading.Thread(
            target=_delayed_auto_configure,
            args=(chain, p2p, trust, web_port, is_origin, _stop_bg),
            kwargs={"force_auto_mine": args.auto_mine, "fast_sync_until": fast_sync_until},
            daemon=True, name="AutoConfig",
        ).start()

    if not args.no_explorer:
        _start_explorer(chain)

    wallet_url = _wallet_url(web_port, PEER_ID)
    want_pywebview = (not args.web and not args.no_gui and not args.headless)
    want_open_browser = (args.web or args.open_browser)

    shutdown_done = threading.Event()

    # [FIX v13.9.34] _shutdown com logging.shutdown() + os._exit(0).
    # Sem os._exit(0), SIGTERM durante o GUI (webview.start() bloqueia
    # o main thread) retorna para dentro do webview e o processo NÃO
    # sai — systemd stop travava 90s → SIGKILL → WAL não flushed.
    def _shutdown(*_):
        if shutdown_done.is_set():
            return
        shutdown_done.set()
        log.info("[shutdown] encerrando...")
        _stop_bg.set()
        if p2p is not None and hasattr(p2p, "stop"):
            try:
                p2p.stop()
            except Exception:
                pass
        if trust is not None:
            try:
                trust.shutdown()
            except Exception:
                pass
        try:
            chain.db.close()
        except Exception:
            pass
        try:
            from secure_store import WalletSession
            WalletSession().lock()
        except Exception:
            pass
        # [FIX v13.9.34] flush logs antes do os._exit (os._exit pula
        # atexit handlers; sem flush, logs em buffer podem se perder)
        try:
            logging.shutdown()
        except Exception:
            pass
        time.sleep(0.5)
        # [FIX v13.9.34] CRÍTICO: os._exit(0) garante saída imediata
        # mesmo se webview.start() estiver bloqueando o main thread
        os._exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    if want_pywebview:
        if _start_gui(allow_interactive=not args.no_interactive, with_monitor=args.with_monitor):
            _shutdown()
            return 0
        want_open_browser = True

    if want_open_browser:
        _open_browser_later(wallet_url, delay=2.5, logger=log)

    try:
        while not shutdown_done.is_set():
            time.sleep(1.0)
    except KeyboardInterrupt:
        _shutdown()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)