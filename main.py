"""main.py — Entrypoint do nó BRN (v13.9.29)
================================================================
v13.9.29 (2026-12-04) — GUI FALHA ≠ NÓ MORRE:
  [FIX] _start_gui retornando False (webview ausente, sem DISPLAY,
        erro de import) agora cai para MODO HEADLESS em vez de
        encerrar o processo. Antes: nó morria em ~1s.
  [NEW] _is_headless_environment(): detecta Codespace/SSH/Docker
        (sem DISPLAY/WAYLAND_DISPLAY) e força headless sem nem
        tentar importar webview.
  [NEW] Bloco final de main() reestruturado: GUI roda na main
        thread (pywebview exige) mas se falhar, mantém o loop
        keep-alive headless ativo.
  [KEEP] v13.9.28: mineração DINÂMICA por altura da rede
         (_get_network_max_height), fallback isolado após
         BRN_NO_NETWORK_FALLBACK_S, SK_VALIDATION_STATE com
         network_max_height/source.
  [KEEP] v13.9.27: typos em massa (getLoger, heght, auto_configre,
         send_mesage, _sign_colector, integreate, oin, etc).
v13.9.28 (2026-12-04) — MINERAÇÃO DINÂMICA POR ALTURA DA REDE:
  [NEW] _get_network_max_height(): consulta peers P2P + origin HTTP
        e retorna a MAIOR altura vista (ignora stale/loopback).
  [NEW] _auto_mine_loop reescrita: sincroniza até a MAIOR altura da
        rede (dinâmica) e libera mineração quando local_h >=
        max_net - tol. fast_sync_until NÃO bloqueia mais mineração.
  [NEW] Fallback ISOLADO após BRN_NO_NETWORK_FALLBACK_S (default 300s).
  [NEW] SK_VALIDATION_STATE ganha network_max_height/max_source.
  [FIX] pywebview: webview.start() na MAIN THREAD (crash antigo:
        "pywebview must be run on a main thread").
================================================================
"""
from __future__ import annotations
import argparse
import hashlib
import os
import signal
import sys
import threading
import time
import json
import logging
import secrets
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

try:
    from version import VERSION, BUILD_DATE
except ImportError:
    VERSION = "13.9.29"
    BUILD_DATE = "2026-12-04"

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
    "origin_online": None, "auto_mine_status": "idle",
    "gui_wallet_source": "",
    "local_height": -1,
    "fast_sync_active": False,
    "fast_sync_until": 0,
    "validators_ready": False,
    "validators_reason": "",
    "validators_detail": {},
    # [v13.9.28] info da rede dinâmica
    "network_max_height": 0,
    "network_max_source": "",
}

HTTP_SYNC_PROGRESS = {
    "syncing": False,
    "local_height": -1,
    "target_height": 0,
    "percent": 0.0,
    "best_peer": "",
}


def parse_args():
    p = argparse.ArgumentParser(prog="main.py")
    p.add_argument("--headless", action="store_true")
    p.add_argument("--no-gui", action="store_true")
    p.add_argument("--client-mode", action="store_true")
    p.add_argument("--origem", action="store_true")
    p.add_argument("--no-pool-client", action="store_true")
    p.add_argument("--no-auto-config", action="store_true")
    p.add_argument("--no-interactive", action="store_true")
    p.add_argument("--no-p2p", action="store_true")
    p.add_argument("--no-explorer", action="store_true")
    p.add_argument("--db", metavar="PATH", default=None)
    p.add_argument("--web-port", type=int, default=None)
    p.add_argument("--p2p-port", type=int, default=None)
    p.add_argument("--version", action="store_true")
    p.add_argument("--skip-verify", action="store_true")
    p.add_argument("--force-http-resync", action="store_true",
                   help="renomeia o DB para .bak.TIMESTAMP e sai")
    p.add_argument("--fast-sync-until", type=int, default=None,
                   help="Altura até a qual pular validação completa "
                        "(NÃO bloqueia mineração; ver _auto_mine_loop)")
    p.add_argument("--no-fast-sync", action="store_true",
                   help="Desativa fast-sync (validação completa desde o boot)")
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


def _read_bootstrap_json() -> str:
    p = BASE_DIR / "bootstrap_peers.json"
    if not p.exists():
        return ""
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return ",".join(str(x).strip() for x in data if str(x).strip())
        if isinstance(data, dict) and "peers" in data:
            return ",".join(str(x).strip() for x in data["peers"] if str(x).strip())
    except Exception:
        pass
    return ""


def _setup_logging(level: str = "INFO") -> logging.Logger:
    """Configura logging global. SEMPRE retorna um Logger válido."""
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
# FAST-SYNC (skip de validação — NÃO bloqueia mais mineração)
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

    no_fast_sync = getattr(args, "no_fast_sync", False)
    cli_explicit = getattr(args, "fast_sync_until", None) is not None

    if no_fast_sync:
        log.info("[FAST-SYNC] --no-fast-sync ativo — validação completa desde o boot")
        return

    if fast_sync_until <= 0:
        log.info("[FAST-SYNC] desativado (fast_sync_until=%d)", fast_sync_until)
        return

    db_path = os.environ.get("BRN_DB", "brn_v2_chain.db")
    current_h = _get_current_db_height(db_path)

    if current_h >= fast_sync_until:
        log.info(
            "[FAST-SYNC] DB em %d (>= %d) — fast-sync NÃO ativado.",
            current_h, fast_sync_until,
        )
        return

    def _should_set(key: str) -> bool:
        if cli_explicit:
            return True
        return not os.environ.get(key)

    if _should_set("BRN_ASSUME_VALID_UNTIL"):
        os.environ["BRN_ASSUME_VALID_UNTIL"] = str(fast_sync_until)
    if _should_set("BRN_BOOTSTRAP_SKIP_SIGS_UNTIL"):
        os.environ["BRN_BOOTSTRAP_SKIP_SIGS_UNTIL"] = str(fast_sync_until)

    log.warning("=" * 64)
    log.warning(" [FAST-SYNC] ATIVADO (SKIP de validação)")
    log.warning("=" * 64)
    log.warning("  altura atual    : %d", current_h)
    log.warning("  skip até        : %d", fast_sync_until)
    log.warning("  Blocos 1..%d aceitos SEM validação completa", fast_sync_until)
    log.warning("  A partir de %d, validação FULL é obrigatória.", fast_sync_until + 1)
    log.warning("  Mineração: controlada DINAMICAMENTE por altura da rede")
    log.warning("             (ver _auto_mine_loop / _get_network_max_height).")
    log.warning("=" * 64)


# ============================================================
# Validadores / altura da rede
# ============================================================
def _verify_validators_synced(chain, min_validators: int = 1,
                              tolerance: int = 1,
                              max_age_s: int = 300) -> tuple:
    our_h = int(chain.db.height())
    now = time.time()

    details = {
        "our_height": our_h,
        "min_validators": min_validators,
        "tolerance": tolerance,
        "max_age_s": max_age_s,
        "synced_peers": [],
        "ahead_peers": [],
        "behind_peers": [],
        "stale_peers": [],
        "total_peers": 0,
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
        return True, (
            f"{len(details['synced_peers'])} validador(es) em altura "
            f"~{our_h} (tolerância ±{tolerance})"
        ), details

    return False, (
        f"apenas {len(details['synced_peers'])}/{min_validators} "
        f"validador(es) em altura ~{our_h} "
        f"(à frente={len(details['ahead_peers'])}, "
        f"atrás={len(details['behind_peers'])}, "
        f"stale={len(details['stale_peers'])}, "
        f"total={details['total_peers']})"
    ), details


def _get_network_max_height(chain, pool_url: str = "",
                             timeout: float = 5.0,
                             max_age_s: int = 300) -> tuple:
    """Retorna (max_height, source) — maior altura vista na rede.

    Consulta (nesta ordem, pega o MAIOR):
      1. Peers P2P no DB (coluna height, atualizada pelo Peer-Healer)
      2. Origin HTTP (se pool_url fornecido e requests disponível)

    Ignora peers stale (> max_age_s sem ping) e loopback.
    Retorna (0, "") se nenhuma fonte acessível.
    """
    max_h = 0
    source = ""
    now = time.time()

    try:
        peers = chain.db.listar_peers(apenas_ativos=False) or []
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
                ls = float(p.get("last_seen", 0) or 0)
            except (ValueError, TypeError):
                continue
            if ls <= 0 or (now - ls) > max_age_s:
                continue
            try:
                ph = int(p.get("height", 0) or 0)
            except (ValueError, TypeError):
                continue
            if ph > max_h:
                max_h = ph
                source = f"p2p:{addr}"
    except Exception:
        pass

    if pool_url and _HAS_REQUESTS:
        try:
            r = _requests.get(f"{pool_url}/api/status", timeout=timeout)
            oh = int(r.json().get("height", 0) or 0)
            if oh > max_h:
                max_h = oh
                source = f"http:{pool_url}"
        except Exception:
            pass

    return max_h, source


# =============================================================
# PEER HEALER
# =============================================================
def _peer_healer_loop(chain, p2p, stop_evt: threading.Event, interval: int = 15):
    log = logging.getLogger("main")
    log.info("[Peer-Healer] iniciado (interval=%ds)", interval)

    if not p2p:
        log.warning("[Peer-Healer] P2P não inicializado — healer inativo.")
        return

    if not hasattr(chain.db, "upsert_peer"):
        log.warning("[Peer-Healer] chain.db não tem upsert_peer() — "
                    "healer inativo (atualize db.py)")
        return

    try:
        from p2p_unified import P2PClient
    except ImportError:
        log.warning("[Peer-Healer] p2p_unified indisponível — healer inativo.")
        return

    while not stop_evt.wait(interval):
        try:
            local_h = int(chain.db.height())
            if local_h < 0:
                continue

            peers = chain.db.listar_peers(apenas_ativos=False)
            for p in peers:
                addr = (p.get("address") or "").strip()
                if not addr or ":" not in addr:
                    continue
                ip, port_s = addr.rsplit(":", 1)
                if ip.startswith("127.") or ip == "0.0.0.0":
                    continue

                try:
                    port = int(port_s)

                    resp, _ = P2PClient.send_message(
                        ip, port, {"type": "get_chain_height"}, timeout=3.0)
                    if resp:
                        h = int(resp.get("height", 0) or 0)
                        if h >= 0:
                            node_id = p.get("node_id") or addr
                            genesis = p.get("genesis_hash") or ""
                            version = p.get("version") or "?"
                            is_miner = bool(p.get("is_miner", False))
                            public_key = p.get("public_key") or ""

                            chain.db.upsert_peer(
                                node_id=node_id, address=addr, genesis_hash=genesis,
                                version=version, height=h, is_miner=is_miner,
                                public_key=public_key
                            )

                            if abs(h - local_h) <= 1:
                                log.info("[Peer-Healer] Peer %s sincronizado em %d (local=%d)",
                                         addr, h, local_h)
                            else:
                                log.debug("[Peer-Healer] Peer %s altura %d (local=%d)",
                                          addr, h, local_h)
                except Exception as e:
                    log.debug("[Peer-Healer] Falha ao pingar %s: %s", addr, e)
        except Exception as e:
            log.debug("[Peer-Healer] Erro no loop: %s", e)


# =============================================================
# Identidade
# =============================================================
def _get_identity_password() -> str:
    log = logging.getLogger("main")
    pw = (
        os.environ.get("BRN_NODE_PASWORD", "").strip()
        or os.environ.get("BRN_WALLET_SESSION_PAS", "").strip()
    )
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
        log.info("[identity] senha local criada em %s", local_file.name)
        return pw
    except Exception as e:
        log.warning("[identity] não gravei %s: %s", local_file.name, e)
        return ""


def _load_or_create_node_identity():
    log = logging.getLogger("main")
    try:
        from secure_store import load_node_identity, save_node_identity
        from crypto import Ed25519PrivateKey
    except Exception as e:
        raise RuntimeError(f"crypto/secure_store indisponíveis: {e}") from e

    pw_env = (
        os.environ.get("BRN_NODE_PASWORD", "").strip()
        or os.environ.get("BRN_WALLET_SESSION_PAS", "").strip()
    )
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
                log.warning("[identity] %s inacessível — backup em %s",
                            p.name, backup.name)
            except Exception as e2:
                raise RuntimeError(
                    f"[identity] não renomeei {p.name}: {e2}"
                ) from e2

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
            pw, str(p),
        )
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

    ok = ver.startswith("9.4") or (ver >= "9.4.10") or ver.startswith("9.5") \
         or ver.startswith("9.6") or ver.startswith("9.7")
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
    try:
        from p2p_unified import P2PManager
        p2p = P2PManager(chain, node_id_priv=node_id_priv, tcp_port=p2p_port)
        chain.set_p2p(p2p)
        p2p.start()
        return p2p
    except Exception as e:
        logging.getLogger("main").error("[p2p] init falhou: %s", e)
        return None


def _setup_sync(chain, p2p):
    try:
        from sync_manager import ChainSyncManager
        sync_mgr = ChainSyncManager(chain, chain.db, p2p)
        sync_mgr.start_sync_loop()
        return sync_mgr
    except Exception as e:
        logging.getLogger("main").warning("[sync] init falhou: %s", e)
        return None


def _setup_broadcast(chain, p2p):
    log = logging.getLogger("main")
    if not p2p:
        return False
    try:
        chain.on_block_mined = p2p.broadcast_block
        log.info("[P2P] Broadcast ativado")
        return True
    except Exception as e:
        log.warning("[P2P] broadcast falhou: %s", e)
        return False


def _setup_pool(chain, is_origin: bool):
    if not is_origin:
        return None
    try:
        from mining_pool import PoolManager
        pool = PoolManager(chain)
        logging.getLogger("main").info("[pool] PoolManager ativo (origin)")
        return pool
    except Exception as e:
        logging.getLogger("main").warning("[pool] init falhou: %s", e)
        return None


def _wallet_watchdog_loop(chain, p2p, trust, stop_evt: threading.Event,
                          interval: int = 30):
    log = logging.getLogger("main")
    log.info("[watchdog] iniciado (interval=%ds)", interval)
    detector = IsolationDetector() if _HAS_ISOLATION else None
    if detector is not None:
        log.info("[watchdog] isolation_detector ativo")

    while not stop_evt.wait(interval):
        if detector is not None and p2p is not None:
            try:
                peers = p2p.discovery.listar_peers()
                for addr in peers:
                    detector.on_peer_seen(addr)
                alert = detector.check(chain.db.height(), peers)
                if alert is not None:
                    log.warning("[ISOLATION] %s: %s",
                                alert.severity.upper(), alert.reason)
            except Exception as _e:
                log.debug("[ISOLATION] check falhou: %s", _e)
        try:
            sk = getattr(chain, "_local_validator_sk", None)
            if sk is None:
                if not getattr(chain, "_watchdog_sk_warned", False):
                    chain._watchdog_sk_warned = True
                    log.warning("[watchdog] SK=None — nó NÃO assina")
                continue
            if getattr(chain, "_watchdog_sk_warned", False):
                chain._watchdog_sk_warned = False
                log.info("[watchdog] SK detectada pk=%s…", sk.pub_hex[:16])
            collector = getattr(chain, "_sign_collector", None)
            if collector is None:
                if not getattr(chain, "_watchdog_collector_warned", False):
                    chain._watchdog_collector_warned = True
                    log.warning("[watchdog] _sign_collector=None")
                continue
            chain._watchdog_collector_warned = False
        except Exception as e:
            log.warning("[watchdog] loop: %s", e)
    log.info("[watchdog] encerrado")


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
                    try:
                        trust.heartbeat_self(sk.pub_hex.lower())
                    except Exception:
                        pass
            except Exception:
                pass
    t = threading.Thread(target=_loop, daemon=True, name="TrustDaemon")
    t.start()
    log.info("[TrustDaemon] fallback ativado")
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
        if obj is None:
            continue
        fn = getattr(srv, fn_name, None)
        if fn is None:
            continue
        try:
            fn(obj)
        except Exception as e:
            log.error("[server] %s falhou: %s", fn_name, e)

    try:
        if hasattr(srv, "set_sk_validation_state"):
            srv.set_sk_validation_state(SK_VALIDATION_STATE)
            log.info("[server] sk_validation_state injetado")
        if hasattr(srv, "set_http_sync_state"):
            srv.set_http_sync_state(HTTP_SYNC_PROGRESS)
            log.info("[server] http_sync_state injetado")
    except Exception as e:
        log.debug("[server] set_state falhou: %s", e)

    if stop_evt is not None and hasattr(srv, "set_sk_validation_state"):
        def _refresh():
            while not stop_evt.wait(5):
                try:
                    srv.set_sk_validation_state(SK_VALIDATION_STATE)
                    if hasattr(srv, "set_http_sync_state"):
                        srv.set_http_sync_state(HTTP_SYNC_PROGRESS)
                except Exception:
                    pass
        threading.Thread(target=_refresh, daemon=True,
                         name="StateRefresh").start()
        log.info("[server] state refresh thread iniciada (5s)")

    def _run():
        try:
            import uvicorn
            from server_fastapi import app as fastapi_app
            log.info("[server] Usando FastAPI + Uvicorn na porta %d", web_port)
            uvicorn.run(
                fastapi_app,
                host=os.environ.get("BRN_WEB_HOST", "127.0.0.1"),
                port=web_port,
                log_level="warning",
                access_log=False,
            )
            return
        except Exception as e:
            log.error("[server] Uvicorn falhou: %s", e)

        try:
            srv.app.run(
                host=os.environ.get("BRN_WEB_HOST", "127.0.0.1"),
                port=web_port, threaded=True, use_reloader=False,
            )
        except Exception as e2:
            log.error("[server] app.run fallback morreu: %s", e2)

    threading.Thread(target=_run, daemon=True, name="HTTP").start()
    log.info("[server] HTTP ativo na porta %d", web_port)
    return True


def _start_explorer(chain):
    try:
        import explorer as exp
        if hasattr(exp, "set_chain"):
            exp.set_chain(chain)

        def _run():
            exp.app.run(
                host="0.0.0.0",
                port=int(os.environ.get("BRN_EXPLORER_PORT", "8080")),
                threaded=True, use_reloader=False,
            )
        threading.Thread(target=_run, daemon=True, name="EXP").start()
    except Exception as e:
        logging.getLogger("main").debug("[explorer] não iniciou: %s", e)


# =============================================================
# GUI / wallet
# =============================================================
def _is_headless_environment() -> bool:
    """True se não há display gráfico (Codespace, SSH, Docker, etc).

    Posix: sem DISPLAY nem WAYLAND_DISPLAY → headless.
    Windows/macOS: sempre tem GUI disponível → False.
    """
    if os.name == "posix":
        return not (os.environ.get("DISPLAY")
                    or os.environ.get("WAYLAND_DISPLAY"))
    return False


def _candidate_gui_passwords() -> list:
    cands = []
    seen = set()

    def _add(src: str, val: str):
        v = (val or "").strip()
        if not v or v in seen:
            return
        seen.add(v)
        cands.append((src, v))

    _add("env:BRN_WALLET_SESSION_PAS",
         os.environ.get("BRN_WALLET_SESSION_PAS", ""))
    _add("env:BRN_VALIDATOR_SEED", os.environ.get("BRN_VALIDATOR_SEED", ""))
    _add("env:BRN_NODE_PASWORD", os.environ.get("BRN_NODE_PASWORD", ""))
    p = BASE_DIR / ".node_password"
    if p.exists():
        try:
            _add("file:.node_password", p.read_text(encoding="utf-8").strip())
        except Exception:
            pass
    return cands


def _prompt_password_interactive(api, max_attempts: int = 3) -> tuple:
    try:
        if not sys.stdin.isatty():
            return False, "no_stdin", "", "stdin não é TTY"
    except Exception:
        return False, "no_stdin", "", "stdin check falhou"

    print("\n" + "=" * 60)
    print(" 🔐 ABRIR CARTEIRA BRN")
    print("=" * 60)
    print(" Carteira salva encontrada em disco.")
    print(" Digite a senha para abrir (ou ENTER para abrir a GUI vazia).\n")

    for attempt in range(1, max_attempts + 1):
        try:
            pw = input(f" Senha [{attempt}/{max_attempts}]: ")
        except (EOFError, KeyboardInterrupt):
            print("\n [cancelado]")
            return False, "cancelled", "", "cancelado"
        if not pw:
            print(" [vazio] — abrindo GUI sem carteira")
            return False, "empty_input", "", "usuário deixou vazio"
        try:
            r = api.unlock_wallet(pw)
            if r.get("ok"):
                addr = r.get("address", "")
                if r.get("sk_installed"):
                    print(f" ✅ Carteira aberta: {addr}")
                    SK_VALIDATION_STATE["gui_wallet_source"] = (
                        f"interactive:{attempt}")
                    SK_VALIDATION_STATE["address_derived"] = addr
                    SK_VALIDATION_STATE["address_configured"] = (
                        addr[:40] if addr else "")
                    return True, f"interactive:{attempt}", addr, ""
                else:
                    print(f" ⚠️  Carteira aberta: {addr}")
                    print(" ⚠️  MAS SK NÃO instalada no nó (sk_installed=False)")
                    for w in (r.get("warnings") or []):
                        print(f"     [WARN] {w}")
                    for e in (r.get("errors") or []):
                        print(f"     [ERR]  {e}")
                    SK_VALIDATION_STATE["gui_wallet_source"] = (
                        f"interactive:{attempt}:no_sk")
                    SK_VALIDATION_STATE["address_derived"] = addr
                    SK_VALIDATION_STATE["address_configured"] = (
                        addr[:40] if addr else "")
                    return True, f"interactive:{attempt}:no_sk", addr, "sk_not_installed"
            else:
                print(f" ❌ Senha incorreta: {r.get('msg', '?')}")
        except Exception as e:
            print(f" ❌ Erro: {e}")

    print(f"\n ❌ Senha incorreta {max_attempts} vezes. Abrindo GUI sem carteira.")
    SK_VALIDATION_STATE["gui_wallet_source"] = "interactive_failed"
    return False, "interactive_failed", "", f"{max_attempts} tentativas falharam"


def _auto_unlock_gui(api, allow_interactive: bool = True) -> tuple:
    log = logging.getLogger("main")
    try:
        has = api.has_wallet()
        if not has.get("exists"):
            log.info("[GUI] nenhuma carteira em disco — GUI abrirá para GERAR nova")
            SK_VALIDATION_STATE["gui_wallet_source"] = "no_wallet_on_disk"
            return False, "no_wallet_on_disk", "", "sem carteira em disco"
    except Exception as e:
        log.warning("[GUI] has_wallet() falhou: %s", e)
        return False, "has_wallet_error", "", str(e)

    try:
        aw = api.get_active_wallet()
        if aw.get("ok") and aw.get("address"):
            log.info("[GUI] carteira JÁ desbloqueada: %s…", aw["address"][:32])
            SK_VALIDATION_STATE["gui_wallet_source"] = "already_unlocked"
            return True, "already_unlocked", aw["address"], ""
    except Exception:
        pass

    cands = _candidate_gui_passwords()
    for src, pw in cands:
        try:
            log.info("[GUI] tentando unlock com %s (len=%d)…", src, len(pw))
            r = api.unlock_wallet(pw)
            if r.get("ok"):
                addr = r.get("address", "")
                if r.get("sk_installed"):
                    log.info("[GUI] ✅ carteira ABERTA com %s — address=%s",
                             src, addr)
                else:
                    log.warning(
                        "[GUI] ⚠️ carteira ABERTA com %s mas SK NÃO instalada "
                        "(sk_installed=False). Nó NÃO vai assinar. "
                        "warnings=%s errors=%s",
                        src, r.get("warnings"), r.get("errors"),
                    )
                SK_VALIDATION_STATE["gui_wallet_source"] = (
                    src if r.get("sk_installed") else f"{src}:no_sk"
                )
                SK_VALIDATION_STATE["address_derived"] = addr
                SK_VALIDATION_STATE["address_configured"] = (
                    addr[:40] if addr else "")
                return True, src, addr, (
                    "" if r.get("sk_installed") else "sk_not_installed"
                )
        except Exception as e:
            log.debug("[GUI] %s exception: %s", src, e)

    if allow_interactive:
        log.info("[GUI] nenhuma senha do env funcionou (%d tentadas). "
                 "Pedindo no console...", len(cands))
        ok, src, addr, err = _prompt_password_interactive(api, max_attempts=3)
        if ok:
            log.info("[GUI] ✅ carteira ABERTA via %s — address=%s", src, addr)
            return True, src, addr, err
        else:
            log.warning("[GUI] prompt falhou (%s) — GUI abrirá sem carteira.", src)
            return False, src, "", err

    log.warning("[GUI] ❌ não consegui abrir a carteira. "
                "Clique em 'Carregar' ou 'Gerar nova' na GUI.")
    SK_VALIDATION_STATE["gui_wallet_source"] = "all_passwords_failed"
    return False, "all_passwords_failed", "", "todas as senhas falharam"


def _start_gui(allow_interactive: bool = True) -> bool:
    """Abre a janela pywebview. DEVE rodar na MAIN THREAD
    (pywebview exige). Bloqueia até a janela ser fechada.

    Retorna:
      True  = janela abriu e foi fechada pelo usuário
      False = não foi possível abrir (webview ausente, sem DISPLAY,
              erro de import) — chamador deve cair para headless.
    """
    # [FIX v13.9.29] Import falha → retornar False (não encerrar o nó)
    try:
        import webview
    except Exception as e:
        logging.getLogger("main").warning(
            "[gui] pywebview indisponível (%s) — use MODO HEADLESS", e)
        return False

    try:
        from app_wallet_v3 import WalletApi
    except Exception as e:
        logging.getLogger("main").warning(
            "[gui] app_wallet_v3 indisponível (%s) — use MODO HEADLESS", e)
        return False

    try:
        log = logging.getLogger("main")
        api = WalletApi()
        log.info("[GUI] tentando abrir carteira salva...")
        ok, source, addr, err = _auto_unlock_gui(
            api, allow_interactive=allow_interactive)
        if ok:
            log.info("[GUI] auto-unlock OK (source=%s) — janela com carteira",
                     source)
        elif source == "no_wallet_on_disk":
            log.info("[GUI] sem carteira — janela abre em modo CRIAÇÃO")
        else:
            log.info("[GUI] sem carteira aberta (%s) — janela abre vazia", source)

        web_port = int(
            os.environ.get("BRN_WEB_PORT")
            or os.environ.get("PORT")
            or "5000"
        )
        http_url = f"http://127.0.0.1:{web_port}/wallet"
        url = http_url

        if _HAS_REQUESTS:
            for _ in range(20):
                try:
                    r = _requests.get(http_url, timeout=1)
                    if r.status_code < 500:
                        log.info("[gui] servidor HTTP OK (%s) — abrindo via HTTP",
                                 r.status_code)
                        break
                except Exception:
                    pass
                time.sleep(0.5)
            else:
                log.warning("[gui] servidor HTTP não respondeu em 10s — "
                            "caindo para file://")
                wallet_path = BASE_DIR / "index_wallet.html"
                if not wallet_path.exists():
                    wallet_path = BASE_DIR / "panel.html"
                url = wallet_path.as_uri() if wallet_path.exists() else "about:blank"
        else:
            wallet_path = BASE_DIR / "index_wallet.html"
            if not wallet_path.exists():
                wallet_path = BASE_DIR / "panel.html"
            url = wallet_path.as_uri() if wallet_path.exists() else "about:blank"

        log.info("[gui] abrindo %s", url)

        # [FIX v13.9.28] pywebview EXIGE main thread — chamar start()
        # diretamente (bloqueia até o usuário fechar a janela).
        webview.create_window("BRN Wallet", url=url, width=1100, height=780,
                              js_api=api)
        webview.start()
        log.info("[gui] janela fechada pelo usuário")
        return True
    except Exception as e:
        logging.getLogger("main").warning("[gui] falha: %s", e)
        return False


# ============================================================
# SK resolution
# ============================================================
def _resolve_validator_sk() -> tuple:
    """Resolve a SK do validador. sk_hex NÃO é logada; .validator_sk
    é criptografado via secure_store."""
    log = logging.getLogger("main")
    if not _HAS_WALLET:
        log.error("[SK] wallet.Wallet indisponível")
        return "", "", "", "error"

    sk_env = os.environ.get("BRN_VALIDATOR_SK_HEX", "").strip()
    if sk_env:
        if len(sk_env) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sk_env):
            log.warning("[SK] BRN_VALIDATOR_SK_HEX inválida (len=%d) — ignorando",
                        len(sk_env))
        else:
            try:
                w = _Wallet(private_key_hex=sk_env)
                log.info("[SK] fonte: env:BRN_VALIDATOR_SK_HEX")
                return sk_env, w.address, w.pub_hex, "env:sk_hex"
            except Exception as e:
                log.warning("[SK] Wallet(sk_env) falhou: %s", e)

    seed = os.environ.get("BRN_VALIDATOR_SEED", "").strip()
    if seed:
        try:
            sk_hex = hashlib.sha256(seed.encode("utf-8")).hexdigest()
            w = _Wallet(private_key_hex=sk_hex)
            log.info("[SK] fonte: env:BRN_VALIDATOR_SEED → sha256(seed) = %s…",
                     sk_hex[:16])
            return sk_hex, w.address, w.pub_hex, "env:seed"
        except Exception as e:
            log.warning("[SK] derivação de seed falhou: %s", e)

    pw = _get_identity_password()
    enc_file = BASE_DIR / ".validator_sk.enc"
    plain_file = BASE_DIR / ".validator_sk"

    if enc_file.exists() and pw:
        try:
            from secure_store import load_node_identity
            data = load_node_identity(pw, str(enc_file))
            sk_hex = (data.get("sk") or "").strip()
            if len(sk_hex) == 64 and all(c in "0123456789abcdefABCDEF" for c in sk_hex):
                w = _Wallet(private_key_hex=sk_hex)
                log.info("[SK] fonte: secure_store %s", enc_file.name)
                return sk_hex, w.address, w.pub_hex, "secure_store"
        except Exception as e:
            log.debug("[SK] secure_store falhou para %s: %s", enc_file.name, e)

    if plain_file.exists():
        try:
            content = plain_file.read_text(encoding="utf-8").strip()
            sk_hex = content.split("|")[0].strip()
            if len(sk_hex) == 64 and all(c in "0123456789abcdefABCDEF" for c in sk_hex):
                w = _Wallet(private_key_hex=sk_hex)
                log.info("[SK] fonte: arquivo %s (texto plano)", plain_file.name)
                if pw:
                    try:
                        from secure_store import save_node_identity
                        save_node_identity(
                            {"sk": sk_hex, "pub": w.pub_hex,
                             "migrated_from": "plaintext",
                             "migrated_at": int(time.time())},
                            pw, str(enc_file),
                        )
                        log.info("[SK] migrado para secure_store %s", enc_file.name)
                    except Exception as e:
                        log.debug("[SK] migração para secure_store falhou: %s", e)
                return sk_hex, w.address, w.pub_hex, "file"
            else:
                log.warning("[SK] %s corrompido — ignorando", plain_file.name)
        except Exception as e:
            log.warning("[SK] leitura de %s falhou: %s", plain_file.name, e)

    try:
        w = _Wallet()
        sk_hex = w.priv_hex
        address = w.address
        pubkey = w.pub_hex
        source = "generated:volatile"

        if pw:
            try:
                from secure_store import save_node_identity
                save_node_identity(
                    {"sk": sk_hex, "pub": pubkey,
                     "created_at": int(time.time())},
                    pw, str(enc_file),
                )
                source = "generated:secure_store"
                log.info("[SK] nova SK salva em secure_store %s", enc_file.name)
            except Exception as e:
                log.warning("[SK] secure_store falhou ao salvar: %s", e)
                try:
                    plain_file.write_text(sk_hex + "\n", encoding="utf-8")
                    try:
                        os.chmod(plain_file, 0o600)
                    except Exception:
                        pass
                    source = "generated:file"
                except Exception as e2:
                    log.warning("[SK] não gravei .validator_sk: %s (volátil)", e2)
        else:
            try:
                plain_file.write_text(sk_hex + "\n", encoding="utf-8")
                try:
                    os.chmod(plain_file, 0o600)
                except Exception:
                    pass
                source = "generated:file"
            except Exception as e:
                log.warning("[SK] não gravei .validator_sk: %s (volátil)", e)

        log.warning("=" * 64)
        log.warning(" [SK] NOVA CARTEIRA GERADA — GUARDE PARA RECUPERAR")
        log.warning("=" * 64)
        log.warning("   address: %s", address)
        log.warning("   pubkey : %s", pubkey)
        log.warning("   sk_hex : %s... (primeiros 8 chars)", sk_hex[:8])
        log.warning("")
        log.warning("   Para reusar: BRN_VALIDATOR_SEED=<qualquer-senha>")
        log.warning("   Ou copie a sk_hex para: BRN_VALIDATOR_SK_HEX=<sua-sk>")
        log.warning("=" * 64)

        return sk_hex, address, pubkey, source
    except Exception as e:
        log.error("[SK] geração falhou: %s", e)
        return "", "", "", "error"


def _ping_origin(timeout: float = 3.0) -> bool:
    log = logging.getLogger("main")
    if os.environ.get("BRN_IS_ORIGIN", "0") == "1":
        return True
    pool_url = os.environ.get("BRN_POOL_URL", "").strip().rstrip("/")
    if not pool_url:
        return False
    if not _HAS_REQUESTS:
        try:
            import urllib.request
            req = urllib.request.Request(
                f"{pool_url}/api/status",
                headers={"User-Agent": "brn-main/13.9.29"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status == 200
        except Exception as e:
            log.debug("[ORIGIN] urllib ping falhou: %s", e)
            return False
    try:
        r = _requests.get(f"{pool_url}/api/status", timeout=timeout)
        return r.status_code == 200
    except Exception as e:
        log.debug("[ORIGIN] requests ping falhou: %s", e)
        return False


def _install_sk_local_only(chain, sk_hex: str, address: str,
                           pubkey: str) -> bool:
    log = logging.getLogger("main")
    try:
        chain.set_local_validator_sk(sk_hex)
        log.info("[SK] instalada localmente (sem propagar) pk=%s…",
                 pubkey[:16])
        return True
    except Exception as e:
        log.exception("[SK] set_local_validator_sk falhou: %s", e)
        return False


# ============================================================
# HTTP SYNC
# ============================================================
def _try_truncate_chain_in_place(chain, target_height: int, log) -> bool:
    db = chain.db
    candidates = [
        ("remove_blocks_above", (target_height,)),
        ("truncate_to", (target_height,)),
        ("prune_above", (target_height,)),
        ("truncate", (target_height,)),
        ("reset_to_height", (target_height,)),
    ]
    for meth_name, args in candidates:
        if not hasattr(db, meth_name):
            continue
        try:
            fn = getattr(db, meth_name)
            result = fn(*args)
            log.warning("[HTTP-SYNC] truncado via db.%s%s → %r",
                        meth_name, args, result)
            try:
                new_h = int(db.height())
            except Exception:
                new_h = -999
            if new_h <= target_height:
                log.warning("[HTTP-SYNC] altura após truncate: %d (alvo %d)",
                            new_h, target_height)
                return True
            log.warning("[HTTP-SYNC] db.%s não reduziu a altura (agora %d)",
                        meth_name, new_h)
        except Exception as e:
            log.debug("[HTTP-SYNC] db.%s falhou: %s", meth_name, e)

    log.error("[HTTP-SYNC] ChainDB não expõe método de truncate conhecido")
    return False


def _force_http_sync_loop(chain, pool_url, stop_evt):
    log = logging.getLogger("main")
    log.info("[HTTP-SYNC] Thread iniciada (peer=%s)", pool_url)

    try:
        TRUNCATE_ON_REJECT = os.environ.get(
            "BRN_HTTP_SYNC_TRUNCATE_ON_REJECT", "0") == "1"
    except Exception:
        TRUNCATE_ON_REJECT = False

    try:
        TRUNCATE_HEIGHT = int(
            os.environ.get("BRN_HTTP_SYNC_TRUNCATE_HEIGHT", "0"))
    except (ValueError, TypeError):
        TRUNCATE_HEIGHT = 0

    try:
        POLL_INTERVAL = float(
            os.environ.get("BRN_HTTP_SYNC_POLL_INTERVAL", "60"))
    except (ValueError, TypeError):
        POLL_INTERVAL = 60.0
    POLL_INTERVAL = max(10.0, POLL_INTERVAL)

    time.sleep(15)

    while not stop_evt.is_set():
        try:
            try:
                r = _requests.get(f"{pool_url}/api/status", timeout=10)
                target_h = int(r.json().get("height", 0) or 0)
            except Exception as e:
                log.warning("[HTTP-SYNC] Origin inacessível: %s", e)
                HTTP_SYNC_PROGRESS["syncing"] = False
                if stop_evt.wait(POLL_INTERVAL * 0.5):
                    break
                continue

            local_h = int(chain.db.height())
            HTTP_SYNC_PROGRESS["target_height"] = target_h
            HTTP_SYNC_PROGRESS["local_height"] = local_h
            HTTP_SYNC_PROGRESS["best_peer"] = pool_url
            SK_VALIDATION_STATE["local_height"] = local_h

            if target_h <= 0:
                HTTP_SYNC_PROGRESS["syncing"] = False
                HTTP_SYNC_PROGRESS["percent"] = 0.0
                if stop_evt.wait(POLL_INTERVAL):
                    break
                continue

            if local_h >= target_h:
                HTTP_SYNC_PROGRESS["syncing"] = False
                HTTP_SYNC_PROGRESS["percent"] = 100.0
                if stop_evt.wait(POLL_INTERVAL):
                    break
                continue

            HTTP_SYNC_PROGRESS["syncing"] = True
            HTTP_SYNC_PROGRESS["percent"] = round(
                (max(local_h, 0) / max(target_h, 1)) * 100.0, 1)

            log.info("[HTTP-SYNC] iniciando: local=%d target=%d (faltam %d)",
                     local_h, target_h, target_h - local_h)

            start = max(0, local_h + 1)
            batch = 100
            reject_info = None

            while start <= target_h and not stop_evt.is_set():
                try:
                    r = _requests.get(
                        f"{pool_url}/api/blocks?start={start}&limit={batch}",
                        timeout=30,
                    )
                    blocks = r.json().get("blocks", []) or []
                    if not blocks:
                        log.warning(
                            "[HTTP-SYNC] peer retornou vazio em start=%d", start)
                        break

                    for blk in blocks:
                        ok, msg = chain.accept_block(blk)
                        if not ok:
                            reject_info = {
                                "height": int(blk.get("height", -1)),
                                "msg": msg,
                            }
                            log.error(
                                "[HTTP-SYNC] bloco #%s rejeitado: %s",
                                blk.get("height"), msg)
                            break

                    if reject_info:
                        break

                    start += len(blocks)
                    local_h = int(chain.db.height())
                    HTTP_SYNC_PROGRESS["local_height"] = local_h
                    SK_VALIDATION_STATE["local_height"] = local_h
                    if target_h > 0:
                        HTTP_SYNC_PROGRESS["percent"] = min(
                            100.0,
                            round((max(local_h, 0) / target_h) * 100.0, 1),
                        )
                    log.info("[HTTP-SYNC] progresso: %d/%d (%.1f%%)",
                             local_h, target_h,
                             HTTP_SYNC_PROGRESS["percent"])
                except Exception as e:
                    log.warning("[HTTP-SYNC] erro no lote start=%d: %s",
                                start, e)
                    break

            if reject_info:
                log.error("[HTTP-SYNC] " + "=" * 50)
                log.error("[HTTP-SYNC] reject em #%s", reject_info.get("height"))
                log.error("[HTTP-SYNC]   %s", reject_info.get("msg"))
                log.error("[HTTP-SYNC] Diagnóstico sugerido:")
                log.error("[HTTP-SYNC]   1. SK local:  python3 app_wallet_v3.py --verify-sk")
                log.error("[HTTP-SYNC]   2. Trust:     python3 auto_trust_daemon.py --once --dry-run")
                log.error("[HTTP-SYNC]   3. re-sync:   BRN_HTTP_SYNC_TRUNCATE_ON_REJECT=1")
                log.error("[HTTP-SYNC]      ou python3 main.py --force-http-resync")
                log.error("[HTTP-SYNC] " + "=" * 50)

                if TRUNCATE_ON_REJECT:
                    log.warning("[HTTP-SYNC] TRUNCATE_ON_REJECT=1 → "
                                "truncando para %d", TRUNCATE_HEIGHT)
                    if _try_truncate_chain_in_place(chain, TRUNCATE_HEIGHT, log):
                        log.info("[HTTP-SYNC] truncado, retomando em 5s")
                        if stop_evt.wait(5):
                            break
                        continue
                    else:
                        log.error("[HTTP-SYNC] truncate in-place falhou.")
                        log.error("[HTTP-SYNC] use: python3 main.py --force-http-resync")
                        HTTP_SYNC_PROGRESS["syncing"] = False
                        if stop_evt.wait(300):
                            break
                        continue
                else:
                    HTTP_SYNC_PROGRESS["syncing"] = False
                    if stop_evt.wait(POLL_INTERVAL * 5):
                        break
                    continue

            if stop_evt.wait(POLL_INTERVAL):
                break

        except Exception as e:
            log.error("[HTTP-SYNC] erro no loop: %s", e)
            HTTP_SYNC_PROGRESS["syncing"] = False
            if stop_evt.wait(30):
                break


# ============================================================
# AUTO-MINE — lógica DINÂMICA por altura da rede (v13.9.28)
# ============================================================
def _auto_mine_loop(chain, address: str, pubkey: str, web_port: int,
                    stop_evt: threading.Event,
                    fast_sync_until: int = 0) -> None:
    """Loop de auto-mineração com gates DINÂMICOS.

    Regra: minera quando `local_h >= max_network_height - tolerance`
    E ao menos `MIN_VALIDATORS` peers estão na mesma altura ±tolerance.
    `fast_sync_until` continua sendo usado pelo _maybe_enable_fast_sync
    (skip de validação), mas NÃO bloqueia mais a mineração.
    """
    log = logging.getLogger("main")
    log.info("[AUTO-MINE] loop iniciado (modo=dinâmico, fast_sync_until=%d)",
             fast_sync_until)

    _is_origin = os.environ.get("BRN_IS_ORIGIN", "0") == "1"
    _FORCE_MINE = os.environ.get("BRN_FORCE_MINE", "0") == "1"

    try:
        MIN_VALIDATORS = max(1, int(os.environ.get(
            "BRN_MIN_VALIDATORS_FOR_MINING", "1")))
    except (ValueError, TypeError):
        MIN_VALIDATORS = 1

    try:
        TOLERANCE = max(0, int(os.environ.get(
            "BRN_VALIDATOR_HEIGHT_TOLERANCE", "1")))
    except (ValueError, TypeError):
        TOLERANCE = 1

    try:
        MAX_AGE_S = max(30, int(os.environ.get(
            "BRN_VALIDATOR_MAX_AGE_S", "300")))
    except (ValueError, TypeError):
        MAX_AGE_S = 300

    try:
        NO_NET_FALLBACK_S = max(0, int(os.environ.get(
            "BRN_NO_NETWORK_FALLBACK_S", "300")))
    except (ValueError, TypeError):
        NO_NET_FALLBACK_S = 300
    NO_NET_CYCLES = (max(1, NO_NET_FALLBACK_S // 30)
                     if NO_NET_FALLBACK_S > 0 else 0)

    SK_VALIDATION_STATE["auto_mine_status"] = "starting"
    SK_VALIDATION_STATE["fast_sync_until"] = fast_sync_until
    SK_VALIDATION_STATE["fast_sync_active"] = False

    if _is_origin and not _FORCE_MINE:
        log.info("[AUTO-MINE] Origin: mineração local pulada (usar pool)")
        return

    pool_url = os.environ.get("BRN_POOL_URL", "").strip()
    failures = 0
    currently_running = False
    no_network_cycles = 0

    while not stop_evt.is_set():
        try:
            local_h = int(chain.db.height())
            SK_VALIDATION_STATE["local_height"] = local_h

            # ============================================================
            # Gate 1: SK instalada
            # ============================================================
            if getattr(chain, "_local_validator_sk", None) is None:
                SK_VALIDATION_STATE["auto_mine_status"] = "waiting_sk"
                SK_VALIDATION_STATE["validators_ready"] = False
                SK_VALIDATION_STATE["validators_reason"] = "SK não instalada"
                if currently_running:
                    log.warning("[AUTO-MINE] SK sumiu — parando PoolClient")
                    try:
                        _requests.post(
                            f"http://127.0.0.1:{web_port}/api/pool/stop_local",
                            json={}, timeout=10)
                    except Exception:
                        pass
                    currently_running = False
                if stop_evt.wait(10):
                    break
                continue

            # ============================================================
            # Gate 2: altura dinâmica da rede
            # ============================================================
            if _FORCE_MINE:
                max_network_h, max_source = local_h, "forced"
            else:
                max_network_h, max_source = _get_network_max_height(
                    chain, pool_url, max_age_s=MAX_AGE_S)

            SK_VALIDATION_STATE["network_max_height"] = max_network_h
            SK_VALIDATION_STATE["network_max_source"] = max_source

            if max_network_h == 0 and not _FORCE_MINE:
                no_network_cycles += 1
                if NO_NET_CYCLES > 0 and no_network_cycles < NO_NET_CYCLES:
                    SK_VALIDATION_STATE["auto_mine_status"] = "waiting_network"
                    SK_VALIDATION_STATE["validators_ready"] = False
                    SK_VALIDATION_STATE["validators_reason"] = (
                        f"sem rede — aguardando "
                        f"({no_network_cycles * 30}s/{NO_NET_FALLBACK_S}s)"
                    )
                    if currently_running:
                        log.warning("[AUTO-MINE] rede sumiu — parando PoolClient")
                        try:
                            _requests.post(
                                f"http://127.0.0.1:{web_port}/api/pool/stop_local",
                                json={}, timeout=10)
                        except Exception:
                            pass
                        currently_running = False
                    log.info(
                        "[AUTO-MINE] sem peers/origin (%d/%d ciclos antes "
                        "do fallback isolado)",
                        no_network_cycles, NO_NET_CYCLES)
                    if stop_evt.wait(30):
                        break
                    continue
                log.warning(
                    "[AUTO-MINE] %ds sem rede — liberando mineração ISOLADA "
                    "(BRN_NO_NETWORK_FALLBACK_S=%d). Blocos podem virar "
                    "órfãos quando a rede voltar.",
                    no_network_cycles * 30, NO_NET_FALLBACK_S)
                max_network_h, max_source = local_h, "isolated_fallback"
            else:
                no_network_cycles = 0

            # Gate 3: sincronizado com a rede?
            if max_network_h > 0 and local_h < (max_network_h - TOLERANCE):
                gap = max_network_h - local_h
                SK_VALIDATION_STATE["auto_mine_status"] = "syncing"
                SK_VALIDATION_STATE["validators_ready"] = False
                SK_VALIDATION_STATE["validators_reason"] = (
                    f"sincronizando: local={local_h} rede={max_network_h} "
                    f"({max_source})"
                )
                if currently_running:
                    log.warning("[AUTO-MINE] atrás da rede — parando PoolClient")
                    try:
                        _requests.post(
                            f"http://127.0.0.1:{web_port}/api/pool/stop_local",
                            json={}, timeout=10)
                    except Exception:
                        pass
                    currently_running = False
                log.info(
                    "[AUTO-MINE] aguardando sync: local=%d rede=%d gap=%d "
                    "(fonte=%s)",
                    local_h, max_network_h, gap, max_source)
                if stop_evt.wait(15):
                    break
                continue

            # ============================================================
            # Gate 4: peers sincronizados (garante quem pode assinar)
            # ============================================================
            ok_val, reason_val, detail_val = _verify_validators_synced(
                chain,
                min_validators=MIN_VALIDATORS,
                tolerance=TOLERANCE,
                max_age_s=MAX_AGE_S,
            )
            SK_VALIDATION_STATE["validators_ready"] = ok_val
            SK_VALIDATION_STATE["validators_reason"] = reason_val
            SK_VALIDATION_STATE["validators_detail"] = detail_val

            if not ok_val:
                if max_source == "isolated_fallback" and local_h > 0:
                    log.warning(
                        "[AUTO-MINE] fallback isolado sem peers "
                        "sincronizados — minerando sozinho (será reorg "
                        "quando peers chegarem).")
                else:
                    SK_VALIDATION_STATE["auto_mine_status"] = "waiting_validators"
                    if currently_running:
                        log.warning("[AUTO-MINE] validadores dessincronizados — "
                                    "parando PoolClient")
                        try:
                            _requests.post(
                                f"http://127.0.0.1:{web_port}/api/pool/stop_local",
                                json={}, timeout=10)
                        except Exception:
                            pass
                        currently_running = False
                    log.info("[AUTO-MINE] aguardando validadores: %s",
                             reason_val)
                    if stop_evt.wait(30):
                        break
                    continue

            # ============================================================
            # Gates OK — iniciar/garantir PoolClient
            # ============================================================
            pool_already = False
            if _HAS_REQUESTS:
                try:
                    r = _requests.get(
                        f"http://127.0.0.1:{web_port}/api/pool/local_status",
                        timeout=5)
                    if r.status_code == 200 and r.json().get("running"):
                        pool_already = True
                except Exception:
                    pass

            if pool_already:
                SK_VALIDATION_STATE["auto_mine_status"] = "running"
                currently_running = True
                if stop_evt.wait(30):
                    break
                continue

            SK_VALIDATION_STATE["auto_mine_status"] = "starting_pool"
            log.info("[AUTO-MINE] ✅ gates OK — iniciando PoolClient "
                     "(local=%d rede=%d ±%d, fonte=%s)",
                     local_h, max_network_h, TOLERANCE, max_source)

            if not _HAS_REQUESTS:
                SK_VALIDATION_STATE["auto_mine_status"] = "error_no_requests"
                if stop_evt.wait(60):
                    break
                continue

            try:
                # [v13.9.29] marca como auto-mine para o endpoint
                # /api/pool/start_local NÃO aplicar o gate manual de
                # 3 peers exatos (a auto-mineração tem gates próprios
                # acima). Chamada manual do botão continua sem este
                # campo e passa pelo gate manual normalmente.
                r = _requests.post(
                    f"http://127.0.0.1:{web_port}/api/pool/start_local",
                    json={"address": address, "pubkey": pubkey,
                          "auto_mine": True},
                    timeout=15,
                )
                try:
                    data = r.json() if r.content else {}
                except Exception:
                    data = {"ok": False, "msg": f"HTTP {r.status_code}"}

                if data.get("ok"):
                    failures = 0
                    currently_running = True
                    SK_VALIDATION_STATE["auto_mine_status"] = "running"
                    log.info("[AUTO-MINE] ✅ PoolClient iniciado (miner_id=%s)",
                             data.get("miner_id", "?"))
                else:
                    failures += 1
                    SK_VALIDATION_STATE["auto_mine_status"] = (
                        f"failed:{data.get('msg', '?')[:60]}"
                    )
                    log.warning("[AUTO-MINE] PoolClient falhou (%d): %s",
                                failures, data.get("msg", "?"))
            except Exception as e:
                failures += 1
                SK_VALIDATION_STATE["auto_mine_status"] = (
                    f"error:{type(e).__name__}"
                )
                log.warning("[AUTO-MINE] start_local exception: %s", e)

        except Exception as e:
            log.exception("[AUTO-MINE] loop exceção: %s", e)

        if stop_evt.wait(30):
            break

    SK_VALIDATION_STATE["auto_mine_status"] = "stopped"
    log.info("[AUTO-MINE] loop encerrado")


# =============================================================
# Status reporter
# =============================================================
def _status_reporter_loop(chain, stop_evt: threading.Event,
                          interval: int = 30) -> None:
    log = logging.getLogger("main")
    try:
        interval = max(10, int(os.environ.get(
            "BRN_STATUS_LOG_INTERVAL", str(interval))))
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
                if not addr:
                    continue
                ip = addr.rsplit(":", 1)[0] if ":" in addr else addr
                if not ip or ip.startswith("127.") or ip == "0.0.0.0":
                    continue
                try:
                    ph = int(p.get("height", 0) or 0)
                    ls = float(p.get("last_seen", 0) or 0)
                except (ValueError, TypeError):
                    continue
                if ls > 0 and (now - ls) > 300:
                    continue
                fresh += 1
                if ph > target_h:
                    target_h = ph

            try:
                net_max_h, net_src = _get_network_max_height(
                    chain, os.environ.get("BRN_POOL_URL", "").strip())
            except Exception:
                net_max_h, net_src = 0, ""
            if net_max_h > target_h:
                target_h = net_max_h

            pct = 100.0 if target_h == 0 else min(
                100.0, round((max(h, 0) / target_h) * 100.0, 1))

            try:
                ok_val, _reason_val, detail_val = _verify_validators_synced(
                    chain, min_validators=1, tolerance=1, max_age_s=300)
                n_synced = len(detail_val.get("synced_peers", []))
            except Exception:
                ok_val = False
                n_synced = 0

            if getattr(chain, "_local_validator_sk", None) is None:
                gate_s = "no_sk"
            elif not ok_val:
                gate_s = f"val({n_synced}/1)"
            elif h < target_h - 1:
                gate_s = f"sync({h}/{target_h})"
            else:
                gate_s = "OK"

            sk = getattr(chain, "_local_validator_sk", None)
            if sk is None:
                sign_s = "NO"
                pk_s = "-"
            else:
                sign_s = "YES"
                try:
                    pk_s = (getattr(sk, "pub_hex", "") or "")[:16]
                except Exception:
                    pk_s = "?"

            log.info(
                "[STATUS %s] h=%d/%d sync=%.0f%% peers=%d val=%s gate=%s "
                "sign=%s pk=%s net=%s",
                time.strftime("%H:%M:%S"),
                h, target_h, pct, fresh,
                "YES" if ok_val else "NO",
                gate_s, sign_s, pk_s, net_src or "-",
            )
        except Exception as e:
            log.debug("[STATUS] reporter falhou: %s", e)


# =============================================================
# Auto-configure
# =============================================================
def _auto_configure(chain, p2p, trust, web_port: int, is_origin: bool,
                    stop_evt: threading.Event,
                    force_auto_mine: bool = False,
                    fast_sync_until: int = 0) -> None:
    log = logging.getLogger("main")
    sk_hex, address, pubkey, source = _resolve_validator_sk()

    SK_VALIDATION_STATE.update({
        "checked": True, "ok": bool(sk_hex), "source": source,
        "address_configured": address[:40] if address else "",
        "address_derived": address,
        "pubkey_configured": pubkey[:40] if pubkey else "",
        "pubkey_derived": pubkey,
        "error": "" if sk_hex else "não foi possível resolver SK",
    })

    log.info("=" * 64)
    log.info(" [SK RESOLUTION v13.9.29]")
    log.info("=" * 64)
    log.info("  source           : %s", source or "(nenhum)")
    log.info("  SK_HEX len       : %d", len(sk_hex) if sk_hex else 0)
    log.info("  ADDRESS          : %s",
             (address[:40] + "…") if address else "(vazio)")
    log.info("  PUBKEY           : %s",
             (pubkey[:40] + "…") if pubkey else "(vazio)")

    if not sk_hex:
        log.error("  RESULTADO        : ❌ não foi possível resolver SK")
        log.error("=" * 64)
        return

    log.info("  RESULTADO        : ✅ SK resolvida")
    log.info("=" * 64)
    _install_sk_local_only(chain, sk_hex, address, pubkey)

    log.info("[AUTO-CONFIG] pingando Origin...")
    origin_online = _ping_origin(timeout=3.0)
    SK_VALIDATION_STATE["origin_online"] = origin_online

    if origin_online:
        log.info("[AUTO-CONFIG] Origin ONLINE — propagando SK...")
        if not _HAS_WI:
            log.error("[AUTO-CONFIG] wallet_integrator indisponível")
        else:
            try:
                r = _wi.integrate_and_propagate(
                    chain, sk_hex, address=address, pubkey=pubkey,
                    p2p=p2p, trust=trust, logger=log,
                )
                if r.get("ok"):
                    log.info(
                        "[AUTO-CONFIG] ✅ SK propagada (in_trust=%s "
                        "in_top5=%s propagated=%s)",
                        r.get("in_trust"), r.get("in_top5"),
                        r.get("propagated"),
                    )
                else:
                    log.warning("[AUTO-CONFIG] ⚠️ propagate falhou: %s",
                                r.get("errors") or r.get("msg"))
            except Exception as e:
                log.exception(
                    "[AUTO-CONFIG] integrate_and_propagate falhou: %s", e)
    else:
        log.warning("[AUTO-CONFIG] ⚠️ Origin OFFLINE — SK instalada localmente.")

    env_auto_mine = os.environ.get("BRN_AUTO_MINE", "").strip()
    if env_auto_mine == "1":
        should_mine = True
        reason = "BRN_AUTO_MINE=1"
    elif env_auto_mine == "0":
        should_mine = False
        reason = "BRN_AUTO_MINE=0"
    elif force_auto_mine:
        should_mine = True
        reason = "--auto-mine"
    elif is_origin:
        should_mine = True
        reason = "origin (padrão)"
    else:
        should_mine = False
        reason = "cliente + BRN_AUTO_MINE não setado"

    log.info("[AUTO-CONFIG] auto-mine: %s (%s)", should_mine, reason)

    if not should_mine:
        SK_VALIDATION_STATE["auto_mine_status"] = "disabled"
        return

    if not address or not pubkey:
        SK_VALIDATION_STATE["auto_mine_status"] = "error_no_addr"
        return

    threading.Thread(
        target=_auto_mine_loop,
        args=(chain, address, pubkey, web_port, stop_evt, fast_sync_until),
        daemon=True, name="AutoMine",
    ).start()


def _delayed_auto_configure(chain, p2p, trust, web_port: int, is_origin: bool,
                            stop_evt: threading.Event,
                            force_auto_mine: bool = False,
                            fast_sync_until: int = 0) -> None:
    try:
        time.sleep(3)
        _auto_configure(
            chain, p2p, trust, web_port, is_origin, stop_evt,
            force_auto_mine=force_auto_mine,
            fast_sync_until=fast_sync_until,
        )
    except Exception as e:
        logging.getLogger("main").exception("[AUTO-CONFIG] falhou: %s", e)


def _resolve_config(log) -> dict:
    cfg = {
        "bootstrap": "", "bootstrap_source": "(vazio)",
        "pool_url": "", "pool_url_source": "(vazio)",
    }
    env_bootstrap = os.environ.get("BRN_BOOTSTRAP_PEERS", "").strip()
    if env_bootstrap:
        cfg["bootstrap"] = env_bootstrap
        cfg["bootstrap_source"] = "env:BRN_BOOTSTRAP_PEERS"
    else:
        json_bootstrap = _read_bootstrap_json()
        if json_bootstrap:
            cfg["bootstrap"] = json_bootstrap
            cfg["bootstrap_source"] = "file:bootstrap_peers.json"
            os.environ["BRN_BOOTSTRAP_PEERS"] = json_bootstrap

    env_pool = os.environ.get("BRN_POOL_URL", "").strip()
    if env_pool:
        cfg["pool_url"] = env_pool
        cfg["pool_url_source"] = "env:BRN_POOL_URL"
    else:
        if cfg["bootstrap"]:
            first = cfg["bootstrap"].split(",")[0].strip()
            if ":" in first:
                host = first.rsplit(":", 1)[0]
                cfg["pool_url"] = f"http://{host}:5000"
                cfg["pool_url_source"] = "inferido do bootstrap"
                os.environ["BRN_POOL_URL"] = cfg["pool_url"]
    return cfg


def _do_force_http_resync(db_path: str, headless: bool = False) -> int:
    """Renomeia o DB para .bak.TIMESTAMP. Retorna código de saída."""
    if not os.path.isabs(db_path):
        db_path = str(BASE_DIR / db_path)

    if not os.path.exists(db_path):
        print(f"[main] DB não existe: {db_path}")
        return 0

    # [GUARD] Sem fonte de rede, renomear o DB apaga a única cadeia válida
    # local (origin fica offline e o nó mina blocos órfãos do genesis).
    # Exige confirmação explícita quando o Origin não responde com altura.
    pool_url = os.environ.get("BRN_POOL_URL", "").strip().rstrip("/")
    origin_ok = False
    if pool_url:
        try:
            import json as _json
            import urllib.request as _urllib_request
            with _urllib_request.urlopen(
                    pool_url + "/api/status", timeout=5) as _r:
                _data = _json.loads(
                    _r.read().decode("utf-8", "ignore"))
            origin_ok = int(_data.get("height", 0) or 0) > 0
        except Exception:
            origin_ok = False
    if not origin_ok:
        if os.environ.get("BRN_FORCE_RESYNC_CONFIRM", "0") != "1":
            print("[main] CANCELADO: BRN_POOL_URL inacessível ou sem altura.")
            print("       Sem fonte de rede, o re-sync criaria uma cadeia nova")
            print("       órfã do genesis. Resolva a conectividade do Origin e")
            print("       tente de novo; ou defina BRN_FORCE_RESYNC_CONFIRM=1")
            print("       apenas se souber que o backup atual será restaurado.")
            return 3
        print("[main] AVISO: Origin inacessível, mas BRN_FORCE_RESYNC_CONFIRM=1")
        print("       — prosseguindo com a renomeação (não recomendado).")

    backup = f"{db_path}.bak.{int(time.time())}"
    try:
        os.rename(db_path, backup)
    except Exception as e:
        print(f"[main] falha ao renomear DB: {e}")
        return 1

    for ext in ("-wal", "-shm"):
        src = db_path + ext
        if os.path.exists(src):
            try:
                os.rename(src, backup + ext)
            except Exception as e:
                print(f"[main] aviso: não renomeei {src}: {e}")

    print(f"[main] DB renomeado: {db_path} → {backup}")
    print("[main] Agora rode novamente sem --force-http-resync:")
    print(f"[main]   python3 main.py" + (" --headless" if headless else ""))
    print("[main] O nó vai re-sincronizar do genesis via HTTP/P2P.")
    return 0


# =============================================================
# MAIN
# =============================================================
def main() -> int:
    args = parse_args()
    if args.version:
        print(f"BRN Node v{VERSION} (build {BUILD_DATE})")
        return 0
    if args.skip_verify:
        print("[main] --skip-verify ativo")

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

    web_port = int(
        os.environ.get("BRN_WEB_PORT")
        or os.environ.get("PORT")
        or "5000"
    )

    os.environ["BRN_WEB_PORT"] = str(web_port)

    p2p_port = int(os.environ.get("BRN_P2P_PORT", "6001"))
    db_path = args.db or os.environ.get("BRN_DB", "brn_v2_chain.db")

    if args.force_http_resync:
        return _do_force_http_resync(db_path, headless=args.headless)

    log = _setup_logging()

    try:
        import auto_discovery
        auto_discovery.auto_configure_bootstrap()
        log.info("[AUTO-DISCOVERY] bootstrap atualizado via Tailscale")
    except ImportError:
        log.debug("[AUTO-DISCOVERY] auto_discovery.py não encontrado.")
    except Exception as e:
        log.warning("[AUTO-DISCOVERY] falhou: %s", e)

    fast_sync_until = _resolve_fast_sync_until(args)
    _maybe_enable_fast_sync(fast_sync_until, args)
    SK_VALIDATION_STATE["fast_sync_until"] = fast_sync_until

    log.info("=" * 64)
    log.info(" BRN Node v%s (build %s) is_origin=%s",
             VERSION, BUILD_DATE, is_origin)
    log.info(" base=%s env_loaded=%d", BASE_DIR, loaded)
    if fast_sync_until > 0:
        log.info(" fast_sync_until=%d (skip de validação; "
                 "NÃO bloqueia mineração)", fast_sync_until)
    log.info("=" * 64)

    cfg = _resolve_config(log)
    log.info("[CONFIG] BRN_BOOTSTRAP_PEERS: %s (%s)",
             cfg["bootstrap"] or "(vazio)", cfg["bootstrap_source"])
    log.info("[CONFIG] BRN_POOL_URL: %s (%s)",
             cfg["pool_url"] or "(vazio)", cfg["pool_url_source"])

    if not _check_blockchain_version():
        return 6

    try:
        import port_guard
        port_guard.check_brn_ports(checar_explorer=not args.no_explorer)
    except SystemExit:
        raise
    except Exception as e:
        log.warning("[port_guard] verificação falhou (ignorando): %s", e)

    try:
        node_id_priv, node_id_pub = _load_or_create_node_identity()
        log.info("[identity] pub=%s…", node_id_pub[:16])
    except RuntimeError as e:
        log.error(str(e))
        return 3

    try:
        PEER_ID = hashlib.sha256(bytes.fromhex(node_id_pub)).hexdigest()[:16]
    except ValueError:
        PEER_ID = hashlib.sha256(node_id_pub.encode()).hexdigest()[:16]
    os.environ["BRN_PEER_ID"] = PEER_ID
    log.info("[identity] peer_id=%s", PEER_ID)

    try:
        from blockchain import set_checkpoints, set_checkpoint_priv
        from checkpoints import load_checkpoints
        _cps = load_checkpoints()
        set_checkpoints(_cps)
        set_checkpoint_priv(node_id_priv)
        log.info("[INTEGRATION] checkpoint priv injetada (%d carregados)",
                 len(_cps))
    except ImportError:
        log.info("[INTEGRATION] checkpoints.py ausente — checkpoints desligados")
    except Exception as e:
        log.warning("[INTEGRATION] checkpoint init falhou: %s", e)

    try:
        from blockchain import Blockchain
        chain = Blockchain(db_path, auto_genesis=False)
        chain.is_origin = is_origin
        log.info("[chain] aberta height=%d is_origin=%s",
                 chain.db.height(), is_origin)
        SK_VALIDATION_STATE["local_height"] = int(chain.db.height())
    except Exception as e:
        log.error("[chain] fatal: %s", e)
        return 2

    trust = _setup_trust(chain, node_id_priv, is_origin)
    if trust is None:
        log.error("[trust] não carregou")
        if os.environ.get("BRN_STRICT_MULTISIG") == "1":
            return 7
    else:
        log.info("[trust] carregado (origin=%s)", is_origin)

    log.info("[wallet] boot sem carteira — GUI tentará abrir carteira salva")

    p2p = None
    if not args.no_p2p:
        p2p = _setup_p2p(chain, node_id_priv, p2p_port)
        if p2p is not None:
            log.info("[p2p] iniciado na porta %d", p2p_port)

    sync_mgr = None
    if p2p:
        sync_mgr = _setup_sync(chain, p2p)
        if sync_mgr:
            log.info("[sync] ChainSyncManager iniciado")

    _stop_bg = threading.Event()

    if not is_origin and cfg["pool_url"] and _HAS_REQUESTS:
        threading.Thread(
            target=_force_http_sync_loop,
            args=(chain, cfg["pool_url"], _stop_bg),
            daemon=True,
            name="HttpSyncFallback",
        ).start()
        log.info("[HTTP-SYNC] thread iniciada (peer=%s)", cfg["pool_url"])

    if p2p:
        _setup_broadcast(chain, p2p)

    _setup_trust_daemon(
        chain, trust, p2p,
        password=_get_identity_password(),
        is_origin=is_origin, stop_evt=_stop_bg, interval=30,
    )
    threading.Thread(
        target=_wallet_watchdog_loop,
        args=(chain, p2p, trust, _stop_bg, 30),
        daemon=True, name="Wallet-Watchdog",
    ).start()

    threading.Thread(
        target=_peer_healer_loop,
        args=(chain, p2p, _stop_bg, 15),
        daemon=True, name="Peer-Healer",
    ).start()

    threading.Thread(
        target=_status_reporter_loop,
        args=(chain, _stop_bg, 30),
        daemon=True, name="StatusReporter",
    ).start()
    log.info("[STATUS] reporter iniciado (30s)")

    pool = _setup_pool(chain, is_origin)

    ok_http = _start_web_server(chain, p2p, pool, sync_mgr, trust, web_port,
                                stop_evt=_stop_bg)
    if not ok_http:
        log.error("[server] HTTP não subiu")

    if not args.no_auto_config and not args.no_pool_client:
        threading.Thread(
            target=_delayed_auto_configure,
            args=(chain, p2p, trust, web_port, is_origin, _stop_bg),
            kwargs={"fast_sync_until": fast_sync_until},
            daemon=True, name="AutoConfig",
        ).start()
        log.info("[AUTO-CONFIG] agendado (3s)")
    else:
        log.info("[AUTO-CONFIG] desligado")

    if not args.no_explorer:
        _start_explorer(chain)

    want_gui = (not args.headless) and (not args.no_gui)

    def _shutdown(*_):
        log.info("[shutdown] encerrando...")
        try:
            _stop_bg.set()
        except Exception:
            pass
        try:
            if trust is not None:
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
        os._exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    log.info("=" * 64)
    log.info(" NÓ ATIVO")
    log.info("   API       : http://%s:%d",
             os.environ.get("BRN_WEB_HOST", "127.0.0.1"), web_port)
    log.info("   Wallet    : http://%s:%d/wallet/%s",
             os.environ.get("BRN_WEB_HOST", "127.0.0.1"), web_port, PEER_ID)
    log.info("   Health    : http://%s:%d/health",
             os.environ.get("BRN_WEB_HOST", "127.0.0.1"), web_port)
    log.info("   P2P       : :%d", p2p_port)
    log.info("=" * 64)

    # [FIX v13.9.29] GUI falha NÃO mata o nó — cai para headless
    if want_gui:
        if _is_headless_environment():
            log.warning("[gui] sem DISPLAY detectado — forçando MODO HEADLESS")
            want_gui = False
        else:
            allow_interactive = not args.no_interactive
            log.info("[gui] abrindo (interativo=%s)", allow_interactive)
            try:
                gui_ok = _start_gui(allow_interactive=allow_interactive)
            except Exception as e:
                log.warning("[gui] _start_gui exception: %s", e)
                gui_ok = False

            if gui_ok:
                log.info("[main] janela fechada — encerrando nó")
                _shutdown()
                return 0
            else:
                log.warning("[gui] falhou — caindo para MODO HEADLESS "
                            "(nó continua ativo)")
                want_gui = False

    if args.no_gui:
        log.info("[gui] desligada por --no-gui")
    log.info(" MODO HEADLESS — Ctrl+C para encerrar")
    try:
        while not _stop_bg.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        _shutdown()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)