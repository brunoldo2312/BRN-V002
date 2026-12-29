"""main.py — Entrypoint do nó BRN (v13.9.31)
================================================================
v13.9.31 (2026-12-23) — INTEGRAÇÃO OPCIONAL DE MÓDULOS CLI:
  [NEW] _verify_reorg_integration(): loga se blockchain.py expõe
        reorg_to. Read-only, não altera nada.
  [NEW] _validator_diagnostics_loop(): roda validator_manager.mode_check()
        periodicamente (opt-in via BRN_VALIDATOR_DIAG_INTERVAL).
        Read-only — lê o JSON, não escreve.
  [NEW] _sync_global_fallback_loop(): fallback via sync_global.py
        SOMENTE quando P2P off E HTTP-sync off, e opt-in via
        BRN_USE_SYNC_GLOBAL=1. Evita race com ChainSyncManager.
  [MELH] Aviso de auto-promote falho agora aponta para o comando
        manual correto (pare o nó + validator_manager.py --promote).

v13.9.30 (2026-12-23) — AUTO-PROMOTE SK + PEER DISCOVERY MULTI-SOURCE:
  [NEW] _ensure_local_validator_promoted(): promove automaticamente
        a SK local no trust (is_validator=True, trust_score=1000,
        trust_level=validator, connected=True) após _install_sk.
        ANTES era necessário rodar `validator_manager.py --promote`
        manualmente. Sem isso, get_active_validators() ficava vazio
        e o nó não conseguia entrar em consenso.
        É chamado dentro de _auto_configure() (3s após boot) sempre
        que SK existir e trust estiver injetado.

  [NEW] _read_all_peer_sources(): lê peers de 4 fontes e retorna
        lista dedupada:
          1. BRN_BOOTSTRAP_PEERS (env)
          2. bootstrap_peers.json (arquivo)
          3. peers_discovered.json (arquivo — NOVO!)
          4. auto_discovery.get_tailscale_peers() (runtime)
        Antes só lia as fontes 1 e 2. Se o operador tinha
        peers_discovered.json com peers válidos mas NÃO os listou
        no .env, eles eram ignorados.

  [NEW] --auto-mine CLI arg (força auto-mine mesmo sem ser origin
        e sem BRN_AUTO_MINE=1 no env).

  [FIX] _peer_healer_loop(): se P2PClient não existir em
        p2p_unified.py (v6.7.16 não tem), usa HTTP GET
        /api/status como fallback. Antes, o healer inteiro era
        silenciosamente desativado (return cedo), deixando a
        tabela peers do SQLite vazia para sempre.

  [KEEP] 100% do v13.9.29: setup multi-process, fast-sync,
        HTTP-sync fallback, wallet watchdog, explorer, GUI/web,
        _setup_broadcast com broadcast_block.
================================================================
"""
from __future__ import annotations

__version__ = "13.9.31"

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
    VERSION = "13.9.31"
    BUILD_DATE = "2026-12-23"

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
# [NEW v13.9.30] AUTO-PROMOTE SK
# ============================================================
def _ensure_local_validator_promoted(chain, trust, log) -> dict:
    """Auto-promove a SK local no trust.

    Equivalente a rodar `validator_manager.py --promote`, mas feito
    automaticamente em _auto_configure (3s após boot) sempre que
    houver SK instalada e trust injetado.

    Sem isso, o nó local fica em trust com is_validator=False —
    get_active_validators() retorna [] (a não ser pela adição
    automática da própria SK em blockchain._get_active_validators),
    e o consenso/validação de blocos falha.

    Executa:
      1. Lê pubkey da chain._local_validator_sk
      2. Se nó não está no trust, registra (sync_local_validator)
      3. Se está no trust mas is_validator=False, promove:
         - is_validator = True
         - trust_score = max(score, 1000.0)
         - trust_level = "validator"
         - connected = True
         - last_seen = now
         - last_connect_time = now
         - validator_since = now (se não existia)
      4. Persiste (trust.flush() ou save() ou save_to_disk())

    Retorna dict:
      {
        "promoted": bool,       # True se promoveu agora
        "already": bool,        # True se já era validator
        "pubkey": str,          # pubkey local
        "reason": str,          # motivo/diagnóstico
        "persisted": bool,      # True se flush()/save() funcionou
      }
    """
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
        # tenta case-insensitive
        for k, v in nodes.items():
            if (getattr(v, "public_key", "") or "").lower() == local_pk:
                node = v
                break

    if node is None:
        # Registra no trust
        try:
            if hasattr(trust, "sync_local_validator"):
                trust.sync_local_validator(local_pk, local_addr, "")
            elif hasattr(trust, "register_node"):
                trust.register_node(local_pk, local_addr, local_pk, "")
            node = (nodes.get(local_pk)
                    or nodes.get(local_pk.upper()))
            if node is None:
                for k, v in nodes.items():
                    if (getattr(v, "public_key", "") or "").lower() == local_pk:
                        node = v
                        break
        except Exception as e:
            out["reason"] = f"sync_local_validator falhou: {e}"
            return out

    if node is None:
        out["reason"] = "nó não ficou no trust após register"
        return out

    # Já é validator?
    already_val = bool(getattr(node, "is_validator", False))
    current_score = float(getattr(node, "trust_score", 0) or 0)

    if already_val and current_score >= 500:
        # Já era — só atualiza last_seen/connected
        try:
            node.last_seen = now
            node.connected = True
            node.last_connect_time = now
        except Exception:
            pass
        out["already"] = True
        out["reason"] = "já era validator"
        return out

    # Promove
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

    # Persiste
    for name in ("flush", "save", "save_to_disk", "persist", "_save"):
        m = getattr(trust, name, None)
        if not callable(m):
            continue
        try:
            m()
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
# [NEW v13.9.30] PEER DISCOVERY MULTI-SOURCE
# ============================================================
def _read_all_peer_sources() -> list:
    """Lê peers de TODAS as fontes disponíveis e devolve lista dedupada.

    Fontes (ordem, primeira ocorrência vence):
      1. BRN_BOOTSTRAP_PEERS (env)
      2. bootstrap_peers.json (arquivo)
      3. peers_discovered.json (arquivo — peers descobertos)
      4. auto_discovery.get_tailscale_peers() (runtime)

    Cada peer pode vir como:
      - "ip:port" (formato bootstrap)
      - "ip" (só IP; usa porta 6001 default)
      - "http://ip:port" (URL completa; porta extraída)
      - "ip:port/scheme" (ignora scheme)

    Retorna lista de "ip:port" únicos, sem loopback (127.*,
    0.0.0.0, localhost, ::1).
    """
    seen = set()
    out = []
    default_p2p_port = int(os.environ.get("BRN_P2P_PORT", "6001") or "6001")

    def _add(item):
        if item is None:
            return
        s = str(item).strip()
        if not s:
            return
        # Strip http(s)://
        for pfx in ("http://", "https://"):
            if s.startswith(pfx):
                s = s[len(pfx):]
                break
        # Strip query string
        if "?" in s:
            s = s.split("?", 1)[0]
        # Strip path/scheme suffix
        if "/" in s:
            s = s.split("/", 1)[0]
        # Default port if missing
        if ":" not in s:
            s = f"{s}:{default_p2p_port}"
        s = s.strip()
        # Reject loopback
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

    # 1. env: BRN_BOOTSTRAP_PEERS
    env_bp = os.environ.get("BRN_BOOTSTRAP_PEERS", "").strip()
    if env_bp:
        for item in env_bp.split(","):
            _add(item)

    # 2. bootstrap_peers.json
    p = BASE_DIR / "bootstrap_peers.json"
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    _add(item)
            elif isinstance(data, dict) and "peers" in data:
                for item in (data["peers"] or []):
                    _add(item)
        except Exception:
            pass

    # 3. peers_discovered.json (NOVO!)
    p2 = BASE_DIR / "peers_discovered.json"
    if p2.exists():
        try:
            data = json.loads(p2.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    _add(item)
            elif isinstance(data, dict):
                for item in data.keys():
                    _add(item)
        except Exception:
            pass

    # 4. auto_discovery (tailscale runtime)
    try:
        from auto_discovery import get_tailscale_peers
        for item in (get_tailscale_peers() or []):
            _add(item)
    except ImportError:
        pass
    except Exception:
        pass

    return out


# ============================================================
# [NEW v13.9.31] Integração opcional de módulos CLI
# ============================================================
def _verify_reorg_integration(log) -> dict:
    """Loga se blockchain.py expõe reorg_to e se reorg.py é importável.

    Read-only — não altera estado. Serve para o operador saber se
    reorgs automáticas estão realmente cabeadas.
    """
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
    else:
        log.debug("[reorg] reorg.py não encontrado")
    return out


def _validator_diagnostics_loop(stop_evt: threading.Event,
                                interval: int = 600) -> None:
    """Roda validator_manager.mode_check() periodicamente.

    Read-only: só lê trust_network.json e imprime. NÃO promove nem
    grava nada. Opt-in via BRN_VALIDATOR_DIAG_INTERVAL (>=60s).
    """
    log = logging.getLogger("main")
    try:
        import validator_manager as _vm
    except Exception as e:
        log.debug("[validator-mgr] indisponível: %s", e)
        return

    # Espera o boot estabilizar antes do primeiro check
    if stop_evt.wait(30):
        return
    while True:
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
    """Fallback de sync via sync_global.py.

    SÓ pode rodar quando NÃO existe ChainSyncManager ativo nem HTTP-sync
    contra pool_url — do contrário ambos chamam accept_block em
    concorrência e corrompem a altura (race no SQLite WAL).
    """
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
    # Espera 60s antes do primeiro ciclo
    if stop_evt.wait(60):
        return
    while True:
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
# PEER HEALER (com fallback HTTP se P2PClient ausente)
# ============================================================
def _peer_healer_loop(chain, p2p, stop_evt: threading.Event, interval: int = 15):
    """Atualiza tabela peers do SQLite periodicamente.

    [FIX v13.9.30] Se P2PClient não existir em p2p_unified.py
    (v6.7.16 não tem), usa HTTP GET /api/status como fallback.
    Antes o healer inteiro era silenciosamente desativado (return
    cedo) — deixando a tabela `peers` vazia e bloqueando
    _verify_validators_synced (que exige ≥1 peer no DB).
    """
    log = logging.getLogger("main")
    log.info("[Peer-Healer] iniciado (interval=%ds)", interval)
    if not p2p:
        log.info("[Peer-Healer] P2P ausente — healer inativo")
        return
    if not hasattr(chain.db, "upsert_peer"):
        log.info("[Peer-Healer] db sem upsert_peer — inativo")
        return

    # Detecta P2PClient; se ausente, usa HTTP
    _has_client = False
    try:
        from p2p_unified import P2PClient  # noqa: F401
        _has_client = True
        log.info("[Peer-Healer] usando P2PClient (p2p_unified)")
    except ImportError:
        log.info("[Peer-Healer] p2p_unified sem P2PClient — "
                 "usando HTTP GET /api/status como fallback")

    def _probe_via_http(ip: str, timeout: float = 2.0):
        if not _HAS_REQUESTS:
            return None
        for port in (5000,):
            try:
                r = _requests.get(f"http://{ip}:{port}/api/status",
                                   timeout=timeout)
                if r.status_code == 200:
                    data = r.json()
                    return {
                        "height": int(data.get("height", 0) or 0),
                        "tip_hash": data.get("tip_hash", ""),
                        "version": data.get("version", ""),
                    }
            except Exception:
                continue
        return None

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
                    h_val = None
                    tip = ""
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
                            tip = h_resp.get("tip_hash", "")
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
    """Compatível com p2p_unified v6.7.16.

    [FIX v13.9.30] Usa _read_all_peer_sources() em vez de só
    BRN_BOOTSTRAP_PEERS + bootstrap_peers.json. Adiciona também
    peers do peers_discovered.json e do auto_discovery (tailscale).
    """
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
        except TypeError as e:
            log.debug("[p2p] %s falhou: %s", label, e)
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

    # [FIX v13.9.30] Lê TODAS as fontes de peers
    peer_list = _read_all_peer_sources()
    if peer_list and hasattr(p2p, "add_discovered_peer"):
        n = 0
        for addr in peer_list:
            try:
                p2p.add_discovered_peer(addr)
                n += 1
            except Exception as e:
                log.debug("[p2p] add_discovered_peer(%s): %s", addr, e)
        log.info("[p2p] %d peer(s) adicionados do bootstrap multi-source: %s",
                 n, ", ".join(peer_list[:5]) + ("..." if len(peer_list) > 5 else ""))

    # Inicia o servidor
    if hasattr(p2p, "start_server"):
        try:
            p2p.start_server()
            log.info("[p2p] start_server() OK (porta %d)", p2p_port)
        except Exception as e:
            log.error("[p2p] start_server falhou: %s", e)
            return None
        if hasattr(p2p, "accept_loop"):
            try:
                threading.Thread(target=p2p.accept_loop, daemon=True,
                                  name="P2P-Accept").start()
                log.info("[p2p] accept_loop thread iniciada")
            except Exception as e:
                log.error("[p2p] accept_loop thread falhou: %s", e)
    elif hasattr(p2p, "start"):
        try:
            p2p.start()
            log.info("[p2p] start() OK")
        except Exception as e:
            log.error("[p2p] start falhou: %s", e)
            return None
    else:
        log.error("[p2p] P2PManager sem start() nem start_server()")
        return None

    if hasattr(p2p, "discovery_loop"):
        try:
            threading.Thread(target=p2p.discovery_loop, daemon=True,
                              name="P2P-Discovery").start()
            log.info("[p2p] discovery_loop thread iniciada")
        except Exception as e:
            log.warning("[p2p] discovery_loop falhou: %s", e)

    return p2p


def _setup_sync(chain, p2p, stop_evt):
    log = logging.getLogger("main")
    try:
        from sync_manager import ChainSyncManager
    except ImportError as e:
        log.warning("[sync] sync_manager indisponível: %s", e)
        return None

    sync_mgr = None
    used_sig = ""
    try:
        sync_mgr = ChainSyncManager(chain, p2p=p2p, stop_event=stop_evt)
        used_sig = "novo(chain, p2p=..., stop_event=...)"
    except TypeError as e:
        log.debug("[sync] assinatura nova falhou: %s — tentando antiga", e)
        try:
            sync_mgr = ChainSyncManager(chain, chain.db, p2p)
            used_sig = "antigo(chain, chain.db, p2p)"
        except Exception as e2:
            log.warning("[sync] assinatura antiga também falhou: %s", e2)
            return None
    except Exception as e:
        log.warning("[sync] init falhou: %s", e)
        return None

    if sync_mgr is None:
        return None

    started = False
    if hasattr(sync_mgr, "start_sync_loop"):
        try:
            sync_mgr.start_sync_loop()
            started = True
            log.info("[sync] iniciado via start_sync_loop() — %s", used_sig)
        except Exception as e:
            log.warning("[sync] start_sync_loop falhou: %s", e)
    if not started and hasattr(sync_mgr, "start"):
        try:
            sync_mgr.start()
            started = True
            log.info("[sync] iniciado via start() — %s", used_sig)
        except Exception as e:
            log.warning("[sync] start falhou: %s", e)

    if not started:
        log.warning("[sync] objeto criado mas não foi possível iniciar")
        return None
    return sync_mgr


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
    log.info("[watchdog] iniciado (interval=%ds)", interval)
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
                    try:
                        trust.heartbeat_self(sk.pub_hex.lower())
                    except Exception:
                        pass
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
        if hasattr(srv, "set_http_sync_state"):
            srv.set_http_sync_state(HTTP_SYNC_PROGRESS)
    except Exception:
        pass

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


# ============================================================
# GUI / wallet web
# ============================================================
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
            ok = webbrowser.open(url, new=2)
            if ok:
                log.info("[browser] aberto em %s", url)
            else:
                log.info("[browser] abra manualmente: %s", url)
        except Exception as e:
            log.warning("[browser] falha: %s — abra: %s", e, url)

    threading.Thread(target=_do, daemon=True, name="OpenBrowser").start()


def _start_gui(allow_interactive: bool = True) -> bool:
    try:
        import webview
        from app_wallet_v3 import WalletApi
        log = logging.getLogger("main")
        api = WalletApi()
        web_port = int(os.environ.get("BRN_WEB_PORT")
                       or os.environ.get("PORT") or "5000")
        url = _wallet_url(web_port, os.environ.get("BRN_PEER_ID", ""))
        log.info("[gui] pywebview abrindo %s", url)
        webview.create_window("BRN Wallet", url=url,
                              width=1100, height=780, js_api=api)
        webview.start()
        return True
    except ImportError:
        logging.getLogger("main").info(
            "[gui] pywebview não instalado — caindo para modo web")
        return False
    except Exception as e:
        logging.getLogger("main").warning("[gui] pywebview falhou: %s", e)
        return False


# ============================================================
# SK resolution
# ============================================================
def _resolve_validator_sk() -> tuple:
    log = logging.getLogger("main")
    if not _HAS_WALLET:
        log.error("[SK] wallet.Wallet indisponível")
        return "", "", "", "error"

    sk_env = os.environ.get("BRN_VALIDATOR_SK_HEX", "").strip()
    if sk_env:
        if (len(sk_env) != 64
                or any(c not in "0123456789abcdefABCDEF" for c in sk_env)):
            log.warning("[SK] BRN_VALIDATOR_SK_HEX inválida")
        else:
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
            if (len(sk_hex) == 64
                    and all(c in "0123456789abcdefABCDEF" for c in sk_hex)):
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
        log.warning("=" * 64)
        log.warning(" [SK] NOVA CARTEIRA GERADA")
        log.warning("   address: %s", address)
        log.warning("   pubkey : %s", pubkey)
        log.warning("   sk_hex : %s", sk_hex)
        log.warning("=" * 64)
        return sk_hex, address, pubkey, source
    except Exception as e:
        log.error("[SK] geração: %s", e)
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
            req = urllib.request.Request(f"{pool_url}/api/status",
                                         headers={"User-Agent": "brn-main/13.9.30"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status == 200
        except Exception:
            return False
    try:
        return _requests.get(f"{pool_url}/api/status", timeout=timeout).status_code == 200
    except Exception as e:
        log.debug("[ORIGIN] requests ping: %s", e)
        return False


def _install_sk_local_only(chain, sk_hex: str, address: str, pubkey: str) -> bool:
    log = logging.getLogger("main")
    try:
        chain.set_local_validator_sk(sk_hex)
        log.info("[SK] instalada localmente pk=%s…", pubkey[:16])
        return True
    except Exception as e:
        log.exception("[SK] set_local_validator_sk falhou: %s", e)
        return False


# ============================================================
# HTTP SYNC
# ============================================================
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
            try:
                new_h = int(db.height())
            except Exception:
                new_h = -999
            if new_h <= target_height:
                return True
        except Exception as e:
            log.debug("[HTTP-SYNC] db.%s: %s", meth_name, e)
    log.error("[HTTP-SYNC] ChainDB sem método de truncate conhecido")
    return False


def _force_http_sync_loop(chain, pool_url, stop_evt):
    log = logging.getLogger("main")
    log.info("[HTTP-SYNC] thread iniciada (peer=%s)", pool_url)

    try:
        TRUNCATE_ON_REJECT = os.environ.get(
            "BRN_HTTP_SYNC_TRUNCATE_ON_REJECT", "0") == "1"
    except Exception:
        TRUNCATE_ON_REJECT = False

    try:
        TRUNCATE_HEIGHT = int(os.environ.get(
            "BRN_HTTP_SYNC_TRUNCATE_HEIGHT", "0"))
    except (ValueError, TypeError):
        TRUNCATE_HEIGHT = 0

    try:
        POLL_INTERVAL = max(10.0, float(os.environ.get(
            "BRN_HTTP_SYNC_POLL_INTERVAL", "60")))
    except (ValueError, TypeError):
        POLL_INTERVAL = 60.0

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
                        timeout=30)
                    blocks = r.json().get("blocks", []) or []
                    if not blocks:
                        log.warning("[HTTP-SYNC] peer vazio em start=%d", start)
                        break
                    for blk in blocks:
                        ok, msg = chain.accept_block(blk)
                        if not ok:
                            reject_info = {
                                "height": int(blk.get("height", -1)),
                                "msg": msg,
                            }
                            log.error("[HTTP-SYNC] bloco #%s rejeitado: %s",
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
                            round((max(local_h, 0) / target_h) * 100.0, 1))
                except Exception as e:
                    log.warning("[HTTP-SYNC] lote start=%d: %s", start, e)
                    break

            if reject_info:
                log.error("[HTTP-SYNC] reject #%s: %s",
                          reject_info.get("height"), reject_info.get("msg"))
                if TRUNCATE_ON_REJECT:
                    if _try_truncate_chain_in_place(chain, TRUNCATE_HEIGHT, log):
                        if stop_evt.wait(5):
                            break
                        continue
                HTTP_SYNC_PROGRESS["syncing"] = False
                if stop_evt.wait(POLL_INTERVAL * 5):
                    break
                continue
            if stop_evt.wait(POLL_INTERVAL):
                break
        except Exception as e:
            log.error("[HTTP-SYNC] loop: %s", e)
            HTTP_SYNC_PROGRESS["syncing"] = False
            if stop_evt.wait(30):
                break


# ============================================================
# AUTO-MINE
# ============================================================
def _auto_mine_loop(chain, address: str, pubkey: str, web_port: int,
                    stop_evt: threading.Event, fast_sync_until: int = 4084):
    log = logging.getLogger("main")
    log.info("[AUTO-MINE] loop (fast_sync_until=%d)", fast_sync_until)

    try:
        MIN_VALIDATORS = max(1, int(os.environ.get(
            "BRN_MIN_VALIDATORS_FOR_MINING", "1")))
        TOLERANCE = max(0, int(os.environ.get(
            "BRN_VALIDATOR_HEIGHT_TOLERANCE", "1")))
        MAX_AGE_S = max(30, int(os.environ.get(
            "BRN_VALIDATOR_MAX_AGE_S", "300")))
    except (ValueError, TypeError):
        MIN_VALIDATORS, TOLERANCE, MAX_AGE_S = 1, 1, 300

    SK_VALIDATION_STATE["auto_mine_status"] = "starting"
    if os.environ.get("BRN_IS_ORIGIN", "0") == "1":
        log.info("[AUTO-MINE] Origin: mineração local pulada")
        return
    SK_VALIDATION_STATE["fast_sync_until"] = fast_sync_until

    pool_url = os.environ.get("BRN_POOL_URL", "").strip()
    failures = 0
    currently_running = False

    while not stop_evt.is_set():
        try:
            local_h = int(chain.db.height())
            SK_VALIDATION_STATE["local_height"] = local_h
            SK_VALIDATION_STATE["fast_sync_active"] = (
                fast_sync_until > 0 and local_h < fast_sync_until)

            if getattr(chain, "_local_validator_sk", None) is None:
                SK_VALIDATION_STATE["auto_mine_status"] = "waiting_sk"
                if currently_running:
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

            if fast_sync_until > 0 and local_h < fast_sync_until:
                origin_synced = False
                if _HAS_REQUESTS and pool_url:
                    try:
                        r = _requests.get(f"{pool_url}/api/status", timeout=3)
                        remote_h = int(r.json().get("height", 0) or 0)
                        if remote_h > 0 and local_h >= remote_h - TOLERANCE:
                            origin_synced = True
                    except Exception:
                        pass
                if not origin_synced:
                    SK_VALIDATION_STATE["auto_mine_status"] = "fast_sync"
                    if currently_running:
                        try:
                            _requests.post(
                                f"http://127.0.0.1:{web_port}/api/pool/stop_local",
                                json={}, timeout=10)
                        except Exception:
                            pass
                        currently_running = False
                    if stop_evt.wait(15):
                        break
                    continue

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

            origin_online = _ping_origin(timeout=3.0)
            SK_VALIDATION_STATE["origin_online"] = origin_online
            if not origin_online:
                SK_VALIDATION_STATE["auto_mine_status"] = "waiting_origin"
                if currently_running and pool_already:
                    try:
                        _requests.post(
                            f"http://127.0.0.1:{web_port}/api/pool/stop_local",
                            json={}, timeout=10)
                    except Exception:
                        pass
                    currently_running = False
                failures += 1
                if stop_evt.wait(30):
                    break
                continue

            if _HAS_REQUESTS and pool_url:
                try:
                    r = _requests.get(f"{pool_url}/api/status", timeout=10)
                    remote_h = int(r.json().get("height", 0) or 0)
                    if local_h < remote_h - TOLERANCE:
                        SK_VALIDATION_STATE["auto_mine_status"] = "waiting_sync"
                        if currently_running and pool_already:
                            try:
                                _requests.post(
                                    f"http://127.0.0.1:{web_port}/api/pool/stop_local",
                                    json={}, timeout=10)
                            except Exception:
                                pass
                            currently_running = False
                        if stop_evt.wait(15):
                            break
                        continue
                except Exception:
                    if stop_evt.wait(15):
                        break
                    continue

            ok_val, reason_val, detail_val = _verify_validators_synced(
                chain, min_validators=MIN_VALIDATORS,
                tolerance=TOLERANCE, max_age_s=MAX_AGE_S)
            SK_VALIDATION_STATE["validators_ready"] = ok_val
            SK_VALIDATION_STATE["validators_reason"] = reason_val
            SK_VALIDATION_STATE["validators_detail"] = detail_val

            if not ok_val:
                SK_VALIDATION_STATE["auto_mine_status"] = "waiting_validators"
                if currently_running and pool_already:
                    try:
                        _requests.post(
                            f"http://127.0.0.1:{web_port}/api/pool/stop_local",
                            json={}, timeout=10)
                    except Exception:
                        pass
                    currently_running = False
                if stop_evt.wait(30):
                    break
                continue

            if pool_already:
                SK_VALIDATION_STATE["auto_mine_status"] = "running"
                currently_running = True
                if stop_evt.wait(30):
                    break
                continue

            SK_VALIDATION_STATE["auto_mine_status"] = "starting_pool"
            if not _HAS_REQUESTS:
                if stop_evt.wait(60):
                    break
                continue
            try:
                r = _requests.post(
                    f"http://127.0.0.1:{web_port}/api/pool/start_local",
                    json={"address": address, "pubkey": pubkey,
                          "auto_mine": True},
                    timeout=15)
                data = r.json() if r.content else {}
                if data.get("ok"):
                    failures = 0
                    currently_running = True
                    SK_VALIDATION_STATE["auto_mine_status"] = "running"
                else:
                    failures += 1
                    SK_VALIDATION_STATE["auto_mine_status"] = (
                        f"failed:{data.get('msg', '?')[:60]}")
            except Exception as e:
                failures += 1
                SK_VALIDATION_STATE["auto_mine_status"] = (
                    f"error:{type(e).__name__}")
        except Exception as e:
            log.exception("[AUTO-MINE] exceção: %s", e)
        if stop_evt.wait(30):
            break
    SK_VALIDATION_STATE["auto_mine_status"] = "stopped"


# ============================================================
# Status reporter
# ============================================================
def _status_reporter_loop(chain, stop_evt: threading.Event, interval: int = 30):
    log = logging.getLogger("main")
    try:
        interval = max(10, int(os.environ.get("BRN_STATUS_LOG_INTERVAL",
                                              str(interval))))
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
            pct = 100.0 if target_h == 0 else min(
                100.0, round((max(h, 0) / target_h) * 100.0, 1))
            try:
                ok_val, _, detail_val = _verify_validators_synced(
                    chain, min_validators=1, tolerance=1, max_age_s=300)
                n_synced = len(detail_val.get("synced_peers", []))
            except Exception:
                ok_val = False
                n_synced = 0
            try:
                fast_until = int(os.environ.get("BRN_FAST_SYNC_UNTIL", "4084"))
            except (ValueError, TypeError):
                fast_until = 4084
            if fast_until > 0 and h < fast_until:
                gate_s = ("OK" if (target_h > 0 and h >= target_h - 1)
                          else f"fast_sync({h}/{fast_until})")
            elif getattr(chain, "_local_validator_sk", None) is None:
                gate_s = "no_sk"
            elif not ok_val:
                gate_s = f"val({n_synced}/1)"
            else:
                gate_s = "OK"
            sk = getattr(chain, "_local_validator_sk", None)
            sign_s = "YES" if sk is not None else "NO"
            pk_s = (getattr(sk, "pub_hex", "") or "")[:16] if sk else "-"
            log.info(
                "[STATUS %s] h=%d/%d sync=%.0f%% peers=%d val=%s gate=%s sign=%s pk=%s",
                time.strftime("%H:%M:%S"), h, target_h, pct, fresh,
                "YES" if ok_val else "NO", gate_s, sign_s, pk_s)
        except Exception as e:
            log.debug("[STATUS] reporter: %s", e)


# ============================================================
# Auto-configure
# ============================================================
def _auto_configure(chain, p2p, trust, web_port: int, is_origin: bool,
                    stop_evt: threading.Event, force_auto_mine: bool = False,
                    fast_sync_until: int = 4084):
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
    log.info(" [SK RESOLUTION v13.9.30]")
    log.info("  source     : %s", source or "(nenhum)")
    log.info("  ADDRESS    : %s", (address[:40] + "…") if address else "(vazio)")
    log.info("  PUBKEY     : %s", (pubkey[:40] + "…") if pubkey else "(vazio)")
    if not sk_hex:
        log.error("  RESULTADO  : ❌ SK não resolvida")
        return
    log.info("  RESULTADO  : ✅ SK resolvida")
    log.info("=" * 64)

    _install_sk_local_only(chain, sk_hex, address, pubkey)

    # [NEW v13.9.30] AUTO-PROMOTE SK no trust
    if trust is not None:
        try:
            prom = _ensure_local_validator_promoted(chain, trust, log)
            if prom.get("promoted"):
                log.info("[AUTO-CONFIG] ✅ SK promovida: %s… "
                         "(persisted=%s)",
                         prom.get("pubkey", "")[:16],
                         prom.get("persisted"))
            elif prom.get("already"):
                log.info("[AUTO-CONFIG] ✅ SK já era validator: %s…",
                         prom.get("pubkey", "")[:16])
            else:
                log.warning("[AUTO-CONFIG] ⚠️ auto-promote não fez nada: %s",
                            prom.get("reason"))
                log.warning("[AUTO-CONFIG] Corrija manualmente: pare o nó e "
                            "rode 'python validator_manager.py --promote' "
                            "(o mode_promote() do módulo escreve o JSON; "
                            "o TrustNetwork em memória é quem manda)")
        except Exception as e:
            log.warning("[AUTO-CONFIG] auto-promote exception: %s", e)

    origin_online = _ping_origin(timeout=3.0)
    SK_VALIDATION_STATE["origin_online"] = origin_online
    if origin_online and _HAS_WI:
        try:
            r = _wi.integrate_and_propagate(
                chain, sk_hex, address=address, pubkey=pubkey,
                p2p=p2p, trust=trust, logger=log)
            if r.get("ok"):
                log.info("[AUTO-CONFIG] ✅ SK propagada (route=%s)",
                         r.get("propagate_route_used", "?"))
            else:
                log.warning("[AUTO-CONFIG] propagate falhou: %s",
                            r.get("errors") or r.get("msg"))
        except Exception as e:
            log.exception("[AUTO-CONFIG] propagate: %s", e)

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
        daemon=True, name="AutoMine").start()


def _delayed_auto_configure(chain, p2p, trust, web_port: int, is_origin: bool,
                            stop_evt: threading.Event,
                            force_auto_mine: bool = False,
                            fast_sync_until: int = 4084):
    try:
        time.sleep(3)
        _auto_configure(chain, p2p, trust, web_port, is_origin, stop_evt,
                        force_auto_mine=force_auto_mine,
                        fast_sync_until=fast_sync_until)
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
    return 0


# ============================================================
# MAIN
# ============================================================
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
    web_port = int(os.environ.get("BRN_WEB_PORT")
                   or os.environ.get("PORT") or "5000")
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
        log.debug("[AUTO-DISCOVERY] auto_discovery.py não encontrado")
    except Exception as e:
        log.warning("[AUTO-DISCOVERY] falhou: %s", e)

    fast_sync_until = _resolve_fast_sync_until(args)
    _maybe_enable_fast_sync(fast_sync_until, args)
    SK_VALIDATION_STATE["fast_sync_until"] = fast_sync_until

    log.info("=" * 64)
    log.info(" BRN Node v%s (build %s) is_origin=%s",
             VERSION, BUILD_DATE, is_origin)
    log.info(" base=%s env_loaded=%d", BASE_DIR, loaded)
    log.info("=" * 64)

    cfg = _resolve_config(log)
    log.info("[CONFIG] BRN_BOOTSTRAP_PEERS: %s (%s)",
             cfg["bootstrap"] or "(vazio)", cfg["bootstrap_source"])
    log.info("[CONFIG] BRN_POOL_URL: %s (%s)",
             cfg["pool_url"] or "(vazio)", cfg["pool_url_source"])

    # [NEW v13.9.30] Mostra quantos peers foram lidos de todas as fontes
    try:
        all_peers = _read_all_peer_sources()
        log.info("[CONFIG] peers disponíveis (multi-source): %d — %s",
                 len(all_peers),
                 ", ".join(all_peers[:8]) + ("..." if len(all_peers) > 8 else ""))
    except Exception:
        pass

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
    except Exception:
        pass

    try:
        from blockchain import Blockchain
        chain = Blockchain(db_path, auto_genesis=False)
        chain.is_origin = is_origin
        log.info("[chain] aberta height=%d is_origin=%s",
                 chain.db.height(), is_origin)
        SK_VALIDATION_STATE["local_height"] = int(chain.db.height())
        SK_VALIDATION_STATE["fast_sync_active"] = (
            fast_sync_until > 0 and chain.db.height() < fast_sync_until)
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

    p2p = None
    if not args.no_p2p:
        p2p = _setup_p2p(chain, node_id_priv, p2p_port)
        if p2p is not None:
            log.info("[p2p] iniciado na porta %d", p2p_port)

    _stop_bg = threading.Event()

    sync_mgr = None
    if p2p:
        sync_mgr = _setup_sync(chain, p2p, _stop_bg)
        if sync_mgr:
            log.info("[sync] ChainSyncManager iniciado")

    if not is_origin and cfg["pool_url"] and _HAS_REQUESTS:
        threading.Thread(
            target=_force_http_sync_loop,
            args=(chain, cfg["pool_url"], _stop_bg),
            daemon=True, name="HttpSyncFallback").start()
        log.info("[HTTP-SYNC] thread iniciada (peer=%s)", cfg["pool_url"])

    if p2p:
        _setup_broadcast(chain, p2p)

    # [NEW v13.9.31] Verifica integração de reorg (read-only)
    _verify_reorg_integration(log)

    # [NEW v13.9.31] Fallback sync_global — opt-in e mutuamente exclusivo
    _http_sync_active = (not is_origin
                         and bool(cfg["pool_url"])
                         and _HAS_REQUESTS)
    if (os.environ.get("BRN_USE_SYNC_GLOBAL", "0") == "1"
            and sync_mgr is None
            and not _http_sync_active):
        try:
            sg_peers = []
            if cfg.get("bootstrap"):
                for item in cfg["bootstrap"].split(","):
                    s = item.strip()
                    if ":" in s:
                        ip = s.rsplit(":", 1)[0]
                        if ip and not ip.startswith("127.") and ip != "0.0.0.0":
                            sg_peers.append(f"http://{ip}:5000")
            if sg_peers:
                threading.Thread(
                    target=_sync_global_fallback_loop,
                    args=(sg_peers, db_path, _stop_bg, 300),
                    daemon=True, name="SyncGlobalFallback").start()
                log.info("[sync-global] fallback agendado (peers=%d)",
                         len(sg_peers))
            else:
                log.info("[sync-global] sem peers bootstrap válidos — inativo")
        except Exception as e:
            log.debug("[sync-global] setup falhou: %s", e)
    elif os.environ.get("BRN_USE_SYNC_GLOBAL", "0") == "1":
        log.info("[sync-global] ignorado — outro mecanismo de sync já está ativo "
                 "(sync_mgr=%s http_sync=%s)",
                 bool(sync_mgr), _http_sync_active)

    # [NEW v13.9.31] Diagnóstico periódico de validadores (opt-in)
    try:
        diag_interval = int(os.environ.get(
            "BRN_VALIDATOR_DIAG_INTERVAL", "0") or "0")
    except (ValueError, TypeError):
        diag_interval = 0
    if diag_interval >= 60:
        threading.Thread(
            target=_validator_diagnostics_loop,
            args=(_stop_bg, diag_interval),
            daemon=True, name="ValidatorDiag").start()
        log.info("[validator-mgr] diagnósticos a cada %ds", diag_interval)

    _setup_trust_daemon(chain, trust, p2p,
                        password=_get_identity_password(),
                        is_origin=is_origin, stop_evt=_stop_bg, interval=30)

    threading.Thread(target=_wallet_watchdog_loop,
                     args=(chain, p2p, trust, _stop_bg, 30),
                     daemon=True, name="Wallet-Watchdog").start()
    threading.Thread(target=_peer_healer_loop,
                     args=(chain, p2p, _stop_bg, 15),
                     daemon=True, name="Peer-Healer").start()
    threading.Thread(target=_status_reporter_loop,
                     args=(chain, _stop_bg, 30),
                     daemon=True, name="StatusReporter").start()

    pool = _setup_pool(chain, is_origin)

    ok_http = _start_web_server(chain, p2p, pool, sync_mgr, trust,
                                 web_port, stop_evt=_stop_bg)
    if not ok_http:
        log.error("[server] HTTP não subiu")

    if not args.no_auto_config and not args.no_pool_client:
        threading.Thread(
            target=_delayed_auto_configure,
            args=(chain, p2p, trust, web_port, is_origin, _stop_bg),
            kwargs={"force_auto_mine": args.auto_mine,
                    "fast_sync_until": fast_sync_until},
            daemon=True, name="AutoConfig").start()
        log.info("[AUTO-CONFIG] agendado (3s) | force_auto_mine=%s",
                 args.auto_mine)
    else:
        log.info("[AUTO-CONFIG] desligado")

    if not args.no_explorer:
        _start_explorer(chain)

    wallet_url = _wallet_url(web_port, PEER_ID)
    log.info("=" * 64)
    log.info(" WALLET WEB:  %s", wallet_url)
    log.info(" HEALTH:      http://%s:%d/health",
             os.environ.get("BRN_WEB_HOST", "127.0.0.1"), web_port)
    log.info(" EXPLORER:    http://%s:%d/",
             os.environ.get("BRN_WEB_HOST", "127.0.0.1"),
             int(os.environ.get("BRN_EXPLORER_PORT", "8080")))
    log.info(" P2P:         :%d", p2p_port)
    log.info("=" * 64)

    want_pywebview = (
        not args.web
        and not args.no_gui
        and not args.headless
    )
    want_open_browser = (args.web or args.open_browser)

    if want_pywebview:
        log.info("[gui] tentando pywebview (modo legado)...")
        if _start_gui(allow_interactive=not args.no_interactive):
            return 0
        log.info("[gui] pywebview não abriu — caindo para modo web")
        want_open_browser = True

    if want_open_browser:
        _open_browser_later(wallet_url, delay=2.5, logger=log)

    if not want_pywebview and not want_open_browser:
        log.info("=" * 64)
        log.info(" MODO HEADLESS — abra manualmente: %s", wallet_url)
        log.info("=" * 64)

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

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        _shutdown()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)