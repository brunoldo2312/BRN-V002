"""trust_daemon.py — Daemon de sinal + limpeza de trust (v1.1.0)
================================================================
v1.1.0 (2026-12-01) — PROBE ATIVO:
  [NEW] Loop chama trust.probe_and_prune(p2p, chain) a cada intervalo
        (default 30s). Pinga cada peer, remove quem falha N vezes,
        deixa ativos entrarem no top5.
  [NEW] Auto-registra a chave local no trust se ainda não estiver lá
        (evita "connected=False" para o próprio nó).
  [NEW] Log claro: probed/alive/pruned por ciclo.
  [KEEP] Compatível com main._setup_trust_daemon().
================================================================
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Optional

__version__ = "1.1.0"

log = logging.getLogger("trust_daemon")

PROBE_INTERVAL = int(os.environ.get("BRN_TRUST_PROBE_INTERVAL", "30"))


def _local_pubkey(chain) -> str:
    """Descobre a pubkey local do chain, se houver."""
    if chain is None:
        return ""
    sk = getattr(chain, "_local_validator_sk", None)
    if sk is None:
        return ""
    try:
        return (sk.pub_hex or "").lower()
    except Exception:
        return ""


def _ensure_local_in_trust(trust, chain) -> None:
    """Garante que a chave local está no trust e marca como connected."""
    local_pk = _local_pubkey(chain)
    if not local_pk:
        return
    try:
        if hasattr(trust, "set_local_pubkey"):
            trust.set_local_pubkey(local_pk)
        nodes = getattr(trust, "nodes", {})
        if local_pk not in nodes:
            if hasattr(trust, "sync_local_validator"):
                trust.sync_local_validator(local_pk)
                log.info("[TrustDaemon] chave local auto-registrada: %s…",
                         local_pk[:16])
        else:
            n = nodes[local_pk]
            n.last_seen = time.time()
            n.connected = True
            if hasattr(trust, "heartbeat_self"):
                trust.heartbeat_self(local_pk)
    except Exception as e:
        log.debug("[TrustDaemon] _ensure_local_in_trust falhou: %s", e)


def start_daemon(chain, trust, p2p=None, password: str = "",
                 is_origin: bool = False,
                 stop_evt: Optional[threading.Event] = None,
                 interval: int = PROBE_INTERVAL) -> threading.Thread:
    """Inicia o daemon de trust.

    Loop:
      1. Garante que a chave local está no trust (auto-register)
      2. Chama trust.probe_and_prune(p2p, chain) — sinal ativo
      3. Remove fantasmas via trust.remove_ghosts() se ainda houver
      4. Log do estado a cada ciclo

    Retorna a Thread (daemon) em execução.
    """
    if trust is None:
        log.warning("[TrustDaemon] trust=None — daemon inativo")
        return None

    if stop_evt is None:
        stop_evt = threading.Event()

    interval = max(10, int(interval))

    def _loop():
        log.info("[TrustDaemon] v%s iniciado (interval=%ds, probe=%s)",
                 __version__, interval,
                 "ON" if os.environ.get("BRN_TRUST_PROBE_ENABLED", "1") == "1"
                 else "OFF")
        # Pequeno delay inicial para o boot estabilizar
        if stop_evt.wait(3):
            return

        last_prune_report = 0
        while not stop_evt.wait(interval):
            try:
                # 1) Garante chave local registrada
                _ensure_local_in_trust(trust, chain)

                # 2) Sinal ativo — ping todos, remove quem falhou N vezes
                try:
                    res = trust.probe_and_prune(
                        p2p=p2p, chain=chain,
                        local_pubkey=_local_pubkey(chain),
                    )
                    if res and res.get("pruned"):
                        for p in res["pruned"]:
                            log.warning(
                                "[TrustDaemon] REMOVIDO: %s… — %s",
                                (p.get("pubkey") or p.get("node_id") or "?")[:16],
                                p.get("reason", "?"),
                            )
                    elif res:
                        log.info(
                            "[TrustDaemon] probe: %d/%d vivo(s), %d dead, %.0fms",
                            res.get("alive", 0), res.get("probed", 0),
                            len(res.get("still_dead", []) or []),
                            res.get("elapsed_ms", 0),
                        )
                except AttributeError:
                    log.debug("[TrustDaemon] trust sem probe_and_prune — "
                              "atualize trust_network.py para v3.15.0+")
                except Exception as e:
                    log.warning("[TrustDaemon] probe_and_prune falhou: %s", e)

                # 3) Remove fantasmas antigos via last_seen (legado)
                try:
                    if hasattr(trust, "remove_ghosts"):
                        removed = trust.remove_ghosts(max_age_s=600)
                        if removed and time.time() - last_prune_report > 60:
                            log.info("[TrustDaemon] remove_ghosts: %d removidos",
                                     removed)
                            last_prune_report = time.time()
                except Exception as e:
                    log.debug("[TrustDaemon] remove_ghosts falhou: %s", e)

                # 4) Log do estado
                try:
                    val = trust.get_active_validators(count=10)
                    log.info("[TrustDaemon] Rede verificada. "
                             "Validadores ativos: %d (total no trust: %d)",
                             len(val), len(getattr(trust, "nodes", {}) or {}))
                except Exception:
                    pass

            except Exception as e:
                log.exception("[TrustDaemon] loop exceção: %s", e)

        log.info("[TrustDaemon] encerrado")

    t = threading.Thread(target=_loop, daemon=True, name="TrustDaemon")
    t.start()
    return t
