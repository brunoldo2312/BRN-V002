"""auto_discovery.py — Descoberta automática de peers via Tailscale (v2.0)
================================================================
v2.0 (2026-12-23) — ROBUSTEZ + MULTI-PEER:
  [FIX] IndexError em Self.TailscaleIPs vazia — proteção com [:1]
  [FIX] ip vazio retornava ":6001" — valida ip antes de formatar
  [FIX] self_ip=None não filtrava o próprio nó — adicionado check
  [FIX] timeout subprocess 5s → configurável via BRN_TS_TIMEOUT (default 10)
  [FIX] ordem da lista não-determinística — usa sorted() em vez de set()
  [FIX] log silencioso quando 0 peers — sempre loga resumo
  [NEW] auto_configure_bootstrap() retorna dict com stats
  [NEW] get_tailscale_peers_info() — retorna (ip, hostname, online)
        para debug
  [NEW] _parse_tailscale_json() — separa parsing do subprocess para
        facilitar testes
  [NEW] Persiste peers descobertos em `peers_discovered.json`
        (consumido pelo main.py v13.9.30 via _read_all_peer_sources)
  [NEW] BRN_DISCOVERY_DRY_RUN=1 — apenas loga, não modifica env
  [NEW] Filtro de IP válido (rejeita 127.*, 0.0.0.0, ::1, localhost)
  [NEW] Log de "novos vs. já existentes" — evita spam de log a cada
        boot quando peers não mudaram
  [KEEP] 100% compatível: get_tailscale_peers() e auto_configure_bootstrap()
        mesmas assinaturas. main.py v13.9.30 continua funcionando.
================================================================
"""
from __future__ import annotations

__version__ = "2.0"

import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("auto_discovery")

BASE_DIR = Path(__file__).resolve().parent
PEERS_DISCOVERED_FILE = BASE_DIR / "peers_discovered.json"

# Configurável via env
TS_TIMEOUT_S = float(os.environ.get("BRN_TS_TIMEOUT", "10") or "10")
DEFAULT_P2P_PORT = int(os.environ.get("BRN_P2P_PORT", "6001") or "6001")
DRY_RUN = os.environ.get("BRN_DISCOVERY_DRY_RUN", "0") == "1"

# IPs que nunca devem entrar na lista
_INVALID_IP_PREFIXES = (
    "127.",         # loopback IPv4
    "0.",           # 0.0.0.0/8
    "169.254.",     # link-local IPv4
    "::1",          # loopback IPv6
    "fe80:",        # link-local IPv6
    "fc",           # ULA IPv6
    "fd",
)


# ============================================================
# Helpers
# ============================================================
def _is_valid_ip(ip: str) -> bool:
    """Valida se é um IP utilizável (não loopback, não vazio)."""
    if not ip:
        return False
    s = ip.strip()
    if not s:
        return False
    if s.lower() in ("localhost", "localhost."):
        return False
    for pfx in _INVALID_IP_PREFIXES:
        if s.startswith(pfx):
            return False
    if len(s) > 255:
        return False
    return True


def _parse_tailscale_json(raw_stdout: str) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """Interpreta a saída JSON do `tailscale status --json`.

    Retorna (self_ip, peers_info). peers_info é lista de dicts:
      {"ip": "100.x.y.z", "hostname": "foo", "online": True,
       "os": "linux", "self": False}

    Robusto contra:
      - JSON inválido → retorna (None, [])
      - Self ausente → self_ip=None
      - TailscaleIPs vazia → ip=""
      - Peer sem IP válido → pulado
    """
    if not raw_stdout:
        return None, []
    try:
        data = json.loads(raw_stdout)
    except (ValueError, TypeError):
        log.debug("[AUTO-DISCOVERY] JSON inválido do tailscale")
        return None, []

    self_ip: Optional[str] = None
    self_node = data.get("Self")
    if isinstance(self_node, dict):
        self_ips = self_node.get("TailscaleIPs") or []
        if self_ips:
            candidate = str(self_ips[0]).strip()
            if _is_valid_ip(candidate):
                self_ip = candidate

    peers: List[Dict[str, Any]] = []

    # Peers
    peer_map = data.get("Peer")
    if not isinstance(peer_map, dict):
        return self_ip, peers

    for peer_id, peer_data in peer_map.items():
        if not isinstance(peer_data, dict):
            continue
        online = bool(peer_data.get("Online"))
        hostname = str(peer_data.get("HostName") or peer_id[:8]).strip()
        ts_ips = peer_data.get("TailscaleIPs") or []
        ip = ""
        for raw_ip in ts_ips:
            s = str(raw_ip).strip()
            if _is_valid_ip(s):
                ip = s
                break
        if not ip:
            continue  # peer sem IP válido — ignora
        if self_ip and ip == self_ip:
            continue  # é o próprio nó (redundante, mas garante)
        peers.append({
            "ip": ip,
            "hostname": hostname,
            "online": online,
            "os": str(peer_data.get("OS") or ""),
            "self": False,
        })

    return self_ip, peers


# ============================================================
# API pública — get_tailscale_peers
# ============================================================
def get_tailscale_peers(timeout: Optional[float] = None) -> List[str]:
    """Retorna lista de peers ("ip:6001") descobertos via Tailscale.

    [v2.0] Ordenado (determinístico). Filtra self, loopback, inválidos.
    Retorna lista vazia se tailscale não instalado/rodando/erro.

    Compatível 100% com v1.0.
    """
    t = timeout if timeout is not None else TS_TIMEOUT_S
    try:
        result = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True, text=True, timeout=t,
        )
    except FileNotFoundError:
        log.debug("[AUTO-DISCOVERY] comando 'tailscale' não encontrado")
        return []
    except subprocess.TimeoutExpired:
        log.warning("[AUTO-DISCOVERY] tailscale status --json timeout (%.1fs)", t)
        return []
    except Exception as e:
        log.warning("[AUTO-DISCOVERY] erro executando tailscale: %s", e)
        return []

    if result.returncode != 0:
        log.debug("[AUTO-DISCOVERY] tailscale retornou rc=%d", result.returncode)
        return []

    _self_ip, peers_info = _parse_tailscale_json(result.stdout)

    online_peers = [p for p in peers_info if p.get("online")]
    out = sorted(f"{p['ip']}:{DEFAULT_P2P_PORT}" for p in online_peers)

    log.info("[AUTO-DISCOVERY] Encontrados %d peers online via Tailscale.",
             len(out))
    for p in online_peers[:8]:
        log.debug("[AUTO-DISCOVERY]   %s (%s) online=%s",
                  p["ip"], p["hostname"], p["online"])
    return out


def get_tailscale_peers_info(timeout: Optional[float] = None) -> Dict[str, Any]:
    """Como get_tailscale_peers, mas retorna dict com detalhes.

    Útil para diagnóstico (/api/status, debug manual).
    """
    t = timeout if timeout is not None else TS_TIMEOUT_S
    info: Dict[str, Any] = {
        "ok": False,
        "self_ip": None,
        "peers": [],
        "online_count": 0,
        "total_count": 0,
        "error": "",
    }
    try:
        result = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True, text=True, timeout=t,
        )
    except FileNotFoundError:
        info["error"] = "tailscale não instalado"
        return info
    except subprocess.TimeoutExpired:
        info["error"] = f"timeout ({t}s)"
        return info
    except Exception as e:
        info["error"] = str(e)
        return info

    if result.returncode != 0:
        info["error"] = f"rc={result.returncode}"
        return info

    self_ip, peers_info = _parse_tailscale_json(result.stdout)
    info["ok"] = True
    info["self_ip"] = self_ip
    info["peers"] = peers_info
    info["online_count"] = sum(1 for p in peers_info if p.get("online"))
    info["total_count"] = len(peers_info)
    return info


# ============================================================
# Persistência em peers_discovered.json
# ============================================================
def _save_discovered_peers(peers: List[str]) -> bool:
    """Persiste peers em peers_discovered.json (consumido pelo main.py).

    [v2.0] Escreve atômico (tmp + rename). Mantém formato lista de
    strings ("ip:6001"), que main._read_all_peer_sources já lê.
    """
    if DRY_RUN:
        return False
    try:
        tmp = PEERS_DISCOVERED_FILE.with_suffix(
            f".json.tmp.{os.getpid()}")
        tmp.write_text(
            json.dumps(sorted(set(peers)), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(tmp, PEERS_DISCOVERED_FILE)
        return True
    except Exception as e:
        log.debug("[AUTO-DISCOVERY] _save_discovered_peers: %s", e)
        return False


def _load_discovered_peers() -> List[str]:
    """Lê peers_discovered.json se existir."""
    if not PEERS_DISCOVERED_FILE.exists():
        return []
    try:
        data = json.loads(PEERS_DISCOVERED_FILE.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [str(x).strip() for x in data if str(x).strip()]
    except Exception:
        pass
    return []


# ============================================================
# API pública — auto_configure_bootstrap
# ============================================================
def auto_configure_bootstrap() -> Dict[str, Any]:
    """Atualiza BRN_BOOTSTRAP_PEERS com peers do Tailscale + manual.

    [v2.0] Retorna dict com stats para o main.py logar:
      {
        "ok": bool,
        "self_ip": str,
        "manual_peers": int,         # do .env antes
        "tailscale_peers": int,       # do tailscale agora
        "total_peers": int,           # após merge
        "new_peers": int,             # adicionados nesta call
        "bootstrap_env": str,         # valor final do env
        "persisted": bool,            # peers_discovered.json escrito
        "dry_run": bool,
      }

    Compatível: main.py v13.9.30 chama sem capturar retorno — não quebra.
    """
    result: Dict[str, Any] = {
        "ok": False,
        "self_ip": None,
        "manual_peers": 0,
        "tailscale_peers": 0,
        "total_peers": 0,
        "new_peers": 0,
        "bootstrap_env": "",
        "persisted": False,
        "dry_run": DRY_RUN,
    }

    current_bootstrap = os.environ.get("BRN_BOOTSTRAP_PEERS", "").strip()
    current_list = [x.strip() for x in current_bootstrap.split(",") if x.strip()]
    result["manual_peers"] = len(current_list)

    ts_peers = get_tailscale_peers()
    result["tailscale_peers"] = len(ts_peers)

    # Merge manual + tailscale + já persistido (para não perder histórico)
    persisted = _load_discovered_peers()
    result["persisted"] = bool(persisted)  # já existia do boot anterior

    combined = set(current_list) | set(ts_peers) | set(persisted)
    # [v2.0] sorted() garante ordem determinística entre boots
    all_peers = sorted(combined)

    new_peers = sorted(combined - set(current_list) - set(persisted))
    result["new_peers"] = len(new_peers)
    result["total_peers"] = len(all_peers)

    if DRY_RUN:
        log.info("[AUTO-DISCOVERY] DRY-RUN — não modifica env nem arquivo")
        log.info("[AUTO-DISCOVERY] peers seriam: %s", ", ".join(all_peers))
        result["bootstrap_env"] = current_bootstrap
        result["ok"] = True
        return result

    if all_peers:
        new_bootstrap = ",".join(all_peers)
        os.environ["BRN_BOOTSTRAP_PEERS"] = new_bootstrap
        result["bootstrap_env"] = new_bootstrap
        result["ok"] = True

        # Log inteligente: só detalha se mudou algo
        if new_peers or not result["persisted"]:
            log.info("[AUTO-DISCOVERY] Bootstrap atualizado: %s",
                     new_bootstrap)
            if new_peers:
                log.info("[AUTO-DISCOVERY] %d novo(s) peer(s): %s",
                         len(new_peers), ", ".join(new_peers))
        else:
            log.debug("[AUTO-DISCOVERY] bootstrap inalterado (%d peers)",
                      len(all_peers))

        # Persiste para peers_discovered.json (main.py v13.9.30 consome)
        wrote = _save_discovered_peers(all_peers)
        if wrote:
            log.debug("[AUTO-DISCOVERY] peers_discovered.json atualizado "
                      "(%d peers)", len(all_peers))
    else:
        # [v2.0] log explícito quando 0 peers (antes era silencioso)
        log.warning("[AUTO-DISCOVERY] 0 peers — "
                    "Tailscale offline ou sem peers?")
        result["ok"] = True  # não é erro, apenas não há peers
        result["bootstrap_env"] = current_bootstrap

    return result


# ============================================================
# CLI — para debug manual
# ============================================================
if __name__ == "__main__":
    import sys
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if len(sys.argv) > 1 and sys.argv[1] == "info":
        info = get_tailscale_peers_info()
        print(json.dumps(info, indent=2, ensure_ascii=False))
        sys.exit(0)

    if len(sys.argv) > 1 and sys.argv[1] == "dry-run":
        os.environ["BRN_DISCOVERY_DRY_RUN"] = "1"

    result = auto_configure_bootstrap()
    print(json.dumps(result, indent=2, ensure_ascii=False))
