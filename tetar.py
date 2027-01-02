#!/usr/bin/env python3
"""
resolve_deadlock.py — Diagnostico e desbloqueio do deadlock MANUAL-GATE
========================================================================
Roda em 3 fases:
  1. DIAGNOSTICO: probe todos os peers (env + bootstrap + local)
     - altura, tip_hash, versao
     - detecta fork (mesma altura, tip_hash diferente)
  2. ANALISE: mostra status do gate local e recomenda acao
  3. FIX (--fix): se nao ha fork, forca sync nos peers atrasados

Uso:
  python resolve_deadlock.py                # so diagnostico (nao altera nada)
  python resolve_deadlock.py --fix          # diagnostico + forca sync
  python resolve_deadlock.py --fix --wait 20
  python resolve_deadlock.py --json         # saida JSON
  python resolve_deadlock.py --local-p2p 100.111.253.8:6001

Exit codes:
  0 — todos sincronizados, gate aberto
  1 — deadlock detectado (rode --fix)
  2 — fork detectado (nao auto-corrige)
  3 — local API nao responde
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

__version__ = "1.0.0"


# ============================================================
# Cores
# ============================================================
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    CYAN   = "\033[96m"
    GRAY   = "\033[90m"

if os.environ.get("NO_COLOR"):
    for _a in ("RESET", "BOLD", "GREEN", "YELLOW", "RED", "CYAN", "GRAY"):
        setattr(C, _a, "")


# ============================================================
# Config
# ============================================================
BASE_DIR = Path(__file__).resolve().parent
_DEFAULT_HTTP_PORT = int(os.environ.get("BRN_WEB_PORT") or "5000")
_DEFAULT_P2P_PORT  = int(os.environ.get("BRN_P2P_PORT") or "6001")
_LOCAL_API = (
    os.environ.get("BRN_API_URL")
    or f"http://127.0.0.1:{_DEFAULT_HTTP_PORT}"
).rstrip("/")

# Sessao HTTP sem proxy (consistente com sync_all_peers v3.0)
_SESSION = requests.Session()
_SESSION.trust_env = False
_SESSION.headers.update({"User-Agent": f"brn-resolve-deadlock/{__version__}"})


# ============================================================
# Helpers
# ============================================================
def _safe_int(v, default: int = 0) -> int:
    try:
        return int(v) if v is not None else default
    except (ValueError, TypeError):
        return default


def _is_loopback(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    return h in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "")


def _extract_host(url: str) -> str:
    s = (url or "").replace("http://", "").replace("https://", "")
    if "/" in s:
        s = s.split("/", 1)[0]
    return s.rsplit(":", 1)[0] if ":" in s else s


def _normalize_http(addr: str) -> str:
    """Converte 'ip:6001' ou 'ip' para http URL (porta HTTP 5000)."""
    s = (addr or "").strip()
    if not s:
        return ""
    if s.startswith(("http://", "https://")):
        p = urlparse(s)
        host = p.hostname or ""
        port = p.port or _DEFAULT_HTTP_PORT
        if port == _DEFAULT_P2P_PORT:
            port = _DEFAULT_HTTP_PORT
        return f"{p.scheme}://{host}:{port}"
    if ":" in s and s.count(":") == 1:
        host, port_s = s.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            port = _DEFAULT_HTTP_PORT
        if port == _DEFAULT_P2P_PORT:
            port = _DEFAULT_HTTP_PORT
        return f"http://{host}:{port}"
    return f"http://{s}:{_DEFAULT_HTTP_PORT}"


def _get_local_p2p_addr(override: str | None = None) -> str:
    """Retorna 'ip:port' P2P do no local para peers externos conectarem."""
    if override:
        return override
    seu = os.environ.get("BRN_SEU_ENDERECO", "").strip()
    if seu:
        if ":" in seu and seu.count(":") == 1:
            host, port_s = seu.rsplit(":", 1)
            try:
                if int(port_s) == _DEFAULT_HTTP_PORT:
                    return f"{host}:{_DEFAULT_P2P_PORT}"
            except ValueError:
                pass
        return seu if ":" in seu else f"{seu}:{_DEFAULT_P2P_PORT}"
    pub = os.environ.get("BRN_PUBLIC_IP", "").strip()
    if pub and not _is_loopback(pub):
        return f"{pub}:{_DEFAULT_P2P_PORT}"
    # Tailscale
    try:
        r = subprocess.run(["tailscale", "ip", "-4"],
                           capture_output=True, text=True, timeout=3)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                ip = line.strip()
                if ip and not _is_loopback(ip):
                    return f"{ip}:{_DEFAULT_P2P_PORT}"
    except Exception:
        pass
    # Host da API local (se nao for loopback)
    host = _extract_host(_LOCAL_API)
    if not _is_loopback(host):
        return f"{host}:{_DEFAULT_P2P_PORT}"
    return ""


# ============================================================
# Descoberta de peers
# ============================================================
def _discover_peers() -> list[str]:
    """Coleta peers de env + bootstrap json + peers_discovered + local."""
    peers: set[str] = {_LOCAL_API}

    bp = os.environ.get("BRN_BOOTSTRAP_PEERS", "").strip()
    if bp:
        for item in bp.split(","):
            item = item.strip()
            if item:
                peers.add(_normalize_http(item))

    pool = os.environ.get("BRN_POOL_URL", "").strip()
    if pool:
        peers.add(_normalize_http(pool))

    for fname in ("bootstrap_peers.json", "peers_discovered.json"):
        p = BASE_DIR / fname
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            items: list = []
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict):
                if isinstance(data.get("peers"), list):
                    items = data["peers"]
                else:
                    items = list(data.keys())
            for it in items:
                if isinstance(it, dict):
                    a = it.get("address") or it.get("ip") or ""
                    if a:
                        peers.add(_normalize_http(str(a)))
                elif it:
                    peers.add(_normalize_http(str(it)))
        except Exception:
            pass

    # Dedup por host
    seen: set[str] = set()
    out: list[str] = []
    for url in sorted(peers):
        h = _extract_host(url)
        if h in seen:
            continue
        seen.add(h)
        out.append(url)
    return out


# ============================================================
# Probe
# ============================================================
def _probe(url: str, timeout: float = 4.0) -> dict:
    out = {"url": url, "online": False, "height": -1, "tip_hash": "",
           "version": "", "peer_id": "", "error": ""}
    try:
        r = _SESSION.get(f"{url}/api/chain-info", timeout=timeout)
        if r.status_code == 200:
            d = r.json()
            if isinstance(d, dict) and d.get("ok", True) is not False:
                out.update(
                    online=True,
                    height=_safe_int(d.get("height"), -1),
                    tip_hash=str(d.get("tip_hash", "") or ""),
                    version=str(d.get("version", "") or ""),
                    peer_id=str(d.get("peer_id", "") or ""),
                )
                return out
    except Exception as e:
        out["error"] = f"chain-info: {type(e).__name__}"
    try:
        r = _SESSION.get(f"{url}/api/status", timeout=timeout)
        if r.status_code == 200:
            d = r.json()
            if isinstance(d, dict):
                out.update(
                    online=True,
                    height=_safe_int(d.get("height"), -1),
                    tip_hash=str(d.get("tip_hash", "") or ""),
                    version=str(d.get("version", "") or ""),
                    peer_id=str(d.get("peer_id", "") or ""),
                )
                return out
    except Exception as e:
        if not out["error"]:
            out["error"] = f"status: {type(e).__name__}"
    return out


def _get_local_gate() -> dict:
    try:
        r = _SESSION.get(f"{_LOCAL_API}/api/status", timeout=4.0)
        if r.status_code == 200:
            d = r.json()
            return {
                "ok": True,
                "mining_allowed": bool(d.get("mining_allowed", False)),
                "mining_gate_reason": str(d.get("mining_gate_reason", "") or ""),
                "height": _safe_int(d.get("height"), -1),
                "peers": _safe_int(d.get("peers"), 0),
                "peers_db": _safe_int(d.get("peers_db"), 0),
                "peers_trust": _safe_int(d.get("peers_trust"), 0),
                "validators_ready": bool(d.get("validators_ready", False)),
                "validators_reason": str(d.get("validators_reason", "") or ""),
                "wallet_sk_installed": bool(d.get("wallet_sk_installed", False)),
            }
    except Exception:
        pass
    return {"ok": False, "error": "local API nao respondeu"}


def _get_local_consensus() -> dict:
    try:
        r = _SESSION.get(f"{_LOCAL_API}/api/consensus/validators", timeout=4.0)
        if r.status_code == 200:
            d = r.json()
            return {
                "ok": True,
                "required_sigs": _safe_int(d.get("required_sigs"), 0),
                "validators": d.get("validators", []) or [],
            }
    except Exception:
        pass
    return {"ok": False}


# ============================================================
# Deteccao de fork
# ============================================================
def _detect_fork(probes: list[dict]) -> dict:
    online = [p for p in probes if p["online"] and p["height"] >= 0]
    if len(online) < 2:
        return {
            "fork": False,
            "forks": [],
            "highest": online[0] if online else None,
        }
    by_h: dict[int, list[dict]] = {}
    for p in online:
        by_h.setdefault(p["height"], []).append(p)
    forks = []
    for h, group in by_h.items():
        if len(group) < 2:
            continue
        hashes = {p["tip_hash"] for p in group if p["tip_hash"]}
        if len(hashes) > 1:
            forks.append({
                "height": h,
                "hashes": {p["url"]: p["tip_hash"] for p in group},
            })
    highest = max(online, key=lambda p: p["height"])
    return {"fork": bool(forks), "forks": forks, "highest": highest}


# ============================================================
# Fix: forca sync em peer atrasado
# ============================================================
def _force_sync_on_peer(peer_url: str, local_p2p: str | None = None,
                        timeout: float = 15.0) -> dict:
    """
    1) POST /api/sync/auto no peer (auto-detecta o mais alto)
       - Se retornar ok:true MAS msg contem 'ja e o mais alto' →
         peer nao conhece o no local → cai para o fallback
    2) Fallback: POST /api/sync/force com peer=local_p2p, auto=false
    """
    res = {"peer": peer_url, "action": None, "ok": False, "msg": ""}

    # 1) auto
    try:
        r = _SESSION.post(f"{peer_url}/api/sync/auto", timeout=timeout)
        d = r.json() if r.content else {}
        if isinstance(d, dict):
            ok = bool(d.get("ok"))
            msg = str(d.get("msg", ""))
            if ok and "mais alto" not in msg.lower():
                res.update(action="auto", ok=True, msg=msg)
                return res
            if ok and "mais alto" in msg.lower():
                # peer nao ve o local — cai para fallback
                res["msg"] = "peer acha que e o mais alto (nao ve o local)"
            else:
                res["msg"] = msg or f"auto HTTP {r.status_code}"
    except Exception as e:
        res["msg"] = f"auto error: {type(e).__name__}"

    # 2) force explicito
    if local_p2p:
        try:
            r = _SESSION.post(
                f"{peer_url}/api/sync/force",
                json={"peer": local_p2p, "auto": False},
                timeout=timeout,
            )
            d = r.json() if r.content else {}
            if isinstance(d, dict) and d.get("ok"):
                res.update(action="force", ok=True,
                           msg=str(d.get("msg", "ok")))
                return res
            res["msg"] += f" | force: {d.get('msg', r.status_code)}"
        except Exception as e:
            res["msg"] += f" | force error: {type(e).__name__}"

    return res


# ============================================================
# Fluxo principal
# ============================================================
def _run(do_fix: bool, wait_s: int, json_out: bool,
         local_p2p_override: str | None) -> int:

    peers = _discover_peers()

    if not json_out:
        print(f"\n{C.BOLD}{'═' * 74}{C.RESET}")
        print(f"{C.BOLD} resolve_deadlock.py v{__version__} — MANUAL-GATE deadlock{C.RESET}")
        print(f"{C.BOLD}{'═' * 74}{C.RESET}")
        print(f"\n{C.CYAN}Probing {len(peers)} peer(s)...{C.RESET}")

    probes = []
    for url in peers:
        p = _probe(url)
        probes.append(p)
        if not json_out:
            mark = f"{C.GREEN}✓{C.RESET}" if p["online"] else f"{C.RED}✗{C.RESET}"
            if p["online"]:
                print(f"  {mark} {url}")
                print(f"      height={p['height']}  "
                      f"tip={p['tip_hash'][:16]}...  ver={p['version']}")
            else:
                print(f"  {mark} {url}  ({p['error'][:60]})")

    online = [p for p in probes if p["online"]]

    # Fork
    analysis = _detect_fork(probes)
    if not json_out:
        print(f"\n{C.BOLD}{'─' * 74}{C.RESET}")
        print(f"{C.BOLD} ANALISE DE FORK{C.RESET}")
        print(f"{C.BOLD}{'─' * 74}{C.RESET}")
        if analysis["fork"]:
            print(f"\n  {C.RED}⚠ FORK DETECTADO!{C.RESET}")
            for f in analysis["forks"]:
                print(f"\n    Altura {f['height']}:")
                for url, h in f["hashes"].items():
                    print(f"      {url} → {h[:32]}...")
        else:
            print(f"\n  {C.GREEN}✓ SEM FORK — todos os peers online na mesma cadeia{C.RESET}")
        if analysis["highest"]:
            h = analysis["highest"]
            print(f"\n  Peer mais alto: {C.BOLD}{h['url']}{C.RESET} "
                  f"(height={h['height']})")

    # Gate local
    gate = _get_local_gate()
    consensus = _get_local_consensus()

    if not json_out:
        print(f"\n{C.BOLD}{'─' * 74}{C.RESET}")
        print(f"{C.BOLD} GATE LOCAL{C.RESET}")
        print(f"{C.BOLD}{'─' * 74}{C.RESET}")
        if gate.get("ok"):
            icon = f"{C.GREEN}✓{C.RESET}" if gate["mining_allowed"] else f"{C.RED}✗{C.RESET}"
            print(f"  {icon} mining_allowed: {gate['mining_allowed']}")
            print(f"    reason        : {gate['mining_gate_reason'] or '(none)'}")
            print(f"    height        : {gate['height']}")
            print(f"    peers         : {gate['peers']} "
                  f"(db={gate['peers_db']}, trust={gate['peers_trust']})")
            print(f"    sk_installed  : {gate['wallet_sk_installed']}")
            print(f"    validators    : {gate['validators_ready']} "
                  f"({gate['validators_reason']})")
            if consensus.get("ok"):
                print(f"    required_sigs : {consensus['required_sigs']} "
                      f"(validators={len(consensus['validators'])})")
        else:
            print(f"  {C.RED}✗{C.RESET} {gate.get('error', 'local offline')}")

    # Conta peers na altura exata local (mesmo criterio do manual_mining_gate)
    local_height = gate.get("height", -1) if gate.get("ok") else -1
    local_tip = ""
    local_probe = next((p for p in online if p["url"] == _LOCAL_API), None)
    if local_probe:
        local_tip = local_probe["tip_hash"]
    peers_at_exact_height = [
        p for p in online
        if p["url"] != _LOCAL_API
        and p["height"] == local_height
        and (not local_tip or p["tip_hash"] == local_tip)
    ]

    if not json_out:
        print(f"\n  Peers na altura exata local ({local_height}): "
              f"{C.BOLD}{len(peers_at_exact_height)}{C.RESET}")

    # Decisao
    action_needed = False
    action_msg = ""

    if analysis["fork"]:
        action_msg = ("FORK DETECTADO — nao force sync. "
                      "Resolva com `reorg.py` ou intervencao manual.")
        action_needed = False
    elif not online:
        action_msg = "Nenhum peer online — verifique rede/bootstrap."
        action_needed = False
    elif not gate.get("ok"):
        action_msg = "Local API nao responde — verifique se main.py esta rodando."
        action_needed = False
    else:
        highest = analysis["highest"]
        local_h = local_probe["height"] if local_probe else -1

        if local_h < highest["height"]:
            action_msg = (
                f"Local esta atras ({local_h} < {highest['height']}). "
                f"Forcando sync local do peer mais alto."
            )
            action_needed = True
        elif len(peers_at_exact_height) < 3:
            lagging = [p for p in online
                       if p["url"] != _LOCAL_API
                       and p["height"] < local_h]
            action_msg = (
                f"Local no topo ({local_h}) mas gate exige 3 peers na altura exata; "
                f"tem {len(peers_at_exact_height)}. "
                f"{len(lagging)} peer(s) atrasado(s): "
                + ", ".join(p["url"] for p in lagging)
            )
            action_needed = True
        else:
            action_msg = (
                f"Gate parece OK ({len(peers_at_exact_height)} peers na altura {local_h})."
            )
            action_needed = False

    if not json_out:
        print(f"\n{C.BOLD}{'─' * 74}{C.RESET}")
        print(f"{C.BOLD} RECOMENDACAO{C.RESET}")
        print(f"{C.BOLD}{'─' * 74}{C.RESET}")
        print(f"\n  {action_msg}")

    # Fix
    fix_results = []
    final_probes = probes

    if do_fix and action_needed and not analysis["fork"] and gate.get("ok"):
        local_p2p = _get_local_p2p_addr(local_p2p_override)

        if not json_out:
            print(f"\n{C.BOLD}{'─' * 74}{C.RESET}")
            print(f"{C.BOLD} APLICANDO FIX{C.RESET}")
            print(f"{C.BOLD}{'─' * 74}{C.RESET}")
            print(f"  local_p2p   : {local_p2p or '(nao determinado)'}")

        highest = analysis["highest"]
        local_probe = next((p for p in online if p["url"] == _LOCAL_API), None)
        local_h = local_probe["height"] if local_probe else -1

        targets: list[dict] = []

        if local_h < highest["height"]:
            # Local atras → forcamos sync no local
            if not json_out:
                print(f"\n  → Local atras. Forcando sync LOCAL de "
                      f"{highest['url']} ({local_h} → {highest['height']})")
            res = _force_sync_on_peer(_LOCAL_API, local_p2p=local_p2p)
            fix_results.append(res)
            if not json_out:
                icon = f"{C.GREEN}✓{C.RESET}" if res["ok"] else f"{C.RED}✗{C.RESET}"
                print(f"      {icon} action={res['action']} msg={res['msg'][:60]}")
        else:
            # Local no topo → forcamos peers atrasados a puxar de nos
            targets = [
                p for p in online
                if p["url"] != _LOCAL_API
                and p["height"] < local_h
            ]
            if not json_out and not targets:
                print(f"\n  (nenhum peer atrasado)")

            for peer in targets:
                if not json_out:
                    print(f"\n  → Peer {peer['url']} atrasado "
                          f"({peer['height']} → {local_h})")
                res = _force_sync_on_peer(peer["url"], local_p2p=local_p2p)
                fix_results.append(res)
                if not json_out:
                    icon = f"{C.GREEN}✓{C.RESET}" if res["ok"] else f"{C.RED}✗{C.RESET}"
                    print(f"      {icon} action={res['action']} msg={res['msg'][:60]}")

        # Aguarda + re-probe
        if fix_results and any(r["ok"] for r in fix_results):
            if not json_out:
                print(f"\n  {C.CYAN}Aguardando {wait_s}s para sync completar...{C.RESET}")
            time.sleep(wait_s)

            if not json_out:
                print(f"\n  {C.BOLD}Re-probing...{C.RESET}\n")

            final_probes = [_probe(u) for u in peers]
            final_online = [p for p in final_probes if p["online"]]

            if not json_out:
                for p in final_probes:
                    if p["online"]:
                        print(f"    {C.GREEN}✓{C.RESET} {p['url']:<44} "
                              f"height={p['height']}")

            if final_online:
                final_highest = max(final_online, key=lambda x: x["height"])
                all_synced = all(p["height"] == final_highest["height"]
                                 for p in final_online)
                if all_synced:
                    if not json_out:
                        print(f"\n  {C.GREEN}✓ SUCESSO — todos em altura "
                              f"{final_highest['height']}{C.RESET}")
                else:
                    if not json_out:
                        print(f"\n  {C.YELLOW}⚠ Parcial — re-probe detectou "
                              f"peer(s) ainda atrasado(s). "
                              f"Reexecute em 30s.{C.RESET}")

    # JSON
    if json_out:
        print(json.dumps({
            "version": __version__,
            "probes": probes,
            "final_probes": final_probes,
            "analysis": analysis,
            "gate": gate,
            "consensus": consensus,
            "peers_at_exact_height": len(peers_at_exact_height),
            "action_needed": action_needed,
            "action_msg": action_msg,
            "fix_results": fix_results,
        }, indent=2, ensure_ascii=False, default=str))

    # Exit
    if analysis["fork"]:
        return 2
    if not gate.get("ok"):
        return 3
    if gate.get("ok") and gate.get("mining_allowed"):
        return 0
    if fix_results and any(r["ok"] for r in fix_results):
        return 0
    return 1


# ============================================================
# CLI
# ============================================================
def main() -> int:
    ap = argparse.ArgumentParser(
        prog="resolve_deadlock.py",
        description="Diagnostico e desbloqueio do MANUAL-GATE deadlock",
    )
    ap.add_argument("--fix", action="store_true",
                    help="Forca sync nos peers atrasados")
    ap.add_argument("--wait", type=int, default=15,
                    help="Segundos de espera apos forcar sync (default: 15)")
    ap.add_argument("--json", action="store_true",
                    help="Saida JSON (silencia logs)")
    ap.add_argument("--local-p2p", default=None, metavar="IP:PORT",
                    help="P2P do no local (override BRN_SEU_ENDERECO)")
    ap.add_argument("--version", action="version",
                    version=f"resolve_deadlock.py v{__version__}")
    args = ap.parse_args()

    try:
        return _run(
            do_fix=args.fix,
            wait_s=args.wait,
            json_out=args.json,
            local_p2p_override=args.local_p2p,
        )
    except KeyboardInterrupt:
        print("\nCancelado.")
        return 130
    except Exception as e:
        print(f"\n{C.RED}[X] Erro fatal: {e}{C.RESET}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())