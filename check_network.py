#!/usr/bin/env python3
"""check_network.py — Diagnóstico completo de rede e consenso BRN (v3.2)
================================================================
v3.2 (2026-12-23) — FIXES DE ROBUSTEZ E MODO JSON:
  [FIX] _safe_int/_safe_float helpers. Antes, campos não-numéricos
        no /api/trust/nodes, /api/pool/local_status, /api/miner/status
        crashavam (float("abc"), int("abc"), f"{None:.2f}").
  [FIX] check_consensus: valida isinstance(validators, list) antes
        de len(). Antes, validators:null → TypeError.
  [FIX] check_pool: hashrate_khs None/int/str via _safe_float.
  [FIX] check_miner: blocks_mined via _safe_int.
  [FIX] main(): em --json mode, emite JSON mesmo quando o nó não
        responde (return 3). Antes, stdout ficava vazio — automação
        quebrava silenciosamente.
  [FIX] final_summary: check_sync failure agora é detectado.
        Antes, sync={"ok": False} (sem syncing) → condição do
        warning era False → silencioso.
  [FIX] final_summary: INFO separado de WARN/ERR. Antes, só INFO
        (ex: PBFT sem commits) pulava o "TUDO OK" mas retornava 0.
  [FIX] http_get / http_get_url: proxies={"http": None, "https": None}.
        Antes, em ambiente com HTTP_PROXY, chamadas a 127.0.0.1
        passavam pelo proxy e falhavam. Consistente com sync_all_peers
        v3.0 e rendezvous_http v1.1.
  [FIX] check_peers: fallback /api/peers → /api/peers/score.
        Antes, só tentava /api/peers; se endpoint não existisse,
        diagnosticava "sem peers" em vez de "endpoint faltando".
  [FIX] check_chain: fallback /api/work → chain-info.cumulative_work.
        Antes, /api/work pode não existir (cumulative_work=0 sempre).
  [NEW] --version flag.
  [NEW] Windows ANSI support (SetConsoleMode) — igual brn_autoconfig.
  [NEW] NO_COLOR env var (desliga cores — útil em CI/pipes).
  [MELH] check_node_alive: valida JSON body tem ok!=false (evita
        aceitar proxy error page com HTTP 200).
  [MELH] check_config: usa os.environ direto (o top-level loader já
        leu .env) — remove leitura redundante de arquivo.
  [KEEP] 100% do v3.1: carrega .env antes, todos os checks, exit
         codes 0/1/2/3.

v3.1 (2026-11-05):
  [FIX CRÍTICO] Carrega brn_network.env ANTES de ler os.environ.
  Resultado: IS_ORIGIN/API/TIMEOUT refletem o .env real.
v3.0 (2026-11-04):
  [NEW] PoolManager, PBFT, Trust Network, fork via cumulative_work.
================================================================
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

__version__ = "3.2"

try:
    import requests
except ImportError:
    print("[X] requests nao instalado: python3 -m pip install -r requirements.txt")
    sys.exit(1)


# ============================================================
# CARREGA .env ANTES DE LER os.environ
# ============================================================
BASE_DIR = Path(__file__).resolve().parent

_env_file = BASE_DIR / "brn_network.env"
if _env_file.exists():
    try:
        _text = _env_file.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        _text = ""
    for _line in _text.splitlines():
        _s = _line.strip()
        if not _s or _s.startswith("#") or "=" not in _s:
            continue
        _k, _, _v = _s.partition("=")
        _k = _k.strip()
        _v = _v.strip().strip('"').strip("'")
        if _k and _k not in os.environ:
            os.environ[_k] = _v


# ============================================================
# CONFIG
# ============================================================
API = os.environ.get("BRN_API_URL", "http://127.0.0.1:5000").rstrip("/")

if API == "http://127.0.0.1:5000" and os.environ.get("BRN_WEB_PORT"):
    _wp = os.environ.get("BRN_WEB_PORT", "5000").strip()
    _wh = os.environ.get("BRN_WEB_HOST", "127.0.0.1").strip() or "127.0.0.1"
    if _wh in ("0.0.0.0", ""):
        _wh = "127.0.0.1"
    if _wp and _wp != "5000":
        API = f"http://{_wh}:{_wp}"

TIMEOUT = max(1, int(os.environ.get("BRN_HTTP_TIMEOUT", "5")))
PEER_API_PORT = int(os.environ.get("BRN_PEER_API_PORT", "5000"))
PEER_HTTP_TIMEOUT = max(1, int(os.environ.get("BRN_PEER_HTTP_TIMEOUT", "3")))
IS_ORIGIN = os.environ.get("BRN_IS_ORIGIN", "0") == "1"

_NO_PROXY = {"http": None, "https": None}


# ============================================================
# WINDOWS ANSI
# ============================================================
def _try_enable_windows_ansi():
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 4)
    except Exception:
        pass

_try_enable_windows_ansi()


# ============================================================
# Cores (com NO_COLOR)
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
    for _attr in ("RESET", "BOLD", "GREEN", "YELLOW", "RED", "CYAN", "GRAY"):
        setattr(C, _attr, "")

_QUIET = False


def out(msg=""):
    if not _QUIET:
        print(msg)


def header(title: str):
    out(f"\n{C.BOLD}{C.CYAN}▶ {title}{C.RESET}")
    out(f"{C.GRAY}{'─' * 64}{C.RESET}")


def ok(msg):
    out(f"  {C.GREEN}✅{C.RESET} {msg}")


def warn(msg):
    out(f"  {C.YELLOW}⚠️ {C.RESET} {msg}")


def err(msg):
    out(f"  {C.RED}❌{C.RESET} {msg}")


def info(msg):
    out(f"  {C.CYAN}ℹ{C.RESET}  {msg}")


# ============================================================
# HELPERS DE TIPO
# ============================================================
def _safe_int(v, default: int = 0) -> int:
    try:
        if v is None:
            return default
        return int(v)
    except (ValueError, TypeError):
        return default


def _safe_float(v, default: float = 0.0) -> float:
    try:
        if v is None:
            return default
        return float(v)
    except (ValueError, TypeError):
        return default


# ============================================================
# HELPERS DE REDE
# ============================================================
def http_get(path: str, timeout: int = TIMEOUT):
    """GET na API local. [FIX v3.2] sem proxy."""
    try:
        r = requests.get(f"{API}{path}", timeout=timeout, proxies=_NO_PROXY)
        if r.status_code == 200:
            return r.json()
        return {"_error": f"HTTP {r.status_code}"}
    except requests.exceptions.ConnectionError:
        return {"_error": "conexao recusada"}
    except requests.exceptions.Timeout:
        return {"_error": "timeout"}
    except Exception as e:
        return {"_error": str(e)[:100]}


def http_get_url(url: str, timeout: int = PEER_HTTP_TIMEOUT):
    try:
        r = requests.get(url, timeout=timeout, proxies=_NO_PROXY)
        if r.status_code == 200:
            try:
                return 200, r.json()
            except ValueError:
                return 200, None
        return r.status_code, None
    except requests.exceptions.ConnectionError:
        return -1, None
    except requests.exceptions.Timeout:
        return -2, None
    except Exception:
        return -3, None


def tcp_check(ip: str, port: int, timeout: float = 3.0) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        s.close()
        return True
    except Exception:
        return False


# ============================================================
# 1. CONFIG LOCAL
# ============================================================
def check_config() -> dict:
    header("1. Configuração local")

    result = {"secret_ok": False, "fingerprint": "", "p2p_port": "6001",
              "is_origin": IS_ORIGIN, "api": API}

    # [MELH v3.2] o .env já foi carregado no topo do módulo; lê direto
    secret = os.environ.get("BRN_NETWORK_SECRET", "").strip()

    if secret:
        fp = hashlib.sha256(secret.encode()).hexdigest()[:16]
        result["secret_ok"] = True
        result["fingerprint"] = fp
        ok(f"BRN_NETWORK_SECRET presente (len={len(secret)})")
        info(f"Fingerprint: {C.BOLD}{fp}{C.RESET}")
    else:
        err("BRN_NETWORK_SECRET ausente")

    p2p_port = os.environ.get("BRN_P2P_PORT", "6001")
    result["p2p_port"] = p2p_port
    info(f"P2P porta: {p2p_port}")
    info(f"API: {API}")
    info(f"Modo: {'ORIGEM' if IS_ORIGIN else 'CLIENTE'}")

    tailscale = shutil.which("tailscale")
    result["tailscale_connected"] = False
    if tailscale:
        try:
            status = subprocess.run(
                [tailscale, "status", "--peers=false"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            text = (status.stdout + status.stderr).strip()
            if status.returncode == 0 and "logged out" not in text.lower():
                result["tailscale_connected"] = True
                ok("Tailscale conectado")
            else:
                warn("Tailscale desconectado ou sem login")
                info("Execute 'tailscale up' nesta máquina antes de testar pares Tailscale")
        except (OSError, subprocess.TimeoutExpired) as exc:
            warn(f"Tailscale não pôde ser consultado: {exc}")
    else:
        warn("Tailscale não instalado")

    return result


# ============================================================
# 2. NÓ VIVO
# ============================================================
def check_node_alive() -> bool:
    header("2. Nó HTTP respondendo")
    # [MELH v3.2] valida JSON body tem ok!=false
    try:
        r = requests.get(f"{API}/health", timeout=3, proxies=_NO_PROXY)
        if r.status_code == 200:
            try:
                data = r.json()
                if isinstance(data, dict) and data.get("ok") is False:
                    pass  # health diz não-ok, tenta /api/status
                else:
                    ok(f"HTTP {API} OK")
                    return True
            except ValueError:
                ok(f"HTTP {API} OK (200)")
                return True
    except Exception:
        pass
    try:
        r = requests.get(f"{API}/api/status", timeout=3, proxies=_NO_PROXY)
        if r.status_code == 200:
            ok(f"HTTP {API} OK (via /api/status)")
            return True
    except Exception:
        pass
    err(f"HTTP {API} NÃO respondeu")
    return False


# ============================================================
# 3. CHAIN LOCAL
# ============================================================
def check_chain() -> dict:
    header("3. Blockchain local")

    ci = http_get("/api/chain-info")
    if "_error" in ci:
        err(f"chain-info falhou: {ci['_error']}")
        return {"ok": False}

    height = _safe_int(ci.get("height"), -1)
    tip_hash = str(ci.get("tip_hash", "") or "")
    difficulty = _safe_int(ci.get("difficulty"), 0)

    # [FIX v3.2] cumulative_work: prioridade chain-info; fallback /api/work
    if "cumulative_work" in ci:
        cumulative_work = _safe_int(ci.get("cumulative_work"), 0)
    else:
        work = http_get("/api/work")
        if isinstance(work, dict) and "_error" not in work:
            cumulative_work = _safe_int(work.get("cumulative_work"), 0)
        else:
            cumulative_work = 0

    ok(f"Altura: {C.BOLD}{height}{C.RESET}")
    info(f"Tip hash: {tip_hash[:32]}...")
    info(f"Dificuldade: {difficulty}")
    info(f"Cumulative work: {cumulative_work:,}")

    return {"ok": True, "height": height, "tip_hash": tip_hash,
            "cumulative_work": cumulative_work, "difficulty": difficulty}


# ============================================================
# 4. POOL
# ============================================================
def check_pool() -> dict:
    header("4. Pool (Mineração Compartilhada)")

    manager = http_get("/api/pool/stats")
    if "_error" not in manager:
        total = _safe_int(manager.get("total",
                                       manager.get("active_miners", 0)), 0)
        shares = _safe_int(manager.get("shares",
                                        manager.get("total_shares", 0)), 0)
        blocks = _safe_int(manager.get("blocks",
                                        manager.get("blocks_found", 0)), 0)
        ok("PoolManager ATIVO")
        info(f"Mineradores no pool: {total}")
        info(f"Shares processados: {shares}")
        info(f"Blocos encontrados pelo pool: {blocks}")
    elif IS_ORIGIN:
        warn("PoolManager não respondeu (deveria estar ativo no Origin)")
    else:
        info("PoolManager desligado (normal em clientes)")

    local = http_get("/api/pool/local_status")
    if "_error" not in local:
        running = bool(local.get("running", False))
        if running:
            ok("PoolClient MINERANDO")
            # [FIX v3.2] _safe_float evita "None / abc" crash
            hr = _safe_float(local.get("hashrate_khs"), 0.0)
            acc = _safe_int(local.get("shares_accepted"), 0)
            sub = _safe_int(local.get("shares_submitted"), 0)
            info(f"Hashrate: {hr:.2f} kH/s")
            info(f"Shares: {acc} aceitos de {sub} enviados")
            info(f"Job atual: #{local.get('job_height', '?')}")
        else:
            warn("PoolClient parado (clique em 'Minerar Pool' na GUI)")

    return {"ok": True,
            "manager": manager if "_error" not in manager else None,
            "local": local if "_error" not in local else None}


# ============================================================
# 5. TRUST NETWORK
# ============================================================
def check_trust_network() -> dict:
    header("5. Trust Network (Validadores)")

    nodes_resp = http_get("/api/trust/nodes?limit=20")
    if "_error" in nodes_resp:
        warn(f"Trust Network indisponível: {nodes_resp['_error']}")
        return {"ok": False, "nodes": []}

    nodes = nodes_resp.get("nodes", [])
    if not isinstance(nodes, list) or not nodes:
        warn("Nenhum nó no Trust Network")
        return {"ok": False, "nodes": []}

    ok(f"{len(nodes)} nó(s) registrado(s)")

    out(f"  {'ENDEREÇO':<26} {'ALTURA':>8} {'SCORE':>8} {'STATUS':<12}")
    out(f"  {'─' * 26} {'─' * 8} {'─' * 8} {'─' * 12}")

    for n in nodes[:10]:
        if not isinstance(n, dict):
            continue
        addr = str(n.get("address") or "?")[:26]
        # [FIX v3.2] _safe_int/_safe_float — antes float("abc") crashava
        h = _safe_int(n.get("height"), 0)
        score = _safe_float(n.get("trust_score"), 0.0)
        stat = str(n.get("status") or "new").upper()
        h_color = C.GREEN if h > 0 else C.YELLOW
        out(f"  {addr:<26} {h_color}{h:>8}{C.RESET} {score:>8.1f} {stat:<12}")

    return {"ok": True, "nodes": nodes}


# ============================================================
# 6. PEERS P2P
# ============================================================
def check_peers() -> dict:
    header("6. Peers P2P conectados")

    # [FIX v3.2] tenta /api/peers e fallback /api/peers/score
    peers_data = None
    tried = []
    for path in ("/api/peers", "/api/peers/score"):
        tried.append(path)
        peers_data = http_get(path)
        if "_error" not in peers_data:
            break

    if not peers_data or "_error" in peers_data:
        err(f"Nenhum endpoint de peers respondeu "
            f"(tentou: {', '.join(tried)})")
        return {"ok": False, "count": 0, "peers": []}

    peers = peers_data.get("peers", []) or []
    if not isinstance(peers, list):
        peers = []
    count = len(peers)

    if count == 0:
        warn("Nenhum peer P2P conectado")
        return {"ok": False, "count": 0, "peers": []}

    ok(f"{count} peer(s) P2P conectado(s)")

    parsed_peers = []
    for p in peers[:15]:
        if isinstance(p, dict):
            addr = str(p.get("address", "?") or "?")
            h = _safe_int(p.get("height"), 0)
            last = _safe_int(p.get("last_seen"), 0)
            age = int(time.time()) - last if last > 0 else -1
            if age >= 0:
                info(f"  {addr:<24} altura={h:<6} visto há {age}s")
            else:
                info(f"  {addr:<24} altura={h}")
            parsed_peers.append({"address": addr, "height": h,
                                  "last_seen": last})

    return {"ok": count > 0, "count": count, "peers": parsed_peers}


# ============================================================
# 7. SYNC
# ============================================================
def check_sync() -> dict:
    header("7. Sincronização")

    for path in ("/api/sync/status", "/api/sync-info"):
        data = http_get(path)
        if "_error" not in data:
            break
    else:
        err("Sync status não respondeu")
        return {"ok": False, "synced": False, "syncing": False,
                "error": "no endpoint"}

    if "synced" in data:
        synced = bool(data.get("synced", False))
        syncing = bool(data.get("syncing", False))
        progress = _safe_float(data.get("progress"), 0.0)
        local_h = _safe_int(data.get("local_height"), 0)
        target_h = _safe_int(data.get("target_height"), 0)

        if synced:
            ok(f"Sincronizado · altura {local_h}/{target_h} · 100%")
        elif syncing:
            warn(f"Sincronizando: {local_h}/{target_h} ({progress:.1f}%)")
        else:
            warn(f"Não sincronizado ({local_h}/{target_h})")

        return {"ok": synced, "synced": synced, "syncing": syncing,
                "local": local_h, "target": target_h}

    # [FIX v3.2] formato desconhecido — retorna ok=False + synced=False
    # (antes retornava {"ok": False} sem `syncing` → final_summary silenciava)
    return {"ok": False, "synced": False, "syncing": False,
            "error": "formato de resposta desconhecido"}


# ============================================================
# 8. MULTI-SIG E PBFT
# ============================================================
def check_consensus() -> dict:
    header("8. Multi-sig e PBFT")

    val_info = http_get("/api/consensus/validators")
    required_sigs = 0
    validators: list = []
    if "_error" not in val_info:
        required_sigs = _safe_int(val_info.get("required_sigs"), 0)
        v_raw = val_info.get("validators", [])
        # [FIX v3.2] validators pode ser None (chave existe, valor null)
        validators = v_raw if isinstance(v_raw, list) else []
        ok(f"Validadores ativos: {len(validators)}")
        info(f"Quórum exigido: {required_sigs}")

    latest = http_get("/api/latest")
    if "_error" in latest or not isinstance(latest, list) or not latest:
        warn("Não foi possível obter o último bloco")
        return {"ok": False, "required_sigs": required_sigs,
                "sigs": 0, "pbft_commits": 0}

    blk = latest[0]
    if not isinstance(blk, dict):
        warn("Último bloco com formato inesperado")
        return {"ok": False, "required_sigs": required_sigs,
                "sigs": 0, "pbft_commits": 0}

    sigs = blk.get("validators_sig", []) or []
    pbft_commits = blk.get("pbft_commits", []) or []
    height = _safe_int(blk.get("height"), 0)
    sigs = sigs if isinstance(sigs, list) else []
    pbft_commits = pbft_commits if isinstance(pbft_commits, list) else []

    info(f"Último bloco: #{height}")
    info(f"Assinaturas (validators_sig): {len(sigs)}")
    info(f"Commits (pbft_commits): {len(pbft_commits)}")

    if required_sigs > 0 and len(sigs) >= required_sigs:
        ok(f"Multi-sig OK ({len(sigs)}/{required_sigs})")
    elif required_sigs > 0:
        warn(f"Multi-sig insuficiente ({len(sigs)}/{required_sigs})")

    if len(pbft_commits) > 0:
        ok(f"PBFT ATIVO ({len(pbft_commits)} commits)")
    else:
        warn("PBFT sem commits no último bloco")

    return {"ok": len(sigs) >= required_sigs and required_sigs > 0,
            "required_sigs": required_sigs, "sigs": len(sigs),
            "pbft_commits": len(pbft_commits)}


# ============================================================
# 9. MINER
# ============================================================
def check_miner() -> dict:
    header("9. Miner (local)")

    data = http_get("/api/miner/status")
    if "_error" in data:
        warn(f"/api/miner/status indisponível: {data['_error']}")
        return {"ok": False}

    running = bool(data.get("running", False))
    # [FIX v3.2] _safe_int — antes int("abc") crashava
    blocks = _safe_int(data.get("blocks_mined"), 0)

    if running:
        ok(f"Miner ATIVO · {blocks} bloco(s) minerado(s)")
    else:
        info(f"Miner local parado ({blocks} blocos no total)")

    return {"ok": running, "running": running, "blocks_mined": blocks}


# ============================================================
# 10. RESUMO FINAL
# ============================================================
def final_summary(config: dict, chain: dict, pool: dict,
                  trust: dict, peers: dict, sync: dict,
                  consensus: dict, miner: dict) -> int:
    header("VEREDITO FINAL")

    issues: list[tuple[str, str]] = []   # WARN / ERR
    notes: list[str] = []                 # INFO
    severity = 0

    if not config.get("secret_ok"):
        issues.append(("ERR", "BRN_NETWORK_SECRET ausente"))
        severity = max(severity, 3)

    if not chain.get("ok"):
        issues.append(("ERR", "Blockchain não respondeu"))
        severity = max(severity, 3)

    if peers.get("count", 0) == 0:
        issues.append(("WARN", "Sem peers P2P conectados"))
        severity = max(severity, 1)

    # [FIX v3.2] sync check failure propaga corretamente
    if not sync.get("ok"):
        issues.append(("WARN", "Sync não pôde ser verificado"))
        severity = max(severity, 1)
    elif not sync.get("synced"):
        issues.append(("WARN", "Não sincronizado"))
        severity = max(severity, 1)

    if IS_ORIGIN:
        pm = pool.get("manager")
        if not pm:
            issues.append(("WARN", "PoolManager não respondeu (você é Origin)"))
            severity = max(severity, 1)
        elif _safe_int(pm.get("total", pm.get("active_miners", 0)), 0) == 0:
            issues.append(("WARN",
                           "PoolManager sem mineradores (você é Origin)"))
            severity = max(severity, 1)

    if trust.get("ok") and len(trust.get("nodes", [])) == 0:
        issues.append(("WARN", "Trust Network vazia"))
        severity = max(severity, 1)

    if not consensus.get("ok"):
        issues.append(("WARN",
                       f"Multi-sig: {consensus.get('sigs', 0)}/"
                       f"{consensus.get('required_sigs', 0)} assinaturas"))
        severity = max(severity, 1)

    # [FIX v3.2] INFO separado de WARN/ERR
    if consensus.get("pbft_commits", 0) == 0:
        notes.append("PBFT sem commits no último bloco")

    out()

    if not issues:
        ok(f"{C.BOLD}TUDO OK — Rede e Consenso funcionando{C.RESET}")
        out(f"\n     {C.GREEN}Fingerprint: {config.get('fingerprint', '?')}{C.RESET}")
        out(f"     {C.GREEN}Altura: {chain.get('height', '?')}{C.RESET}")
        out(f"     {C.GREEN}Peers: {peers.get('count', 0)}{C.RESET}")
        for note in notes:
            info(note)
        return 0

    for level, msg in issues:
        if level == "ERR":
            err(msg)
        elif level == "WARN":
            warn(msg)
    for note in notes:
        info(note)

    if severity >= 3:
        return 2
    if severity >= 1:
        return 1
    return 0


# ============================================================
# MAIN
# ============================================================
def main() -> int:
    global _QUIET

    p = argparse.ArgumentParser(prog="check_network.py")
    p.add_argument("--json", action="store_true",
                   help="Saída JSON (silencia logs)")
    p.add_argument("--quiet", action="store_true",
                   help="Só imprime o veredito final")
    p.add_argument("--version", action="version",
                   version=f"check_network.py v{__version__}")
    args = p.parse_args()

    _QUIET = args.quiet or args.json

    if not _QUIET:
        print()
        print(f"{C.BOLD}{'═' * 64}{C.RESET}")
        print(f"{C.BOLD}  BRN Node — Verificação de Rede e Consenso (v{__version__}){C.RESET}")
        print(f"  {C.GRAY}{time.strftime('%Y-%m-%d %H:%M:%S')}  |  "
              f"Host: {socket.gethostname()}{C.RESET}")
        print(f"  {C.GRAY}API: {API}  |  Modo: "
              f"{'ORIGEM' if IS_ORIGIN else 'CLIENTE'}{C.RESET}")
        print(f"{C.BOLD}{'═' * 64}{C.RESET}")

    config = check_config()
    node_alive = check_node_alive()

    # [FIX v3.2] emite JSON mesmo com node morto (antes, return 3 silencioso)
    if not node_alive:
        if args.json:
            print(json.dumps({
                "version": __version__,
                "timestamp": time.time(),
                "hostname": socket.gethostname(),
                "api": API,
                "is_origin": IS_ORIGIN,
                "node_alive": False,
                "error": "node not responding",
                "config": config,
                "exit_code": 3,
            }, indent=2, default=str))
        return 3

    chain = check_chain()
    pool = check_pool()
    trust = check_trust_network()
    peers = check_peers()
    sync = check_sync()
    consensus = check_consensus()
    miner = check_miner()

    exit_code = final_summary(config, chain, pool, trust, peers, sync,
                               consensus, miner)

    if args.json:
        print(json.dumps({
            "version": __version__,
            "timestamp": time.time(),
            "hostname": socket.gethostname(),
            "api": API,
            "is_origin": IS_ORIGIN,
            "node_alive": True,
            "config": config,
            "chain": chain,
            "pool": pool,
            "trust": trust,
            "peers": peers,
            "sync": sync,
            "consensus": consensus,
            "miner": miner,
            "exit_code": exit_code,
        }, indent=2, default=str))

    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelado.")
        sys.exit(130)