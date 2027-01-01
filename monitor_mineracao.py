#!/usr/bin/env python3
"""
monitor_mineracao.py — Painel de Mineração e Validadores BRN (v1.2)
================================================================
Mostra em tempo real:
  - Status do nó local (se está minerando, hashrate, solo ou pool)
  - Quem está minerando no Pool (se este nó for a Origem)
  - Lista de Peers com seus respectivos Trust Scores e se são Validadores

v1.2 (2027-01-01) — POLIMENTO E RESILIÊNCIA:
  [FIX] pool_miners não-dict não quebra mais com AttributeError.
  [FIX] Truncamento de m_id só adiciona "..." quando excede 20 chars.
  [MELH] Sleep interruptível em passos curtos para Ctrl+C imediato.
  [KEEP] 100% do v1.1 (NO_COLOR, _pad ANSI, safe helpers, /api/latest).
================================================================
"""
import json
import os
import re
import sys
import time
import urllib.request

API = os.environ.get("BRN_API_URL", "http://127.0.0.1:5000").rstrip("/")
try:
    REFRESH_S = max(1.0, float(os.environ.get("BRN_MONITOR_REFRESH", "5")))
except (ValueError, TypeError):
    REFRESH_S = 5.0


class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    GRAY    = "\033[90m"


if os.environ.get("NO_COLOR"):
    for _attr in ("RESET", "BOLD", "GREEN", "YELLOW", "RED",
                  "CYAN", "MAGENTA", "GRAY"):
        setattr(C, _attr, "")

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def _safe_str(v, default=""):
    if v is None:
        return default
    return str(v)


def _safe_float(v, default=0.0):
    try:
        if v is None:
            return default
        return float(v)
    except (ValueError, TypeError):
        return default


def _safe_int(v, default=0):
    try:
        if v is None:
            return default
        return int(v)
    except (ValueError, TypeError):
        return default


def _visible_len(s):
    return len(_ANSI_RE.sub("", s))


def _pad(s, width):
    pad = width - _visible_len(s)
    return s + " " * max(0, pad)


def _truncate_id(raw, max_len=20):
    s = _safe_str(raw, "?")
    if len(s) <= max_len:
        return s
    return s[:max_len] + "..."


def get_json(path):
    try:
        req = urllib.request.Request(
            f"{API}{path}",
            headers={"User-Agent": "brn-monitor/1.2"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def fmt_hashrate(khs):
    khs = _safe_float(khs)
    if khs >= 1000:
        return f"{khs / 1000:.2f} MH/s"
    return f"{khs:.1f} kH/s"


def _is_validator_node(n):
    if not isinstance(n, dict):
        return False
    if n.get("is_validator") is True:
        return True
    if n.get("status") == "validator":
        return True
    if n.get("trust_level") == "validator":
        return True
    return _safe_float(n.get("trust_score")) >= 150.0


def _clear_screen():
    if os.environ.get("BRN_MONITOR_NO_CLEAR"):
        return
    try:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()
    except Exception:
        try:
            os.system("cls" if os.name == "nt" else "clear")
        except Exception:
            pass


def main():
    print(f"{C.CYAN}{'=' * 75}{C.RESET}")
    print(f"{C.BOLD} ⛏️  MONITOR DE MINERAÇÃO E CONSENSO BRN{C.RESET}")
    print(f"{C.CYAN}{'=' * 75}{C.RESET}")

    status = get_json("/api/status")
    if not status or not isinstance(status, dict):
        print(f"{C.RED}[X] API local indisponível em {API}{C.RESET}")
        print("    Verifique se o main.py está rodando.")
        print(f"    Nova tentativa em {REFRESH_S:.0f}s...")
        return

    miner = get_json("/api/miner/status")
    pool_local = get_json("/api/pool/local_status")
    if not isinstance(miner, dict):
        miner = {}
    if not isinstance(pool_local, dict):
        pool_local = {}

    height = _safe_int(status.get("height"))
    print(f"\n{C.BOLD}▶ SEU NÓ ({height} blocos){C.RESET}")

    is_solo = bool(miner.get("running")) and not bool(pool_local.get("running"))
    is_pool = bool(pool_local.get("running"))

    if is_solo:
        hr = _safe_float(miner.get("hashrate_khs"))
        print(f"  Status: {C.GREEN}MINERANDO SOLO{C.RESET}")
        print(f"  Hashrate: {C.BOLD}{fmt_hashrate(hr)}{C.RESET}")
        print(f"  Blocos minerados: {_safe_int(miner.get('blocks_mined'))}")
    elif is_pool:
        hr = _safe_float(pool_local.get("hashrate_khs"))
        print(f"  Status: {C.GREEN}MINERANDO EM POOL{C.RESET}")
        print(f"  Hashrate: {C.BOLD}{fmt_hashrate(hr)}{C.RESET}")
        print(
            f"  Shares Aceitos: "
            f"{_safe_int(pool_local.get('shares_accepted'))}/"
            f"{_safe_int(pool_local.get('shares_submitted'))}"
        )
    else:
        print(f"  Status: {C.YELLOW}PARADO{C.RESET}")

    pool_stats = get_json("/api/pool/stats")
    pool_miners = get_json("/api/pool/miners")

    if isinstance(pool_stats, dict) and pool_stats.get("ok"):
        print(f"\n{C.BOLD}▶ MINERADORES NO SEU POOL (Origem){C.RESET}")
        total = _safe_int(
            pool_stats.get("total", pool_stats.get("active_miners", 0))
        )
        print(f"  Total de mineradores: {C.BOLD}{total}{C.RESET}")

        if isinstance(pool_miners, dict):
            miners_list = pool_miners.get("miners") or []
        elif isinstance(pool_miners, list):
            miners_list = pool_miners
        else:
            miners_list = []

        if isinstance(miners_list, list) and miners_list:
            print(
                f"  {C.GRAY}"
                f"{'Endereço / ID':<24} {'Hashrate':<12} {'Shares':<10}"
                f"{C.RESET}"
            )
            for m in miners_list:
                if not isinstance(m, dict):
                    continue
                raw_id = m.get("miner_id") or m.get("address") or "?"
                m_id = _truncate_id(raw_id, 20)
                m_hr = fmt_hashrate(m.get("hashrate"))
                m_shares = (
                    f"{_safe_int(m.get('valid_shares'))}/"
                    f"{_safe_int(m.get('shares_submitted'))}"
                )
                print(f"  {m_id:<24} {m_hr:<12} {m_shares:<10}")
        else:
            print(
                f"  {C.GRAY}Nenhum minerador conectado ao pool "
                f"no momento.{C.RESET}"
            )

    trust = get_json("/api/trust/nodes?limit=50")
    if isinstance(trust, dict) and trust.get("ok"):
        nodes = trust.get("nodes") or []
        if not isinstance(nodes, list):
            nodes = []
        validators = [n for n in nodes if _is_validator_node(n)]

        print(f"\n{C.BOLD}▶ REDE DE CONFIANÇA E VALIDADORES{C.RESET}")
        print(
            f"  Nós totais: {len(nodes)} | "
            f"Validadores Ativos: {C.GREEN}{len(validators)}{C.RESET}"
        )

        print(
            f"  {C.GRAY}"
            f"{'Endereço':<22} {'Trust Score':<12} "
            f"{'Validador?':<12} {'Altura':<8}{C.RESET}"
        )
        for n in nodes:
            if not isinstance(n, dict):
                continue
            addr = _truncate_id(n.get("address") or "?", 20)
            score = _safe_float(n.get("trust_score"))
            is_val = _is_validator_node(n)
            h = _safe_int(n.get("height"))

            score_color = (
                C.GREEN if score >= 150
                else (C.YELLOW if score > 100 else C.GRAY)
            )
            val_str = (
                f"{C.GREEN}SIM{C.RESET}" if is_val else f"{C.GRAY}NÃO{C.RESET}"
            )
            print(
                f"  {addr:<22} "
                f"{score_color}{score:<12.1f}{C.RESET} "
                f"{_pad(val_str, 12)} {h:<8}"
            )

    cons = get_json("/api/consensus/validators")
    if isinstance(cons, dict) and cons.get("ok"):
        req_sigs = _safe_int(cons.get("required_sigs"))
        print(f"\n{C.BOLD}▶ CONSENSO (ÚLTIMO BLOCO){C.RESET}")
        latest = get_json("/api/latest")

        blk = None
        if isinstance(latest, dict):
            blk = latest
        elif isinstance(latest, list) and len(latest) > 0:
            if isinstance(latest[0], dict):
                blk = latest[0]

        if blk is not None:
            sigs = blk.get("validators_sig") or []
            if not isinstance(sigs, list):
                sigs = []
            n_sigs = len(sigs)
            blk_h = _safe_int(blk.get("height"), default=-1)

            print(
                f"  Bloco #{blk_h} tem {n_sigs} assinatura(s). "
                f"Quórum exigido: {req_sigs}"
            )
            if req_sigs <= 0:
                print(f"  Status: {C.YELLOW}MODO BOOTSTRAP (Sem quórum){C.RESET}")
            elif n_sigs >= req_sigs:
                print(f"  Status: {C.GREEN}CONSENSO ATINGIDO{C.RESET}")
            else:
                print(f"  Status: {C.RED}AGUARDANDO ASSINATURAS{C.RESET}")
        else:
            print(f"  {C.GRAY}Último bloco indisponível.{C.RESET}")

    print(f"\n{C.CYAN}{'=' * 75}{C.RESET}")


if __name__ == "__main__":
    try:
        while True:
            _clear_screen()
            try:
                main()
            except KeyboardInterrupt:
                raise
            except SystemExit:
                pass
            except Exception as e:
                print(f"{C.RED}[X] Erro inesperado: {e}{C.RESET}")
            remaining = REFRESH_S
            while remaining > 0:
                step = min(0.5, remaining)
                time.sleep(step)
                remaining -= step
    except KeyboardInterrupt:
        print("\nMonitor encerrado.")