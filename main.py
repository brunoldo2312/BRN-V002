#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
main.py — Orquestrador multi-processos do nó BRN (v13.10.0)
================================================================
Arquitetura (decisão: multi-processos):

  main.py (este arquivo)
      ├─ api     : python3 server.py        → HTTP API  (BRN_WEB_PORT, padrão 5000)
      ├─ p2p     : python3 p2p_node.py      → TCP P2P   (BRN_P2P_PORT, padrão 6001)
      ├─ miner   : python3 miner_loop.py    → loop PoW (sem porta)
      └─ tracker : python3 tracker.py       → descoberta HTTP (opcional, --enable-tracker)

O orquestrador NÃO abre a Blockchain. Cada filho abre o seu próprio
`Blockchain(BRN_DB)`; o SQLite em WAL serializa as escritas entre
processos (BEGIN IMMEDIATE) e os leitores usam `mode=ro`.

Responsabilidades deste arquivo:
  * subir os filhos na ordem certa e aguardar readiness (porta/HTTP);
  * supervisionar: reiniciar filho que caiu (com backoff e teto);
  * encerrar tudo (SIGINT/SIGTERM) com tempo de grace e kill;
  * escrever logs separados em logs/<filho>.log.

Uso rápido:
  python3 main.py                    # sobe api + p2p + miner
  python3 main.py --no-miner         # só API + P2P
  python3 main.py --enable-tracker   # sobe também tracker.py local
  python3 main.py --once             # sobe os filhos, espera 2s e sai (debug)
================================================================
"""
from __future__ import annotations

import argparse
import os
import sys
import time
import signal
import socket
import logging
import subprocess
import threading
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

__version__ = "13.10.0"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("orchestrator")

LOG_DIR = BASE_DIR / "logs"


# ============================================================
# Helpers de readiness
# ============================================================
def _tcp_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _http_ok(url: str, timeout: float = 2.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return 200 <= r.status < 400
    except Exception:
        return False


# ============================================================
# Especificação dos filhos
# ============================================================
def _build_specs(args: argparse.Namespace) -> list[dict]:
    web_port = int(os.environ.get("BRN_WEB_PORT")
                   or os.environ.get("PORT") or "5000")
    p2p_port = int(os.environ.get("BRN_P2P_PORT", "6001"))
    tracker_port = int(os.environ.get("BRN_TRACKER_PORT")
                       or os.environ.get("PORT_TRACKER", "9000"))

    specs: list[dict] = []

    if not args.no_api:
        specs.append({
            "name": "api",
            "argv": [sys.executable, "server.py"],
            "ready": lambda: _tcp_open("127.0.0.1", web_port),
            "ready_label": f"TCP :{web_port}",
        })
    if not args.no_p2p:
        specs.append({
            "name": "p2p",
            "argv": [sys.executable, "p2p_node.py"],
            "ready": lambda: _tcp_open("127.0.0.1", p2p_port),
            "ready_label": f"TCP :{p2p_port}",
        })
    if not args.no_miner:
        specs.append({
            "name": "miner",
            "argv": [sys.executable, "miner_loop.py"],
            "ready": None,
            "ready_label": "sem porta (loop PoW)",
        })
    if args.enable_tracker:
        specs.append({
            "name": "tracker",
            "argv": [sys.executable, "tracker.py"],
            "ready": lambda: _http_ok(
                f"http://127.0.0.1:{tracker_port}/health"),
            "ready_label": f"HTTP :{tracker_port}/health",
        })
    return specs


# ============================================================
# Ciclo de vida dos filhos
# ============================================================
def start_child(spec: dict) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = LOG_DIR / f"{spec['name']}.log"
    # Mantém o handle aberto em append; subprocess herda stdout/stderr.
    fh = open(log_path, "a", encoding="utf-8", errors="replace")
    env = os.environ.copy()
    try:
        proc = subprocess.Popen(
            spec["argv"],
            cwd=str(BASE_DIR),
            env=env,
            stdout=fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except Exception as e:
        log.error("[ORCH] falha ao iniciar %s: %s", spec["name"], e)
        fh.close()
        return

    spec.update(proc=proc, fh=fh, restarts=0, started_at=time.time())
    log.info("[ORCH] %s iniciado (pid=%d) → logs/%s.log",
             spec["name"], proc.pid, spec["name"])


def stop_child(spec: dict, timeout: int = 10) -> None:
    proc = spec.get("proc")
    if proc is None or proc.poll() is not None:
        return
    log.info("[ORCH] encerrando %s (pid=%d)...", spec["name"], proc.pid)
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        log.warning("[ORCH] %s não encerrou em %ds — kill", spec["name"], timeout)
        try:
            proc.kill()
        except Exception:
            pass
    try:
        fh = spec.get("fh")
        if fh is not None:
            fh.flush()
            fh.close()
    except Exception:
        pass


def wait_ready(spec: dict, stop_evt: threading.Event, tries: int = 30) -> None:
    ready_fn = spec.get("ready")
    if ready_fn is None:
        log.info("[ORCH] %s pronto (sem checagem de porta)", spec["name"])
        return
    for _ in range(tries):
        if stop_evt.is_set():
            return
        if ready_fn():
            log.info("[ORCH] %s pronto (%s)", spec["name"], spec["ready_label"])
            return
        time.sleep(0.5)
    log.warning("[ORCH] %s não respondeu em %s — ver logs/%s.log",
                spec["name"], spec["ready_label"], spec["name"])


# ============================================================
# Entrypoint
# ============================================================
def main() -> int:
    parser = argparse.ArgumentParser(
        description="BRN node orchestrator (multi-processos)",
        prog="main.py",
    )
    parser.add_argument("--db", default=os.environ.get("BRN_DB", "brn_v2_chain.db"),
                        help="Caminho do SQLite compartilhado pelos filhos")
    parser.add_argument("--no-api", action="store_true",
                        help="Não subir o processo server.py (HTTP API)")
    parser.add_argument("--no-p2p", action="store_true",
                        help="Não subir o processo p2p_node.py (TCP P2P)")
    parser.add_argument("--no-miner", action="store_true",
                        help="Não subir o processo miner_loop.py (PoW)")
    parser.add_argument("--enable-tracker", action="store_true",
                        help="Subir também tracker.py (descoberta HTTP local)")
    parser.add_argument("--no-restart", action="store_true",
                        help="Não reiniciar filhos que encerram com erro")
    parser.add_argument("--max-restarts", type=int, default=5,
                        help="Teto de reinícios automáticos por filho (padrão 5)")
    parser.add_argument("--once", action="store_true",
                        help="Sobe os filhos, aguarda readiness e sai (debug)")
    args = parser.parse_args()

    os.environ["BRN_DB"] = args.db

    specs = _build_specs(args)
    if not specs:
        log.error("Nenhum filho habilitado (todos os --no-* ligados). Abortando.")
        return 2

    stop_evt = threading.Event()

    def _shutdown(*_):
        if stop_evt.is_set():
            return
        log.info("[ORCH] Sinal recebido — encerrando filhos...")
        stop_evt.set()
        for spec in specs:
            stop_child(spec)
        log.info("[ORCH] encerrado.")

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    log.info("=" * 60)
    log.info(" BRN Orchestrator v%s — modos: %s",
             __version__, ", ".join(s["name"] for s in specs))
    log.info(" DB compartilhado: %s", args.db)
    log.info("=" * 60)

    for spec in specs:
        start_child(spec)
        wait_ready(spec, stop_evt)

    if args.once:
        time.sleep(2)
        log.info("[ORCH] --once: saindo sem supervisionar.")
        return 0

    log.info("[ORCH] Supervisão ativa (restart=%s, teto=%s/filho)",
             "off" if args.no_restart else "on", args.max_restarts)
    try:
        while not stop_evt.is_set():
            if stop_evt.wait(10):
                break
            for spec in specs:
                proc = spec.get("proc")
                if proc is None:
                    continue
                rc = proc.poll()
                if rc is None:
                    continue
                log.warning("[ORCH] filho '%s' saiu com código %s",
                            spec["name"], rc)
                spec["restarts"] += 1
                if args.no_restart or spec["restarts"] > args.max_restarts:
                    log.error("[ORCH] '%s' excede teto de reinício (%s) — "
                              "desativado da supervisão.",
                              spec["name"], args.max_restarts)
                    spec["proc"] = None
                    continue
                log.info("[ORCH] reiniciando '%s' em 5s (%d/%d)...",
                         spec["name"], spec["restarts"], args.max_restarts)
                stop_evt.wait(5)
                if stop_evt.is_set():
                    break
                start_child(spec)
                wait_ready(spec, stop_evt, tries=20)
    finally:
        if not stop_evt.is_set():
            _shutdown()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)