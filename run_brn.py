#!/usr/bin/env python3
"""run_brn.py — Supervisor 24/7 do nó BRN (v2.0)

Inicia e supervisiona main.py e (opcionalmente) explorer.py, reiniciando
automaticamente se algum cair. Feito para rodar em systemd / tmux / screen
/ terminal.

Uso:
    python run_brn.py                      # 24/7 com auto-restart
    python run_brn.py --no-explorer        # só main.py (explorer interno)
    python run_brn.py --no-restart         # roda 1 vez, não reinicia
    python run_brn.py --backoff 5 --max-backoff 120
    python run_brn.py --stable-after 60

Sinais:
    SIGTERM / SIGINT / SIGHUP → encerramento gracioso (SIGTERM nos
    filhos, depois SIGKILL se não responderem em 10s).

Diff v2.0 vs original:
  [FIX] Wait paralelo: escuta os dois processos concorrentemente
        (era node.wait() + web.wait() sequencial — travava se só
        um caísse).
  [FIX] terminate() agora faz wait(timeout) + kill() fallback —
        sem órfãos.
  [FIX] Handlers para SIGINT/SIGTERM/SIGHUP — shutdown limpo.
  [FIX] --no-explorer é passado ao main.py para evitar dois
        explorers em :8080.
  [FIX] Backoff exponencial (2s → 120s) + janela de estabilidade.
  [NEW] PID file (evita dois supervisores).
  [NEW] --no-restart, --backoff, --max-backoff, --stable-after,
        --graceful-timeout.
  [NEW] Detecta crash loop (3+ restarts em 30s) e avisa.
  [NEW] Detecta Windows e avisa que SIGTERM = SIGKILL (sem
        shutdown gracioso do main.py).
"""
from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

PID_FILE = BASE_DIR / ".brn_supervisor.pid"

# Setado por signal handlers → quebra o loop
STOP = threading.Event()


# ============================================================
# PID file (cross-platform liveness check)
# ============================================================
def _process_is_alive(pid: int) -> bool:
    """Cross-platform check: processo com este PID existe?"""
    if pid <= 0:
        return False
    try:
        import psutil  # type: ignore
        return psutil.pid_exists(pid)
    except ImportError:
        pass
    if os.name == "nt":
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                capture_output=True, text=True, timeout=5,
            )
            return str(pid) in r.stdout
        except Exception:
            return False
    # POSIX
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


def _acquire_pid_file() -> bool:
    """Evita dois supervisores rodando ao mesmo tempo."""
    if PID_FILE.exists():
        try:
            old_pid = int(PID_FILE.read_text().strip())
        except (ValueError, OSError):
            old_pid = 0
        if old_pid > 0 and _process_is_alive(old_pid):
            print(f"[X] Supervisor já rodando (PID {old_pid}). "
                  f"Encerre antes (kill {old_pid}) ou remova "
                  f"{PID_FILE.name} se for stale.")
            return False
    try:
        PID_FILE.write_text(str(os.getpid()))
    except Exception as e:
        print(f"[!] Não consegui escrever PID file: {e}")
    return True


def _release_pid_file() -> None:
    try:
        if PID_FILE.exists():
            PID_FILE.unlink()
    except Exception:
        pass


# ============================================================
# Sinais
# ============================================================
def _install_signals() -> None:
    def _handler(signum, frame):
        if not STOP.is_set():
            print(f"\n[{time.strftime('%H:%M:%S')}] "
                  f"Sinal {signum} recebido — encerrando...", flush=True)
        STOP.set()

    for sig_name in ("SIGINT", "SIGTERM", "SIGHUP"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handler)
            except Exception:
                pass


# ============================================================
# Start / terminate
# ============================================================
def _start_process(name: str, cmd: list) -> subprocess.Popen | None:
    try:
        print(f"[{time.strftime('%H:%M:%S')}] Iniciando {name}: "
              f"{' '.join(cmd)}", flush=True)
        return subprocess.Popen(cmd)
    except FileNotFoundError:
        print(f"[X] {name}: comando não encontrado ({cmd[0]})")
        return None
    except Exception as e:
        print(f"[X] {name}: falha ao iniciar — {e}")
        return None


def _terminate_process(proc: subprocess.Popen | None, name: str,
                       timeout: float = 10.0) -> None:
    """SIGTERM → wait → SIGKILL fallback. Nunca deixa órfão."""
    if proc is None:
        return
    if proc.poll() is not None:
        return

    print(f"[{time.strftime('%H:%M:%S')}] {name}: enviando SIGTERM...",
          flush=True)
    try:
        proc.terminate()
    except Exception as e:
        print(f"[!] {name}: terminate() falhou: {e}")
        return

    try:
        proc.wait(timeout=timeout)
        print(f"[{time.strftime('%H:%M:%S')}] {name}: encerrado.", flush=True)
    except subprocess.TimeoutExpired:
        print(f"[!] {name}: não respondeu em {timeout:.0f}s — SIGKILL",
              flush=True)
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass


# ============================================================
# Loop principal
# ============================================================
def _build_main_cmd(args) -> list:
    """Monta o comando do main.py.

    [FIX v2.0] Passa --no-explorer para evitar que o main.py suba
    seu próprio explorer em thread quando o supervisor já inicia
    explorer.py separadamente (evita race no bind de :8080).
    """
    cmd = [
        sys.executable, "main.py",
        "--headless",
        "--client-mode",
        "--no-pool-client",
    ]
    if not args.no_explorer:
        cmd.append("--no-explorer")
    return cmd


def _build_explorer_cmd() -> list:
    return [sys.executable, "explorer.py"]


def _wait_for_exit_or_stop(node: subprocess.Popen | None,
                            web: subprocess.Popen | None) -> str:
    """[FIX v2.0] Escuta os DOIS processos em paralelo.

    Antes: `node.wait(); web.wait()` sequencial — se main.py caía
    mas explorer continuava vivo, o supervisor travava em
    web.wait() para sempre e nunca reiniciava.

    Agora: polling a cada 0.5s de ambos. Retorna o nome do primeiro
    que cair, ou "" se STOP foi setado.
    """
    while not STOP.is_set():
        if node is not None:
            rc = node.poll()
            if rc is not None:
                print(f"[{time.strftime('%H:%M:%S')}] "
                      f"main.py encerrou (rc={rc})", flush=True)
                return "main.py"
        if web is not None:
            rc = web.poll()
            if rc is not None:
                print(f"[{time.strftime('%H:%M:%S')}] "
                      f"explorer.py encerrou (rc={rc})", flush=True)
                return "explorer.py"
        time.sleep(0.5)
    return ""


def _sleep_or_stop(seconds: float) -> None:
    """Dorme `seconds` mas acorda imediatamente se STOP for setado."""
    deadline = time.time() + seconds
    while not STOP.is_set():
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        time.sleep(min(0.5, remaining))


def run_loop(args) -> int:
    backoff_cur = args.backoff
    restart_count = 0

    print("=" * 60)
    print(f"  BRN Supervisor v2.0 (PID {os.getpid()})")
    print(f"  main.py    : {' '.join(_build_main_cmd(args))}")
    if not args.no_explorer:
        print(f"  explorer.py: {' '.join(_build_explorer_cmd())}")
    print(f"  backoff    : {args.backoff:.0f}s → {args.max_backoff:.0f}s "
          f"(stable-after: {args.stable_after:.0f}s)")
    if args.no_restart:
        print("  MODO       : --no-restart (roda 1 vez e sai)")
    if os.name == "nt":
        print("  [WARN] Windows: SIGTERM do supervisor = SIGKILL no filho "
              "(main.py não terá shutdown gracioso)")
    print("=" * 60, flush=True)

    while not STOP.is_set():
        restart_count += 1
        t_start = time.time()

        # ─── Inicia ───
        node = _start_process("main.py", _build_main_cmd(args))
        web = (None if args.no_explorer
               else _start_process("explorer.py", _build_explorer_cmd()))

        if node is None and web is None:
            print(f"[X] Nenhum processo subiu — ciclo vai falhar",
                  flush=True)
        else:
            # ─── Espera UM cair (ou STOP) ───
            who = _wait_for_exit_or_stop(node, web)
            if who:
                print(f"[{time.strftime('%H:%M:%S')}] "
                      f"{who} caiu — encerrando o outro para reiniciar limpo",
                      flush=True)

            # ─── Cleanup dos dois (sempre) ───
            _terminate_process(node, "main.py", args.graceful_timeout)
            _terminate_process(web, "explorer.py", args.graceful_timeout)

        # ─── Condições de saída ───
        if STOP.is_set():
            break
        if args.no_restart:
            print(f"[{time.strftime('%H:%M:%S')}] --no-restart: saindo.",
                  flush=True)
            break

        # ─── Backoff ───
        lived = time.time() - t_start
        if lived >= args.stable_after:
            backoff_cur = args.backoff
            restart_count = 0
            print(f"[{time.strftime('%H:%M:%S')}] "
                  f"Processos viveram {lived:.0f}s — backoff resetado",
                  flush=True)
        else:
            backoff_cur = min(backoff_cur * 2, args.max_backoff)
            if restart_count >= 3 and lived < 30:
                print(f"[!] ATENÇÃO: {restart_count} restarts rápidos "
                      f"em {lived:.0f}s — verifique os logs do main.py!",
                      flush=True)

        print(f"[{time.strftime('%H:%M:%S')}] "
              f"Reiniciando em {backoff_cur:.0f}s "
              f"(restart #{restart_count}, viveu {lived:.0f}s)",
              flush=True)
        _sleep_or_stop(backoff_cur)

    print(f"[{time.strftime('%H:%M:%S')}] Supervisor encerrado.", flush=True)
    return 0


# ============================================================
# CLI
# ============================================================
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="run_brn.py",
        description="Supervisor 24/7 do nó BRN (main.py + explorer.py)",
    )
    p.add_argument("--version", action="version",
                   version="run_brn.py v2.0")
    p.add_argument("--no-explorer", action="store_true",
                   help="Não inicia explorer.py E não passa --no-explorer "
                        "ao main.py (deixa o main.py subir o explorer "
                        "interno em thread)")
    p.add_argument("--no-restart", action="store_true",
                   help="Roda uma vez e sai (sem auto-restart)")
    p.add_argument("--backoff", type=float, default=2.0,
                   help="Backoff inicial em segundos (default: 2)")
    p.add_argument("--max-backoff", type=float, default=120.0,
                   help="Backoff máximo em segundos (default: 120)")
    p.add_argument("--stable-after", type=float, default=60.0,
                   help="Segundos de vida para resetar backoff (default: 60)")
    p.add_argument("--graceful-timeout", type=float, default=10.0,
                   help="Segundos para aguardar SIGTERM antes de SIGKILL "
                        "(default: 10)")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    if not _acquire_pid_file():
        return 1

    _install_signals()

    try:
        return run_loop(args)
    except KeyboardInterrupt:
        print("\n[!] Interrompido pelo usuário.", flush=True)
        return 130
    except Exception as e:
        print(f"[X] Erro fatal no supervisor: {e}")
        import traceback
        traceback.print_exc()
        return 1
    finally:
        _release_pid_file()


if __name__ == "__main__":
    sys.exit(main())