"""app_wallet_v3.py — WalletApi (pywebview) + CLI (v2.5.2)
================================================================
v2.5.2 (2026-12-23) — INTEGRAÇÃO COM monitor.html:
  [NEW] WalletApi.get_monitor_url() — retorna URL do monitor.html
        (prefere /monitor do server.py; senão file://).
  [NEW] WalletApi.open_monitor(use_browser=True) — abre o monitor
        no browser padrão (nova aba) ou em janela pywebview.
  [NEW] launch_monitor_window() — janela pywebview standalone
        do monitor (sem abrir o wallet GUI).
  [NEW] --monitor CLI arg — abre o monitor e sai.
  [NEW] --monitor-window CLI arg — janela pywebview do monitor.
  [NEW] --with-monitor CLI arg — abre wallet E monitor juntos.
  [NEW] launch_gui(with_monitor=False) — se True, abre monitor
        em janela paralela (pywebview permite múltiplas janelas).

v2.5.1 (2026-12-16) — CORREÇÕES FINAIS DE ROBUSTEZ:
  [FIX] has_wallet() agora verifica também wallets/current_wallet.enc
        (backup automático criado pelo secure_store).
  [FIX] _backup_current_wallet() faz backup do .enc (raiz + wallets/)
        e do .json antes de sobrescrever.
  [FIX] generate_wallet(): mensagem de erro prioriza falha real do
        secure_store em vez de mostrar aviso de backup como erro.
  [FIX] import_wallet() e save_wallet() agora criam backup antes de
        salvar e retornam 'saved' e 'pubkey' corretamente.
  [KEEP] v2.5.0: fusão completa v2.1.1 + v2.4.0 (todas as funções).
================================================================
"""
from __future__ import annotations

__version__ = "2.5.2"

import argparse
import hashlib
import json
import logging
import os
import socket
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

log = logging.getLogger("app_wallet_v3")

BASE_DIR = Path(__file__).resolve().parent

_chain = None
_active_wallet: dict = {}


# ============================================================
# Injeção / descoberta de chain
# ============================================================
def set_chain(chain) -> None:
    global _chain
    _chain = chain


def _discover_chain():
    global _chain
    if _chain is not None:
        return _chain
    try:
        import server as srv
        c = getattr(srv, "_chain", None)
        if c is not None:
            _chain = c
            return c
    except Exception:
        pass
    return None


def _install_sk_on_chain(sk_hex: str) -> tuple:
    chain = _discover_chain()
    if chain is None:
        return False, "chain não injetada (rode via main.py)"
    if not sk_hex or len(sk_hex) != 64:
        return False, f"sk_hex inválida (len={len(sk_hex) if sk_hex else 0})"
    try:
        if hasattr(chain, "set_local_validator_sk"):
            chain.set_local_validator_sk(sk_hex)
        else:
            from wallet import Wallet
            chain._local_validator_sk = Wallet(private_key_hex=sk_hex)

        sk_now = getattr(chain, "_local_validator_sk", None)
        if sk_now is None:
            return False, (
                "set_local_validator_sk retornou sem instalar "
                "(wallet.py ausente? hex degenerado?)"
            )
        return True, ""
    except Exception as e:
        return False, str(e)


def _derive_pubkey_and_address(sk_hex: str) -> tuple:
    from wallet import Wallet
    w = Wallet(private_key_hex=sk_hex)
    return w.pub_hex, w.address


# ============================================================
# Helpers de rede / HTTP
# ============================================================
def _web_port() -> str:
    return (os.environ.get("BRN_WEB_PORT")
            or os.environ.get("PORT") or "5000")


def _get_local_ip() -> str:
    try:
        from auto_discovery import get_tailscale_peers
        peers = get_tailscale_peers() or []
        for p in peers:
            ip = str(p).split(":")[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            s.close()
    except Exception:
        pass
    return "127.0.0.1"


def _http_get(path: str, timeout: float = 5.0) -> dict:
    try:
        url = f"http://127.0.0.1:{_web_port()}{path}"
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": str(e), "_http_failed": True}


def _http_post(path: str, payload: dict, timeout: float = 10.0) -> dict:
    try:
        url = f"http://127.0.0.1:{_web_port()}{path}"
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            url, data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read())
        except Exception:
            body = f"HTTP {e.code}"
        return {"error": body, "status": e.code, "_http_failed": True}
    except Exception as e:
        return {"error": str(e), "_http_failed": True}


# ============================================================
# [NEW v2.5.2] Descoberta do monitor.html
# ============================================================
def _monitor_file_path() -> Path | None:
    """Localiza monitor.html na pasta do projeto.

    Procura em 3 lugares comuns; retorna None se não encontrado.
    """
    candidates = [
        BASE_DIR / "monitor.html",
        BASE_DIR / "monitor_mineracao.html",
        BASE_DIR / "web" / "monitor.html",
    ]
    for p in candidates:
        if p.exists() and p.is_file():
            return p
    return None


def _monitor_http_url() -> str | None:
    """Retorna URL /monitor do server.py se a rota responder.

    Testa com GET; qualquer 2xx/3xx (ou até 4xx que não seja "não
    conectou") indica que a rota existe. Se o server nem rodar,
    retorna None.
    """
    try:
        url = f"http://127.0.0.1:{_web_port()}/monitor"
        req = urllib.request.Request(url, method="HEAD")
        try:
            with urllib.request.urlopen(req, timeout=2.0) as r:
                if 200 <= r.status < 400:
                    return url
        except urllib.error.HTTPError as e:
            # 4xx/5xx = server existe mas rota /monitor pode não existir
            # Se for 404, provavelmente não tem rota
            if e.code != 404:
                return url
    except Exception:
        pass
    return None


# ============================================================
# [NEW v2.5.2] Launchers
# ============================================================
def launch_monitor_window(url: str | None = None,
                          title: str = "BRN — Monitor de Rede",
                          width: int = 1400, height: int = 900) -> bool:
    """Abre monitor em janela pywebview standalone.

    [NEW v2.5.2] Não abre o wallet GUI; só o monitor.
    Se url=None, tenta /monitor do server, senão file://.
    """
    try:
        import webview  # type: ignore
    except ImportError:
        log.error("[launch_monitor_window] pywebview não instalado "
                  "(pip install pywebview)")
        return False

    if url is None:
        url = _monitor_http_url()
    if url is None:
        mf = _monitor_file_path()
        if mf is None:
            log.error("[launch_monitor_window] monitor.html não encontrado "
                      "em %s", BASE_DIR)
            return False
        url = mf.as_uri()
        log.warning("[launch_monitor_window] abrindo via file:// — "
                    "fetch cross-origin pode falhar sem CORS no server.py")

    log.info("[launch_monitor_window] abrindo %s", url)
    try:
        webview.create_window(title, url, width=width, height=height)
        webview.start()
        return True
    except Exception as e:
        log.error("[launch_monitor_window] falhou: %s", e)
        return False


def launch_gui(chain=None, url: str | None = None,
               title: str = "BRN Wallet",
               width: int = 1280, height: int = 860,
               with_monitor: bool = False) -> bool:
    """Abre o wallet GUI (pywebview).

    [NEW v2.5.2] with_monitor=True abre também uma janela paralela
    com o monitor.html (pywebview permite múltiplas janelas em
    sequência via start()).
    """
    try:
        import webview  # type: ignore
    except ImportError:
        log.error("[launch_gui] pywebview não instalado "
                  "(pip install pywebview)")
        return False

    if chain is not None:
        set_chain(chain)

    api = WalletApi()
    gui_url = url or f"http://127.0.0.1:{_web_port()}/wallet"
    log.info("[launch_gui] abrindo %s", gui_url)

    monitor_url = None
    if with_monitor:
        monitor_url = _monitor_http_url()
        if monitor_url is None:
            mf = _monitor_file_path()
            if mf is not None:
                monitor_url = mf.as_uri()
                log.warning("[launch_gui] monitor via file:// — "
                            "fetch cross-origin pode precisar de CORS")
            else:
                log.warning("[launch_gui] --with-monitor setado mas "
                            "monitor.html não encontrado")

    try:
        webview.create_window(title, gui_url,
                              js_api=api, width=width, height=height)
        if monitor_url:
            webview.create_window("BRN — Monitor de Rede",
                                  monitor_url,
                                  width=1400, height=900)
            log.info("[launch_gui] segunda janela: %s", monitor_url)
        webview.start()
        return True
    except Exception as e:
        log.error("[launch_gui] falhou: %s", e)
        return False


# ============================================================
# WalletApi
# ============================================================
class WalletApi:
    def __init__(self, chain=None):
        if chain is not None:
            set_chain(chain)
        self.chain = _discover_chain()
        log.info("[WalletApi] instanciada (chain=%s)",
                 "OK" if self.chain is not None else "ausente")

    def _ss(self):
        try:
            import secure_store
            return secure_store
        except ImportError:
            return None

    def _set_active(self, address: str, pubkey: str, priv_hex: str = "") -> None:
        global _active_wallet
        _active_wallet = {
            "address": address,
            "pubkey": pubkey,
            "priv_hex": priv_hex,
        }

    def _clear_active(self) -> None:
        global _active_wallet
        _active_wallet = {}

    def _require_unlocked(self) -> dict | None:
        if not _active_wallet.get("address"):
            return {"ok": False, "msg": "carteira bloqueada — desbloqueie primeiro"}
        if not _active_wallet.get("priv_hex"):
            return {"ok": False,
                    "msg": "SK não disponível em memória — re-desbloqueie"}
        return None

    def _backup_current_wallet(self) -> str:
        ts = int(time.time())
        backed_up = []
        targets = [
            (BASE_DIR / "current_wallet.enc", "current_wallet.enc"),
            (BASE_DIR / "wallets" / "current_wallet.enc", "wallets_current_wallet.enc"),
            (BASE_DIR / "current_wallet.json", "current_wallet.json"),
        ]
        for src_path, label in targets:
            if src_path.exists():
                try:
                    bak = src_path.with_name(f"{src_path.name}.bak.{ts}")
                    bak.write_bytes(src_path.read_bytes())
                    backed_up.append(f"{label}.bak.{ts}")
                except Exception as e:
                    log.warning("[WalletApi] backup de %s falhou: %s",
                                src_path.name, e)
        return ", ".join(backed_up)

    # ---------------- detecção ----------------
    def has_wallet(self) -> dict:
        candidates = [
            (BASE_DIR / "current_wallet.enc", "current_wallet.enc"),
            (BASE_DIR / "wallets" / "current_wallet.enc", "wallets/current_wallet.enc"),
            (BASE_DIR / "current_wallet.json", "current_wallet.json"),
        ]
        for path, source in candidates:
            if path.exists():
                return {
                    "exists": True,
                    "path": str(path),
                    "source": source,
                }
        return {"exists": False, "path": "", "source": "none"}

    def get_active_wallet(self) -> dict:
        if _active_wallet.get("address"):
            return {
                "ok": True,
                "address": _active_wallet["address"],
                "pubkey": _active_wallet.get("pubkey", ""),
            }
        return {"ok": False, "address": "", "pubkey": ""}

    # ---------------- geração ----------------
    def generate_wallet(self, password: str = "") -> dict:
        try:
            from wallet import Wallet
        except ImportError as e:
            return {
                "ok": False, "msg": f"wallet indisponível: {e}",
                "saved": False, "sk_installed": False,
                "warnings": [], "errors": [],
            }

        warnings: list = []
        errors: list = []
        save_errors: list = []

        backup_path = self._backup_current_wallet()
        if backup_path:
            warnings.append(f"backup da carteira anterior: {backup_path}")

        w = Wallet()
        address = w.address
        priv_hex = w.priv_hex
        pubkey = w.pub_hex
        saved = False

        if password:
            ss = self._ss()
            if ss is None:
                save_errors.append("secure_store indisponível — carteira NÃO salva")
            else:
                try:
                    r = ss.save_current_wallet(password, {
                        "address": address,
                        "private_key": priv_hex,
                        "public_key": pubkey,
                    })
                    ok_saved = ((r is None) or
                                (isinstance(r, dict) and r.get("ok", False)))
                    if ok_saved:
                        saved = True
                    else:
                        save_errors.append(f"save_current_wallet: {r}")
                except Exception as e:
                    save_errors.append(f"save_current_wallet exception: {e}")
        else:
            warnings.append("sem senha — carteira volátil (não salva em disco)")

        warnings.extend(save_errors)

        sk_ok, sk_err = _install_sk_on_chain(priv_hex)
        if not sk_ok:
            errors.append(f"sk_install: {sk_err}")
        else:
            self._set_active(address, pubkey, priv_hex)

        is_success = saved if password else True

        if is_success:
            msg = "Carteira salva com sucesso."
        elif save_errors:
            msg = save_errors[0]
        elif warnings:
            msg = warnings[0]
        else:
            msg = "Erro ao salvar carteira."

        log.info("[WalletApi] generate_wallet addr=%s… saved=%s sk_ok=%s",
                 address[:16], saved, sk_ok)

        return {
            "ok": is_success,
            "address": address,
            "private_key": priv_hex,
            "public_key": pubkey,
            "saved": saved,
            "sk_installed": sk_ok,
            "msg": msg,
            "warnings": warnings,
            "errors": errors,
        }

    # ---------------- importação ----------------
    def import_wallet(self, password: str, private_key_hex: str) -> dict:
        if not password or len(password) < 8:
            return {"ok": False, "saved": False,
                    "msg": "A senha deve ter pelo menos 8 caracteres."}
        sk_hex = (private_key_hex or "").strip()
        if not sk_hex or len(sk_hex) != 64:
            return {"ok": False, "saved": False,
                    "msg": "Chave privada inválida (deve ter 64 caracteres hex)."}
        try:
            int(sk_hex, 16)
        except ValueError:
            return {"ok": False, "saved": False,
                    "msg": "A chave privada contém caracteres não-hexadecimais."}

        try:
            from wallet import Wallet
            w = Wallet(private_key_hex=sk_hex)
            address = w.address
            pubkey = w.pub_hex
        except Exception as e:
            return {"ok": False, "saved": False,
                    "msg": f"Erro ao derivar endereço da chave: {e}"}

        ss = self._ss()
        if ss is None:
            return {"ok": False, "saved": False,
                    "msg": "secure_store indisponível"}

        backup_path = self._backup_current_wallet()

        try:
            r = ss.save_current_wallet(password, {
                "address": address,
                "private_key": sk_hex,
                "public_key": pubkey,
            })
            if r is None or (isinstance(r, dict) and r.get("ok", False)):
                sk_ok, sk_err = _install_sk_on_chain(sk_hex)
                if sk_ok:
                    self._set_active(address, pubkey, sk_hex)
                log.info("[WalletApi] import_wallet addr=%s… sk_ok=%s",
                         address[:16], sk_ok)
                return {
                    "ok": True,
                    "address": address,
                    "pubkey": pubkey,
                    "saved": True,
                    "sk_installed": sk_ok,
                    "msg": "Carteira importada e salva com sucesso!",
                    "backup": backup_path,
                }
            return {"ok": False, "saved": False,
                    "msg": f"Falha ao salvar: {r}"}
        except Exception as e:
            return {"ok": False, "saved": False,
                    "msg": f"Erro ao salvar: {e}"}

    # ---------------- save / load ----------------
    def save_wallet(self, password: str, data: dict) -> dict:
        ss = self._ss()
        if ss is None:
            return {"ok": False, "msg": "secure_store indisponível",
                    "saved": False, "sk_installed": False,
                    "warnings": [], "errors": []}
        if not password:
            return {"ok": False, "msg": "senha vazia",
                    "saved": False, "sk_installed": False,
                    "warnings": [], "errors": []}
        if not isinstance(data, dict) or not data.get("address"):
            return {"ok": False, "msg": "data inválido (sem address)",
                    "saved": False, "sk_installed": False,
                    "warnings": [], "errors": []}

        payload = {
            "address": data.get("address"),
            "private_key": data.get("private_key") or data.get("sk_hex", ""),
            "public_key": data.get("public_key") or data.get("pubkey", ""),
        }

        backup_path = self._backup_current_wallet()

        try:
            r = ss.save_current_wallet(password, payload)
        except Exception as e:
            return {"ok": False, "msg": f"save exception: {e}",
                    "saved": False, "sk_installed": False,
                    "warnings": [], "errors": []}

        ok = ((r is None) or
              (isinstance(r, dict) and r.get("ok", False)))
        warnings: list = []
        errors: list = []
        if not ok:
            warnings.append(f"save_current_wallet retornou: {r}")

        sk_ok = False
        if ok and payload["private_key"]:
            sk_ok, sk_err = _install_sk_on_chain(payload["private_key"])
            if not sk_ok:
                errors.append(f"sk_install: {sk_err}")
            else:
                self._set_active(payload["address"], payload["public_key"],
                                 payload["private_key"])

        msg = ("Carteira salva com sucesso." if ok
               else (warnings[0] if warnings else "Erro ao salvar"))

        log.info("[WalletApi] save_wallet addr=%s… saved=%s sk_ok=%s",
                 str(payload["address"])[:16], ok, sk_ok)

        return {
            "ok": ok,
            "address": payload["address"],
            "pubkey": payload["public_key"],
            "saved": ok,
            "sk_installed": sk_ok,
            "msg": msg,
            "backup": backup_path,
            "warnings": warnings,
            "errors": errors,
        }

    def unlock_wallet(self, password: str) -> dict:
        warnings: list = []
        errors: list = []

        ss = self._ss()
        if ss is None:
            return {"ok": False, "address": "", "sk_installed": False,
                    "warnings": ["secure_store indisponível"], "errors": []}

        if not password:
            return {"ok": False, "address": "", "sk_installed": False,
                    "warnings": ["senha vazia"], "errors": []}

        try:
            data = ss.load_current_wallet(password)
        except Exception as e:
            return {"ok": False, "address": "", "sk_installed": False,
                    "warnings": [], "errors": [f"load exception: {e}"]}

        if not isinstance(data, dict) or not data.get("address"):
            return {"ok": False, "address": "", "sk_installed": False,
                    "warnings": ["carteira não encontrada ou senha incorreta"],
                    "errors": []}

        address = data["address"]
        sk_hex = (data.get("private_key", "") or data.get("sk_hex", "")).strip()
        pubkey = (data.get("public_key", "") or data.get("pubkey", "")).strip()

        if not sk_hex:
            errors.append("arquivo current_wallet sem private_key")
            return {"ok": True, "address": address, "pubkey": pubkey,
                    "sk_installed": False,
                    "warnings": warnings, "errors": errors}

        try:
            pubkey_derived, addr_derived = _derive_pubkey_and_address(sk_hex)
            if not pubkey:
                pubkey = pubkey_derived
            if addr_derived != address:
                errors.append(
                    f"address no arquivo ({address[:16]}…) "
                    f"≠ derivado da SK ({addr_derived[:16]}…) — "
                    f"current_wallet corrompido ou senha errada"
                )
        except Exception as e:
            errors.append(f"derivação de pubkey/address: {e}")

        sk_ok, sk_err = _install_sk_on_chain(sk_hex)
        if not sk_ok:
            errors.append(f"sk_install: {sk_err}")
        else:
            self._set_active(address, pubkey, sk_hex)

        try:
            chain = _discover_chain()
            if chain is not None:
                utxos = chain.db.get_utxos(address) or []
                if not utxos:
                    warnings.append(
                        "esta carteira não tem UTXOs — saldo 0 até receber BRN"
                    )
        except Exception:
            pass

        log.info("[WalletApi] unlock_wallet addr=%s… sk_installed=%s "
                 "(warn=%d err=%d)",
                 address[:16], sk_ok, len(warnings), len(errors))

        return {
            "ok": True,
            "address": address,
            "pubkey": pubkey,
            "sk_installed": sk_ok,
            "warnings": warnings,
            "errors": errors,
        }

    def lock_wallet(self) -> dict:
        self._clear_active()
        return {"ok": True}

    # ---------------- saldo ----------------
    def get_balance(self, address: str = "") -> dict:
        if not address:
            address = _active_wallet.get("address", "")
        if not address:
            return {"success": False, "error": "sem address"}

        r = _http_get(f"/api/saldo/{address}")
        if not r.get("_http_failed"):
            return r

        chain = _discover_chain()
        if chain is not None:
            try:
                utxos = chain.db.get_utxos(address)
                total = sum(int(u.get("amount", 0) or 0) for u in utxos)
                return {"success": True, "address": address,
                        "balance_sats": total, "balance_brn": total / 1e8}
            except Exception as e:
                return {"success": False, "error": str(e)}
        return {"success": False, "error": "sem chain e sem HTTP"}

    def get_utxos(self, address: str = "") -> dict:
        if not address:
            address = _active_wallet.get("address", "")
        if not address:
            return {"ok": False, "msg": "sem address", "utxos": []}

        chain = _discover_chain()
        if chain is None:
            return {"ok": False, "msg": "sem chain", "utxos": []}

        try:
            utxos = chain.db.get_utxos(address) or []
            spent: set = set()
            try:
                spent = chain.db.utxos_gastos_na_mempool()
            except Exception:
                pass

            out = []
            total_spendable = 0
            total_all = 0
            for u in utxos:
                key = (u.get("txid"), int(u.get("vout", 0)))
                is_spendable = key not in spent
                amount = int(u.get("amount", 0) or 0)
                total_all += amount
                if is_spendable:
                    total_spendable += amount
                out.append({**u, "spendable": is_spendable})

            return {
                "ok": True,
                "address": address,
                "utxos": out,
                "total_sats": total_all,
                "total_spendable_sats": total_spendable,
            }
        except Exception as e:
            return {"ok": False, "msg": str(e), "utxos": []}

    def estimate_fee(self) -> dict:
        count = 0
        chain = _discover_chain()
        if chain is not None:
            try:
                count = chain.db.mempool_count()
            except Exception:
                pass
        else:
            r = _http_get("/api/status")
            if not r.get("_http_failed"):
                count = int(r.get("mempool_size") or r.get("mempool") or 0)

        if count < 10:
            fee = 1000
        elif count < 50:
            fee = 2000
        elif count < 200:
            fee = 5000
        else:
            fee = 10000
        return {"ok": True, "fee_sats": fee, "mempool_size": count}

    def get_mempool_size(self) -> dict:
        chain = _discover_chain()
        if chain is not None:
            try:
                return {"ok": True, "size": chain.db.mempool_count()}
            except Exception as e:
                return {"ok": False, "msg": str(e)}
        r = _http_get("/api/status")
        if not r.get("_http_failed"):
            return {"ok": True,
                    "size": int(r.get("mempool_size") or r.get("mempool") or 0)}
        return {"ok": False, "msg": "sem chain e sem HTTP"}

    def get_peers_count(self) -> dict:
        chain = _discover_chain()
        if chain is not None:
            try:
                return {"ok": True,
                        "active": chain.db.contar_peers(apenas_ativos=True),
                        "total": chain.db.contar_peers(apenas_ativos=False)}
            except Exception as e:
                return {"ok": False, "msg": str(e)}
        r = _http_get("/api/status")
        if not r.get("_http_failed"):
            return {"ok": True,
                    "active": int(r.get("peers") or 0),
                    "total": int(r.get("peers_total") or r.get("peers") or 0)}
        return {"ok": False, "msg": "sem chain e sem HTTP"}

    # ---------------- envio ----------------
    def send_transaction(self, to_address: str, amount_sats: int,
                          fee_sats: int = 0) -> dict:
        err = self._require_unlocked()
        if err:
            return err

        if not self.validate_address(to_address).get("valid"):
            return {"ok": False, "msg": f"endereço inválido: {to_address}"}
        try:
            amount_sats = int(amount_sats)
        except (ValueError, TypeError):
            return {"ok": False, "msg": "amount inválido"}
        if amount_sats <= 0:
            return {"ok": False, "msg": "amount deve ser > 0"}

        if not fee_sats:
            fee_sats = self.estimate_fee().get("fee_sats", 1000)
        try:
            fee_sats = int(fee_sats)
        except (ValueError, TypeError):
            fee_sats = 1000

        from_addr = _active_wallet["address"]

        bal = self.get_balance(from_addr)
        available = (int(bal.get("balance_sats") or
                         bal.get("balance_brn", 0) * 1e8)
                     if bal.get("success") else 0)
        if available and available < (amount_sats + fee_sats):
            return {"ok": False,
                    "msg": f"saldo insuficiente: {available} sats "
                           f"< {amount_sats + fee_sats} sats (amount+fee)"}

        payload = {
            "from": from_addr,
            "to": to_address,
            "amount": amount_sats,
            "fee": fee_sats,
        }
        r = _http_post("/api/transfer", payload, timeout=15.0)
        if not r.get("_http_failed"):
            if r.get("ok") or r.get("success") or r.get("txid"):
                return {"ok": True, "txid": r.get("txid", ""),
                        "from": from_addr, "to": to_address,
                        "amount_sats": amount_sats, "fee_sats": fee_sats,
                        "raw": r}
            return {"ok": False,
                    "msg": r.get("error") or r.get("msg") or
                    "server recusou a tx", "raw": r}

        chain = _discover_chain()
        if chain is not None and hasattr(chain, "create_transfer"):
            try:
                res = chain.create_transfer(from_addr, to_address,
                                            amount_sats, fee_sats)
                if isinstance(res, dict) and (res.get("ok") or res.get("txid")):
                    return {"ok": True, "txid": res.get("txid", ""),
                            "from": from_addr, "to": to_address,
                            "amount_sats": amount_sats, "fee_sats": fee_sats,
                            "raw": res}
                return {"ok": False, "msg": str(res)}
            except Exception as e:
                log.warning("[WalletApi] create_transfer falhou: %s", e)

        return self._build_and_submit_tx_local(from_addr, to_address,
                                                amount_sats, fee_sats)

    def _build_and_submit_tx_local(self, from_addr: str, to_addr: str,
                                    amount_sats: int, fee_sats: int) -> dict:
        chain = _discover_chain()
        if chain is None:
            return {"ok": False, "msg": "sem chain e sem HTTP"}

        try:
            utxos = chain.db.get_utxos(from_addr) or []
            spent = set()
            try:
                spent = chain.db.utxos_gastos_na_mempool()
            except Exception:
                pass

            selected = []
            total = 0
            target = amount_sats + fee_sats
            for u in utxos:
                key = (u.get("txid"), int(u.get("vout", 0)))
                if key in spent:
                    continue
                selected.append(u)
                total += int(u.get("amount", 0) or 0)
                if total >= target:
                    break
            if total < target:
                return {"ok": False,
                        "msg": f"UTXOs insuficientes: {total} < {target}"}

            inputs = [{"txid": u["txid"], "vout": int(u["vout"]),
                       "pubkey": u.get("pubkey", "")} for u in selected]
            outputs = [{"address": to_addr, "amount": amount_sats,
                        "pubkey": ""}]
            change = total - target
            if change > 0:
                outputs.append({"address": from_addr, "amount": change,
                                "pubkey": _active_wallet.get("pubkey", "")})

            tx = {"inputs": inputs, "outputs": outputs,
                  "timestamp": int(time.time())}

            signed_ok = False
            try:
                from wallet import Wallet
                w = Wallet(private_key_hex=_active_wallet["priv_hex"])
                for sign_name in ("sign_transaction", "sign_tx", "sign"):
                    if hasattr(w, sign_name):
                        signed = getattr(w, sign_name)(tx)
                        if isinstance(signed, dict):
                            tx = signed
                            signed_ok = True
                        break
            except Exception as e:
                log.debug("[WalletApi] assinatura local indisponível: %s", e)

            if "txid" not in tx or not tx.get("txid"):
                tx["txid"] = hashlib.sha256(
                    json.dumps(tx, sort_keys=True).encode()
                ).hexdigest()

            if hasattr(chain, "add_mempool"):
                chain.add_mempool(tx, fee_sats)
                return {"ok": True, "txid": tx["txid"],
                        "from": from_addr, "to": to_addr,
                        "amount_sats": amount_sats, "fee_sats": fee_sats,
                        "signed": signed_ok,
                        "note": "submetido localmente (sem server HTTP)"}

            return {"ok": False,
                    "msg": "chain sem add_mempool e server offline"}
        except Exception as e:
            return {"ok": False, "msg": f"build tx falhou: {e}"}

    # ---------------- histórico ----------------
    def get_transactions(self, address: str = "", limit: int = 100) -> dict:
        if not address:
            address = _active_wallet.get("address", "")
        if not address:
            return {"ok": False, "msg": "sem address", "txs": []}

        chain = _discover_chain()
        if chain is not None:
            try:
                txs = chain.db.get_txs_for_address(address, limit=int(limit))
                enriched = []
                for item in txs:
                    tx = item.get("tx", {})
                    direction = "desconhecida"
                    net = 0
                    for o in (tx.get("outputs") or []):
                        if o.get("address") == address:
                            net += int(o.get("amount", 0) or 0)
                            if direction == "desconhecida":
                                direction = "recebida"
                    for inp in (tx.get("inputs") or []):
                        if inp.get("txid") and inp.get("txid") != "0" * 64:
                            direction = "enviada"
                            break
                    enriched.append({
                        "txid": tx.get("txid"),
                        "direction": direction,
                        "net_sats": net,
                        "block_height": item.get("block_height"),
                        "is_mempool": bool(item.get("is_mempool")),
                        "timestamp": item.get("timestamp", 0),
                        "inputs": len(tx.get("inputs") or []),
                        "outputs": len(tx.get("outputs") or []),
                    })
                return {"ok": True, "address": address, "txs": enriched}
            except Exception as e:
                return {"ok": False, "msg": str(e), "txs": []}

        r = _http_get(f"/api/minhas-txs?address={address}&limit={limit}")
        if not r.get("_http_failed"):
            return {"ok": True, "address": address,
                    "txs": r.get("txs") or r}
        return {"ok": False, "msg": "sem chain e sem HTTP", "txs": []}

    # ---------------- validação ----------------
    def validate_address(self, address: str) -> dict:
        if not address or not isinstance(address, str):
            return {"valid": False, "reason": "vazio ou tipo inválido"}
        addr = address.strip()
        if len(addr) < 20 or len(addr) > 90:
            return {"valid": False, "reason": f"tamanho inválido ({len(addr)})"}
        if not addr.lower().startswith("brn"):
            return {"valid": False, "reason": "prefixo não é 'brn'"}

        try:
            import bech32  # type: ignore
        except ImportError:
            return {"valid": True, "reason": "módulo bech32 ausente"}

        for fn_name in ("decode", "decode_address", "bech32_decode"):
            fn = getattr(bech32, fn_name, None)
            if not callable(fn):
                continue
            try:
                out = fn(addr)
                if isinstance(out, tuple) and len(out) == 2:
                    hrp, data = out
                    if hrp is not None and data is not None:
                        return {"valid": True, "hrp": hrp}
            except Exception:
                continue

        fn = getattr(bech32, "decode", None)
        if callable(fn):
            try:
                out = fn("brn", addr)
                if isinstance(out, tuple) and len(out) == 2:
                    hrp, data = out
                    if hrp is not None and data is not None:
                        return {"valid": True, "hrp": hrp}
            except Exception:
                pass

        return {"valid": True, "reason": "verificação bech32 indisponível"}

    def get_receive_address(self) -> dict:
        if not _active_wallet.get("address"):
            hw = self.has_wallet()
            if hw.get("exists"):
                return {"ok": False,
                        "msg": "carteira existe mas está bloqueada — desbloqueie",
                        "address": "", "qr_payload": ""}
            return {"ok": False, "msg": "nenhuma carteira ativa",
                    "address": "", "qr_payload": ""}
        addr = _active_wallet["address"]
        return {"ok": True, "address": addr,
                "qr_payload": f"brn:{addr}", "network": "brn"}

    def get_status(self) -> dict:
        return {
            "network": self.get_network_status(),
            "peers": self.get_peers_count(),
            "mempool": self.get_mempool_size(),
            "balance": self.get_balance(),
            "active": self.get_active_wallet(),
            "version": self.get_version(),
        }

    # ---------------- explorador ----------------
    def get_network_status(self) -> dict:
        r = _http_get("/api/chain-info")
        if not r.get("_http_failed"):
            return r

        chain = _discover_chain()
        if chain is None:
            return {"error": "sem conexão com a rede"}

        try:
            h = chain.db.height()
            last = chain.db.get_last_block() if h >= 0 else None
            return {
                "height": h,
                "tip_hash": chain.db.tip_hash(),
                "difficulty": last.get("difficulty", "N/A") if last else "N/A",
                "cumulative_work": last.get("cumulative_work", 0) if last else 0,
                "decentralized": getattr(chain, "rede_descentralizada", False),
            }
        except Exception as e:
            return {"error": str(e)}

    def get_recent_blocks(self, limite: int = 10) -> dict:
        r = _http_get(f"/api/recent-blocks?limit={limite}")
        if not r.get("_http_failed"):
            return {"success": True,
                    "blocks": r if isinstance(r, list) else r.get("blocks", [])}

        chain = _discover_chain()
        if chain is None:
            return {"success": False, "error": "sem chain e sem HTTP"}

        try:
            h = chain.db.height()
            blocos = []
            inicio = max(0, h - limite + 1) if h >= limite else 0
            for i in range(inicio, h + 1):
                b = chain.db.get_block(i)
                if b:
                    blocos.append({
                        "height": b.get("height"),
                        "hash": b.get("hash"),
                        "timestamp": b.get("timestamp"),
                        "difficulty": b.get("difficulty"),
                        "txs": len(b.get("transactions", [])),
                        "validators_sig": b.get("validators_sig", []),
                    })
            blocos.reverse()
            return {"success": True, "blocks": blocos}
        except Exception as e:
            return {"success": False, "error": str(e)}

    # ---------------- link de acesso ----------------
    def generate_access_link(self) -> dict:
        try:
            public_url = os.environ.get("BRN_PUBLIC_URL", "").strip()
            peer_id = os.environ.get("BRN_PEER_ID", "")

            if public_url:
                public_url = public_url.rstrip("/")
                url = (f"{public_url}/wallet/{peer_id}" if peer_id
                       else f"{public_url}/wallet")
                return {"ok": True, "url": url, "ip": "tunnel",
                        "port": "443", "peer_id": peer_id}

            ip = _get_local_ip()
            port = _web_port()
            url = (f"http://{ip}:{port}/wallet/{peer_id}" if peer_id
                   else f"http://{ip}:{port}/wallet")
            return {"ok": True, "url": url, "ip": ip,
                    "port": port, "peer_id": peer_id}
        except Exception as e:
            return {"ok": False, "msg": str(e)}

    def get_peer_id(self) -> str:
        return os.environ.get("BRN_PEER_ID", "")

    def get_version(self) -> dict:
        return {
            "app": "app_wallet_v3",
            "version": __version__,
            "storage": "current_wallet.enc (secure_store)",
            "chain_injected": _discover_chain() is not None,
        }

    # ============================================================
    # [NEW v2.5.2] MONITOR
    # ============================================================
    def get_monitor_url(self) -> dict:
        """Retorna URL para abrir monitor.html.

        Preferência:
          1. http://127.0.0.1:PORT/monitor (se server.py tem a rota)
          2. file:///.../monitor.html (fallback)
        """
        http_url = _monitor_http_url()
        if http_url:
            return {"ok": True, "url": http_url, "via": "http",
                    "note": "rota /monitor encontrada no server.py"}

        mf = _monitor_file_path()
        if mf is None:
            return {"ok": False,
                    "msg": f"monitor.html não encontrado em {BASE_DIR}",
                    "url": ""}

        file_url = mf.as_uri()
        return {"ok": True, "url": file_url, "via": "file",
                "warning": "monitor aberto via file:// — fetch cross-origin "
                           "precisa de CORS liberado em server.py "
                           "(Access-Control-Allow-Origin: *)",
                "path": str(mf)}

    def open_monitor(self, use_browser: bool = True) -> dict:
        """Abre o monitor.html em aba do browser padrão (ou janela pywebview).

        [NEW v2.5.2] Retorno contém 'via' (browser/http, browser/file,
        pywebview) para diagnóstico.
        """
        info = self.get_monitor_url()
        if not info.get("ok"):
            return info

        url = info["url"]

        if use_browser:
            try:
                webbrowser.open(url, new=2, autoraise=True)
                return {"ok": True, "url": url, "via": f"browser/{info['via']}",
                        "warning": info.get("warning", "")}
            except Exception as e:
                return {"ok": False,
                        "msg": f"webbrowser falhou: {e}", "url": url}

        # pywebview (janela separada)
        try:
            import webview  # type: ignore
            webview.create_window("BRN — Monitor de Rede", url,
                                  width=1400, height=900)
            # Se chamado fora do main thread, start() bloqueia.
            # Se chamado de dentro de uma JS API do pywebview (já rodando),
            # create_window é suficiente — a window é adicionada e aparece.
            try:
                webview.start()
            except Exception:
                pass  # já estava rodando
            return {"ok": True, "url": url, "via": f"pywebview/{info['via']}"}
        except ImportError:
            # Fallback: browser
            try:
                webbrowser.open(url, new=2, autoraise=True)
                return {"ok": True, "url": url,
                        "via": f"browser-fallback/{info['via']}",
                        "msg": "pywebview ausente — usei browser"}
            except Exception as e:
                return {"ok": False,
                        "msg": f"sem pywebview e webbrowser falhou: {e}",
                        "url": url}
        except Exception as e:
            return {"ok": False, "msg": f"pywebview falhou: {e}", "url": url}


# ============================================================
# CLI
# ============================================================
def _cli_verify_sk() -> int:
    print("=" * 64)
    print(f" BRN — verificação de SK (app_wallet_v3 v{__version__})")
    print("=" * 64)

    p_json = BASE_DIR / "current_wallet.json"
    p_enc = BASE_DIR / "current_wallet.enc"
    p_sub = BASE_DIR / "wallets" / "current_wallet.enc"
    if p_enc.exists():
        print(f"\n[1] current_wallet.enc: EXISTE ({p_enc.stat().st_size} bytes)")
    elif p_sub.exists():
        print(f"\n[1] wallets/current_wallet.enc: EXISTE ({p_sub.stat().st_size} bytes)")
    elif p_json.exists():
        print(f"\n[1] current_wallet.json: EXISTE ({p_json.stat().st_size} bytes)")
    else:
        print("\n[1] current_wallet.{enc,json}: AUSENTE")

    if p_enc.exists() or p_sub.exists() or p_json.exists():
        pw = (os.environ.get("BRN_WALLET_SESSION_PASS", "").strip()
              or os.environ.get("BRN_NODE_PASSWORD", "").strip())
        if not pw:
            print("    (sem senha no ambiente — não posso abrir)")
        else:
            try:
                from secure_store import load_current_wallet
                data = load_current_wallet(pw)
                if not isinstance(data, dict) or not data.get("address"):
                    print(f"    load retornou: {data!r}")
                else:
                    addr = data.get("address", "")
                    sk = data.get("private_key", "") or data.get("sk_hex", "")
                    pub = data.get("public_key", "") or data.get("pubkey", "")
                    print(f"    address : {addr}")
                    print(f"    pubkey  : {pub[:32]}{'…' if len(pub) > 32 else ''}")
                    print(f"    sk_hex  : "
                          f"{'OK (64 chars)' if len(sk) == 64 else f'len={len(sk)}'}")
                    if sk:
                        try:
                            from wallet import Wallet
                            w = Wallet(private_key_hex=sk)
                            match = (w.address == addr)
                            print(f"    derivado: {w.address}  match={match}")
                        except Exception as e:
                            print(f"    derivação: ERRO {e}")
            except Exception as e:
                print(f"    ERRO: {e}")

    vp = BASE_DIR / ".validator_sk"
    print(f"\n[2] .validator_sk: {'EXISTE' if vp.exists() else 'ausente'}")
    if vp.exists():
        try:
            content = vp.read_text(encoding="utf-8").strip()
            sk = content.split("|")[0].strip()
            if len(sk) == 64:
                from wallet import Wallet
                w = Wallet(private_key_hex=sk)
                print(f"    address : {w.address}")
                print(f"    pubkey  : {w.pub_hex[:32]}…")
            else:
                print(f"    corrompido (len={len(sk)})")
        except Exception as e:
            print(f"    ERRO: {e}")

    nip = BASE_DIR / "node_identity.enc"
    print(f"\n[3] node_identity.enc: {'EXISTE' if nip.exists() else 'ausente'}")
    if nip.exists():
        pw = (os.environ.get("BRN_NODE_PASSWORD", "").strip()
              or os.environ.get("BRN_WALLET_SESSION_PASS", "").strip())
        if not pw:
            print("    (sem senha no ambiente — não posso abrir)")
        else:
            try:
                from secure_store import load_node_identity
                data = load_node_identity(pw, str(nip))
                pub = data.get("pub", "") if isinstance(data, dict) else ""
                if pub:
                    try:
                        pid = hashlib.sha256(bytes.fromhex(pub)).hexdigest()[:16]
                    except ValueError:
                        pid = hashlib.sha256(pub.encode()).hexdigest()[:16]
                    print(f"    pub     : {pub[:32]}…")
                    print(f"    peer_id : {pid}")
                else:
                    print(f"    conteúdo inválido: {data!r}")
            except Exception as e:
                print(f"    ERRO: {e}")

    print(f"\n[4] Variáveis de ambiente:")
    for k in ("BRN_VALIDATOR_SK_HEX", "BRN_VALIDATOR_SEED",
              "BRN_WALLET_SESSION_PASS", "BRN_NODE_PASSWORD",
              "BRN_PEER_ID", "BRN_WEB_PORT", "BRN_PUBLIC_URL"):
        v = os.environ.get(k, "")
        if v:
            shown = f"{v[:8]}…(len={len(v)})" if len(v) > 12 else v
            print(f"    {k}: {shown}")
        else:
            print(f"    {k}: (vazia)")

    print("\n" + "=" * 64)
    print(" FIM")
    print("=" * 64)
    return 0


def _cli_monitor(window: bool = False) -> int:
    """[NEW v2.5.2] Abre o monitor.html."""
    api = WalletApi()
    if window:
        r = api.open_monitor(use_browser=False)
    else:
        r = api.open_monitor(use_browser=True)

    if not r.get("ok"):
        print(f"[X] {r.get('msg')}", file=sys.stderr)
        return 1

    print(f"[✓] monitor aberto via {r.get('via')}")
    print(f"    url: {r.get('url')}")
    if r.get("warning"):
        print(f"    ⚠  {r['warning']}")
    return 0


def main(argv: list | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    ap = argparse.ArgumentParser(prog="app_wallet_v3.py")
    ap.add_argument("--verify-sk", action="store_true")
    ap.add_argument("--has-wallet", action="store_true")
    ap.add_argument("--gui", action="store_true")
    ap.add_argument("--url", default=None)
    ap.add_argument("--send", nargs=2, metavar=("TO", "AMOUNT_SATS"))
    # [NEW v2.5.2]
    ap.add_argument("--monitor", action="store_true",
                    help="Abre monitor.html no browser padrão (nova aba)")
    ap.add_argument("--monitor-window", action="store_true",
                    help="Abre monitor.html em janela pywebview")
    ap.add_argument("--with-monitor", action="store_true",
                    help="Com --gui: abre wallet E monitor juntos")
    args = ap.parse_args(argv)

    if args.monitor or args.monitor_window:
        return _cli_monitor(window=args.monitor_window)

    if args.verify_sk:
        return _cli_verify_sk()
    if args.has_wallet:
        api = WalletApi()
        return 0 if api.has_wallet().get("exists") else 1
    if args.gui:
        return 0 if launch_gui(url=args.url,
                                with_monitor=args.with_monitor) else 1
    if args.send:
        api = WalletApi()
        pwd = os.environ.get("BRN_WALLET_PASSWORD", "")
        if not pwd:
            print("[X] defina BRN_WALLET_PASSWORD no ambiente para --send")
            return 1
        r = api.unlock_wallet(pwd)
        if not r.get("ok"):
            print("[X] unlock falhou:", r)
            return 1
        to, amt = args.send
        try:
            amt = int(amt)
        except ValueError:
            print("[X] AMOUNT_SATS inválido")
            return 1
        res = api.send_transaction(to, amt)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    api = WalletApi()
    print(json.dumps({
        "wallet_api": api.get_version(),
        "has_wallet": api.has_wallet(),
        "active": api.get_active_wallet(),
        "monitor": api.get_monitor_url(),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)