"""app_wallet_v3.py — WalletApi (pywebview) + CLI (v2.5.0)
================================================================
v2.5.0 (2026-12-16) — FUSÃO COMPLETA v2.1.1 + v2.4.0:
  Preserva TODAS as funções de ambas as versões:
  [KEEP v2.1.1] _cli_verify_sk() detalhado (lê .enc/.json/.validator_sk/
                node_identity.enc e deriva pubkey/address)
  [KEEP v2.1.1] save_wallet() original (payload dict completo)
  [KEEP v2.1.1] get_network_status()/get_recent_blocks() (HTTP + fallback local)
  [KEEP v2.1.1] get_balance() (HTTP + fallback db.get_utxos)
  [KEEP v2.1.1] unlock_wallet() com warnings/errors estruturados
  [NEW v2.4.0] __version__ = "2.5.0" no topo
  [NEW v2.4.0] launch_gui() (module-level, para main.py abrir pywebview)
  [NEW v2.4.0] import_wallet(password, sk_hex) — importar chave privada
  [NEW v2.4.0] has_wallet() verifica .enc E .json; retorna source
  [NEW v2.4.0] generate_wallet() só ok=True se secure_store salvar
  [NEW v2.4.0] send_transaction(to, sats, fee=0)
  [NEW v2.4.0] _build_and_submit_tx_local() (fallback sem HTTP)
  [NEW v2.4.0] get_utxos() com flag spendable
  [NEW v2.4.0] estimate_fee() baseado na mempool
  [NEW v2.4.0] get_transactions() (histórico com direction/net_sats)
  [NEW v2.4.0] validate_address() (bech32 best-effort)
  [NEW v2.4.0] get_receive_address() (QR payload brn:<addr>)
  [NEW v2.4.0] get_status() (snapshot completo)
  [NEW v2.4.0] get_mempool_size(), get_peers_count()
  [NEW v2.4.0] generate_access_link() (BRN_PUBLIC_URL + IP local)
  [NEW v2.4.0] CLI args: --gui, --url, --send
================================================================
"""
from __future__ import annotations

__version__ = "2.5.0"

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
from pathlib import Path

log = logging.getLogger("app_wallet_v3")

BASE_DIR = Path(__file__).resolve().parent

# Chain global — pode ser injetada por main.py:set_chain(chain)
_chain = None

# Carteira ativa em memória (após unlock bem-sucedido)
_active_wallet: dict = {}  # {"address", "pubkey", "priv_hex"}


# ============================================================
# Injeção / descoberta de chain
# ============================================================
def set_chain(chain) -> None:
    """main.py chama isso antes de instanciar WalletApi()."""
    global _chain
    _chain = chain


def _discover_chain():
    """Retorna a chain: primeiro via set_chain(), depois via server._chain."""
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
    """Instala a SK no chain. Retorna (ok, err_msg)."""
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

        # [v2.0.1] Confirma que ficou instalada.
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
    """Retorna (pubkey_hex, address) derivados de sk_hex."""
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
    """Descobre o IP local — Tailscale > hostname > UDP 8.8.8.8."""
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
    """GET em 127.0.0.1:<porta><path>. Retorna dict; em falha adiciona
    '_http_failed': True."""
    try:
        url = f"http://127.0.0.1:{_web_port()}{path}"
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": str(e), "_http_failed": True}


def _http_post(path: str, payload: dict, timeout: float = 10.0) -> dict:
    """POST JSON em 127.0.0.1:<porta><path>."""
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
# Launcher da GUI nativa (pywebview) — v2.4.0
# ============================================================
def launch_gui(chain=None, url: str | None = None,
               title: str = "BRN Wallet",
               width: int = 1280, height: int = 860) -> bool:
    """Sobe a janela nativa do pywebview apontando para /wallet.

    NÃO é chamada automaticamente — main.py decide quando abrir.
    Retorna True se a janela abriu normalmente, False se falhou.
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
    try:
        webview.create_window(title, gui_url,
                              js_api=api, width=width, height=height)
        webview.start()
        return True
    except Exception as e:
        log.error("[launch_gui] falhou: %s", e)
        return False


# ============================================================
# WalletApi — exposta via pywebview.js_api
# ============================================================
class WalletApi:
    """API JS exposta via pywebview.js_api.
    TODOS os métodos que tocam em disco delegam para secure_store.
    """

    def __init__(self, chain=None):
        if chain is not None:
            set_chain(chain)
        self.chain = _discover_chain()
        log.info("[WalletApi] instanciada (chain=%s)",
                 "OK" if self.chain is not None else "ausente")

    # ---------------- helpers internos ----------------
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
        """Retorna dict de erro se a carteira não está desbloqueada, senão None."""
        if not _active_wallet.get("address"):
            return {"ok": False, "msg": "carteira bloqueada — desbloqueie primeiro"}
        if not _active_wallet.get("priv_hex"):
            return {"ok": False,
                    "msg": "SK não disponível em memória — re-desbloqueie"}
        return None

    def _backup_current_wallet(self) -> str:
        """Copia current_wallet.json para .bak.<timestamp> se existir."""
        p = BASE_DIR / "current_wallet.json"
        if not p.exists():
            return ""
        try:
            bak = BASE_DIR / f"current_wallet.json.bak.{int(time.time())}"
            bak.write_bytes(p.read_bytes())
            return str(bak)
        except Exception as e:
            log.warning("[WalletApi] backup falhou: %s", e)
            return ""

    # ---------------- detecção (vê .enc E .json) ----------------
    def has_wallet(self) -> dict:
        """Verifica existência de .enc ou .json.

        [v2.4.0] Retorna source correto ("current_wallet.enc" ou ".json").
        """
        enc_file = BASE_DIR / "current_wallet.enc"
        json_file = BASE_DIR / "current_wallet.json"
        if enc_file.exists():
            return {
                "exists": True,
                "path": str(enc_file),
                "source": "current_wallet.enc",
            }
        if json_file.exists():
            return {
                "exists": True,
                "path": str(json_file),
                "source": "current_wallet.json",
            }
        return {"exists": False, "path": "", "source": "none"}

    def get_active_wallet(self) -> dict:
        """{"ok": bool, "address": str, "pubkey": str}"""
        if _active_wallet.get("address"):
            return {
                "ok": True,
                "address": _active_wallet["address"],
                "pubkey": _active_wallet.get("pubkey", ""),
            }
        return {"ok": False, "address": "", "pubkey": ""}

    # ---------------- geração ----------------
    def generate_wallet(self, password: str = "") -> dict:
        """Gera nova carteira. Se password, salva via secure_store.

        [v2.4.0] Retorna ok=False se secure_store falhar ao salvar.
        Antes retornava ok=True sempre, causando "carteira sumiu no F5".
        """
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

        # Backup antes de sobrescrever
        backup_path = self._backup_current_wallet()
        if backup_path:
            warnings.append(f"carteira anterior salva em {backup_path}")

        w = Wallet()
        address = w.address
        priv_hex = w.priv_hex
        pubkey = w.pub_hex
        saved = False

        if password:
            ss = self._ss()
            if ss is None:
                warnings.append("secure_store indisponível — carteira NÃO salva")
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
                        warnings.append(f"save_current_wallet: {r}")
                except Exception as e:
                    warnings.append(f"save_current_wallet exception: {e}")
        else:
            warnings.append("sem senha — carteira volátil (não salva em disco)")

        sk_ok, sk_err = _install_sk_on_chain(priv_hex)
        if not sk_ok:
            errors.append(f"sk_install: {sk_err}")
        else:
            self._set_active(address, pubkey, priv_hex)

        # [v2.4.0] Só ok=True se realmente salvou (ou se senha vazia)
        is_success = saved if password else True

        log.info("[WalletApi] generate_wallet addr=%s… saved=%s sk_ok=%s",
                 address[:16], saved, sk_ok)

        return {
            "ok": is_success,
            "address": address,
            "private_key": priv_hex,
            "public_key": pubkey,
            "saved": saved,
            "sk_installed": sk_ok,
            "msg": ("Carteira salva com sucesso." if saved
                    else (warnings[0] if warnings else "Erro ao salvar")),
            "warnings": warnings,
            "errors": errors,
        }

    # ---------------- importação ----------------
    def import_wallet(self, password: str, private_key_hex: str) -> dict:
        """[v2.4.0] Importa uma carteira existente colando a chave privada."""
        if not password or len(password) < 8:
            return {"ok": False,
                    "msg": "A senha deve ter pelo menos 8 caracteres."}
        sk_hex = (private_key_hex or "").strip()
        if not sk_hex or len(sk_hex) != 64:
            return {"ok": False,
                    "msg": "Chave privada inválida (deve ter 64 caracteres hex)."}
        try:
            int(sk_hex, 16)
        except ValueError:
            return {"ok": False,
                    "msg": "A chave privada contém caracteres não-hexadecimais."}

        try:
            from wallet import Wallet
            w = Wallet(private_key_hex=sk_hex)
            address = w.address
            pubkey = w.pub_hex
        except Exception as e:
            return {"ok": False,
                    "msg": f"Erro ao derivar endereço da chave: {e}"}

        ss = self._ss()
        if ss is None:
            return {"ok": False, "msg": "secure_store indisponível"}

        try:
            r = ss.save_current_wallet(password, {
                "address": address,
                "private_key": sk_hex,
                "public_key": pubkey,
            })
            if r is None or (isinstance(r, dict) and r.get("ok", False)):
                sk_ok, _ = _install_sk_on_chain(sk_hex)
                if sk_ok:
                    self._set_active(address, pubkey, sk_hex)
                log.info("[WalletApi] import_wallet addr=%s… sk_ok=%s",
                         address[:16], sk_ok)
                return {"ok": True, "address": address,
                        "sk_installed": sk_ok,
                        "msg": "Carteira importada e salva com sucesso!"}
            return {"ok": False, "msg": f"Falha ao salvar: {r}"}
        except Exception as e:
            return {"ok": False, "msg": f"Erro ao salvar: {e}"}

    # ---------------- save / load ----------------
    def save_wallet(self, password: str, data: dict) -> dict:
        """Salva carteira via secure_store.

        [KEEP v2.1.1] Mantém payload dict completo (address, private_key,
        public_key). Aceita também sk_hex/pubkey.
        """
        ss = self._ss()
        if ss is None:
            return {"ok": False, "msg": "secure_store indisponível",
                    "sk_installed": False, "warnings": [], "errors": []}
        if not password:
            return {"ok": False, "msg": "senha vazia",
                    "sk_installed": False, "warnings": [], "errors": []}
        if not isinstance(data, dict) or not data.get("address"):
            return {"ok": False, "msg": "data inválido (sem address)",
                    "sk_installed": False, "warnings": [], "errors": []}

        payload = {
            "address": data.get("address"),
            "private_key": data.get("private_key") or data.get("sk_hex", ""),
            "public_key": data.get("public_key") or data.get("pubkey", ""),
        }
        try:
            r = ss.save_current_wallet(password, payload)
        except Exception as e:
            return {"ok": False, "msg": f"save exception: {e}",
                    "sk_installed": False, "warnings": [], "errors": []}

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

        log.info("[WalletApi] save_wallet addr=%s… saved=%s sk_ok=%s",
                 str(payload["address"])[:16], ok, sk_ok)

        return {
            "ok": ok,
            "address": payload["address"],
            "sk_installed": sk_ok,
            "warnings": warnings,
            "errors": errors,
        }

    def unlock_wallet(self, password: str) -> dict:
        """Desbloqueia carteira via secure_store.

        [KEEP v2.1.1] warnings/errors estruturados + derivação + checagem.
        """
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

        # Deriva pubkey e checa coerência address×sk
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

        # Aviso (não erro) se a carteira ainda não tem UTXOs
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
        """Esquece a carteira ativa (não apaga current_wallet)."""
        self._clear_active()
        return {"ok": True}

    # ---------------- saldo (HTTP + fallback local) ----------------
    def get_balance(self, address: str = "") -> dict:
        """[KEEP v2.1.1] HTTP /api/saldo/<addr> → fallback db.get_utxos."""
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

    # ---------------- UTXOs ----------------
    def get_utxos(self, address: str = "") -> dict:
        """[v2.4.0] Lista UTXOs individuais com flag spendable."""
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

    # ---------------- estimativa de taxa ----------------
    def estimate_fee(self) -> dict:
        """[v2.4.0] Sugere taxa baseada no tamanho da mempool.

        Regras (mínimo de 1000 sats):
          mempool   0–9   -> 1.000 sats
          mempool  10–49  -> 2.000 sats
          mempool  50–199 -> 5.000 sats
          mempool 200+    -> 10.000 sats
        """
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

    # ---------------- status auxiliares ----------------
    def get_mempool_size(self) -> dict:
        """[v2.4.0] Tamanho atual da mempool."""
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
        """[v2.4.0] Contagem de peers ativos."""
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

    # ============================================================
    # ENVIO — send_transaction (v2.4.0)
    # ============================================================
    def send_transaction(self, to_address: str, amount_sats: int,
                          fee_sats: int = 0) -> dict:
        """Envia BRN. Requer carteira desbloqueada.

        Estratégia:
          1) HTTP POST /api/transfer (o server assina com a SK já instalada
             via _install_sk_on_chain). Caminho normal.
          2) Fallback: chain.create_transfer() se existir.
          3) Fallback final: monta tx manual com get_utxos + Wallet.sign.
        """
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

        # Sanidade: saldo suficiente?
        bal = self.get_balance(from_addr)
        available = (int(bal.get("balance_sats") or
                         bal.get("balance_brn", 0) * 1e8)
                     if bal.get("success") else 0)
        if available and available < (amount_sats + fee_sats):
            return {"ok": False,
                    "msg": f"saldo insuficiente: {available} sats "
                           f"< {amount_sats + fee_sats} sats (amount+fee)"}

        # ---- Caminho 1: HTTP /api/transfer ----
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

        # ---- Caminho 2: chain.create_transfer ----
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

        # ---- Caminho 3: monta manualmente ----
        return self._build_and_submit_tx_local(from_addr, to_address,
                                                amount_sats, fee_sats)

    def _build_and_submit_tx_local(self, from_addr: str, to_addr: str,
                                    amount_sats: int, fee_sats: int) -> dict:
        """[v2.4.0] Fallback: monta tx com UTXOs locais e tenta assinar."""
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

            # Tenta assinar via Wallet ANTES de calcular txid final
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

            # Recalcula txid APÓS assinatura (se ainda não existir)
            if "txid" not in tx or not tx.get("txid"):
                tx["txid"] = hashlib.sha256(
                    json.dumps(tx, sort_keys=True).encode()
                ).hexdigest()

            # Submete via chain.add_mempool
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

    # ============================================================
    # HISTÓRICO — get_transactions (v2.4.0)
    # ============================================================
    def get_transactions(self, address: str = "", limit: int = 100) -> dict:
        """Histórico de txs (confirmadas + mempool)."""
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

        # Fallback HTTP
        r = _http_get(f"/api/minhas-txs?address={address}&limit={limit}")
        if not r.get("_http_failed"):
            return {"ok": True, "address": address,
                    "txs": r.get("txs") or r}
        return {"ok": False, "msg": "sem chain e sem HTTP", "txs": []}

    # ============================================================
    # VALIDAÇÃO E RECEBIMENTO (v2.4.0)
    # ============================================================
    def validate_address(self, address: str) -> dict:
        """Valida endereço bech32 do BRN (best-effort)."""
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

        # Tenta cada assinatura conhecida do módulo bech32 do projeto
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

        # Tenta decode(hrp, addr) — assinatura alternativa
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
        """[v2.4.0] Endereço para receber BRN + payload de QR."""
        if not _active_wallet.get("address"):
            p = BASE_DIR / "current_wallet.json"
            if p.exists():
                return {"ok": False,
                        "msg": "carteira existe mas está bloqueada — desbloqueie",
                        "address": "", "qr_payload": ""}
            return {"ok": False, "msg": "nenhuma carteira ativa",
                    "address": "", "qr_payload": ""}
        addr = _active_wallet["address"]
        return {"ok": True, "address": addr,
                "qr_payload": f"brn:{addr}", "network": "brn"}

    # ---------------- status snapshot ----------------
    def get_status(self) -> dict:
        """[v2.4.0] Snapshot: altura, peers, mempool, saldo, versão."""
        return {
            "network": self.get_network_status(),
            "peers": self.get_peers_count(),
            "mempool": self.get_mempool_size(),
            "balance": self.get_balance(),
            "active": self.get_active_wallet(),
            "version": self.get_version(),
        }

    # ============================================================
    # ABA EXPLORAR — Métodos restaurados (KEEP v2.1.1)
    # ============================================================
    def get_network_status(self) -> dict:
        """[KEEP v2.1.1] Altura, work, dificuldade e status da rede."""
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
        """[KEEP v2.1.1] Últimos N blocos (HTTP + fallback local)."""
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

    # ============================================================
    # GERADOR DE LINK DE ACESSO (v2.4.0)
    # ============================================================
    def generate_access_link(self) -> dict:
        """[v2.4.0] URL HTTP com IP local e PEER_ID para acesso externo.

        Se BRN_PUBLIC_URL estiver setado (túnel Cloudflare/Ngrok), usa
        ele — permite acesso via 3G. Caso contrário, retorna IP local
        (Tailscale > hostname > UDP 8.8.8.8).
        """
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

    # ---------------- utilitários ----------------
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
# CLI: --verify-sk (KEEP v2.1.1 — completo e detalhado)
# ============================================================
def _cli_verify_sk() -> int:
    """Diagnóstico da SK em current_wallet.{enc,json} e .validator_sk."""
    print("=" * 64)
    print(f" BRN — verificação de SK (app_wallet_v3 v{__version__})")
    print("=" * 64)

    # 1) current_wallet.json / .enc
    p_json = BASE_DIR / "current_wallet.json"
    p_enc = BASE_DIR / "current_wallet.enc"
    if p_enc.exists():
        print(f"\n[1] current_wallet.enc: EXISTE ({p_enc.stat().st_size} bytes)")
    elif p_json.exists():
        print(f"\n[1] current_wallet.json: EXISTE ({p_json.stat().st_size} bytes)")
    else:
        print("\n[1] current_wallet.{enc,json}: AUSENTE")

    if p_enc.exists() or p_json.exists():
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

    # 2) .validator_sk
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

    # 3) node_identity.enc (peer_id)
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

    # 4) env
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


# ============================================================
# main / entrypoint
# ============================================================
def main(argv: list | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    ap = argparse.ArgumentParser(prog="app_wallet_v3.py")
    ap.add_argument("--verify-sk", action="store_true",
                    help="diagnóstico da SK em current_wallet.{enc,json} e .validator_sk")
    ap.add_argument("--has-wallet", action="store_true",
                    help="retorna 0 se current_wallet.{enc,json} existe, 1 caso contrário")
    ap.add_argument("--gui", action="store_true",
                    help="abre a janela pywebview (WalletApi + /wallet)")
    ap.add_argument("--url", default=None,
                    help="URL para carregar na janela GUI (default: /wallet)")
    ap.add_argument("--send", nargs=2, metavar=("TO", "AMOUNT_SATS"),
                    help="envia BRN (requer carteira desbloqueada)")
    args = ap.parse_args(argv)

    if args.verify_sk:
        return _cli_verify_sk()

    if args.has_wallet:
        api = WalletApi()
        return 0 if api.has_wallet().get("exists") else 1

    if args.gui:
        return 0 if launch_gui(url=args.url) else 1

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

    # Modo teste básico (imprime snapshot)
    api = WalletApi()
    print(json.dumps({
        "wallet_api": api.get_version(),
        "has_wallet": api.has_wallet(),
        "active": api.get_active_wallet(),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
