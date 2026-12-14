"""app_wallet_v3.py — WalletApi (pywebview) + CLI (v2.2.1)
================================================================
v2.2.1 (2026-12-13) — FIX DE SINTAXE + ROBUSTEZ:
  [FIX] Indentação de get_receive_address (estava com 10 espaços).
  [FIX] _build_and_submit_tx_local recalcula txid APÓS assinar
        (antes podia retornar txid da tx não-assinada).
  [FIX] validate_address tenta múltiplas assinaturas de bech32
        (decode / decode_address / bech32_decode / decode_hrp_data).
  [KEEP] Tudo do v2.2.0.
v2.2.0 (2026-12-13) — CARTEIRA COMPLETA:
  [NEW] send_transaction()      -> assina/submete tx para a mempool
  [NEW] get_transactions()      -> histórico via db.get_txs_for_address()
  [NEW] get_utxos()             -> UTXOs individuais + spendable flag
  [NEW] estimate_fee()          -> sugestão de taxa baseada na mempool
  [NEW] validate_address()      -> bech32 check
  [NEW] get_receive_address()   -> address + QR payload (brn:...)
  [NEW] get_mempool_size(), get_peers_count(), get_status()
  [NEW] launch_gui()            -> cria janela pywebview com WalletApi
  [NEW] _get_local_ip()         -> Tailscale -> hostname -> UDP 8.8.8.8
  [NEW] _http_get/_http_post    -> helpers reusáveis
  [FIX] get_network_status()    -> difficulty via block (db não tem get_difficulty)
  [FIX] generate_access_link()  -> não depende mais só de 8.8.8.8
  [FIX] unlock_wallet()         -> avisa (não falha) se address não tem UTXOs
  [FIX] generate_wallet()       -> backup .bak antes de sobrescrever
  [KEEP] v2.1.2: explorador, storage unificado, CLI
================================================================
"""
from __future__ import annotations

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
    """Descobre o IP local — Tailscale primeiro, hostname depois, UDP 8.8.8.8 como último recurso."""
    # 1) Tailscale
    try:
        from auto_discovery import get_tailscale_peers
        peers = get_tailscale_peers() or []
        for p in peers:
            ip = str(p).split(":")[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    # 2) hostname (funciona em LAN e Tailscale)
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    # 3) UDP trick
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
    """GET em 127.0.0.1:<BRN_WEB_PORT><path>. Retorna dict; em falha
    adiciona '_http_failed': True."""
    try:
        url = f"http://127.0.0.1:{_web_port()}{path}"
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": str(e), "_http_failed": True}


def _http_post(path: str, payload: dict, timeout: float = 10.0) -> dict:
    """POST JSON em 127.0.0.1:<BRN_WEB_PORT><path>."""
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
# Launcher da GUI nativa (pywebview)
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
    """API JS exposta via pywebview.js_api."""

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
        """Copia current_wallet.json para .bak.<timestamp> se existir.
        Retorna o caminho do backup (ou '' se não havia nada a salvar)."""
        p = BASE_DIR / "current_wallet.json"
        if not p.exists():
            return ""
        try:
            bak = BASE_DIR / f"current_wallet.json.bak.{int(time.time())}"
            bak.write_bytes(p.read_bytes())
            log.info("[WalletApi] backup: %s", bak.name)
            return str(bak)
        except Exception as e:
            log.warning("[WalletApi] backup falhou: %s", e)
            return ""

    # ---------------- detecção ----------------
    def has_wallet(self) -> dict:
        p = BASE_DIR / "current_wallet.json"
        exists = p.exists()
        return {
            "exists": exists,
            "path": str(p) if exists else "",
            "source": "current_wallet.json",
        }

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
                "sk_installed": False, "warnings": [], "errors": [],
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

        return {
            "ok": True,
            "address": address,
            "private_key": priv_hex,
            "public_key": pubkey,
            "saved": saved,
            "sk_installed": sk_ok,
            "warnings": warnings,
            "errors": errors,
        }

    # ---------------- save / load ----------------
    def save_wallet(self, password: str, data: dict) -> dict:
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

        return {
            "ok": ok,
            "address": payload["address"],
            "sk_installed": sk_ok,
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
            errors.append("arquivo current_wallet.json sem private_key")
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
                    f"current_wallet.json corrompido ou senha errada"
                )
        except Exception as e:
            errors.append(f"derivação de pubkey/address: {e}")

        sk_ok, sk_err = _install_sk_on_chain(sk_hex)
        if not sk_ok:
            errors.append(f"sk_install: {sk_err}")
        else:
            self._set_active(address, pubkey, sk_hex)

        # Aviso (não erro) se a carteira ainda não tem saldo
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

    # ---------------- saldo / UTXOs ----------------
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
        """Lista UTXOs individuais com flag spendable (não gastos na mempool)."""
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
        """Sugere taxa baseada no tamanho da mempool.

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

    def get_mempool_size(self) -> dict:
        """Tamanho atual da mempool."""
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
        """Contagem de peers ativos."""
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
    # ENVIO — send_transaction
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
        available = int(bal.get("balance_sats") or bal.get("balance_brn", 0) * 1e8) \
            if bal.get("success") else 0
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
            return {"ok": False, "msg": r.get("error") or r.get("msg") or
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
        """Fallback: monta tx com UTXOs locais e tenta assinar via Wallet."""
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
    # HISTÓRICO — get_transactions
    # ============================================================
    def get_transactions(self, address: str = "", limit: int = 100) -> dict:
        """Histórico de txs (confirmadas + mempool) via db.get_txs_for_address()."""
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
    # VALIDAÇÃO E RECEBIMENTO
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

        # Sem assinatura reconhecida: aceita após checagem básica
        return {"valid": True, "reason": "verificação bech32 indisponível"}

    def get_receive_address(self) -> dict:
        """Endereço para receber BRN + payload de QR."""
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

    def get_status(self) -> dict:
        """Snapshot: altura, peers, mempool, saldo, versão."""
        return {
            "network": self.get_network_status(),
            "peers": self.get_peers_count(),
            "mempool": self.get_mempool_size(),
            "balance": self.get_balance(),
            "active": self.get_active_wallet(),
            "version": self.get_version(),
        }

    # ============================================================
    # ABA EXPLORAR
    # ============================================================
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

    # ============================================================
    # GERADOR DE LINK DE ACESSO
    # ============================================================
    def generate_access_link(self) -> dict:
        """Gera URL HTTP com IP local e PEER_ID para acesso externo."""
        try:
            ip = _get_local_ip()
            port = _web_port()
            peer_id = os.environ.get("BRN_PEER_ID", "")

            if peer_id:
                url = f"http://{ip}:{port}/wallet/{peer_id}"
            else:
                url = f"http://{ip}:{port}/wallet"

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
            "version": "2.2.1",
            "storage": "current_wallet.json (secure_store)",
            "chain_injected": _discover_chain() is not None,
        }


# ============================================================
# CLI
# ============================================================
def _cli_verify_sk() -> int:
    print("=" * 64)
    print(" BRN — verificação de SK")
    print("=" * 64)
    p = BASE_DIR / "current_wallet.json"
    print(f"\n[1] current_wallet.json: {'EXISTE' if p.exists() else 'AUSENTE'}")
    vp = BASE_DIR / ".validator_sk"
    print(f"\n[2] .validator_sk: {'EXISTE' if vp.exists() else 'ausente'}")
    nip = BASE_DIR / "node_identity.enc"
    print(f"\n[3] node_identity.enc: {'EXISTE' if nip.exists() else 'ausente'}")
    print("\n" + "=" * 64)
    return 0


def main(argv: list | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    ap = argparse.ArgumentParser(prog="app_wallet_v3.py")
    ap.add_argument("--verify-sk", action="store_true")
    ap.add_argument("--has-wallet", action="store_true")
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
        return 0 if (BASE_DIR / "current_wallet.json").exists() else 1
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

    api = WalletApi()
    print(json.dumps({
        "wallet_api": api.get_version(),
        "has_wallet": api.has_wallet(),
        "active": api.get_active_wallet(),
        "status": api.get_status(),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
