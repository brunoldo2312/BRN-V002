"""app_wallet_v3.py — WalletApi (pywebview) + CLI (v2.1.2)
================================================================
v2.1.2 (2026-12-10) — GERADOR DE LINK DE ACESSO:
  [NEW] generate_access_link(): gera a URL com o IP local e o PEER_ID
        para que o cliente possa acessar a carteira pelo celular.
  [KEEP] v2.1.1: Métodos de explorador e storage unificado.
================================================================
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import sys
import time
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

        w = Wallet()
        address = w.address
        priv_hex = w.priv_hex
        pubkey = w.pub_hex

        warnings: list = []
        errors: list = []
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
    def get_balance(self, address: str) -> dict:
        port = (os.environ.get("BRN_WEB_PORT")
                or os.environ.get("PORT") or "5000")
        try:
            url = f"http://127.0.0.1:{port}/api/saldo/{address}"
            with urllib.request.urlopen(url, timeout=5) as r:
                return json.loads(r.read())
        except Exception as e:
            log.debug("[WalletApi] get_balance HTTP falhou: %s", e)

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

    # ============================================================
    # ABA EXPLORAR
    # ============================================================
    def get_network_status(self) -> dict:
        port = os.environ.get("BRN_WEB_PORT") or os.environ.get("PORT") or "5000"
        try:
            url = f"http://127.0.0.1:{port}/api/chain-info"
            with urllib.request.urlopen(url, timeout=5) as r:
                return json.loads(r.read())
        except Exception as e:
            log.debug("[WalletApi] get_network_status HTTP falhou: %s", e)

        chain = _discover_chain()
        if chain is not None:
            try:
                return {
                    "height": chain.db.height(),
                    "tip_hash": chain.db.tip_hash(),
                    "cumulative_work": getattr(chain, "cumulative_work", lambda: "N/A")(),
                    "difficulty": getattr(chain.db, "get_difficulty", lambda h: "N/A")(chain.db.height()),
                    "decentralized": getattr(chain, "rede_descentralizada", False),
                }
            except Exception as e:
                return {"error": str(e)}
        return {"error": "sem conexão com a rede"}

    def get_recent_blocks(self, limite: int = 10) -> dict:
        port = os.environ.get("BRN_WEB_PORT") or os.environ.get("PORT") or "5000"
        try:
            url = f"http://127.0.0.1:{port}/api/recent-blocks?limit={limite}"
            with urllib.request.urlopen(url, timeout=5) as r:
                return {"success": True, "blocks": json.loads(r.read())}
        except Exception as e:
            log.debug("[WalletApi] get_recent_blocks HTTP falhou: %s", e)

        chain = _discover_chain()
        if chain is not None:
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
                            "validators_sig": b.get("validators_sig", [])
                        })
                blocos.reverse()
                return {"success": True, "blocks": blocos}
            except Exception as e:
                return {"success": False, "error": str(e)}
        return {"success": False, "error": "sem chain e sem HTTP"}

    # ============================================================
    # [NEW] GERADOR DE LINK DE ACESSO
    # ============================================================
    def generate_access_link(self) -> dict:
        """Gera o link HTTP com o IP local e o PEER_ID para acesso externo."""
        try:
            # Pega o IP local
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(('8.8.8.8', 80))
                ip = s.getsockname()[0]
            except Exception:
                ip = '127.0.0.1'
            finally:
                s.close()

            port = os.environ.get("BRN_WEB_PORT", "5000")
            peer_id = os.environ.get("BRN_PEER_ID", "")

            if peer_id:
                url = f"http://{ip}:{port}/wallet/{peer_id}"
            else:
                url = f"http://{ip}:{port}/wallet"

            return {"ok": True, "url": url, "ip": ip, "port": port, "peer_id": peer_id}
        except Exception as e:
            return {"ok": False, "msg": str(e)}

    # ---------------- utilitários ----------------
    def get_peer_id(self) -> str:
        return os.environ.get("BRN_PEER_ID", "")

    def get_version(self) -> dict:
        return {
            "app": "app_wallet_v3",
            "version": "2.1.2",
            "storage": "current_wallet.json (secure_store)",
            "chain_injected": _discover_chain() is not None,
        }


# ============================================================
# CLI (mantido igual)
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
    args = ap.parse_args(argv)

    if args.verify_sk:
        return _cli_verify_sk()
    if args.has_wallet:
        return 0 if (BASE_DIR / "current_wallet.json").exists() else 1

    api = WalletApi()
    print(json.dumps({
        "wallet_api": api.get_version(),
        "has_wallet": api.has_wallet(),
        "active": api.get_active_wallet(),
    }, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)