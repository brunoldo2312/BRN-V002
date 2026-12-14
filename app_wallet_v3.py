"""app_wallet_v3.py — WalletApi (pywebview) + CLI (v2.1.1)
================================================================
v2.1.1 (2026-12-10) — RESTAURAÇÃO DOS MÉTODOS DE EXPLORADOR:
  [FIX] Reintegrados os métodos get_network_status() e get_recent_blocks()
        que estavam na v2.1.0, mas sumiram na v2.0.1.
  [KEEP] v2.0.1: _install_sk_on_chain() verifica o _local_validator_sk
        para evitar falso positivo do sk_installed=True.
  [KEEP] v2.0.0: storage unificado com server.py via secure_store.
================================================================
"""
from __future__ import annotations

import argparse
import json
import logging
import os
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

        # [FIX v2.0.1] Confirma que ficou instalada.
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

    # ---------------- detecção ----------------
    def has_wallet(self) -> dict:
        """{"exists": bool, "path": str, "source": str}"""
        p = BASE_DIR / "current_wallet.json"
        exists = p.exists()
        return {
            "exists": exists,
            "path": str(p) if exists else "",
            "source": "current_wallet.json",
        }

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
        """Gera nova carteira. Se password, salva em current_wallet.json."""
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

        log.info("[WalletApi] generate_wallet addr=%s… saved=%s sk_ok=%s",
                 address[:16], saved, sk_ok)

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
        """Salva carteira em current_wallet.json via secure_store."""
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
        """Desbloqueia carteira de current_wallet.json via secure_store."""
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

        # Deriva pubkey e checa coerência address×sk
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
        """Esquece a carteira ativa (não apaga current_wallet.json)."""
        self._clear_active()
        return {"ok": True}

    # ---------------- saldo (via HTTP do server.py, fallback local) ----------------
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
    # ABA EXPLORAR — Métodos restaurados da v2.1.0
    # ============================================================
    def get_network_status(self) -> dict:
        """Retorna altura, work, dificuldade e status da rede."""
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
        """Retorna os últimos N blocos da cadeia."""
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

    # ---------------- utilitários ----------------
    def get_peer_id(self) -> str:
        return os.environ.get("BRN_PEER_ID", "")

    def get_version(self) -> dict:
        return {
            "app": "app_wallet_v3",
            "version": "2.1.1",
            "storage": "current_wallet.json (secure_store)",
            "chain_injected": _discover_chain() is not None,
        }


# ============================================================
# CLI: --verify-sk
# ============================================================
def _cli_verify_sk() -> int:
    """Diagnóstico da SK em current_wallet.json e .validator_sk."""
    print("=" * 64)
    print(" BRN — verificação de SK")
    print("=" * 64)

    # 1) current_wallet.json
    p = BASE_DIR / "current_wallet.json"
    print(f"\n[1] current_wallet.json: {'EXISTE' if p.exists() else 'AUSENTE'}")
    if p.exists():
        pw = (os.environ.get("BRN_WALLET_SESSION_PASS", "").strip()
              or os.environ.get("BRN_NODE_PASSWORD", "").strip())
        if not pw:
            print("    (sem senha no ambiente — não posso abrir)")
        else:
            try:
                from secure_store import load_current_wallet
                data = load_current_wallet(pw)
                if not isinstance(data, dict):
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
        import hashlib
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
              "BRN_PEER_ID", "BRN_WEB_PORT"):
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
                    help="diagnóstico da SK em current_wallet.json e .validator_sk")
    ap.add_argument("--has-wallet", action="store_true",
                    help="retorna 0 se current_wallet.json existe, 1 caso contrário")
    args = ap.parse_args(argv)

    if args.verify_sk:
        return _cli_verify_sk()

    if args.has_wallet:
        return 0 if (BASE_DIR / "current_wallet.json").exists() else 1

    # Modo teste básico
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
