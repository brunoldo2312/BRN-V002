# -*- coding: utf-8 -*-
"""
app_wallet_v4.py — WalletApi com Múltiplas Carteiras + Exportação/Importação
================================================================================
v4.0.0 (2026-12-17) — COMPATÍVEL COM main.py v13.9.27
================================================================================
[NOVO] Gerenciamento de lista de carteiras (vários endereços salvos)
[NOVO] export_wallets_archive() — exporta TODOS os endereços em arquivo .brnwallets criptografado
[NOVO] import_wallets_archive() — importa lote de endereços do arquivo, sem duplicatas
[NOVO] rename_wallet() — dá nome/rótulo aos endereços
[NOVO] remove_wallet() — remove carteira da lista
[NOVO] set_active_wallet_by_address() — alterna qual carteira está ativa
[NOVO] list_all_wallets() — retorna todas as carteiras salvas

[COMPATÍVEL] ✅ launch_gui() — assinatura idêntica para main.py v13.9.27
[COMPATÍVEL] ✅ set_chain() / _discover_chain() — injeção de chain inalterada
[COMPATÍVEL] ✅ Todos os métodos originais mantidos (unlock, send, txs, rede, peers, etc.)
[COMPATÍVEL] ✅ secure_store — compatível com current_wallet.enc
[SEGURANÇA] Arquivo de exportação criptografado com AES-GCM + PBKDF2
================================================================================
"""
from __future__ import annotations

__version__ = "4.0.0"

import argparse
import copy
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
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("app_wallet_v4")

BASE_DIR = Path(__file__).resolve().parent

# Chain global — pode ser injetada por main.py:set_chain(chain)
_chain = None

# Carteira ativa em memória (após unlock bem-sucedido)
_active_wallet: dict = {}  # {"address", "pubkey", "priv_hex", "name"}

# Lista de todas as carteiras carregadas
_all_wallets_list: List[Dict[str, str]] = []


# ============================================================
# Injeção / descoberta de chain — COMPATÍVEL com main.py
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
    """Descobre o IP local — compatível com main.py."""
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
    """GET em 127.0.0.1:<porta><path>."""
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
# Criptografia de Arquivos de Exportação (AES-GCM)
# ============================================================
def _derive_key(password: str, salt: bytes) -> bytes:
    """Deriva chave AES a partir de senha + salt usando PBKDF2."""
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100_000, dklen=32)


def _encrypt_data(data: dict, password: str) -> Tuple[Optional[bytes], Optional[str]]:
    """Criptografa dicionário → arquivo .brnwallets"""
    try:
        import os
        salt = os.urandom(16)
        nonce = os.urandom(12)
    except Exception as e:
        return None, f"falha ao gerar aleatório: {e}"

    key = _derive_key(password, salt)
    plaintext = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf-8')

    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)
        return salt + nonce + ciphertext, None
    except ImportError:
        return None, "módulo 'cryptography' não encontrado — instale com: pip install cryptography"
    except Exception as e:
        return None, f"falha na criptografia: {e}"


def _decrypt_data(encrypted: bytes, password: str) -> Tuple[Optional[dict], Optional[str]]:
    """Descriptografa bytes → dicionário."""
    if len(encrypted) < 16 + 12 + 16:
        return None, "arquivo corrompido ou formato inválido"

    salt = encrypted[:16]
    nonce = encrypted[16:28]
    ciphertext_with_tag = encrypted[28:]

    key = _derive_key(password, salt)

    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aesgcm = AESGCM(key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
            return json.loads(plaintext.decode('utf-8')), None
        except Exception:
            return None, "senha incorreta ou arquivo corrompido"
    except ImportError:
        return None, "módulo 'cryptography' não encontrado — instale com: pip install cryptography"
    except Exception as e:
        return None, f"falha na descriptografia: {e}"


# ============================================================
# Launcher da GUI nativa — COMPATÍVEL com main.py v13.9.27
# ============================================================
def launch_gui(chain=None, url: str | None = None,
               title: str = "BRN Wallet",
               width: int = 1280, height: int = 860) -> bool:
    """Sobe a janela nativa do pywebview. Chamado por main.py."""
    try:
        import webview  # type: ignore
    except ImportError:
        log.error("[launch_gui] pywebview não instalado (pip install pywebview)")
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
# WalletApi — Núcleo Principal
# ============================================================
class WalletApi:
    """API JS exposta via pywebview.js_api.

    === NOVAS FUNÇÕES v4.0.0 ===
    list_all_wallets()           — lista todos os endereços salvos
    set_active_wallet_by_address() — alterna carteira ativa
    rename_wallet()              — dá nome/rótulo a um endereço
    remove_wallet()              — remove endereço da lista
    export_wallets_archive()     — exporta TODOS os endereços em arquivo .brnwallets
    import_wallets_archive()     — importa lote de endereços do arquivo
    """

    def __init__(self, chain=None):
        if chain is not None:
            set_chain(chain)
        self.chain = _discover_chain()
        log.info("[WalletApi v4] instanciada (chain=%s)",
                 "OK" if self.chain is not None else "ausente")
        self._load_wallets_index()

    # ---------------- helpers internos ----------------
    def _ss(self):
        try:
            import secure_store
            return secure_store
        except ImportError:
            return None

    def _wallets_dir(self) -> Path:
        p = BASE_DIR / "wallets"
        p.mkdir(exist_ok=True)
        return p

    def _index_path(self) -> Path:
        return self._wallets_dir() / "all_wallets.json"

    def _set_active(self, address: str, pubkey: str, priv_hex: str = "", name: str = "") -> None:
        global _active_wallet
        _active_wallet = {
            "address": address,
            "pubkey": pubkey,
            "priv_hex": priv_hex,
            "name": name or "Carteira Ativa",
        }

    def _clear_active(self) -> None:
        global _active_wallet
        _active_wallet = {}

    def _require_unlocked(self) -> dict | None:
        """Retorna erro se carteira bloqueada, senão None."""
        if not _active_wallet.get("address"):
            return {"ok": False, "msg": "carteira bloqueada — desbloqueie primeiro"}
        if not _active_wallet.get("priv_hex"):
            return {"ok": False, "msg": "SK indisponível — re-desbloqueie"}
        return None

    def _backup_current_wallet(self) -> str:
        """Faz backup antes de sobrescrever — compatível com v2.5.1."""
        ts = int(time.time())
        backed_up = []
        for src_path, label in [
            (BASE_DIR / "current_wallet.enc", "current_wallet.enc"),
            (BASE_DIR / "wallets" / "current_wallet.enc", "wallets_current_wallet.enc"),
            (BASE_DIR / "current_wallet.json", "current_wallet.json"),
        ]:
            if src_path.exists():
                try:
                    bak = src_path.with_name(f"{src_path.name}.bak.{ts}")
                    bak.write_bytes(src_path.read_bytes())
                    backed_up.append(f"{label}.bak.{ts}")
                except Exception as e:
                    log.warning("[WalletApi] backup de %s falhou: %s", src_path.name, e)
        return ", ".join(backed_up)

    # ---------------- Persistência da Lista de Carteiras ----------------
    def _load_wallets_index(self) -> None:
        """Carrega o índice de todas as carteiras salvas."""
        global _all_wallets_list
        idx_path = self._index_path()
        if idx_path.exists():
            try:
                data = json.loads(idx_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    _all_wallets_list = data
                    log.info("[WalletApi] %d carteira(s) carregada(s)", len(_all_wallets_list))
            except Exception as e:
                log.warning("[WalletApi] índice corrompido, iniciando vazio: %s", e)
                _all_wallets_list = []
        else:
            _all_wallets_list = []

    def _save_wallets_index(self) -> None:
        """Salva o índice de todas as carteiras."""
        try:
            self._index_path().write_text(
                json.dumps(_all_wallets_list, ensure_ascii=False, indent=2),
                encoding="utf-8"
            )
        except Exception as e:
            log.warning("[WalletApi] não salvei índice: %s", e)

    def _add_to_list(self, address: str, public_key: str, name: str = "") -> None:
        """Adiciona carteira à lista se não existir."""
        global _all_wallets_list
        for w in _all_wallets_list:
            if w.get("address") == address:
                return
        _all_wallets_list.append({
            "address": address,
            "public_key": public_key,
            "name": name or f"Carteira {len(_all_wallets_list)+1}",
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        self._save_wallets_index()

    # ==================== NOVAS FUNÇÕES PÚBLICAS ====================

    def list_all_wallets(self) -> dict:
        """Retorna lista de TODOS os endereços salvos (sem chaves privadas)."""
        return {
            "ok": True,
            "count": len(_all_wallets_list),
            "wallets": copy.deepcopy(_all_wallets_list),
        }

    def rename_wallet(self, address: str, new_name: str) -> dict:
        """Renomeia um endereço na lista."""
        for w in _all_wallets_list:
            if w.get("address") == address:
                w["name"] = new_name.strip() or w.get("name", "Sem Nome")
                self._save_wallets_index()
                return {"ok": True, "address": address, "new_name": w["name"]}
        return {"ok": False, "msg": "endereço não encontrado na lista
