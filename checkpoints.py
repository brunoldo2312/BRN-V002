"""checkpoints.py — Checkpoints assinados do BRN (v1.2)
================================================================
v1.2 (2026-12-23) — FIX CRÍTICO DA INTERFACE WALLET:
  [FIX CRÍTICO] Wallet.sign() exige input de 32 bytes, mas _payload()
        gera ~90 bytes. O v1.1 detectava a interface Wallet mas
        chamava priv.sign(payload) direto → ValueError("sign:
        msg_hash deve ter 32 bytes") → retornava {} silencioso.
        Sintoma (checkpoint #4000 nunca assinado) continuava.
        Agora: sha256(payload) antes de Wallet.sign(). Verify com
        Wallet.verify(sha256(payload), sig, pub).
  [FIX CRÍTICO] verify_checkpoint() rejeitava pubkey secp256k1
        comprimida (33 bytes) — Wallet.pub_hex é 33B/66 hex, mas
        o check era len(pub) != 32 (só Ed25519). Mesmo com Bug 1
        corrigido, verify sempre falharia.
        Agora: detecção por tamanho do pubkey:
          - 32 bytes → Ed25519 (verify direto no payload)
          - 33 bytes (0x02/0x03) → secp256k1 (Wallet.verify em
            sha256(payload), aceita Schnorr e ECDSA)
  [FIX CRÍTICO] verify_checkpoint() usava Ed25519 para tudo. Wallet
        assina Schnorr/ECDSA em secp256k1 — esquemas incompatíveis.
        Agora: delega a Wallet.verify() quando pubkey é secp256k1.
  [FIX] merge_from_file() mesclava checkpoints remotos SEM verificar
        assinatura. Um arquivo malicioso/corrompido injetava checkpoints
        inválidos → verify_checkpoint_for() rejeitava todos os blocos
        daquela altura (nó travava). Agora: verify_checkpoint() por
        checkpoint antes de mesclar — inválidos são rejeitados.
  [FIX] save_checkpoints() não criava diretório pai. Se
        BRN_CHECKPOINT_FILE=/var/lib/brn/checkpoints.json e o dir
        não existia, open() falhava. Agora: makedirs(parent).
  [FIX] CheckpointSigner.maybe_sign():
          - verifica a assinatura APÓS assinar (catch silencioso
            de sign_checkpoint que antes ia pro disco)
          - rollback do cache se save_checkpoints falhar
  [NEW] file lock cross-process (fcntl/msvcrt) em save_checkpoints.
        Antes, RLock só serializava in-process; dois processos
        podiam perder updates (um sobrescrevia o outro).
  [NEW] test com Wallet REAL (não MockWallet) para pegar bugs 1-3
        em CI.
  [KEEP] v1.1: detecção de interface (Wallet vs Ed25519) via pub_hex,
         Ed25519 como scheme padrão (main.py atual passa Ed25519).

v1.1 (2026-11-04):
  [FIX CRÍTICO] sign_checkpoint() detecta Wallet vs Ed25519.
v1.0:
  Versão inicial.
================================================================
"""
from __future__ import annotations

import hashlib
import os
import json
import time
import logging
import threading
from contextlib import contextmanager

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


log = logging.getLogger("checkpoints")

__version__ = "1.2"

# ============================================================
# CONSTANTES
# ============================================================
CHECKPOINT_FILE     = os.environ.get("BRN_CHECKPOINT_FILE", "checkpoints.json")
CHECKPOINT_DOMAIN   = b"BRN-CHECKPOINT-v1|"
CHECKPOINT_INTERVAL = int(os.environ.get("BRN_CHECKPOINT_INTERVAL", "1000"))
LOCK_FILE           = CHECKPOINT_FILE + ".lock"

_lock = threading.RLock()


# ============================================================
# FILE LOCK CROSS-PROCESS
# ============================================================
if os.name == "nt":
    import msvcrt

    @contextmanager
    def _file_lock(path: str, timeout: float = 5.0):
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
        deadline = time.time() + timeout
        acquired = False
        try:
            # Garante 1 byte — msvcrt.locking rejeita lock além do EOF
            os.lseek(fd, 0, os.SEEK_END)
            if os.lseek(fd, 0, os.SEEK_CUR) == 0:
                os.write(fd, b"\x00")
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    acquired = True
                    break
                except OSError:
                    if time.time() >= deadline:
                        raise TimeoutError(
                            f"não consegui lock {path} em {timeout:.1f}s")
                    time.sleep(0.05)
            yield
        finally:
            if acquired:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
else:
    import fcntl

    @contextmanager
    def _file_lock(path: str, timeout: float = 5.0):
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
        deadline = time.time() + timeout
        acquired = False
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except (OSError, IOError):
                    if time.time() >= deadline:
                        raise TimeoutError(
                            f"não consegui lock {path} em {timeout:.1f}s")
                    time.sleep(0.05)
            yield
        finally:
            if acquired:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except (OSError, IOError):
                    pass
            try:
                os.close(fd)
            except OSError:
                pass


# ============================================================
# PAYLOAD CANÔNICO
# ============================================================
def _payload(height: int, block_hash: str) -> bytes:
    """Mensagem assinada: domínio || height || ':' || hash."""
    return CHECKPOINT_DOMAIN + f"{int(height)}:{block_hash}".encode("utf-8")


# ============================================================
# LEITURA / ESCRITA
# ============================================================
def load_checkpoints() -> dict:
    if not os.path.exists(CHECKPOINT_FILE):
        return {}
    try:
        with open(CHECKPOINT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            log.warning("%s nao contem dict — ignorando", CHECKPOINT_FILE)
            return {}
        return data
    except Exception as e:
        log.warning("erro lendo %s: %s", CHECKPOINT_FILE, e)
        return {}


def save_checkpoints(d: dict) -> bool:
    """[FIX v1.2] Cria parent dir + file lock cross-process."""
    if not isinstance(d, dict):
        return False
    with _lock:
        try:
            # [FIX v1.2] makedirs antes de escrever
            parent = os.path.dirname(CHECKPOINT_FILE)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with _file_lock(LOCK_FILE):
                tmp = CHECKPOINT_FILE + f".tmp.{os.getpid()}"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(d, f, indent=2, sort_keys=True)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, CHECKPOINT_FILE)
                return True
        except Exception as e:
            log.error("erro ao salvar %s: %s", CHECKPOINT_FILE, e)
            return False


# ============================================================
# ASSINATURA
# ============================================================
def sign_checkpoint(height: int, block_hash: str, priv) -> dict:
    """Assina um checkpoint. Suporta duas interfaces:

      - Ed25519PrivateKey (cryptography) [recomendado, padrão]:
          priv.sign(payload) → bytes; public_key().public_bytes_raw() → bytes
          (Ed25519 aceita payload de qualquer tamanho)
          pub retornado: 32 bytes = 64 hex

      - Wallet (BRN) [legacy/compat]:
          priv.sign(sha256(payload)) → str hex
          priv.pub_hex → str hex (33 bytes compressed = 66 hex)
          (Wallet.sign exige input de 32 bytes — por isso hash antes)
          pub retornado: 33 bytes = 66 hex

    [FIX v1.2] Wallet path usa sha256(payload) antes de sign.
    Antes, payload (~90 bytes) → ValueError("sign: msg_hash deve ter
    32 bytes") → {} silencioso.

    Retorna dict vazio se priv for None ou assinatura falhar.
    """
    if priv is None:
        return {}
    if not isinstance(block_hash, str) or not block_hash:
        return {}
    try:
        h = int(height)
    except (ValueError, TypeError):
        return {}

    payload = _payload(h, block_hash)

    try:
        # ─── Detecta interface via pub_hex (Wallet) ───
        pub_hex_attr = getattr(priv, "pub_hex", None)
        if isinstance(pub_hex_attr, str) and pub_hex_attr:
            # ─── Interface Wallet ───
            # [FIX v1.2] Wallet.sign exige 32 bytes — hash antes
            h_sha256 = hashlib.sha256(payload).digest()
            sig = priv.sign(h_sha256)
            if not isinstance(sig, str):
                # Se retornou bytes por engano, converte
                try:
                    sig = sig.hex()
                except Exception:
                    log.error(
                        "[checkpoint] Wallet.sign retornou tipo inválido "
                        "para #%d: %s", h, type(sig).__name__)
                    return {}
            return {
                "height": h,
                "hash":   block_hash,
                "sig":    sig,
                "pub":    pub_hex_attr.lower(),
                "ts":     int(time.time()),
            }

        # ─── Interface Ed25519PrivateKey ───
        sig_bytes = priv.sign(payload)
        pub_bytes = priv.public_key().public_bytes_raw()
        return {
            "height": h,
            "hash":   block_hash,
            "sig":    sig_bytes.hex(),
            "pub":    pub_bytes.hex(),
            "ts":     int(time.time()),
        }

    except Exception as e:
        log.error("erro ao assinar checkpoint #%d: %s", h, e)
        return {}


# ============================================================
# VERIFICAÇÃO  [FIX v1.2] suporta Ed25519 E secp256k1 (Wallet)
# ============================================================
def verify_checkpoint(cp: dict) -> bool:
    """Verifica assinatura de checkpoint.

    [FIX v1.2] Detecção por tamanho do pubkey:
      - 32 bytes → Ed25519: verify direto em payload
      - 33 bytes (0x02/0x03) → secp256k1 (Wallet): verify em
        sha256(payload), aceita Schnorr e ECDSA (Wallet.verify auto)
    """
    if not isinstance(cp, dict):
        return False
    try:
        height = int(cp["height"])
        block_hash = str(cp["hash"])
        sig = bytes.fromhex(cp["sig"])
        pub = bytes.fromhex(cp["pub"])
    except Exception:
        return False

    if len(sig) != 64:
        return False

    payload = _payload(height, block_hash)

    # ─── Ed25519 (32-byte pubkey) ───
    if len(pub) == 32:
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, payload)
            return True
        except Exception:
            return False

    # ─── secp256k1 comprimido (33-byte pubkey) — Wallet ───
    if len(pub) == 33 and pub[0] in (0x02, 0x03):
        try:
            from wallet import Wallet
            h_sha256 = hashlib.sha256(payload).digest()
            return bool(Wallet.verify(h_sha256, sig.hex(), pub.hex()))
        except Exception as e:
            log.debug("verify_checkpoint (wallet): %s", e)
            return False

    return False


def verify_checkpoint_for(chain, height: int) -> tuple:
    cps = load_checkpoints()
    cp = cps.get(str(height))
    if not cp:
        return True, ""

    if not verify_checkpoint(cp):
        return False, f"checkpoint #{height} assinatura invalida"

    try:
        blk = chain.db.get_block(height)
    except Exception as e:
        return False, f"nao consegui ler bloco #{height}: {e}"

    if not blk:
        return False, f"bloco #{height} ausente"

    if blk["hash"] != cp["hash"]:
        return False, (f"checkpoint #{height} hash diverge "
                       f"(esperado {cp['hash'][:16]}..., "
                       f"bloco {blk['hash'][:16]}...)")

    return True, ""


# ============================================================
# MESCLAGEM  [FIX v1.2] valida assinaturas antes de mesclar
# ============================================================
def merge_checkpoints(local: dict, remote: dict) -> dict:
    merged = dict(remote or {})
    merged.update(local or {})
    return merged


def merge_from_file(path: str) -> int:
    """[FIX v1.2] Verify antes de mesclar.

    Antes, checkpoints inválidos do arquivo remoto eram salvos sem
    verificação — verify_checkpoint_for() os rejeitava depois,
    travando o nó nas alturas afetadas.

    Agora: só mescla checkpoints com assinatura válida. Invalidos
    são logados e descartados.
    """
    if not os.path.exists(path):
        return 0
    try:
        with open(path, "r", encoding="utf-8") as f:
            remote = json.load(f)
    except Exception as e:
        log.warning("erro lendo %s: %s", path, e)
        return 0
    if not isinstance(remote, dict):
        return 0

    # [FIX v1.2] Filtra por assinatura válida
    valid_remote = {}
    invalid_count = 0
    for h_key, cp in remote.items():
        if not isinstance(cp, dict):
            invalid_count += 1
            continue
        if not verify_checkpoint(cp):
            invalid_count += 1
            continue
        # Coerência: h_key == cp["height"]?
        try:
            if str(int(cp["height"])) != str(h_key):
                log.warning(
                    "merge: key %r != cp.height %r — ignorado",
                    h_key, cp.get("height"))
                invalid_count += 1
                continue
        except Exception:
            invalid_count += 1
            continue
        valid_remote[str(h_key)] = cp

    if invalid_count > 0:
        log.warning(
            "merge_from_file(%s): %d checkpoint(s) inválidos rejeitados "
            "(%d válidos no arquivo)", path, invalid_count, len(valid_remote))

    if not valid_remote:
        return 0

    local = load_checkpoints()
    before = set(local.keys())
    merged = merge_checkpoints(local, valid_remote)
    after = set(merged.keys())
    added = len(after - before)

    if added > 0:
        save_checkpoints(merged)
        log.info("merge: %d checkpoint(s) adicionados de %s", added, path)
    return added


# ============================================================
# API ALTO NÍVEL
# ============================================================
class CheckpointSigner:
    def __init__(self, priv=None, interval: int = CHECKPOINT_INTERVAL):
        self.priv = priv
        self.interval = interval
        self._cache: dict = load_checkpoints()

    def set_priv(self, priv) -> None:
        self.priv = priv

    def maybe_sign(self, block: dict) -> bool:
        """[FIX v1.2] Verifica após assinar + rollback de cache em save fail."""
        if self.priv is None:
            return False
        try:
            h = int(block["height"])
        except Exception:
            return False
        if h == 0 or h % self.interval != 0:
            return False

        h_str = str(h)
        if h_str in self._cache:
            return False

        cp = sign_checkpoint(h, block["hash"], self.priv)
        if not cp:
            return False

        # [FIX v1.2] Verifica imediatamente após assinar
        if not verify_checkpoint(cp):
            log.error(
                "[CHECKPOINT] #%d assinado mas VERIFICAÇÃO FALHOU — "
                "não salvando (priv=%s)", h, type(self.priv).__name__)
            return False

        self._cache[h_str] = cp
        if save_checkpoints(self._cache):
            log.info("[CHECKPOINT] #%d assinado e salvo", h)
            return True
        else:
            # [FIX v1.2] Rollback cache — evita estado inconsistente
            self._cache.pop(h_str, None)
            log.error("[CHECKPOINT] #%d falha ao salvar — cache revertido", h)
            return False

    def get_all(self) -> dict:
        return dict(self._cache)

    def reload(self) -> None:
        self._cache = load_checkpoints()


# ============================================================
# CLI / AUTO-TESTE
# ============================================================
if __name__ == "__main__":
    import sys
    import tempfile

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    cmd = sys.argv[1] if len(sys.argv) > 1 else "test"

    if cmd == "test":
        print(f"Testando checkpoints v{__version__}...")
        failures = []

        def _check(name, fn):
            try:
                fn()
                print(f"  [ok]   {name}")
            except AssertionError as e:
                print(f"  [FAIL] {name}: {e}")
                failures.append(name)
            except Exception as e:
                print(f"  [ERR]  {name}: {e}")
                failures.append(name)

        with tempfile.TemporaryDirectory() as td:
            globals()["CHECKPOINT_FILE"] = os.path.join(td, "cps.json")
            globals()["LOCK_FILE"] = globals()["CHECKPOINT_FILE"] + ".lock"

            # ─── 1. Ed25519PrivateKey ───
            def t1():
                priv = Ed25519PrivateKey.generate()
                cp = sign_checkpoint(1000, "abc123" * 8, priv)
                assert cp, "sign falhou"
                assert verify_checkpoint(cp), "verify falhou"
                assert len(bytes.fromhex(cp["pub"])) == 32
            _check("Ed25519PrivateKey (bytes)", t1)

            # ─── 2. Wallet REAL (não Mock) ───
            def t2():
                from wallet import Wallet
                w = Wallet()  # gera chave secp256k1 nova
                cp = sign_checkpoint(2000, "def456" * 8, w)
                assert cp, "sign falhou com Wallet real"
                assert len(bytes.fromhex(cp["pub"])) == 33, \
                    "pubkey deveria ser 33 bytes (secp256k1 comprimido)"
                assert verify_checkpoint(cp), \
                    "verify falhou com Wallet real"
            _check("Wallet REAL (secp256k1, Schnorr/ECDSA)", t2)

            # ─── 3. Wallet com BRN_SIG_SCHEME=ecdsa ───
            def t3():
                from wallet import Wallet, set_sig_scheme, get_sig_scheme
                old = get_sig_scheme()
                try:
                    set_sig_scheme("ecdsa")
                    w = Wallet()
                    cp = sign_checkpoint(2500, "ecdsa1" * 8, w)
                    assert cp, "sign falhou com Wallet ECDSA"
                    assert verify_checkpoint(cp), "verify falhou com ECDSA"
                finally:
                    set_sig_scheme(old)
            _check("Wallet com ECDSA scheme", t3)

            # ─── 4. Adulteração ───
            def t4():
                priv = Ed25519PrivateKey.generate()
                cp = sign_checkpoint(3000, "aaa" * 16, priv)
                bad = dict(cp)
                bad["hash"] = "deadbeef" * 8
                assert not verify_checkpoint(bad), "aceitou hash adulterado"
                bad2 = dict(cp)
                bad2["sig"] = "00" * 64
                assert not verify_checkpoint(bad2), "aceitou sig adulterada"
            _check("rejeita adulteração (hash e sig)", t4)

            # ─── 5. save/load ───
            def t5():
                priv = Ed25519PrivateKey.generate()
                cp = sign_checkpoint(4000, "abc" * 21 + "1", priv)
                d = {"4000": cp}
                assert save_checkpoints(d), "save falhou"
                assert load_checkpoints() == d, "load diferente"
            _check("save/load", t5)

            # ─── 6. save_checkpoints cria parent dir ───
            def t6():
                old = globals()["CHECKPOINT_FILE"]
                subdir = os.path.join(td, "subdir", "nested")
                newfile = os.path.join(subdir, "cps.json")
                globals()["CHECKPOINT_FILE"] = newfile
                globals()["LOCK_FILE"] = newfile + ".lock"
                try:
                    priv = Ed25519PrivateKey.generate()
                    cp = sign_checkpoint(5000, "z" * 64, priv)
                    ok = save_checkpoints({"5000": cp})
                    assert ok, "save em dir novo falhou"
                    assert os.path.exists(newfile)
                finally:
                    globals()["CHECKPOINT_FILE"] = old
                    globals()["LOCK_FILE"] = old + ".lock"
            _check("save cria parent dir", t6)

            # ─── 7. merge_from_file rejeita inválidos ───
            def t7():
                # Arquivo remoto com 1 válido + 1 inválido
                priv = Ed25519PrivateKey.generate()
                cp_valid = sign_checkpoint(6000, "v" * 64, priv)
                cp_invalid = dict(cp_valid, height=6001, hash="x" * 64)
                remote_path = os.path.join(td, "remote.json")
                with open(remote_path, "w") as f:
                    json.dump({"6000": cp_valid, "6001": cp_invalid}, f)

                # Zera o local antes
                save_checkpoints({})
                added = merge_from_file(remote_path)
                assert added == 1, f"esperado 1 válido, got {added}"
                loaded = load_checkpoints()
                assert "6000" in loaded
                assert "6001" not in loaded, \
                    "checkpoint inválido entrou no merge"
            _check("merge_from_file valida assinatura", t7)

            # ─── 8. CheckpointSigner ───
            def t8():
                priv = Ed25519PrivateKey.generate()
                save_checkpoints({})
                signer = CheckpointSigner(priv, interval=100)
                assert signer.maybe_sign({"height": 100, "hash": "h1"})
                assert not signer.maybe_sign({"height": 100, "hash": "h1"})
                assert not signer.maybe_sign({"height": 50, "hash": "h2"})
                assert signer.maybe_sign({"height": 200, "hash": "h2"})
            _check("CheckpointSigner", t8)

        print()
        print("=" * 60)
        if failures:
            print(f" FALHAS: {len(failures)}")
            for f in failures:
                print(f"   - {f}")
            sys.exit(1)
        print(" TODOS OS TESTES PASSARAM")
        print("=" * 60)

    elif cmd == "show":
        cps = load_checkpoints()
        print(f"Checkpoints em {CHECKPOINT_FILE}: {len(cps)}")
        for h in sorted(cps.keys(), key=lambda x: int(x))[:20]:
            cp = cps[h]
            ok = verify_checkpoint(cp)
            marker = "OK" if ok else "X "
            pub = cp.get("pub", "")
            scheme = "ed25519" if len(pub) == 64 else (
                "secp256k1" if len(pub) == 66 else "?")
            print(f"  [{marker}] #{h}  {scheme:<10}  "
                  f"{cp.get('hash','?')[:24]}...")

    else:
        print("Uso: python checkpoints.py [test|show]")