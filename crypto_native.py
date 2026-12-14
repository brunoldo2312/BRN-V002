"""crypto_native.py — Bindings ctypes para libbrn_crypto (v2)
================================================================
v2 (2026-12-13) — FIXES CRÍTICOS:
  [FIX] sign_ecdsa / sign_schnorr: out.raw[:64] em vez de out.raw.
        ctypes.create_string_buffer(64) aloca 64 + 1 byte (terminador
        NUL implícito). .raw retornava 65 bytes, e crypto.py rejeita
        qualquer sig com len != 64 → TODA assinatura ECDSA/Schnorr
        gerada com libbrn_crypto.so presente falhava na verificação.
        Sintoma: auto-teste do crypto.py (t1, t3) falhava só quando
        a lib estava carregada.

  [NEW] Validação de tamanho de argumentos ANTES de chamar o C.
        Evita segfault quando alguém passa msg32 com len != 32 ou
        pubkey com len fora de {33, 65} — a lib C escreve/leitura
        buffer sem checar, então lixo entra e crasha o processo.

  [NEW] _ensure_loaded() interno que relança após close (compat).
  [NEW] _reset() para testes / hot-reload.
  [NEW] Diálogo de erro detalhado (errno, dlerror, path candidato).
  [FIX] try/except em cada wrapper ctypes retorna False (verify) ou
        levanta ValueError com mensagem limpa (sign), em vez de
        propagar ctypes.ArgumentError cru.
================================================================
"""
from __future__ import annotations

import ctypes
import os
import platform
import sys
from pathlib import Path

_LIB = None
_LIB_PATH = None
_LOAD_ERROR = ""


# ============================================================
# HELPERS
# ============================================================
def _get_lib_name() -> str:
    system = platform.system().lower()
    if "windows" in system:
        return "brn_crypto.dll"
    elif "darwin" in system:
        return "libbrn_crypto.dylib"
    else:
        return "libbrn_crypto.so"


def _search_paths() -> list[Path]:
    base = Path(__file__).parent.resolve()
    name = _get_lib_name()
    return [
        base / name,
        base / "lib" / name,
        base / "native" / name,
    ]


def _configure_signatures(lib) -> None:
    """Amarra os protótipos C. Sem isso, ctypes assume int/varargs
    e pode corromper ponteiros em arquiteturas 64-bit."""
    # int brn_verify_ecdsa(const uint8_t *pub, size_t pub_len,
    #                      const uint8_t *sig, const uint8_t *msg32);
    lib.brn_verify_ecdsa.argtypes = [
        ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p,
    ]
    lib.brn_verify_ecdsa.restype = ctypes.c_int

    # int brn_sign_ecdsa(const uint8_t *priv32, const uint8_t *msg32,
    #                    uint8_t *out64);
    lib.brn_sign_ecdsa.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
    ]
    lib.brn_sign_ecdsa.restype = ctypes.c_int

    # int brn_verify_schnorr(const uint8_t *pub, size_t pub_len,
    #                        const uint8_t *sig, const uint8_t *msg32);
    lib.brn_verify_schnorr.argtypes = [
        ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p,
    ]
    lib.brn_verify_schnorr.restype = ctypes.c_int

    # int brn_sign_schnorr(const uint8_t *priv32, const uint8_t *msg32,
    #                      const uint8_t *aux32, uint8_t *out64);
    lib.brn_sign_schnorr.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
    ]
    lib.brn_sign_schnorr.restype = ctypes.c_int


def _load_lib():
    """Carrega a lib na primeira chamada. Idempotente."""
    global _LIB, _LIB_PATH, _LOAD_ERROR
    if _LIB is not None:
        return _LIB

    for p in _search_paths():
        if not p.exists():
            continue
        try:
            lib = ctypes.CDLL(str(p))
            _configure_signatures(lib)
            _LIB = lib
            _LIB_PATH = str(p)
            _LOAD_ERROR = ""
            return lib
        except Exception as e:
            _LOAD_ERROR = f"{p}: {type(e).__name__}: {e}"
            print(f"[crypto_native] falha ao carregar {p}: {e}",
                  file=sys.stderr)

    if not _LOAD_ERROR:
        _LOAD_ERROR = "nenhum arquivo libbrn_crypto encontrado em: " + \
                      ", ".join(str(p) for p in _search_paths())
    return None


def _ensure_loaded():
    """Alias público para quem precisa forçar carga lazy."""
    return _load_lib()


def _reset() -> None:
    """Descarta a lib carregada. Útil para testes de hot-reload."""
    global _LIB, _LIB_PATH, _LOAD_ERROR
    _LIB = None
    _LIB_PATH = None
    _LOAD_ERROR = ""


def load_error() -> str:
    """Mensagem do último erro de carga ('' se OK)."""
    return _LOAD_ERROR


def lib_path() -> str:
    """Caminho da lib carregada ('' se nenhuma)."""
    return _LIB_PATH or ""


# ============================================================
# VALIDAÇÃO DE ARGUMENTOS (evita segfault na lib C)
# ============================================================
def _require_len(name: str, data, sizes) -> None:
    """Levanta ValueError se len(data) não estiver em `sizes`."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError(
            f"{name} deve ser bytes/bytearray "
            f"(recebido {type(data).__name__})")
    if len(data) not in sizes:
        raise ValueError(
            f"{name} deve ter tamanho em {sizes} "
            f"(recebido {len(data)})")


# ============================================================
# API PÚBLICA — VERIFY (retorna bool, nunca levanta)
# ============================================================
def is_available() -> bool:
    """True se libbrn_crypto.so/.dll/.dylib foi carregada."""
    return _load_lib() is not None


def verify_ecdsa(pub_bytes: bytes, sig_bytes: bytes, msg32: bytes) -> bool:
    """Verifica assinatura ECDSA secp256k1.

    pub_bytes: 33 (comprimida) ou 65 (não comprimida) bytes.
    sig_bytes: 64 bytes (R||S, big-endian).
    msg32:     32 bytes (SHA-256 da mensagem).

    Retorna False em qualquer erro (lib ausente, tamanho inválido,
    exceção do ctypes, assinatura inválida).
    """
    lib = _load_lib()
    if not lib:
        return False
    try:
        _require_len("pub_bytes", pub_bytes, (33, 65))
        _require_len("sig_bytes", sig_bytes, (64,))
        _require_len("msg32", msg32, (32,))
    except ValueError:
        return False
    try:
        return lib.brn_verify_ecdsa(
            bytes(pub_bytes), len(pub_bytes),
            bytes(sig_bytes), bytes(msg32),
        ) == 1
    except Exception as e:
        print(f"[crypto_native] verify_ecdsa exception: {e}",
              file=sys.stderr)
        return False


def verify_schnorr(pub_bytes: bytes, sig_bytes: bytes, msg32: bytes) -> bool:
    """Verifica assinatura Schnorr BIP-340.

    pub_bytes: 32 (x-only) ou 33 (prefixado) bytes.
    sig_bytes: 64 bytes (R||S, big-endian).
    msg32:     32 bytes (SHA-256 da mensagem).
    """
    lib = _load_lib()
    if not lib:
        return False
    try:
        _require_len("pub_bytes", pub_bytes, (32, 33))
        _require_len("sig_bytes", sig_bytes, (64,))
        _require_len("msg32", msg32, (32,))
    except ValueError:
        return False
    try:
        return lib.brn_verify_schnorr(
            bytes(pub_bytes), len(pub_bytes),
            bytes(sig_bytes), bytes(msg32),
        ) == 1
    except Exception as e:
        print(f"[crypto_native] verify_schnorr exception: {e}",
              file=sys.stderr)
        return False


# ============================================================
# API PÚBLICA — SIGN (levanta ValueError em falha)
# ============================================================
def sign_ecdsa(priv_bytes: bytes, msg32: bytes) -> bytes:
    """Assina ECDSA secp256k1 com a lib C.

    [FIX v2] create_string_buffer(64) aloca 64+1 bytes (terminador
    NUL implícito do ctypes). .raw retornava 65 bytes. crypto.py
    rejeita qualquer sig com len != 64. Por isso `[:64]` é OBRIGATÓRIO.
    """
    lib = _load_lib()
    if not lib:
        raise RuntimeError("C library not loaded (libbrn_crypto ausente)")
    _require_len("priv_bytes", priv_bytes, (32,))
    _require_len("msg32", msg32, (32,))
    out = ctypes.create_string_buffer(64)   # 65 bytes físicos
    try:
        rc = lib.brn_sign_ecdsa(
            bytes(priv_bytes), bytes(msg32), out,
        )
    except Exception as e:
        raise ValueError(f"sign_ecdsa ctypes exception: {e}")
    if rc != 1:
        raise ValueError(f"Falha ao assinar ECDSA (rc={rc})")
    sig = out.raw[:64]                       # <-- FIX: 64 bytes exatos
    if len(sig) != 64:
        raise ValueError(f"lib C devolveu sig len={len(sig)} (esperado 64)")
    return sig


def sign_schnorr(priv_bytes: bytes, msg32: bytes,
                 aux_rand: bytes = b"\x00" * 32) -> bytes:
    """Assina Schnorr BIP-340 com a lib C.

    [FIX v2] Mesmo bug do sign_ecdsa: .raw[:64] é obrigatório.
    """
    lib = _load_lib()
    if not lib:
        raise RuntimeError("C library not loaded (libbrn_crypto ausente)")
    _require_len("priv_bytes", priv_bytes, (32,))
    _require_len("msg32", msg32, (32,))
    _require_len("aux_rand", aux_rand, (32,))
    out = ctypes.create_string_buffer(64)
    try:
        rc = lib.brn_sign_schnorr(
            bytes(priv_bytes), bytes(msg32), bytes(aux_rand), out,
        )
    except Exception as e:
        raise ValueError(f"sign_schnorr ctypes exception: {e}")
    if rc != 1:
        raise ValueError(f"Falha ao assinar Schnorr (rc={rc})")
    sig = out.raw[:64]                       # <-- FIX: 64 bytes exatos
    if len(sig) != 64:
        raise ValueError(f"lib C devolveu sig len={len(sig)} (esperado 64)")
    return sig


# ============================================================
# AUTO-TESTE (python crypto_native.py)
# ============================================================
if __name__ == "__main__":
    print("=" * 64)
    print(" crypto_native.py v2 — auto-teste")
    print("=" * 64)
    print(f" python:   {platform.python_version()}")
    print(f" sistema:  {platform.system()} {platform.machine()}")
    print(f" lib name: {_get_lib_name()}")
    print()

    if not is_available():
        print(f" [X] libbrn_crypto NÃO carregada.")
        print(f"     erro: {load_error()}")
        print(f"     caminhos tentados:")
        for p in _search_paths():
            exists = "[existe]" if p.exists() else "[ausente]"
            print(f"       {exists} {p}")
        print()
        print(" [i] crypto.py vai usar o fallback Python puro.")
        print("     Nenhum teste desta suite pode rodar.")
        sys.exit(0)  # não é erro fatal — fallback existe

    print(f" [ok] lib carregada: {lib_path()}")
    print()

    try:
        import crypto as _c
    except ImportError:
        print(" [X] crypto.py não encontrado — pulando testes de integração")
        sys.exit(0)

    falhas = 0

    def _check(name, fn):
        global falhas
        try:
            fn()
            print(f"  [ok]   {name}")
        except AssertionError as e:
            print(f"  [FAIL] {name}: {e}")
            falhas += 1
        except Exception as e:
            print(f"  [ERR]  {name}: {type(e).__name__}: {e}")
            falhas += 1

    # T1: ECDSA roundtrip — CRÍTICO para validar o fix do len
    def t1():
        priv = _c.generate_private_key()
        msg = _c.sha256(b"crypto_native test")
        sig = sign_ecdsa(priv, msg)
        assert len(sig) == 64, f"FIX QUEBRADO: sig len={len(sig)} (esperado 64)"
        pk_c = _c.pubkey_from_priv(priv, compressed=True)
        pk_u = _c.pubkey_from_priv(priv, compressed=False)
        assert verify_ecdsa(pk_c, sig, msg), "verify comprimida falhou"
        assert verify_ecdsa(pk_u, sig, msg), "verify não comprimida falhou"
    _check("[ECDSA] roundtrip + len=64", t1)

    # T2: ECDSA rejeita msg diferente
    def t2():
        priv = _c.generate_private_key()
        sig = sign_ecdsa(priv, _c.sha256(b"a"))
        pk = _c.pubkey_from_priv(priv, compressed=True)
        assert not verify_ecdsa(pk, sig, _c.sha256(b"b"))
    _check("[ECDSA] rejeita msg diferente", t2)

    # T3: Schnorr roundtrip — CRÍTICO para validar o fix do len
    def t3():
        priv = _c.generate_private_key()
        msg = _c.sha256(b"crypto_native schnorr")
        sig = sign_schnorr(priv, msg)
        assert len(sig) == 64, f"FIX QUEBRADO: sig len={len(sig)} (esperado 64)"
        pk_c = _c.pubkey_from_priv(priv, compressed=True)
        pk_x = pk_c[1:]
        assert verify_schnorr(pk_c, sig, msg), "verify com prefixo falhou"
        assert verify_schnorr(pk_x, sig, msg), "verify x-only falhou"
    _check("[Schnorr] roundtrip + len=64", t3)

    # T4: validação de tamanho rejeita entradas inválidas
    def t4():
        try:
            sign_ecdsa(b"\x01" * 31, b"\x00" * 32)
            assert False, "priv de 31 bytes deveria ser rejeitada"
        except ValueError:
            pass
        try:
            sign_schnorr(b"\x01" * 32, b"\x00" * 31)
            assert False, "msg de 31 bytes deveria ser rejeitada"
        except ValueError:
            pass
        assert not verify_ecdsa(b"x" * 33, b"y" * 63, b"\x00" * 32)
        assert not verify_schnorr(b"x" * 32, b"y" * 65, b"\x00" * 32)
    _check("[safe] validação de tamanho", t4)

    # T5: sign_ecdsa igual a crypto.py Python (mesmo k RFC6979)
    def t5():
        priv = bytes.fromhex("11" * 32)
        msg = _c.sha256(b"rfc6979")
        sig_c = sign_ecdsa(priv, msg)
        sig_py = _c._sign_ecdsa_py(priv, msg)
        assert sig_c == sig_py, (
            f"C e Python divergiram:\n  C={sig_c.hex()}\n  Py={sig_py.hex()}")
    _check("[RFC6979] C idêntico ao fallback Python", t5)

    print()
    print("=" * 64)
    if falhas:
        print(f" {falhas} teste(s) FALHARAM — NÃO substitua o arquivo real")
        sys.exit(1)
    print(" TODOS OS TESTES PASSARAM")
    print(" = O fix do [:64] está funcionando")
    print(" = Assinaturas da lib C batem com o fallback Python")
    print("=" * 64)
