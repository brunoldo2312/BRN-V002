"""rendezvous_discovery.py — Fachada de descoberta remota (v1.1)
================================================================
v1.1 (2026-12-23) — FIXES DE START E ACOMPANHAMENTO:
  [FIX] _try_mongo(): checa o retorno de impl.start(). Antes,
        se RendezvousMongo.start() retornava False SEM lançar
        (padrão comum), a fachada reportava "mongo ativo" e
        is_active()=True sem o backend estar funcionando.
        Agora: start_result is False → desiste (backend="none").
  [FIX] is_active(): verifica impl.is_active() se o backend
        expõe esse método. Antes, se o Mongo caísse internamente
        mas _running continuava True, is_active() dava falso
        positivo e main.py não tentava re-iniciar.
  [FIX] atexit handler: registra stop() automático no exit do
        processo. Antes, se main.py crashasse sem chamar stop(),
        a conexão Mongo ficava aberta (leak em restarts rápidos).
  [FIX] Validação de callables em __init__: on_peer e
        running_flag precisam ser callable (senão TypeError
        imediato). Antes, o erro só aparecia quando o backend
        chamasse, minutos/horas depois.
  [MELH] Avisa se node_uuid vazio (MongoDB usa como identificador
        de nó — vazio é suspeito).
  [MELH] _short_uuid() helper: só trunca com "..." se realmente
        maior que 16 chars. Antes, "abc" virava "abc..." (feio).
  [MELH] __version__ = "1.1" exposto (antes não existia).

v1.0:
  Versão inicial.
================================================================
"""
from __future__ import annotations

import atexit
import logging
import os
import threading
from typing import Callable, Optional

__version__ = "1.1"

log = logging.getLogger("rendezvous_discovery")


# ============================================================
# RendezvousDiscovery
# ============================================================
class RendezvousDiscovery:
    """
    Orquestra o backend de rendezvous. Atualmente suporta apenas MongoDB
    (via RendezvousMongo). Se o backend não estiver disponível, vira no-op.
    """

    def __init__(self,
                 tcp_port: int,
                 node_uuid: str,
                 on_peer: Callable[[str, int], None],
                 running_flag: Callable[[], bool],
                 sign_fn: Optional[Callable] = None,
                 blockchain=None) -> None:
        # [FIX v1.1] Valida callables obrigatórios — falha cedo,
        # não no meio de um ping do backend
        if not callable(on_peer):
            raise TypeError(
                f"RendezvousDiscovery: on_peer deve ser callable "
                f"(recebido {type(on_peer).__name__})"
            )
        if not callable(running_flag):
            raise TypeError(
                f"RendezvousDiscovery: running_flag deve ser callable "
                f"(recebido {type(running_flag).__name__})"
            )
        if sign_fn is not None and not callable(sign_fn):
            # sign_fn é opcional — só avisa, não quebra
            log.warning(
                "rendezvous: sign_fn passado mas nao e callable (%s) — "
                "ignorando", type(sign_fn).__name__
            )
            sign_fn = None

        self.tcp_port = int(tcp_port)
        self.node_uuid = str(node_uuid or "")

        # [MELH v1.1] Avisa se uuid vazio — Mongo usa como identificador
        if not self.node_uuid:
            log.warning(
                "rendezvous: node_uuid vazio — MongoDB pode nao "
                "identificar este no corretamente"
            )

        self.on_peer = on_peer
        self.running_flag = running_flag
        self.sign_fn = sign_fn  # não usado por RendezvousMongo (compat)
        self.blockchain = blockchain

        self._impl = None
        self._running = False
        self._backend = "none"
        self._lock = threading.RLock()

        self._rdv_url = os.environ.get("BRN_RENDEZVOUS_URL", "").strip()

        # [FIX v1.1] atexit — garante stop() em saída abrupta
        try:
            atexit.register(self._atexit_stop)
        except Exception:
            pass

    # ============================================================
    # Atexit (best-effort)
    # ============================================================
    def _atexit_stop(self) -> None:
        """[FIX v1.1] Stop no exit do processo (best-effort).

        Antes, se main.py crashasse sem chamar stop(), a conexão
        Mongo ficava aberta (acúmulo em restarts rápidos).
        """
        try:
            if self._impl is not None:
                self.stop()
        except Exception:
            pass

    # ============================================================
    # Helpers
    # ============================================================
    def _short_uuid(self) -> str:
        """[MELH v1.1] Trunca só se realmente maior que 16 chars."""
        if not self.node_uuid:
            return ""
        if len(self.node_uuid) <= 16:
            return self.node_uuid
        return self.node_uuid[:16] + "..."

    # ============================================================
    # START
    # ============================================================
    def start(self) -> bool:
        """
        Tenta subir o backend de rendezvous.
        Retorna True se um backend ficou ativo.
        """
        with self._lock:
            if self._running and self._impl is not None:
                return True

            # ---- 1. MongoDB ----
            if self._try_mongo():
                self._running = True
                return True

            # ---- 2. HTTP Rendezvous (não implementado) ----
            if self._rdv_url:
                log.info("rendezvous: HTTP nao implementado — ignorando %s",
                         self._rdv_url)

            # ---- 3. No-op ----
            log.info("rendezvous: nenhum backend disponivel (no-op)")
            self._backend = "none"
            return False

    def _try_mongo(self) -> bool:
        """Tenta inicializar o backend MongoDB. Retorna True se OK."""
        try:
            from mongo_client import mongo
        except ImportError:
            log.debug("rendezvous: mongo_client nao encontrado")
            return False

        if not hasattr(mongo, "is_configured"):
            log.debug("rendezvous: mongo_client sem is_configured()")
            return False

        try:
            if not mongo.is_configured():
                log.debug("rendezvous: mongo nao configurado")
                return False
        except Exception as e:
            log.debug("rendezvous: is_configured falhou: %s", e)
            return False

        try:
            from rendezvous_mongo import RendezvousMongo
        except ImportError as e:
            log.warning("rendezvous: RendezvousMongo indisponivel: %s", e)
            return False

        try:
            impl = RendezvousMongo(
                tcp_port=self.tcp_port,
                node_uuid=self.node_uuid,
                on_peer=self.on_peer,
                running_flag=self.running_flag,
                blockchain=self.blockchain,
            )

            # [FIX v1.1] Checa retorno do start(). Antes, o impl era
            # atribuído a self._impl ANTES do start(), e se start()
            # retornasse False (sem exception), a fachada marcava
            # backend="mongo" e is_active()=True mesmo assim.
            start_result = impl.start()
            if start_result is False:
                log.warning(
                    "rendezvous: RendezvousMongo.start() retornou False — "
                    "backend nao iniciou (backend permanece 'none')"
                )
                # Tenta limpar caso impl tenha iniciado parcialmente
                try:
                    impl.stop()
                except Exception:
                    pass
                return False

            # [FIX v1.1] Só atribui self._impl APÓS start() bem-sucedido
            # (evita janela inconsistente: _impl setado mas não iniciado)
            self._impl = impl
            self._backend = "mongo"
            log.info("rendezvous: MongoDB ativo")
            return True
        except Exception as e:
            log.warning("rendezvous: falha ao subir Mongo: %s", e)
            # self._impl permanece None (não foi atribuído ainda)
            return False

    # ============================================================
    # STOP
    # ============================================================
    def stop(self) -> None:
        with self._lock:
            if self._impl is not None:
                try:
                    self._impl.stop()
                except Exception as e:
                    log.debug("rendezvous stop: %s", e)
                self._impl = None
            self._running = False

    # ============================================================
    # STATUS
    # ============================================================
    def get_status(self) -> dict:
        with self._lock:
            if self._impl is not None and hasattr(self._impl, "status"):
                try:
                    st = self._impl.status()
                    st["backend"] = self._backend
                    return st
                except Exception as e:
                    log.debug("rendezvous status: %s", e)
            return {
                "backend":  self._backend,
                "running":  self._running,
                "tcp_port": self.tcp_port,
                "node":     self._short_uuid(),
            }

    # ============================================================
    # INFO
    # ============================================================
    def is_active(self) -> bool:
        """[FIX v1.1] Verifica impl.is_active() se disponível.

        Antes: retornava True só checando self._running e self._impl.
        Se o Mongo caísse internamente (thread morta, conexão
        perdida) mas _running continuava True, dava falso positivo
        e main.py não tentava re-iniciar rendezvous.
        """
        if not self._running or self._impl is None:
            return False
        # [FIX v1.1] Se impl expõe is_active(), usa
        impl_check = getattr(self._impl, "is_active", None)
        if callable(impl_check):
            try:
                return bool(impl_check())
            except Exception:
                pass
        return True

    def backend_name(self) -> str:
        return self._backend


# ============================================================
# AUTO-TESTE
# ============================================================
if __name__ == "__main__":
    import json
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    print(f"Testando RendezvousDiscovery v{__version__}...")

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

    # ---- 1. Sem Mongo configurado: vira no-op ----
    def t1():
        received = []
        stop_flag = [False]

        rdv = RendezvousDiscovery(
            tcp_port=6001,
            node_uuid="abc" * 21 + "de",
            on_peer=lambda ip, port: received.append((ip, port)),
            running_flag=lambda: not stop_flag[0],
            blockchain=None,
        )

        ok = rdv.start()
        st = rdv.get_status()
        print(f"         start()={ok}, status={json.dumps(st, ensure_ascii=False)}")

        if ok:
            print("         [info] mongo estava configurado — backend ativo")
            assert st["backend"] == "mongo"
        else:
            print("         [ok] sem mongo → virou no-op (esperado em dev)")

        rdv.stop()
        assert rdv.is_active() is False
        assert rdv.backend_name() in ("none", "mongo")
    _check("start/stop sem mongo → no-op", t1)

    # ---- 2. Validação: on_peer=None deve falhar ----
    def t2():
        try:
            RendezvousDiscovery(
                tcp_port=6001,
                node_uuid="x" * 66,
                on_peer=None,  # type: ignore
                running_flag=lambda: True,
            )
            raise AssertionError("deveria rejeitar on_peer=None")
        except TypeError as e:
            assert "on_peer" in str(e)
    _check("on_peer=None rejeitado com TypeError", t2)

    # ---- 3. Validação: running_flag=None ----
    def t3():
        try:
            RendezvousDiscovery(
                tcp_port=6001,
                node_uuid="x" * 66,
                on_peer=lambda ip, p: None,
                running_flag=None,  # type: ignore
            )
            raise AssertionError("deveria rejeitar running_flag=None")
        except TypeError as e:
            assert "running_flag" in str(e)
    _check("running_flag=None rejeitado com TypeError", t3)

    # ---- 4. sign_fn não-callable: só avisa, não quebra ----
    def t4():
        rdv = RendezvousDiscovery(
            tcp_port=6001,
            node_uuid="x" * 66,
            on_peer=lambda ip, p: None,
            running_flag=lambda: False,
            sign_fn="not-callable",  # type: ignore
        )
        # sign_fn foi zerado (None), não quebrou
        assert rdv.sign_fn is None
    _check("sign_fn não-callable → avisa mas não quebra", t4)

    # ---- 5. Idempotência: start() x2 sem mongo ----
    def t5():
        rdv = RendezvousDiscovery(
            tcp_port=6001,
            node_uuid="x" * 66,
            on_peer=lambda ip, p: None,
            running_flag=lambda: True,
        )
        r1 = rdv.start()
        r2 = rdv.start()
        assert r1 == r2, f"idempotente: {r1} vs {r2}"
    _check("start() idempotente", t5)

    # ---- 6. is_active() antes do start ----
    def t6():
        rdv = RendezvousDiscovery(
            tcp_port=6001,
            node_uuid="x" * 66,
            on_peer=lambda ip, p: None,
            running_flag=lambda: True,
        )
        assert rdv.is_active() is False
        assert rdv.backend_name() == "none"
    _check("is_active()=False antes de start()", t6)

    # ---- 7. stop() em nunca-iniciado: não crasha ----
    def t7():
        rdv = RendezvousDiscovery(
            tcp_port=6001,
            node_uuid="x" * 66,
            on_peer=lambda ip, p: None,
            running_flag=lambda: True,
        )
        rdv.stop()  # não deve crashar
        rdv.stop()  # nem duas vezes
    _check("stop() em nunca-iniciado: OK", t7)

    # ---- 8. _short_uuid ----
    def t8():
        rdv1 = RendezvousDiscovery(
            tcp_port=6001, node_uuid="abc",
            on_peer=lambda ip, p: None, running_flag=lambda: True,
        )
        assert rdv1._short_uuid() == "abc"  # <=16 chars, não trunca

        rdv2 = RendezvousDiscovery(
            tcp_port=6001, node_uuid="a" * 66,
            on_peer=lambda ip, p: None, running_flag=lambda: True,
        )
        assert rdv2._short_uuid() == "a" * 16 + "..."

        rdv3 = RendezvousDiscovery(
            tcp_port=6001, node_uuid="",
            on_peer=lambda ip, p: None, running_flag=lambda: True,
        )
        assert rdv3._short_uuid() == ""
    _check("_short_uuid trunca só quando >16 chars", t8)

    # ---- 9. Instanciação com sign_fn (compat com v1.0) ----
    def t9():
        rdv = RendezvousDiscovery(
            tcp_port=6002,
            node_uuid="def" * 21 + "ab",
            on_peer=lambda ip, port: None,
            running_flag=lambda: False,
            sign_fn=lambda data: b"fake_sig",
            blockchain=None,
        )
        assert callable(rdv.sign_fn)
    _check("sign_fn callable preservado (compat)", t9)

    print()
    print("=" * 60)
    if failures:
        print(f" FALHAS: {len(failures)} teste(s)")
        for f in failures:
            print(f"   - {f}")
        sys.exit(1)
    print(" TODOS OS TESTES PASSARAM")
    print("=" * 60)