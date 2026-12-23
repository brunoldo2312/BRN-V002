"""miner_loop.py — Loop de mineração do BRN (v7.5)
================================================================
v7.5 (2026-12-23) — DIAGNÓSTICO DE AUTO-MINE + PROPAGAÇÃO:
  [NEW] __version__ = "7.5.0"
  [NEW] _ler_validator_sk(): FALLBACK para .validator_sk quando
        current_wallet.enc não pode ser decifrado (sem senha no
        env) e current_wallet.json não existe. Era a causa raiz do
        "miner não inicia" em setups headless onde só .validator_sk
        existe — o módulo carrega mas o thread nunca é iniciado
        porque _ler_carteira_aberta() retorna {} silenciosamente.
  [NEW] _ler_carteira_aberta() loga a FONTE usada (current_wallet.enc
        / current_wallet.json / .validator_sk) e o motivo de cada
        falha. Antes era silencioso.
  [NEW] Rastreamento de propagação:
        - blocks_propagated: blocos com callback OU p2p.broadcast_block
          OU p2p_relay disponível
        - blocks_not_propagated: blocos que ficaram só no nó local
        - last_propagation: dict {ok, via_callback, via_p2p, via_relay}
        - status() expõe esses campos
  [FIX] _enviar_para_fila: /api/bootstrap/add NÃO existe em
        server.py v13.9.31 (era rota do server.py v12.x). Detecta
        HTTPError 404 na primeira tentativa, marca global
        _BOOTSTRAP_ENDPOINT_404_LOGGED=True e desiste (evita loop
        infinito de POSTs 404). Loga WARNING único explicando.
  [FIX] loop_mineracao(): aviso explícito no log se BRN_MINER_AUTO=0
        (antes return silencioso — operador não sabia que miner não
        ia subir) e se carteira indisponível.
  [FIX] __main__: standalone mostra claramente se MINER_AUTO=0;
        antes ficava sem explicação após os 5s de sleep.
  [KEEP] 100% do v7.4: gate de consenso estrito ≥6000, fork signal
        poll, fila bootstrap (compat com server legacy), deadlock
        breaker, hashrate média móvel, status() completo,
        aliases start_miner/start_mining/iniciar_miner/etc.
================================================================
"""
import os
import json
import time
import threading
import traceback
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

try:
    from brn_logger import get_logger
    def _log(msg): get_logger("miner").info(msg)
    def _log_dbg(msg): get_logger("miner").debug(msg)
except Exception:
    def _log(msg): print(f"[Miner] {msg}", flush=True)
    def _log_dbg(msg): pass

print(f"[Miner] Modulo carregado: {os.path.abspath(__file__)}", flush=True)

__version__ = "7.5.0"

MINER_INTERVAL      = int(os.environ.get("BRN_MINER_INTERVAL", "30"))
MINER_AUTO          = os.environ.get("BRN_MINER_AUTO", "1") == "1"
IS_ORIGIN           = os.environ.get("BRN_IS_ORIGIN", "0") == "1"

BASE_DIR                 = Path(__file__).resolve().parent
CURRENT_WALLET_ENC_FILE  = str(BASE_DIR / "current_wallet.enc")
CURRENT_WALLET_FILE      = str(BASE_DIR / "current_wallet.json")
VALIDATOR_SK_FILE        = str(BASE_DIR / ".validator_sk")

FORK_POLL_INTERVAL = float(os.environ.get("BRN_FORK_POLL_INTERVAL", "0.5"))

BOOTSTRAP_HTTP_PORT_DEFAULT = int(os.environ.get("BRN_BOOTSTRAP_HTTP_PORT", "5000"))
BOOTSTRAP_TIMEOUT_S = float(os.environ.get("BRN_BOOTSTRAP_TIMEOUT", "5.0"))
BOOTSTRAP_MAX_FAILS = int(os.environ.get("BRN_BOOTSTRAP_MAX_FAILS", "3"))
BOOTSTRAP_COOLDOWN_S = float(os.environ.get("BRN_BOOTSTRAP_COOLDOWN_S", "60"))
BOOTSTRAP_LOG_INTERVAL_S = float(os.environ.get("BRN_BOOTSTRAP_LOG_INTERVAL", "60"))

_MINER_INSTANCE = None
_MINER_LOCK = threading.Lock()

# [v7.5] Flag global: server.py v13.9.31 não tem /api/bootstrap/add.
# Detectado uma vez e depois desistimos (evita POSTs 404 repetidos).
_BOOTSTRAP_ENDPOINT_404_LOGGED = False
_BOOTSTRAP_ENDPOINT_404_LOCK = threading.Lock()


def get_miner(chain):
    global _MINER_INSTANCE
    with _MINER_LOCK:
        if _MINER_INSTANCE is None:
            _MINER_INSTANCE = Miner(chain)
        else:
            _MINER_INSTANCE.chain = chain
        return _MINER_INSTANCE


def _senha_sessao() -> str:
    return (os.environ.get("BRN_WALLET_SESSION_PASS", "").strip()
            or os.environ.get("BRN_NODE_PASSWORD", "").strip())


def _ler_validator_sk():
    """[NEW v7.5] Fallback: lê .validator_sk.

    Usado quando current_wallet.enc não pode ser decifrado (sem senha
    no env) mas auto_wire já instalou uma SK no chain via
    .validator_sk. A mineração precisa usar o MESMO address que o
    chain tem em _local_validator_sk (senão o coinbase vai para um
    endereço diferente do SK que assina).

    Formato do .validator_sk: "sk_hex" ou "sk_hex|resto".

    Retorna {"address", "pubkey", "source": "validator_sk"} ou {}.
    """
    try:
        p = Path(VALIDATOR_SK_FILE)
        if not p.exists():
            return {}
        content = p.read_text(encoding="utf-8").strip()
        if not content:
            _log_dbg(".validator_sk vazio")
            return {}
        sk_hex = content.split("|")[0].strip()
        if len(sk_hex) != 64:
            _log_dbg(f".validator_sk inválido (len={len(sk_hex)})")
            return {}
        try:
            int(sk_hex, 16)
        except ValueError:
            _log_dbg(".validator_sk não é hex")
            return {}
        try:
            from wallet import Wallet
            w = Wallet(private_key_hex=sk_hex)
            return {"address": w.address, "pubkey": w.pub_hex,
                    "source": "validator_sk"}
        except Exception as e:
            _log_dbg(f"derivação de .validator_sk falhou: {e}")
            return {}
    except Exception as e:
        _log_dbg(f"_ler_validator_sk falhou: {e}")
        return {}


def _ler_carteira_aberta():
    """Lê a carteira de mineração.

    Ordem:
      1. current_wallet.enc (se senha no env)
      2. current_wallet.json (plaintext legado)
      3. .validator_sk (fallback — auto_wire já usou essa)

    [NEW v7.5] Log explícito da fonte usada e dos motivos de falha.
    Antes era silencioso — operador não sabia por que miner não subia.
    """
    senha = _senha_sessao()
    if senha:
        try:
            from secure_store import load_current_wallet
            r = load_current_wallet(senha)
            if r and r.get("ok"):
                addr = (r.get("address") or "").strip()
                pub  = (r.get("pub_hex") or r.get("public_key")
                        or r.get("pubkey") or "").strip()
                if addr.startswith("brn1"):
                    _log_dbg(f"carteira via current_wallet.enc: {addr[:16]}...")
                    return {"address": addr, "pubkey": pub,
                            "source": "current_wallet.enc"}
                else:
                    _log_dbg(f"current_wallet.enc: address inválido ({addr[:16]}...)")
            else:
                _log_dbg(f"current_wallet.enc: load_current_wallet retornou {r}")
        except Exception as e:
            _log_dbg(f"current_wallet.enc falhou: {e}")
    else:
        _log_dbg("current_wallet.enc pulado: BRN_WALLET_SESSION_PASS/"
                 "BRN_NODE_PASSWORD vazia")

    try:
        p = Path(CURRENT_WALLET_FILE)
        if p.exists():
            with p.open("r", encoding="utf-8") as f:
                d = json.load(f)
            addr = (d.get("address") or "").strip()
            pub  = (d.get("pub_hex") or d.get("pubkey")
                    or d.get("public_key") or "").strip()
            if addr.startswith("brn1"):
                _log_dbg(f"carteira via current_wallet.json: {addr[:16]}...")
                return {"address": addr, "pubkey": pub,
                        "source": "current_wallet.json"}
    except Exception as e:
        _log_dbg(f"current_wallet.json falhou: {e}")

    # [NEW v7.5] Fallback: .validator_sk
    # auto_wire já usa .validator_sk para setar chain._local_validator_sk.
    # Se essa é a SK ativa (que assina blocos), a mineração TEM que usar
    # o mesmo address (senão o coinbase vai para outro endereço).
    vs = _ler_validator_sk()
    if vs:
        _log(f"carteira via .validator_sk (sem senha env): "
             f"addr={vs['address'][:16]}... pub={vs['pubkey'][:16]}...")
        return vs

    _log("NENHUMA carteira acessível (current_wallet.enc sem senha, "
         "current_wallet.json ausente, .validator_sk ausente/inválido) — "
         "miner NÃO vai iniciar")
    return {}


def _pubkey_no_db(bc, addr):
    try:
        utxos = bc.db.get_utxos(addr)
        for u in utxos:
            pk = (u.get("pubkey") or "").strip()
            if pk and set(pk) != {"0"}:
                return pk
    except Exception:
        pass
    return ""


def _parse_peer_endpoint(peer: str) -> Optional[tuple]:
    if not peer or ":" not in peer: return None
    s = peer.strip()
    scheme = "http"
    if "/" in s:
        s, _, scheme_part = s.partition("/")
        scheme = (scheme_part or "http").strip().lower()
        if scheme not in ("http", "https"): return None
    parts = s.split(":")
    if len(parts) == 2:
        host, p2p_s = parts
        http_s = str(BOOTSTRAP_HTTP_PORT_DEFAULT)
    elif len(parts) == 3:
        host, p2p_s, http_s = parts
    else:
        return None
    try:
        p2p_port = int(p2p_s)
        http_port = int(http_s)
    except ValueError:
        return None
    if not (1 <= p2p_port <= 65535 and 1 <= http_port <= 65535): return None
    if not host or len(host) > 255: return None
    return host, p2p_port, http_port, scheme


class Miner:
    def __init__(self, chain):
        self.chain = chain
        self._thread = None
        self._stop_evt = threading.Event()
        self.address = ""
        self.pubkey = ""
        self.running = False
        self.blocks_mined = 0
        self.last_error = ""
        self.last_height = None
        self.started_at = 0.0
        self.fork_aborts = 0
        self.last_fork_at = 0.0
        self._fork_aborts_for_signal = False
        self.is_origin = IS_ORIGIN
        self._bootstrap_fails: dict = {}
        self._bootstrap_lock = threading.Lock()
        self._last_queue_log = 0.0
        self._last_queue_value = -1

        self.hashrate = 0.0
        self.last_block_dt = 0.0
        self._hash_samples = []

        # [NEW v7.5] Rastreamento de propagação
        self.blocks_propagated = 0
        self.blocks_not_propagated = 0
        self.last_propagation = None  # dict | None

    def start(self, address, pubkey_hex="", is_origin: Optional[bool] = None):
        if self.running: return False, "ja rodando"
        if not address: return False, "endereco obrigatorio"
        if not pubkey_hex: pubkey_hex = _pubkey_no_db(self.chain, address)
        if not pubkey_hex:
            msg = f"pubkey desconhecida para {address} (receba uma tx antes)"
            self.last_error = msg
            _log(msg)
            return False, msg

        if is_origin is not None: self.is_origin = bool(is_origin)

        self.address = address
        self.pubkey = pubkey_hex
        self.blocks_mined = 0
        self.blocks_propagated = 0
        self.blocks_not_propagated = 0
        self.last_propagation = None
        self.last_error = ""
        self.last_height = None
        self.started_at = time.time()
        self.fork_aborts = 0
        self.last_fork_at = 0.0
        self._fork_aborts_for_signal = False
        self._stop_evt.clear()
        self.running = True
        self.hashrate = 0.0
        self.last_block_dt = 0.0
        self._hash_samples = []

        self._thread = threading.Thread(target=self._loop, daemon=True, name="Miner")
        self._thread.start()
        _log(f"Miner iniciado | addr={address[:16]}... | pub={pubkey_hex[:16]}... | is_origin={self.is_origin}")
        return True, "iniciado"

    def stop(self):
        if not self.running: return False, "nao estava rodando"
        self._stop_evt.set()
        self.running = False
        _log(f"Miner parado (total={self.blocks_mined})")
        return True, "parado"

    def status(self):
        uptime = int(time.time() - self.started_at) if self.started_at else 0
        fork_sig = getattr(self.chain, "_fork_signal", None)
        forking = bool(fork_sig and fork_sig.is_set())

        status_msg = ""
        rede_desc = bool(getattr(self.chain, "rede_descentralizada", False))
        if rede_desc:
            status_msg = "Descentralizada"
        elif self.is_origin:
            status_msg = "Validador (Bootstrap)"
        else:
            fila_n = len(getattr(self.chain, "fila_mineracao", {}) or {})
            status_msg = f"Aguardando Fila ({fila_n}/20)"

        with self._bootstrap_lock:
            n_peers = len(self._bootstrap_fails)
            n_blocked = sum(1 for e in self._bootstrap_fails.values()
                            if e.get("blocked_until", 0) > time.time())

        return {
            "running": self.running, "address": self.address, "pubkey": self.pubkey,
            "blocks_mined": self.blocks_mined, "height": self.chain.db.height(),
            "difficulty": self.chain.current_difficulty(), "last_error": self.last_error,
            "count": self.blocks_mined, "last_height": self.last_height, "uptime": uptime,
            "fork_aborts": self.fork_aborts,
            "last_fork_ago_s": (int(time.time() - self.last_fork_at) if self.last_fork_at else None),
            "fork_in_progress": forking, "bootstrap_status": status_msg,
            "rede_descentralizada": rede_desc, "is_origin": self.is_origin,
            "bootstrap_peers_tracked": n_peers,
            "bootstrap_peers_blocked": n_blocked,
            "hashrate_khs": round(self.hashrate / 1000.0, 2),
            "hashrate": round(self.hashrate, 2),
            "speed": round(self.hashrate, 2),
            # [NEW v7.5] Propagação
            "blocks_propagated": self.blocks_propagated,
            "blocks_not_propagated": self.blocks_not_propagated,
            "last_propagation": self.last_propagation,
        }

    def _network_is_ready(self) -> tuple[bool, str]:
        # [v7.4] Gate de consenso estrito ≥6000
        try:
            next_height = self.chain.db.height() + 1
            if (hasattr(self.chain, "_is_strict_consensus_height")
                    and self.chain._is_strict_consensus_height(next_height)):
                n_synced = (self.chain._count_synced_peers()
                            if hasattr(self.chain, "_count_synced_peers") else 0)
                need = (self.chain._min_peers_for_mining()
                        if hasattr(self.chain, "_min_peers_for_mining") else 3)
                if n_synced < need:
                    return False, (
                        f"Consenso estrito ≥{next_height}: "
                        f"{n_synced}/{need} peers sincronizados. "
                        f"Conecte mais peers ou ajuste "
                        f"BRN_MIN_PEERS_FOR_MINING."
                    )
        except Exception as e:
            _log_dbg(f"Falha ao checar gate de consenso estrito: {e}")

        # Checagem normal
        try:
            local_h = self.chain.db.height()
            max_peer_h = local_h

            peers = self.chain.db.listar_peers(apenas_ativos=False)
            for p in peers:
                if not isinstance(p, dict): continue
                addr = (p.get("address") or "").strip()
                if not addr or addr.startswith("127.") or addr == "0.0.0.0": continue

                ph = int(p.get("height", 0) or 0)
                ls = float(p.get("last_seen", 0) or 0)
                if ls > 0 and (time.time() - ls) < 300:
                    if ph > max_peer_h: max_peer_h = ph

            if max_peer_h > local_h + 2:
                return False, f"Sincronizando (Local: {local_h}, Rede: {max_peer_h})"

            if local_h >= max_peer_h:
                return True, "OK (No topo da rede)"

        except Exception as e:
            _log_dbg(f"Falha ao checar altura dos peers no SQLite: {e}")

        try:
            validators = self.chain._get_active_validators()
            if validators:
                required = self.chain._required_signatures(validators)
                trust = getattr(self.chain, "trust_net", None)
                if trust and hasattr(trust, "nodes"):
                    online_validators = 0
                    for pk in validators:
                        node = trust.nodes.get(pk)
                        if node and getattr(node, "connected", False):
                            online_validators += 1
                    if online_validators < required:
                        if self.is_origin:
                             return True, "OK (Origin bypass quorum)"
                        return False, f"Sem quórum para minerar (Validadores online: {online_validators}/{required})"
        except Exception as e:
            _log_dbg(f"Falha ao checar quórum de validadores: {e}")

        return True, "OK"

    def _should_continue(self) -> bool:
        if self._stop_evt.is_set(): return False
        fork_sig = getattr(self.chain, "_fork_signal", None)
        if fork_sig is not None and fork_sig.is_set():
            if not self._fork_aborts_for_signal:
                self.fork_aborts += 1
                self.last_fork_at = time.time()
                _log("[FORK] abortando bloco atual — reorg em andamento")
                self._fork_aborts_for_signal = True
            return False
        self._fork_aborts_for_signal = False
        return True

    def _peer_is_blocked(self, key: str) -> bool:
        with self._bootstrap_lock:
            e = self._bootstrap_fails.get(key)
            return e and e.get("blocked_until", 0) > time.time()

    def _peer_record_fail(self, key: str) -> None:
        now = time.time()
        with self._bootstrap_lock:
            e = self._bootstrap_fails.setdefault(key, {"fails": 0, "blocked_until": 0})
            e["fails"] = e.get("fails", 0) + 1
            if e["fails"] >= BOOTSTRAP_MAX_FAILS:
                e["blocked_until"] = now + BOOTSTRAP_COOLDOWN_S
                _log(f"[BOOTSTRAP] {key} bloqueado por {BOOTSTRAP_COOLDOWN_S:.0f}s ({e['fails']} falhas)")

    def _peer_record_success(self, key: str) -> None:
        with self._bootstrap_lock:
            self._bootstrap_fails.pop(key, None)

    def _load_bootstrap_peers(self) -> list:
        try:
            from brn_config import get_config
            cfg = get_config()
            peers = cfg.get("bootstrap_peers", []) if cfg else []
            if peers: return [str(p).strip() for p in peers if str(p).strip()]
        except Exception: pass
        env = os.environ.get("BRN_BOOTSTRAP_PEERS", "")
        return [p.strip() for p in env.split(",") if p.strip()]

    def _enviar_para_fila(self) -> bool:
        """Envia solicitação de entrada na fila de bootstrap.

        [FIX v7.5] server.py v13.9.31 removeu /api/bootstrap/add (era
        rota do server.py v12.x). Na primeira detecção de HTTP 404
        marca global _BOOTSTRAP_ENDPOINT_404_LOGGED=True e desiste —
        evita POSTs 404 em loop a cada 15s.
        """
        global _BOOTSTRAP_ENDPOINT_404_LOGGED

        with _BOOTSTRAP_ENDPOINT_404_LOCK:
            if _BOOTSTRAP_ENDPOINT_404_LOGGED:
                return False

        peers = self._load_bootstrap_peers()
        if not peers:
            self._log_bootstrap_status("Sem peers de bootstrap configurados", 0, force=True)
            return False

        endpoints = []
        for p in peers:
            ep = _parse_peer_endpoint(p)
            if ep: endpoints.append((p, ep))

        if not endpoints: return False

        body = json.dumps({"address": self.address, "pubkey": self.pubkey}).encode("utf-8")

        def _call_one(item):
            raw, (host, _p2p, http_port, scheme) = item
            key = f"{host}:{http_port}/{scheme}"
            if self._peer_is_blocked(key): return (item, None, "cooldown")
            url = f"{scheme}://{host}:{http_port}/api/bootstrap/add"
            try:
                req = urllib.request.Request(url, data=body,
                                              headers={"Content-Type": "application/json"},
                                              method="POST")
                with urllib.request.urlopen(req, timeout=BOOTSTRAP_TIMEOUT_S) as resp:
                    return (item, json.loads(resp.read().decode("utf-8")), None)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return (item, None, "endpoint_404")
                return (item, None, f"HTTP {e.code}")
            except Exception as e:
                return (item, None, str(e))

        results = []
        if len(endpoints) == 1:
            results = [_call_one(endpoints[0])]
        else:
            with ThreadPoolExecutor(max_workers=min(len(endpoints), 8)) as ex:
                results = list(ex.map(_call_one, endpoints))

        confirmed_desc = False
        best_queue = 0
        got_404 = False

        for item, data, err in results:
            raw_peer, (host, _p2p, http_port, scheme) = item
            key = f"{host}:{http_port}/{scheme}"
            if err:
                if err == "endpoint_404":
                    got_404 = True
                    continue
                if err != "cooldown":
                    self._peer_record_fail(key)
                continue
            if not data or not data.get("ok"):
                self._peer_record_fail(key)
                continue
            self._peer_record_success(key)
            fila = int(data.get("fila_tamanho", 0) or 0)
            desc = bool(data.get("rede_descentralizada", False))
            if fila > best_queue: best_queue = fila
            if desc: confirmed_desc = True

        # [FIX v7.5] 404 → rota não existe no server.py atual. Desiste.
        if got_404:
            with _BOOTSTRAP_ENDPOINT_404_LOCK:
                if not _BOOTSTRAP_ENDPOINT_404_LOGGED:
                    _BOOTSTRAP_ENDPOINT_404_LOGGED = True
                    _log("[BOOTSTRAP] /api/bootstrap/add retornou 404 — "
                         "server.py v13.9.31 removeu esta rota. "
                         "Bootstrap via fila DESATIVADO. "
                         "Para minerar: use rede_descentralizada=1 no DB "
                         "(via /api/status ou force boot) ou BRN_AUTO_MINE=1.")
            return False

        if confirmed_desc:
            if not self.chain.rede_descentralizada:
                self.chain.rede_descentralizada = True
                try: self.chain.db.set_meta("rede_descentralizada", "1")
                except Exception: pass
            return True

        self._log_bootstrap_status(
            f"Aguardando descentralização (fila máx: {best_queue}/20)", best_queue)
        return False

    def _log_bootstrap_status(self, msg: str, queue: int, force: bool = False) -> None:
        now = time.time()
        if (force or (queue != self._last_queue_value)
                or (now - self._last_queue_log >= BOOTSTRAP_LOG_INTERVAL_S)):
            _log(f"[BOOTSTRAP] {msg}")
            self._last_queue_log = now
            self._last_queue_value = queue

    def _track_propagation(self, block) -> None:
        """[NEW v7.5] Rastreia se o bloco tem como propagar.

        Não interfere no callback — blockchain._fire_block_mined
        (v9.7.5) já logou o resultado real. Aqui só contabilizamos
        para status() e alertamos se NENHUM caminho de saída existe.
        """
        has_callback = getattr(self.chain, "on_block_mined", None) is not None
        p2p = getattr(self.chain, "p2p", None)
        has_p2p_broadcast = (p2p is not None
                             and hasattr(p2p, "broadcast_block"))

        has_relay = False
        try:
            import p2p_relay  # noqa: F401
            has_relay = hasattr(p2p_relay, "P2PRelay")
        except ImportError:
            pass

        if has_callback or has_p2p_broadcast or has_relay:
            self.blocks_propagated += 1
            self.last_propagation = {
                "ok": True,
                "via_callback": has_callback,
                "via_p2p_broadcast": has_p2p_broadcast,
                "via_relay": has_relay,
            }
        else:
            self.blocks_not_propagated += 1
            self.last_propagation = {
                "ok": False,
                "via_callback": False,
                "via_p2p_broadcast": False,
                "via_relay": False,
            }
            _log(f"[PROPAGACAO] ATENCAO: bloco #{self.last_height} "
                 f"nao tem como sair — on_block_mined=None, "
                 f"p2p.broadcast_block ausente, p2p_relay indisponivel. "
                 f"Bloco fica SO LOCAL.")

    def _loop(self):
        try:
            db_flag = self.chain.db.get_meta("rede_descentralizada")
            if db_flag is not None and str(db_flag) in ("1", "true", "True"):
                if not self.chain.rede_descentralizada:
                    self.chain.rede_descentralizada = True
                    _log("[BOOT] rede_descentralizada=1 lido do DB")
        except Exception: pass

        while not self._stop_evt.is_set():
            try:
                if self.chain.db.height() < 0:
                    if self._stop_evt.wait(timeout=5): break
                    continue

                if not self.pubkey:
                    self.running = False
                    return

                if not self.is_origin and not self.chain.rede_descentralizada:
                    t_call = time.time()
                    self._enviar_para_fila()
                    if self._stop_evt.wait(timeout=max(1.0, 15.0 - (time.time() - t_call))):
                        break
                    continue

                fork_sig = getattr(self.chain, "_fork_signal", None)
                if fork_sig is not None and fork_sig.is_set():
                    waited = 0.0
                    while (fork_sig.is_set() and waited < 60.0
                           and not self._stop_evt.is_set()):
                        if self._stop_evt.wait(FORK_POLL_INTERVAL): break
                        waited += FORK_POLL_INTERVAL
                    if self._stop_evt.is_set(): break
                    continue

                ready, reason = self._network_is_ready()
                if not ready:
                    self.last_error = reason
                    _log(f"[MINER] Pausado: {reason}")
                    if self._stop_evt.wait(5.0): break
                    continue

                self.last_error = ""
                _t0 = time.time()
                block = self.chain.mine_block_interruptible(
                    self.address, self.pubkey,
                    should_continue=self._should_continue,
                )

                if block is not None:
                    _dt = time.time() - _t0
                    self.last_block_dt = _dt
                    if _dt > 0:
                        diff = block.get("difficulty", self.chain.current_difficulty())
                        expected_hashes = 16 ** diff
                        current_rate = expected_hashes / _dt

                        self._hash_samples.append(current_rate)
                        if len(self._hash_samples) > 10:
                            self._hash_samples.pop(0)
                        self.hashrate = sum(self._hash_samples) / len(self._hash_samples)

                if block is None:
                    if self._stop_evt.is_set(): break
                    continue

                self.blocks_mined += 1
                self.last_height = block.get("height")
                _log(f"OK Bloco #{self.last_height} minerado (total={self.blocks_mined})")

                # [NEW v7.5] Rastreia propagação
                self._track_propagation(block)

                time.sleep(0.2)

            except ValueError as e:
                self.last_error = f"ValueError: {e}"
                _log(f"Miner ValueError (retry em 5s): {e}")
                if self._stop_evt.wait(timeout=5): break
                continue
            except Exception as e:
                self.last_error = str(e)
                _log(f"Miner exception: {e}")
                traceback.print_exc()
                if self._stop_evt.wait(timeout=3): break

        self.running = False
        _log("Miner loop encerrado")


def loop_mineracao(chain, intervalo=None):
    """Loop principal de mineração.

    [FIX v7.5] Aviso explícito se BRN_MINER_AUTO=0 (antes silencioso)
    e se carteira indisponível (antes o miner nunca subia sem aviso).
    """
    if not MINER_AUTO:
        _log("MINER_AUTO=0 — miner NAO vai iniciar. "
             "Defina BRN_MINER_AUTO=1 no env para habilitar.")
        return
    time.sleep(5)
    m = get_miner(chain)
    w = _ler_carteira_aberta()
    if not w.get("address"):
        _log("[Miner] carteira indisponivel — miner NAO vai iniciar. "
             "Defina BRN_WALLET_SESSION_PASS (para current_wallet.enc) "
             "ou crie .validator_sk.")
        return
    ok, msg = m.start(w["address"], w.get("pubkey", ""))
    if not ok:
        _log(f"[Miner] start falhou: {msg}")


def iniciar_mineracao(chain, intervalo=None):
    t = threading.Thread(target=loop_mineracao, args=(chain, intervalo),
                         daemon=True, name="MinerLoop")
    t.start()
    return t


start_miner = start_mining = iniciar_miner = iniciar_miner_loop = iniciar_mineracao


# ============================================================
# STANDALONE — processo dedicado no modo multi-processos.
# iniciar.sh lança: python3 miner_loop.py
# Cada processo abre o seu próprio Blockchain sobre o SQLite WAL.
# ============================================================
if __name__ == "__main__":
    import signal as _signal
    import logging as _logging

    _logging.basicConfig(
        level=_logging.INFO,
        format="%(asctime)s [%(levelname)s] miner: %(message)s",
        datefmt="%H:%M:%S",
    )
    _mlog = _logging.getLogger("miner_standalone")
    _mlog.info("miner_loop.py v%s — standalone", __version__)

    from blockchain import Blockchain as _Blockchain

    _db = os.environ.get("BRN_DB", "brn_v2_chain.db")
    _chain = _Blockchain(_db, auto_genesis=True)
    _mlog.info("[Miner] chain aberta (altura=#%s)", _chain.db.height())

    _stop_evt = threading.Event()

    def _shutdown(*_):
        _mlog.info("[Miner] sinal recebido — parando loop...")
        _stop_evt.set()
        try:
            get_miner(_chain).stop()
        except Exception:
            pass

    _signal.signal(_signal.SIGTERM, _shutdown)
    _signal.signal(_signal.SIGINT, _shutdown)

    # [FIX v7.5] mostra claramente se MINER_AUTO está off
    if not MINER_AUTO:
        _mlog.warning("BRN_MINER_AUTO=0 — miner NAO vai iniciar em modo auto. "
                      "Para forcar em standalone, defina BRN_MINER_AUTO=1")

    iniciar_mineracao(_chain)

    try:
        while not _stop_evt.wait(15):
            _m = get_miner(_chain)
            _mlog.info(
                "[Miner] ativo=%s blocos=%d propagados=%d sem_prop=%d hashrate=%.0f h/s",
                getattr(_m, "running", False),
                getattr(_m, "blocks_mined", 0),
                getattr(_m, "blocks_propagated", 0),
                getattr(_m, "blocks_not_propagated", 0),
                getattr(_m, "hashrate", 0.0) or 0.0,
            )
    except KeyboardInterrupt:
        _shutdown()
    _mlog.info("[Miner] encerrado")
