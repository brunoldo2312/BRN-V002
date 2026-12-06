"""blockchain.py — Núcleo da Blockchain BRN
Versão: 9.7.2 | Data: 06/12/2026
================================================================
v9.7.2 (2026-12-06) — GATE DE MINERAÇÃO MANUAL:
  [NEW] BRN_PEER_MAX_AGE_S (default 300s) — idade máxima de peer
        para contar no gate manual.
  [NEW] Blockchain.manual_mining_gate(): exige ≥3 peers remotos,
        DISTINTOS e RECENTES na altura EXATA local. Compara
        tip_hash quando ambos disponíveis. Bloqueia se qualquer
        peer estiver à frente, se <3 peer válidos, ou se houver
        falha ao consultar peers. NUNCA faz fallback isolado.
  [NEW] mine_block_interruptible(manual=True): aplica o gate
        antes do PoW, exceto quando chain._auto_mining_active=True
        (setado por server.py durante a auto-mineração). Garante
        que chamadas alternativas NÃO contornem o gate.
  [KEEP] 100% do v9.7.1.
v9.7.1 (2026-11-27) — P0-1 (relatório de escalabilidade):
  [NEW] accept_block usa self.db.apply_block_atomic(block) — UMA
        transação SQLite por bloco. Antes: add_block + N×apply_tx +
        N×remove_mempool geravam ~3N commits curtos (~1.500 em bloco
        cheio). Agora: BEGIN IMMEDIATE → bloco → todas as txs →
        mempool → tx_index → COMMIT. Rollback desfaz tudo.
  [NEW] Fallback automático: se db.py < 9.9.0 (sem
        apply_block_atomic), accept_block usa o loop antigo. Permite
        atualizar blockchain.py antes do db.py sem quebrar.
  [NEW] Contratos (deploy/call) são aplicados DEPOIS do commit do
        bloco (são side-effects fora do DB de UTXO; reconstruíveis em
        reorg).
  [KEEP] 100% do v9.7.0: consenso estrito ≥6000, _count_synced_peers,
         _min_peers_for_mining, _count_external_sigs, auto-wire,
         PBFT opcional, checkpoints, quórum REQUIRE_ALL_SIGS.
v9.7.0 (2026-11-23) — CONSENSO ESTRITO A PARTIR DO BLOCO 6000:
  [NEW] CONSENSUS_STRICT_FROM_HEIGHT (default 6000, env
        BRN_CONSENSUS_STRICT_FROM). A partir dessa altura:
          - _validate_validators_sig NÃO usa mais NENHUM bypass
            (bootstrap local, estrangeira, trust_score, skip_until,
            assume_valid). Só aceita se tiver N assinaturas de
            pubkeys DISTINTAS no set local.
          - validate_block não aceita assume_valid em blocos ≥ limite.
          - mine_block_interruptible retorna None se
            _count_synced_peers() < _min_peers_for_mining().
  [NEW] _count_synced_peers(): conta peers com height dentro de
        ±PEER_SYNC_TOLERANCE da altura local (default ±2).
  [NEW] _min_peers_for_mining() = MIN_PEERS_FOR_MINING (default 3,
        env BRN_MIN_PEERS_FOR_MINING).
  [NEW] _count_external_sigs(): conta assinaturas válidas que NÃO
        são da _local_validator_sk. Usado para garantir que a rede
        realmente assinou, não só o nó local.
  [NEW] Em blocos ≥ CONSENSUS_STRICT_FROM_HEIGHT, _validate_validators_sig
        exige `external_sigs >= required - 1` (ou seja, se required=3,
        precisa de ≥2 assinaturas de peers externos — a sua conta como 1).
  [NEW] Logs claros: "[CONSENSUS] altura X < 6000: usando bypass
        bootstrap" / "[CONSENSUS] altura X ≥ 6000: consenso ESTRITO".
  [KEEP] v9.6.0: auto-wire (trust_net, local_validator_sk,
         sign_collector), set_p2p cria collector automaticamente.
v9.6.0 (2026-11-22) — AUTO-WIRE DE CONSENSO
v9.5.9 (2026-11-15) — ROBUSTEZ DE BANCO DE DADOS
================================================================
"""
from __future__ import annotations

__version__ = "9.7.2"

import os
import time
import math
import hmac
import json
import hashlib
import logging
from typing import Optional

import orjson

from crypto import double_sha256, sha256
from db import ChainDB


log = logging.getLogger("blockchain")

COIN_NAME       = "BrunoCoin"
TICKER          = "BRN"
DECIMALS        = 8
UNIT            = 10 ** DECIMALS
MAX_SUPPLY      = 21_000_000 * UNIT
INITIAL_REWARD  = 50 * UNIT
HALVING_INTERVAL = 210_000

BLOCK_TIME          = int(os.environ.get("BRN_BLOCK_TIME",       "30"))
DIFFICULTY_INTERVAL = int(os.environ.get("BRN_DIFF_INTERVAL",    "50"))
MAX_DIFFICULTY      = int(os.environ.get("BRN_MAX_DIFFICULTY",   "7"))
INITIAL_DIFFICULTY  = int(os.environ.get("BRN_MIN_DIFFICULTY",   "5"))
FORCE_DIFFICULTY    = os.environ.get("BRN_FORCE_DIFFICULTY", "").strip()

MAX_TX_PER_BLOCK   = 500
MIN_RELAY_FEE      = 1000
MAX_REORG_DEPTH    = 2000
HASH_BATCH_SIZE    = 5000
AUTH_TAG_START_HEIGHT = 6000
CHECKPOINT_INTERVAL   = 1000
MTP_WINDOW            = 50
FILA_MAX_MINERADORES  = 20

MAX_VALIDATORS       = int(os.environ.get("BRN_MAX_VALIDATORS", "5"))
REQUIRE_ALL_SIGS     = os.environ.get("BRN_REQUIRE_ALL_SIGS", "1") == "1"
VALIDATOR_QUORUM     = float(os.environ.get("BRN_VALIDATOR_QUORUM", "0.67"))
SIG_COLLECT_TIMEOUT  = float(os.environ.get("BRN_SIG_COLLECT_TIMEOUT", "10"))
MAX_MEMPOOL_SIZE     = int(os.environ.get("BRN_MAX_MEMPOOL_SIZE", "5000"))

BOOTSTRAP_TRUST_THRESHOLD = float(
    os.environ.get("BRN_BOOTSTRAP_TRUST_THRESHOLD", "500")
)

BRN_BOOTSTRAP_SKIP_SIGS_UNTIL = int(
    os.environ.get("BRN_BOOTSTRAP_SKIP_SIGS_UNTIL", "0") or "0"
)

BRN_ASSUME_VALID_UNTIL = int(
    os.environ.get("BRN_ASSUME_VALID_UNTIL", "0") or "0"
)

BRN_CHECKPOINT_AUTO_HEIGHT = int(
    os.environ.get("BRN_CHECKPOINT_AUTO_HEIGHT", "0") or "0"
)

BRN_PBFT_ENFORCE = os.environ.get("BRN_PBFT_ENFORCE", "0") == "1"
BRN_PBFT_START_HEIGHT = int(os.environ.get("BRN_PBFT_START_HEIGHT", "0"))

BRN_STRICT_MULTISIG = os.environ.get("BRN_STRICT_MULTISIG", "0") == "1"

BRN_TRUST_FALLBACK_TO_TOP = os.environ.get("BRN_TRUST_FALLBACK_TO_TOP", "0") == "1"

BRN_AUTO_WIRE = os.environ.get("BRN_AUTO_WIRE", "1") == "1"

# ============================================================
# [v9.7.0] CONSENSO ESTRITO A PARTIR DO BLOCO 6000
# ============================================================
CONSENSUS_STRICT_FROM_HEIGHT = int(
    os.environ.get("BRN_CONSENSUS_STRICT_FROM", "6000") or "6000"
)
MIN_PEERS_FOR_MINING = int(
    os.environ.get("BRN_MIN_PEERS_FOR_MINING", "3") or "3"
)
PEER_SYNC_TOLERANCE = int(
    os.environ.get("BRN_PEER_SYNC_TOLERANCE", "2") or "2"
)

# ============================================================
# [v9.7.2] CONFIG DO GATE DE MINERAÇÃO MANUAL
# Exige N peers remotos, DISTINTOS, RECENTES (idade ≤ max) na
# altura EXATA local. Aplicado aos botões "Minerar local/solo"
# e "Minerar pool" (endpoints e caminho do núcleo).
# ============================================================
BRN_PEER_MAX_AGE_S = int(
    os.environ.get("BRN_PEER_MAX_AGE_S", "300") or "300"
)
if BRN_PEER_MAX_AGE_S <= 0:
    BRN_PEER_MAX_AGE_S = 300

# Piso absoluto 3 — mesmo se BRN_MIN_PEERS_FOR_MINING < 3 for
# setado (usado por outras lógicas do nó), o gate manual exige ≥3.
MANUAL_MIN_PEERS_FOR_MINING = max(3, int(MIN_PEERS_FOR_MINING))

if CONSENSUS_STRICT_FROM_HEIGHT > 0:
    log.warning(
        "[CONSENSUS] A partir do bloco #%d: "
        "consenso ESTRITO (sem bypass de multi-sig, "
        "exige ≥%d peers sincronizados para minerar).",
        CONSENSUS_STRICT_FROM_HEIGHT, MIN_PEERS_FOR_MINING,
    )

if BRN_STRICT_MULTISIG:
    BRN_BOOTSTRAP_SKIP_SIGS_UNTIL = 0
    BRN_ASSUME_VALID_UNTIL = 0
    log.warning(
        "[STRICT] BRN_STRICT_MULTISIG=1 — TODOS os bypasses de "
        "multi-sig foram desativados. A rede vai travar se os "
        "validadores não assinarem."
    )

if not (0.0 < VALIDATOR_QUORUM <= 1.0):
    VALIDATOR_QUORUM = 0.67
if SIG_COLLECT_TIMEOUT <= 0:
    SIG_COLLECT_TIMEOUT = 10.0
if BOOTSTRAP_TRUST_THRESHOLD < 0:
    BOOTSTRAP_TRUST_THRESHOLD = 500.0
if BRN_BOOTSTRAP_SKIP_SIGS_UNTIL < 0:
    BRN_BOOTSTRAP_SKIP_SIGS_UNTIL = 0
if BRN_ASSUME_VALID_UNTIL < 0:
    BRN_ASSUME_VALID_UNTIL = 0
if BRN_CHECKPOINT_AUTO_HEIGHT < 0:
    BRN_CHECKPOINT_AUTO_HEIGHT = 0
if BRN_PBFT_START_HEIGHT < 0:
    BRN_PBFT_START_HEIGHT = 0

if BRN_ASSUME_VALID_UNTIL > 0:
    log.warning(
        "[ASSUME-VALID] Ativo até altura %d — blocos nessa faixa pulam "
        "validação completa.",
        BRN_ASSUME_VALID_UNTIL,
    )
if BRN_CHECKPOINT_AUTO_HEIGHT > 0:
    log.warning(
        "[AUTO-CHECKPOINT] Checkpoint automático na altura %d.",
        BRN_CHECKPOINT_AUTO_HEIGHT,
    )
if BRN_PBFT_ENFORCE:
    log.warning(
        "[PBFT] ENFORCE=1 — blocos a partir da altura %d sem "
        "pbft_commits válidos serão rejeitados.",
        BRN_PBFT_START_HEIGHT,
    )
if BRN_TRUST_FALLBACK_TO_TOP:
    log.warning(
        "[TRUST] BRN_TRUST_FALLBACK_TO_TOP=1 — _get_active_validators "
        "vai usar get_top_validators() quando active estiver vazio. "
        "ISSO PODE INTRODUZIR FANTASMAS NO QUÓRUM."
    )

GENESIS_PREV      = "0" * 64
GENESIS_TIMESTAMP = 1700000000
GENESIS_REWARD    = INITIAL_REWARD
GENESIS_ADDRESS   = "brn1qxyzk7y0v2j4g0a8d9n5t2k7h4s6w8c9p2e"
GENESIS_PUBKEY    = ""

SIGNING_DOMAIN   = b"BRN-TX-v1|"
AUTH_TAG_DOMAIN  = b"BRN-BLOCK-AUTH-v1|"
BLOCK_SIG_DOMAIN = b"BRN-BLOCK-SIG-v1|"
_CORE_V          = 1
NETWORK_SECRET = os.environ.get("BRN_NETWORK_SECRET", "").strip()

try:
    import brn_miner as _brn_miner_c
    _HAS_C_MINER = _brn_miner_c.is_available()
    if _HAS_C_MINER:
        log.info("PoW C acceleration ATIVA (%s)", _brn_miner_c.library_path())
    else:
        log.info("PoW C acceleration indisponível — usando Python puro")
except Exception as _e:
    _brn_miner_c = None
    _HAS_C_MINER = False
    log.debug("brn_miner.py nao disponivel: %s", _e)


def miner_info() -> dict:
    if _HAS_C_MINER and _brn_miner_c is not None:
        return {"c_available": True, "path": str(_brn_miner_c.library_path()),
                "python_fallback": True}
    return {"c_available": False, "path": None, "python_fallback": True}


_checkpoints: dict = {}
_checkpoint_priv = None


def set_checkpoints(d: dict) -> None:
    global _checkpoints
    _checkpoints = {str(k): v for k, v in (d or {}).items()}


def set_checkpoint_priv(priv) -> None:
    global _checkpoint_priv
    _checkpoint_priv = priv


def get_checkpoints() -> dict:
    return dict(_checkpoints)


def _create_auto_checkpoint(block: dict) -> None:
    if _checkpoint_priv is None:
        log.warning(
            "[CHECKPOINT] #%d NÃO criado: _checkpoint_priv não configurada",
            block["height"],
        )
        return
    try:
        from checkpoints import sign_checkpoint, save_checkpoints, load_checkpoints
        h = int(block["height"])
        cp = sign_checkpoint(h, block["hash"], _checkpoint_priv)
        if not cp:
            log.warning("[CHECKPOINT] #%d sign_checkpoint retornou vazio", h)
            return
        cps = load_checkpoints()
        cps[str(h)] = cp
        save_checkpoints(cps)
        _checkpoints[str(h)] = cp
        log.warning(
            "[CHECKPOINT] #%d criado automaticamente: %s...",
            h, block["hash"][:32],
        )
    except Exception as e:
        log.error("[CHECKPOINT] #%d falhou: %s", block["height"], e)


def _verify_checkpoint_for_block(block) -> tuple:
    cp = _checkpoints.get(str(block["height"]))
    if not cp:
        return True, ""
    if cp.get("hash") != block["hash"]:
        return False, f"checkpoint mismatch em #{block['height']}"
    try:
        from checkpoints import verify_checkpoint
        if not verify_checkpoint(cp):
            return False, f"checkpoint invalido em #{block['height']}"
    except ImportError:
        pass
    except Exception as e:
        return False, f"checkpoint verify erro: {e}"
    return True, ""


def _maybe_sign_checkpoint(block) -> None:
    if _checkpoint_priv is None:
        return
    try:
        h = int(block["height"])
        if h == 0 or h % CHECKPOINT_INTERVAL != 0:
            return
        from checkpoints import sign_checkpoint, save_checkpoints
        from wallet import Wallet
        priv = _checkpoint_priv
        if isinstance(priv, str):
            priv = Wallet(private_key_hex=priv.strip())
        cp = sign_checkpoint(h, block["hash"], priv)
        if not cp:
            return
        _checkpoints[str(h)] = cp
        save_checkpoints(_checkpoints)
        print(f"[CHECKPOINT] #{h} assinado e salvo")
    except Exception:
        pass


def signing_hash_block(block: dict) -> bytes:
    raw_msg = BLOCK_SIG_DOMAIN + block["hash"].encode()
    return sha256(raw_msg)


def sign_block_as_validator(block: dict, priv) -> dict:
    if priv is None:
        return {}
    try:
        from wallet import Wallet
        if not isinstance(priv, Wallet):
            if isinstance(priv, str):
                priv = Wallet(private_key_hex=priv.strip())
            else:
                return {}
        h = signing_hash_block(block)
        sig = priv.sign(h)
        return {
            "pubkey": priv.pub_hex,
            "signature": sig,
        }
    except Exception as e:
        log.debug(f"sign_block falhou: {e}")
        return {}


def verify_block_signature(pubkey_hex: str, block: dict, sig_hex: str) -> bool:
    try:
        from wallet import Wallet
        h = signing_hash_block(block)
        return Wallet.verify(h, sig_hex, pubkey_hex)
    except Exception:
        return False


def compute_auth_tag(height: int, block_hash_hex: str, secret: str = None) -> str:
    sec = secret if secret is not None else NETWORK_SECRET
    if not sec:
        return ""
    msg = AUTH_TAG_DOMAIN + f"{int(height)}:{block_hash_hex}".encode()
    return hmac.new(sec.encode(), msg, hashlib.sha256).hexdigest()


def verify_auth_tag(height: int, block_hash_hex: str, tag: str,
                    secret: str = None) -> bool:
    expected = compute_auth_tag(height, block_hash_hex, secret)
    if not expected or not tag:
        return False
    return hmac.compare_digest(expected, tag)


def block_hash(prev_hash, merkle, timestamp, nonce, difficulty) -> str:
    header = f"{prev_hash}{merkle}{timestamp}{nonce}{difficulty}"
    return double_sha256(header.encode()).hex()


def target_from_difficulty(difficulty: int) -> int:
    return int("0" * int(difficulty) + "f" * (64 - int(difficulty)), 16)


def meets_difficulty(h_hex: str, difficulty: int) -> bool:
    try:
        return int(h_hex, 16) <= target_from_difficulty(difficulty)
    except Exception:
        return False


def work_from_difficulty(difficulty) -> int:
    return 16 ** int(difficulty)


def compute_merkle_root(txids: list) -> str:
    if not txids:
        return "0" * 64
    layer = [bytes.fromhex(t) for t in txids]
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [sha256(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0].hex()


def _tx_core(tx: dict) -> dict:
    inputs = [{"txid": i["txid"], "vout": i["vout"], "pubkey": i.get("pubkey", "")}
              for i in tx["inputs"]]
    outputs = [{"address": o["address"], "amount": o["amount"],
                "pubkey": o.get("pubkey", "")} for o in tx["outputs"]]
    core = {"v": _CORE_V, "inputs": inputs, "outputs": outputs,
            "timestamp": tx["timestamp"], "locktime": tx.get("locktime", 0),
            "nonce": tx.get("nonce", 0)}
    if "data" in tx and tx["data"] is not None:
        core["data"] = tx["data"]
    if "height" in tx:
        core["height"] = tx["height"]
    return core


def _serialize_core(tx: dict) -> bytes:
    return orjson.dumps(_tx_core(tx), option=orjson.OPT_SORT_KEYS)


def txid(tx: dict) -> str:
    return double_sha256(_serialize_core(tx)).hex()


def signing_hash(tx: dict) -> bytes:
    return double_sha256(SIGNING_DOMAIN + _serialize_core(tx))


def _pow_search_py(prev_hash, merkle, ts, diff, nonce_start=0,
                   should_continue=None, progress_cb=None):
    prefix = f"{prev_hash}{merkle}{ts}".encode()
    diff_bytes = str(diff).encode()
    target_int = int("0" * int(diff) + "f" * (64 - int(diff)), 16)
    sha = hashlib.sha256
    nonce = nonce_start
    hashes_done = 0
    while True:
        for _ in range(HASH_BATCH_SIZE):
            data = prefix + str(nonce).encode() + diff_bytes
            h = sha(sha(data).digest()).digest()
            if int.from_bytes(h, "big") <= target_int:
                return nonce, h.hex(), hashes_done + 1
            nonce += 1
        hashes_done += HASH_BATCH_SIZE
        time.sleep(0)
        if should_continue is not None and not should_continue():
            return None, None, hashes_done
        if progress_cb is not None:
            try:
                progress_cb(nonce, hashes_done)
            except Exception:
                pass


def _pow_search_c(prev_hash, merkle, ts, diff, nonce_start,
                  should_continue, progress_cb):
    prefix = f"{prev_hash}{merkle}{ts}"
    diff_str = str(int(diff))
    nonce = nonce_start
    hashes_done = 0
    while True:
        try:
            result = _brn_miner_c.pow_search(
                prefix, diff_str, int(diff),
                nonce_start=nonce, max_iters=HASH_BATCH_SIZE,
            )
        except Exception:
            return _pow_search_py(prev_hash, merkle, ts, diff, nonce,
                                  should_continue, progress_cb)
        if result is None:
            return _pow_search_py(prev_hash, merkle, ts, diff, nonce,
                                  should_continue, progress_cb)
        found_nonce, found_hash, batch_hashes = result
        hashes_done += batch_hashes
        if found_nonce is not None:
            return found_nonce, found_hash, hashes_done
        nonce += batch_hashes
        if should_continue is not None and not should_continue():
            return None, None, hashes_done
        if progress_cb is not None:
            try:
                progress_cb(nonce, hashes_done)
            except Exception:
                pass


def _pow_search(prev_hash, merkle, ts, diff, nonce_start=0,
                should_continue=None, progress_cb=None):
    if _HAS_C_MINER and _brn_miner_c is not None:
        return _pow_search_c(prev_hash, merkle, ts, diff, nonce_start,
                             should_continue, progress_cb)
    return _pow_search_py(prev_hash, merkle, ts, diff, nonce_start,
                          should_continue, progress_cb)


def make_coinbase(address: str, pubkey_hex: str, height: int, reward: int,
                  fila_mineracao: dict = None) -> dict:
    if not pubkey_hex:
        raise ValueError("make_coinbase: pubkey_hex é obrigatória")
    outputs = []
    if fila_mineracao and len(fila_mineracao) > 0:
        valor_validador = int(reward * 0.5)
        valor_restante = reward - valor_validador
        valor_por_cliente = valor_restante // len(fila_mineracao)
        outputs.append({"address": address, "amount": valor_validador,
                        "pubkey": pubkey_hex})
        for cliente_addr, cliente_pub in fila_mineracao.items():
            outputs.append({"address": cliente_addr, "amount": valor_por_cliente,
                            "pubkey": cliente_pub})
        total_pago = sum(o["amount"] for o in outputs)
        if total_pago < reward:
            outputs[0]["amount"] += (reward - total_pago)
    else:
        outputs.append({"address": address, "amount": int(reward),
                        "pubkey": pubkey_hex})
    cb = {
        "txid": "",
        "inputs": [{"txid": "0" * 64, "vout": 0xFFFFFFFF,
                    "pubkey": "", "signature": ""}],
        "outputs": outputs,
        "timestamp": int(time.time()),
        "locktime": 0,
        "height": int(height),
        "nonce": 0,
    }
    cb["txid"] = txid(cb)
    return cb


def build_genesis() -> dict:
    cb = {
        "txid": "",
        "inputs": [{"txid": "0" * 64, "vout": 0xFFFFFFFF,
                    "pubkey": "", "signature": ""}],
        "outputs": [{"address": GENESIS_ADDRESS, "amount": GENESIS_REWARD,
                     "pubkey": GENESIS_PUBKEY}],
        "timestamp": GENESIS_TIMESTAMP,
        "locktime": 0,
        "height": 0,
        "nonce": 0,
    }
    cb["txid"] = txid(cb)
    merkle = compute_merkle_root([cb["txid"]])
    nonce = 0
    while True:
        h = block_hash(GENESIS_PREV, merkle, GENESIS_TIMESTAMP, nonce, 1)
        if h.startswith("0"):
            break
        nonce += 1
    g = {
        "height": 0, "hash": h, "prev_hash": GENESIS_PREV,
        "timestamp": GENESIS_TIMESTAMP, "nonce": nonce, "merkle": merkle,
        "difficulty": 1, "transactions": [cb],
        "cumulative_work": work_from_difficulty(1), "validators_sig": [],
    }
    tag = compute_auth_tag(0, h)
    if tag:
        g["auth_tag"] = tag
    return g


GENESIS_BLOCK = build_genesis()


class Blockchain:
    def __init__(self, db_path="brn_v2_chain.db", genesis_address=None,
                 genesis_pubkey=None, auto_genesis=True, network_secret=None,
                 require_auth_tag=None):
        self.db = ChainDB(db_path)

        try:
            if hasattr(self.db, 'conn') and self.db.conn is not None:
                self.db.conn.execute("PRAGMA journal_mode=WAL;")
                self.db.conn.execute("PRAGMA synchronous=NORMAL;")
                self.db.conn.execute("PRAGMA busy_timeout=30000;")
                log.info("[DB] SQLite otimizado com WAL mode e 30s de timeout.")
        except Exception as e:
            log.warning(f"[DB] Não foi possível aplicar WAL/timeout no SQLite: {e}")

        self.genesis_expected_hash = None
        self.network_secret = network_secret if network_secret is not None else NETWORK_SECRET

        if require_auth_tag is None:
            require_auth_tag = os.environ.get("BRN_REQUIRE_AUTH_TAG", "1") == "1"
        self._auth_tag_requested = bool(require_auth_tag)
        self.require_auth_tag = self._auth_tag_requested and bool(self.network_secret)

        self.on_block_mined = None
        self._fork_signal = None

        self.trust_net = None
        self.p2p = None
        self._sign_collector = None
        self._local_validator_sk = None
        self._pbft = None
        self._auto_mining_active = False  # [v9.7.2] gate manual flag

        if BRN_AUTO_WIRE:
            try:
                from auto_wire import wire_all as _wire
                _wire(self, verbose=False)
            except ImportError:
                log.debug("[auto-wire] auto_wire.py não encontrado — pulando")
            except Exception as _e:
                log.debug(f"[auto-wire] falhou: {_e}")

        fila_salva = self.db.get_meta("fila_mineracao")
        self.fila_mineracao = json.loads(fila_salva) if fila_salva else {}
        rede_desc = self.db.get_meta("rede_descentralizada")
        self.rede_descentralizada = (rede_desc == "1")

        if not auto_genesis:
            self.genesis_expected_hash = GENESIS_BLOCK["hash"]
            return
        if self.db.height() < 0:
            g = GENESIS_BLOCK
            if genesis_address:
                g = self._genesis_with_address(
                    genesis_address,
                    genesis_pubkey if genesis_pubkey is not None else GENESIS_PUBKEY,
                )
            self.db.add_block(g)
            self.db.apply_tx(g["transactions"][0], 0, coinbase=True)
            self.db.set_meta("genesis_hash", g["hash"])

    def set_trust_net(self, trust):
        self.trust_net = trust
        log.info(f"[Blockchain] trust_net injetado "
                 f"({len(getattr(trust, 'nodes', {}))} nós)")

    def set_p2p(self, p2p):
        self.p2p = p2p
        if BRN_AUTO_WIRE and self._sign_collector is None and p2p is not None:
            try:
                from auto_wire import make_default_collector, wire_all
                self._sign_collector = make_default_collector(self)
                log.info("[auto-wire] sign_collector criado após set_p2p")
                wire_all(self, verbose=True)
            except ImportError:
                log.debug("[auto-wire] auto_wire.py não encontrado")
            except Exception as _e:
                log.debug(f"[auto-wire] collector falhou: {_e}")

    def set_local_validator_sk(self, sk) -> None:
        if sk is None:
            self._local_validator_sk = None
            return
        try:
            from wallet import Wallet
            if isinstance(sk, Wallet):
                self._local_validator_sk = sk
                log.info("[SIG] chave local de validador configurada (Wallet)")
                return
            if isinstance(sk, str):
                h = sk.strip()
                if len(h) != 64 or any(c not in "0123456789abcdefABCDEF" for c in h):
                    log.warning("[SIG] set_local_validator_sk: hex inválido")
                    self._local_validator_sk = None
                    return
                self._local_validator_sk = Wallet(private_key_hex=h)
                log.info("[SIG] chave local de validador configurada (hex)")
                return
            log.warning(f"[SIG] set_local_validator_sk: tipo não suportado "
                        f"({type(sk).__name__}); ignorando")
            self._local_validator_sk = None
        except Exception as e:
            log.warning(f"[SIG] set_local_validator_sk falhou: {e}")
            self._local_validator_sk = None

    def set_sign_collector(self, cb):
        self._sign_collector = cb

    def set_pbft(self, pbft) -> None:
        self._pbft = pbft
        if pbft is not None:
            enabled = getattr(pbft, "PBFT_ENABLED", "?")
            enforce = getattr(pbft, "PBFT_ENFORCE", "?")
            log.info("[PBFT] motor injetado (enabled=%s enforce=%s)",
                     enabled, enforce)
        else:
            log.info("[PBFT] motor removido da Blockchain")

    def adicionar_na_fila(self, address: str, pubkey: str) -> None:
        if self.rede_descentralizada:
            return
        if not address or not pubkey:
            return
        if address in self.fila_mineracao:
            return
        self.fila_mineracao[address] = pubkey
        print(f"[BOOTSTRAP] Novo minerador na fila: {address[:12]}... "
              f"({len(self.fila_mineracao)}/{FILA_MAX_MINERADORES})")
        self.db.set_meta("fila_mineracao", json.dumps(self.fila_mineracao))
        if len(self.fila_mineracao) >= FILA_MAX_MINERADORES:
            self.rede_descentralizada = True
            self.db.set_meta("rede_descentralizada", "1")
            print("\n[BOOTSTRAP] 20 MINERADORES ATINGIDOS! REDE DESCENTRALIZADA.\n")

    @staticmethod
    def _genesis_with_address(address: str, pubkey_hex: str = "") -> dict:
        cb = {
            "txid": "",
            "inputs": [{"txid": "0" * 64, "vout": 0xFFFFFFFF,
                        "pubkey": "", "signature": ""}],
            "outputs": [{"address": address, "amount": GENESIS_REWARD,
                         "pubkey": pubkey_hex}],
            "timestamp": GENESIS_TIMESTAMP,
            "locktime": 0,
            "height": 0,
            "nonce": 0,
        }
        cb["txid"] = txid(cb)
        merkle = compute_merkle_root([cb["txid"]])
        nonce = 0
        while True:
            h = block_hash(GENESIS_PREV, merkle, GENESIS_TIMESTAMP, nonce, 1)
            if h.startswith("0"):
                break
            nonce += 1
        g = {
            "height": 0, "hash": h, "prev_hash": GENESIS_PREV,
            "timestamp": GENESIS_TIMESTAMP, "nonce": nonce, "merkle": merkle,
            "difficulty": 1, "transactions": [cb],
            "cumulative_work": work_from_difficulty(1), "validators_sig": [],
        }
        tag = compute_auth_tag(0, h)
        if tag:
            g["auth_tag"] = tag
        return g

    def set_network_secret(self, secret: str) -> None:
        self.network_secret = (secret or "").strip()
        self.require_auth_tag = self._auth_tag_requested and bool(self.network_secret)
        if self._auth_tag_requested and not self.network_secret:
            log.warning(
                "[auth_tag] BRN_REQUIRE_AUTH_TAG=1 mas secret vazio — "
                "require_auth_tag ficou False até o secret ser definido."
            )

    def current_reward(self, height: int) -> int:
        halvings = height // HALVING_INTERVAL
        if halvings >= 64:
            return 0
        return INITIAL_REWARD >> halvings

    def current_difficulty(self) -> int:
        if FORCE_DIFFICULTY:
            try:
                return max(1, min(20, int(FORCE_DIFFICULTY)))
            except ValueError:
                pass
        h = self.db.height()
        if h < DIFFICULTY_INTERVAL:
            return INITIAL_DIFFICULTY
        start = self.db.get_block(h - DIFFICULTY_INTERVAL + 1)
        end = self.db.get_block(h)
        if not start or not end:
            return INITIAL_DIFFICULTY
        if end["difficulty"] > MAX_DIFFICULTY:
            return MAX_DIFFICULTY
        actual = max(1, end["timestamp"] - start["timestamp"])
        expected = BLOCK_TIME * DIFFICULTY_INTERVAL
        prev = end["difficulty"]
        new = int(prev * expected / actual)
        new = max(prev // 4, min(prev * 4, new))
        return max(1, min(MAX_DIFFICULTY, new))

    def cumulative_work(self) -> int:
        total = 0
        with self.db.lock:
            rows = self.db.conn.execute("SELECT difficulty FROM blocks").fetchall()
            for r in rows:
                try:
                    total += work_from_difficulty(r["difficulty"])
                except Exception:
                    continue
        return total

    def get_latest_height(self) -> int:
        return self.db.height()

    def get_transaction_block_height(self, txid_str: str) -> int:
        return self.db.get_tx_block_height(txid_str)

    def count_confirmations(self, txid_str: str) -> int:
        tx_height = self.get_transaction_block_height(txid_str)
        if tx_height == -1:
            return 0
        return self.get_latest_height() - tx_height

    def estimate_fee(self, priority: str = "medium") -> int:
        try:
            stats = self.db.mempool_stats()
        except Exception:
            return MIN_RELAY_FEE
        count = stats.get("count", 0)
        fees = stats.get("fees", [])
        if count == 0 or not fees:
            return MIN_RELAY_FEE
        fees_sorted = sorted(fees, reverse=True)
        n = len(fees_sorted)
        if priority == "high":
            idx = max(0, n // 10)
            return max(MIN_RELAY_FEE, fees_sorted[idx] * 2)
        elif priority == "low":
            idx = min(n - 1, (n * 9) // 10)
            return max(MIN_RELAY_FEE, fees_sorted[idx])
        else:
            idx = n // 2
            return max(MIN_RELAY_FEE, fees_sorted[idx])

    def tx_fee(self, tx: dict) -> int:
        if tx.get("data", {}).get("type") == "l2_mint":
            return 0
        in_sum = 0
        for inp in tx["inputs"]:
            u = self.db.get_utxo(inp["txid"], inp["vout"])
            if u:
                in_sum += u["amount"]
        return in_sum - sum(o["amount"] for o in tx["outputs"])

    def _validate_contract_tx(self, tx: dict) -> tuple:
        tx_data = tx.get("data") or {}
        t = tx_data.get("type")
        if t == "deploy":
            code = tx_data.get("code")
            if not isinstance(code, dict):
                return False, "deploy sem 'code' (dict)"
            try:
                from contracts import ContractVM
                return ContractVM.validate(code)
            except ImportError:
                return False, "modulo contracts.py nao encontrado"
            except Exception as e:
                return False, f"erro validando contrato: {e}"
        if t == "call":
            cid = tx_data.get("contract_id")
            if not cid or not isinstance(cid, str):
                return False, "call sem 'contract_id'"
            if not cid.startswith("ctr1"):
                return False, "contract_id deve começar com 'ctr1'"
            if not self.db.contract_get(cid):
                return False, f"contrato {cid[:16]}... nao existe"
            return True, "ok"
        return False, f"tipo de contrato desconhecido: {t}"

    def _contract_sender_address(self, tx: dict) -> str:
        inputs = tx.get("inputs") or []
        if not inputs or not isinstance(inputs[0], dict):
            raise ValueError("transacao de contrato sem input valido")
        pubkey_hex = inputs[0].get("pubkey", "")
        if not isinstance(pubkey_hex, str) or not pubkey_hex:
            raise ValueError("transacao de contrato sem pubkey do remetente")
        try:
            from bech32 import address_from_pubkey
            pubkey = bytes.fromhex(pubkey_hex)
            address = address_from_pubkey(pubkey)
        except Exception as exc:
            raise ValueError("pubkey do remetente invalida") from exc
        if not address:
            raise ValueError("nao foi possivel derivar endereco do remetente")
        return address

    def _apply_contract_tx(self, tx: dict) -> dict:
        tx_data = tx.get("data") or {}
        t = tx_data.get("type")
        from contracts import deploy as _deploy, call as _call
        sender = self._contract_sender_address(tx)
        if t == "deploy":
            r = _deploy(self, sender, tx_data.get("code") or {},
                        metadata=tx_data.get("metadata"))
            if not r.get("ok"):
                raise ValueError(f"deploy falhou: {r.get('msg')}")
            return r
        if t == "call":
            r = _call(self, tx_data.get("contract_id", ""), sender,
                      tx_data.get("args"))
            if not r.get("ok"):
                raise ValueError(f"call falhou: {r.get('msg')}")
            return r
        raise ValueError(f"tipo de contrato desconhecido: {t}")

    def validate_tx(self, tx: dict, from_mempool: bool = False) -> tuple:
        from wallet import Wallet

        if tx.get("data", {}).get("type") == "l2_mint":
            if not from_mempool:
                return False, "L2 mint nao pode ser validado fora da mempool"
            return True, "ok"

        if not tx.get("inputs") or not tx.get("outputs"):
            return False, "tx sem inputs/outputs"
        if tx["inputs"][0]["txid"] == "0" * 64:
            return False, "coinbase invalida"
        if tx.get("txid") != txid(tx):
            return False, "txid invalido"
        tx_data = tx.get("data") or {}
        if isinstance(tx_data, dict) and tx_data.get("type") in ("deploy", "call"):
            ok_ctr, msg_ctr = self._validate_contract_tx(tx)
            if not ok_ctr:
                return False, f"contrato: {msg_ctr}"
        if not from_mempool:
            try:
                gastos_mem = self.db.utxos_gastos_na_mempool()
            except AttributeError:
                gastos_mem = set()
            except Exception:
                gastos_mem = set()
            for inp in tx["inputs"]:
                key = (inp["txid"], int(inp["vout"]))
                if key in gastos_mem:
                    return False, (f"UTXO {inp['txid'][:16]}...:{inp['vout']} "
                                   f"ja esta sendo gasta por outra tx na mempool")
        for inp in tx["inputs"]:
            if not inp.get("pubkey"):
                return False, "input sem pubkey"
        tx_nonce = tx.get("nonce", 0)
        for inp in tx["inputs"]:
            pk = inp["pubkey"]
            expected = self.db.get_nonce_for_pubkey(pk)
            if tx_nonce != expected:
                return False, (f"nonce invalido para {pk[:16]}... "
                               f"(esperado {expected}, recebido {tx_nonce})")
        in_sum = 0
        seen = set()
        for inp in tx["inputs"]:
            key = (inp["txid"], inp["vout"])
            if key in seen:
                return False, "input duplicado"
            seen.add(key)
            u = self.db.get_utxo(inp["txid"], inp["vout"])
            if not u:
                return False, "UTXO inexistente"
            stored_pk = (u["pubkey"] or "").strip()
            if stored_pk and set(stored_pk) != {"0"}:
                if inp["pubkey"] != stored_pk:
                    return False, (f"pubkey mismatch: input={inp['pubkey'][:16]}... "
                                   f"utxo={stored_pk[:16]}")
            else:
                try:
                    from bech32 import address_from_pubkey
                    derived = address_from_pubkey(bytes.fromhex(inp["pubkey"]))
                except Exception:
                    return False, "input pubkey invalida"
                if derived != u["address"]:
                    return False, (f"address mismatch: deriva {derived[:16]}... "
                                   f"utxo {u['address'][:16]}...")
            in_sum += u["amount"]
        out_sum = sum(o["amount"] for o in tx["outputs"])
        if out_sum > in_sum:
            return False, "outputs > inputs"
        if in_sum - out_sum < MIN_RELAY_FEE:
            return False, "fee abaixo do minimo"
        sig_hash = signing_hash(tx)
        for inp in tx["inputs"]:
            if not Wallet.verify(sig_hash, inp.get("signature", ""), inp["pubkey"]):
                return False, "assinatura invalida"
        return True, "ok"

    def submit_tx(self, tx: dict) -> tuple:
        if self.db.mempool_count() >= MAX_MEMPOOL_SIZE:
            return False, "Mempool cheia. Tente novamente mais tarde."
        if self.db.has_mempool(tx["txid"]):
            return False, "ja na mempool"
        ok, msg = self.validate_tx(tx)
        if not ok:
            return False, msg
        fee = self.tx_fee(tx)
        if fee < 0:
            return False, "fee negativa"
        if not self.db.add_mempool(tx, fee):
            return False, "falha na mempool"
        return True, tx["txid"]

    def add_l2_transaction(self, l2_tx: dict) -> str:
        buyer = l2_tx.get("buyer")
        amount = int(l2_tx.get("brn_amount", 0))
        if not buyer or amount <= 0:
            raise ValueError("L2 tx invalida: buyer ou amount ausente")

        tx = {
            "txid": "",
            "inputs": [{
                "txid": "0" * 64, "vout": 0xFFFFFFFF,
                "pubkey": "", "signature": ""
            }],
            "outputs": [{
                "address": buyer, "amount": amount, "pubkey": ""
            }],
            "timestamp": int(time.time()),
            "locktime": 0,
            "nonce": 0,
            "data": {
                "type": "l2_mint",
                "btc_txid": l2_tx.get("btc_txid"),
                "escrow_id": l2_tx.get("escrow_id"),
            },
        }
        tx["txid"] = txid(tx)
        self.db.add_mempool(tx, 0)
        log.info(f"[L2] Transação L2 adicionada à mempool: "
                 f"{tx['txid'][:16]}... (+{amount/1e8} BRN para {buyer[:12]}...)")
        return tx["txid"]

    def median_time_past(self, height: int) -> int:
        timestamps = []
        for i in range(max(0, height - MTP_WINDOW), height):
            try:
                b = self.db.get_block(i)
                if b:
                    timestamps.append(b["timestamp"])
            except Exception:
                continue
        if not timestamps:
            return 0
        timestamps.sort()
        return timestamps[len(timestamps) // 2]

    def _get_trust_validators(self) -> list:
        validators: list = []
        trust = self.trust_net
        if trust is None:
            return []

        try:
            if hasattr(trust, "get_active_validators"):
                validators = list(trust.get_active_validators(
                    count=MAX_VALIDATORS) or [])
            else:
                validators = list(trust.get_top_validators(
                    count=MAX_VALIDATORS) or [])
        except Exception as e:
            log.warning(f"[VALIDATORS] falhou: {e}")
            validators = []

        if not validators and hasattr(trust, "get_top_validators"):
            if BRN_TRUST_FALLBACK_TO_TOP:
                try:
                    validators = list(trust.get_top_validators(
                        count=MAX_VALIDATORS) or [])
                    if validators:
                        log.warning(
                            "[VALIDATORS] active_validators vazio; usando "
                            "get_top_validators() como fallback "
                            "(BRN_TRUST_FALLBACK_TO_TOP=1) — %d validador(es)",
                            len(validators),
                        )
                except Exception as e:
                    log.warning(
                        f"[VALIDATORS] fallback get_top_validators falhou: {e}")
                    validators = []
            else:
                log.warning(
                    "[VALIDATORS] active_validators vazio e "
                    "BRN_TRUST_FALLBACK_TO_TOP=0 — quórum fica vazio "
                    "(bootstrap, multi-sig desligado)."
                )

        return sorted({p for p in validators if p})

    def _get_active_validators(self) -> list:
        validators = self._get_trust_validators()

        local_sk = self._local_validator_sk
        if local_sk is not None:
            try:
                local_pk = local_sk.pub_hex
            except Exception:
                local_pk = ""
            if local_pk and local_pk not in validators:
                validators.append(local_pk)
                log.info(
                    f"[VALIDATORS] bootstrap: incluindo local "
                    f"{local_pk[:16]}… no set"
                )

        return sorted({p for p in validators if p})

    def _required_signatures(self, validators: list) -> int:
        n = len(validators)
        if n == 0:
            return 0
        if REQUIRE_ALL_SIGS:
            log.info(f"[SIG] quorum=ALL ({n}/{n})")
            return n
        need = max(1, math.ceil(n * VALIDATOR_QUORUM))
        need = min(need, n)
        log.info(f"[SIG] quorum={VALIDATOR_QUORUM} → {need}/{n} assinaturas")
        return need

    # ============================================================
    # [v9.7.0] HELPERS DO CONSENSO ESTRITO
    # ============================================================
    def _count_synced_peers(self) -> int:
        """Conta peers com altura local ±PEER_SYNC_TOLERANCE
        (excluindo loopback e este nó).
        Usado para gate de mineração a partir do bloco 6000."""
        try:
            local_h = int(self.db.height())
        except Exception:
            return 0
        if local_h < 0:
            return 0
        try:
            peers = self.db.listar_peers(apenas_ativos=True) or []
        except Exception:
            return 0
        now = time.time()
        n = 0
        for p in peers:
            if not isinstance(p, dict):
                continue
            addr = (p.get("address") or "").strip()
            if not addr or addr.startswith("127.") or addr == "0.0.0.0":
                continue
            try:
                ph = int(p.get("height", 0) or 0)
            except (ValueError, TypeError):
                ph = 0
            try:
                ls = float(p.get("last_seen", 0) or 0)
            except (ValueError, TypeError):
                ls = 0.0
            # Ignora peers "stale" (> 5 min sem ping)
            if ls <= 0 or (now - ls) > 300:
                continue
            if abs(ph - local_h) <= PEER_SYNC_TOLERANCE:
                n += 1
        return n

    def _min_peers_for_mining(self) -> int:
        return max(1, int(MIN_PEERS_FOR_MINING))

    # ============================================================
    # [v9.7.2] GATE DE MINERAÇÃO MANUAL (solo/local e pool)
    # Regras (TODAS precisam ser verdadeiras para liberar):
    #   1. Altura local válida (>= 0)
    #   2. Nenhum peer remoto recente com altura > local
    #   3. >= required peers remotos DISTINTOS e RECENTES
    #      com altura EXATAMENTE igual à local
    #   4. Loopback/próprio nó/duplicatas não contam
    #   5. tip_hash comparado quando AMBOS disponíveis
    #   6. Falha/exceção ao consultar peers = BLOQUEIA
    # NUNCA faz fallback isolado.
    # ============================================================
    def manual_mining_gate(self, min_peers: Optional[int] = None,
                            max_peer_age: Optional[int] = None) -> dict:
        if min_peers is None:
            min_peers = max(3, int(MIN_PEERS_FOR_MINING))
        else:
            min_peers = max(3, int(min_peers))
        if max_peer_age is None:
            max_peer_age = BRN_PEER_MAX_AGE_S
        else:
            max_peer_age = max(1, int(max_peer_age))

        result = {
            "mining_allowed": False,
            "reason": "",
            "local_height": -1,
            "network_max_height": 0,
            "synced_peer_count": 0,
            "required_peer_count": min_peers,
            "peers_accepted": [],
            "peers_rejected": [],
        }

        try:
            local_h = int(self.db.height())
        except Exception as e:
            result["reason"] = f"falha ao obter altura local: {e}"
            return result
        result["local_height"] = local_h

        if local_h < 0:
            result["reason"] = "altura local inválida (DB vazio)"
            return result

        try:
            local_tip = self.db.tip_hash() or ""
        except Exception:
            local_tip = ""

        local_pubkey = ""
        sk = getattr(self, "_local_validator_sk", None)
        if sk is not None:
            try:
                local_pubkey = (sk.pub_hex or "").lower()
            except Exception:
                local_pubkey = ""

        try:
            peers = self.db.listar_peers(apenas_ativos=False) or []
        except Exception as e:
            result["reason"] = f"falha ao consultar peers: {e}"
            return result

        now = time.time()
        seen_addrs = set()

        for p in peers:
            if not isinstance(p, dict):
                continue
            addr = (p.get("address") or "").strip()
            if not addr:
                result["peers_rejected"].append(
                    {"address": "", "reason": "sem endereço"})
                continue

            ip = addr.rsplit(":", 1)[0] if ":" in addr else addr
            if (not ip
                    or ip.startswith("127.")
                    or ip == "0.0.0.0"
                    or ip == "::1"
                    or ip.lower() == "localhost"):
                result["peers_rejected"].append(
                    {"address": addr, "reason": "loopback/próprio"})
                continue

            if addr in seen_addrs:
                result["peers_rejected"].append(
                    {"address": addr, "reason": "duplicata"})
                continue
            seen_addrs.add(addr)

            peer_pk = (p.get("public_key") or "").lower()
            if local_pubkey and peer_pk == local_pubkey:
                result["peers_rejected"].append(
                    {"address": addr, "reason": "próprio nó (pubkey local)"})
                continue

            try:
                ph = int(p.get("height", 0) or 0)
            except (ValueError, TypeError):
                result["peers_rejected"].append(
                    {"address": addr, "reason": "altura inválida"})
                continue

            try:
                ls = float(p.get("last_seen", 0) or 0)
            except (ValueError, TypeError):
                ls = 0.0
            age = int(now - ls) if ls > 0 else -1

            if age < 0 or age > max_peer_age:
                result["peers_rejected"].append({
                    "address": addr,
                    "reason": f"stale (age={age}s > {max_peer_age}s)",
                    "height": ph, "age_s": age,
                })
                continue

            if ph > result["network_max_height"]:
                result["network_max_height"] = ph

            if ph > local_h:
                result["peers_rejected"].append({
                    "address": addr,
                    "reason": f"à frente (peer={ph} > local={local_h})",
                    "height": ph, "age_s": age,
                })
                continue
            if ph < local_h:
                result["peers_rejected"].append({
                    "address": addr,
                    "reason": f"atrás (peer={ph} < local={local_h})",
                    "height": ph, "age_s": age,
                })
                continue

            peer_tip = (p.get("tip_hash") or "").strip()
            if peer_tip and local_tip and peer_tip != local_tip:
                result["peers_rejected"].append({
                    "address": addr,
                    "reason": "tip_hash divergente",
                    "height": ph, "age_s": age,
                    "tip_hash_peer": peer_tip[:16] + "...",
                    "tip_hash_local": local_tip[:16] + "...",
                })
                continue

            result["peers_accepted"].append({
                "address": addr,
                "height": ph,
                "age_s": age,
                "tip_hash_matched": bool(peer_tip and local_tip),
            })

        result["synced_peer_count"] = len(result["peers_accepted"])

        if result["network_max_height"] > local_h:
            result["reason"] = (
                f"peer remoto à frente: rede={result['network_max_height']} "
                f"> local={local_h}"
            )
            return result

        if result["synced_peer_count"] < min_peers:
            result["reason"] = (
                f"apenas {result['synced_peer_count']}/{min_peers} "
                f"peers remotos distintos e recentes na altura exata "
                f"local ({local_h})"
            )
            return result

        result["mining_allowed"] = True
        result["reason"] = "ok"
        return result

    def _is_strict_consensus_height(self, height: int) -> bool:
        try:
            h = int(height)
        except Exception:
            return False
        return CONSENSUS_STRICT_FROM_HEIGHT > 0 and h >= CONSENSUS_STRICT_FROM_HEIGHT

    def _count_external_sigs(self, block: dict) -> int:
        """Conta assinaturas válidas de pubkeys DIFERENTES da SK local.
        Usado para garantir que a rede realmente assinou (não só o nó local)."""
        try:
            local_pk = ""
            if self._local_validator_sk is not None:
                local_pk = (self._local_validator_sk.pub_hex or "").strip().lower()
            sigs = block.get("validators_sig") or []
            if not isinstance(sigs, list):
                return 0
            seen = set()
            n = 0
            for entry in sigs:
                if not isinstance(entry, dict):
                    continue
                pk = (entry.get("pubkey") or "").strip().lower()
                sg = (entry.get("signature") or "").strip()
                if not pk or not sg:
                    continue
                if pk == local_pk:
                    continue
                if pk in seen:
                    continue
                if not verify_block_signature(pk, block, sg):
                    continue
                seen.add(pk)
                n += 1
            return n
        except Exception:
            return 0

    # ============================================================
    # [_validate_validators_sig] — agora com CONSENSO ESTRITO ≥6000
    # ============================================================
    def _validate_validators_sig(self, block: dict,
                                  validators: Optional[list] = None) -> tuple:
        try:
            bh = int(block.get("height", -1))
        except Exception:
            bh = -1

        strict = self._is_strict_consensus_height(bh)
        if strict:
            # [v9.7.0] A partir de 6000: sem bypass de bootstrap
            if BRN_BOOTSTRAP_SKIP_SIGS_UNTIL > 0 and 0 < bh <= BRN_BOOTSTRAP_SKIP_SIGS_UNTIL:
                log.warning(
                    "[CONSENSUS] altura %d ≥ %d: IGNORANDO "
                    "BRN_BOOTSTRAP_SKIP_SIGS_UNTIL=%d (consenso estrito)",
                    bh, CONSENSUS_STRICT_FROM_HEIGHT, BRN_BOOTSTRAP_SKIP_SIGS_UNTIL,
                )
        else:
            # [v9.7.0] Antes de 6000: bypass permitido
            if not BRN_STRICT_MULTISIG and BRN_BOOTSTRAP_SKIP_SIGS_UNTIL > 0:
                if 0 < bh <= BRN_BOOTSTRAP_SKIP_SIGS_UNTIL:
                    log.warning(
                        "[SIG] EMERGENCIA: bloco #%d aceito SEM multi-sig "
                        "(BRN_BOOTSTRAP_SKIP_SIGS_UNTIL=%d). "
                        "A partir de #%d bypass NÃO vale mais.",
                        bh, BRN_BOOTSTRAP_SKIP_SIGS_UNTIL,
                        CONSENSUS_STRICT_FROM_HEIGHT,
                    )
                    return True, ""

        if validators is None:
            validators = self._get_active_validators()
        if not validators:
            if strict:
                # [v9.7.0] Sem validadores no trust em altura estrita
                # é bloqueio TOTAL, não bypass.
                return False, (
                    f"Bloco #{bh} ≥ {CONSENSUS_STRICT_FROM_HEIGHT}: "
                    f"lista de validadores vazia — impossível validar "
                    f"assinaturas. Configure trust_network.json."
                )
            return True, ""

        required = self._required_signatures(validators)

        trust_validators = self._get_trust_validators()
        n_trust = len(trust_validators)
        n_bootstrap_local = len(validators) - n_trust

        sigs = block.get("validators_sig", [])
        if sigs is None:
            sigs = []
        if not isinstance(sigs, list):
            return False, "validators_sig inválido"

        valid_set = set(validators)
        verified_pubkeys: set = set()
        foreign_pubkeys: set = set()

        for entry in sigs:
            if not isinstance(entry, dict):
                continue
            pubkey = (entry.get("pubkey") or "").strip()
            signature = (entry.get("signature") or "").strip()
            if not pubkey or not signature:
                continue
            if pubkey in verified_pubkeys or pubkey in foreign_pubkeys:
                continue
            if not verify_block_signature(pubkey, block, signature):
                log.warning(f"[SIG] assinatura inválida de {pubkey[:16]}")
                continue
            if pubkey in valid_set:
                verified_pubkeys.add(pubkey)
            else:
                foreign_pubkeys.add(pubkey)

        got = len(verified_pubkeys)
        got_foreign = len(foreign_pubkeys)

        if got >= required:
            if strict:
                # [v9.7.0] Em altura estrita, também exige que pelo menos
                # `required - 1` assinaturas sejam de OUTROS nós (não só
                # a SK local). Se você é o único validador no trust, não
                # passa — a rede precisa de 3 nós reais.
                n_ext = self._count_external_sigs(block)
                if n_ext < max(1, required - 1):
                    return False, (
                        f"Bloco #{bh} ≥ {CONSENSUS_STRICT_FROM_HEIGHT}: "
                        f"{required - 1} assinatura(s) externa(s) exigidas, "
                        f"tem {n_ext}. Único assinante é a SK local — "
                        f"a rede (≥{MIN_PEERS_FOR_MINING} peers) precisa "
                        f"assinar também."
                    )
                log.info(
                    "[CONSENSUS] Bloco #%d ≥ %d: %d/%d sigs (%d externa(s)) — OK",
                    bh, CONSENSUS_STRICT_FROM_HEIGHT,
                    got, required, n_ext,
                )
            return True, ""

        if strict:
            # [v9.7.0] Em altura estrita: SEM bypass estrangeiro,
            # SEM bootstrap local, SEM trust_score.
            missing = [p[:12] + "…" for p in validators if p not in verified_pubkeys]
            return False, (
                f"[CONSENSO ESTRITO ≥{CONSENSUS_STRICT_FROM_HEIGHT}] "
                f"Bloco #{bh} precisa de {required}/{len(validators)} "
                f"assinaturas do set local, tem {got}. "
                f"Faltam: {', '.join(missing[:5])}. "
                f"({got_foreign} assinatura(s) estrangeira(s) ignorada(s); "
                f"trust_validators={n_trust}, bootstrap_local={n_bootstrap_local})."
            )

        if (not BRN_STRICT_MULTISIG and n_trust < 2
                and got == 0 and got_foreign >= 1):
            try:
                block_h = int(block.get("height", -1))
                my_height = self.db.height()
            except Exception:
                block_h = -1
                my_height = -1
            if block_h > my_height + 1:
                return False, (
                    f"Bloco #{block_h}: salto de altura "
                    f"(tip local #{my_height}); rejeitado para evitar fork"
                )
            log.warning(
                f"[SIG] Bloco #{block_h}: aceito em MODO BOOTSTRAP "
                f"(trust real tem {n_trust} validador(es), "
                f"{got_foreign} assinatura(s) estrangeira(s) válida(s)). "
                f"A partir de #{CONSENSUS_STRICT_FROM_HEIGHT} bypass NÃO vale."
            )
            return True, ""

        if (not BRN_STRICT_MULTISIG
                and n_trust < 2
                and got >= 1
                and got_foreign == 0):
            local_pk = ""
            if self._local_validator_sk is not None:
                try:
                    local_pk = self._local_validator_sk.pub_hex
                except Exception:
                    pass
            if local_pk and local_pk in verified_pubkeys:
                try:
                    block_h = int(block.get("height", -1))
                    my_height = self.db.height()
                except Exception:
                    block_h = -1
                    my_height = -1
                if block_h <= my_height + 1:
                    log.warning(
                        f"[SIG] Bloco #{block_h}: aceito em MODO "
                        f"BOOTSTRAP LOCAL ({got}/{required} sigs; "
                        f"único assinante é a própria SK local "
                        f"{local_pk[:16]}…). A partir de "
                        f"#{CONSENSUS_STRICT_FROM_HEIGHT} bypass NÃO vale."
                    )
                    return True, ""

        if (not BRN_STRICT_MULTISIG
                and n_trust < 2
                and got >= 1
                and got_foreign == 0):
            trusted = False
            trusted_pubkey = ""
            if self.trust_net is not None:
                try:
                    for pk in verified_pubkeys:
                        for node in self.trust_net.nodes.values():
                            node_pk = (node.public_key or "").lower()
                            if node_pk and node_pk == pk.lower():
                                score = float(getattr(node, "trust_score", 0) or 0)
                                if score >= BOOTSTRAP_TRUST_THRESHOLD:
                                    trusted = True
                                    trusted_pubkey = pk
                                    break
                        if trusted:
                            break
                except Exception as e:
                    log.debug(f"[SIG] trust_score lookup falhou: {e}")

            if trusted:
                try:
                    block_h = int(block.get("height", -1))
                    my_height = self.db.height()
                except Exception:
                    block_h = -1
                    my_height = -1
                if block_h <= my_height + 1:
                    log.warning(
                        f"[SIG] Bloco #{block_h}: aceito em MODO BOOTSTRAP "
                        f"ESTENDIDO ({got}/{required} sigs; assinante "
                        f"{trusted_pubkey[:16]}… com trust_score>="
                        f"{BOOTSTRAP_TRUST_THRESHOLD:.0f}). A partir de "
                        f"#{CONSENSUS_STRICT_FROM_HEIGHT} bypass NÃO vale."
                    )
                    return True, ""

        if got == 0 and got_foreign == 0:
            return False, f"Bloco #{block.get('height')}: sem assinaturas válidas"

        missing = [p[:12] + "…" for p in validators if p not in verified_pubkeys]
        prefix = "[STRICT] " if BRN_STRICT_MULTISIG else ""
        return False, (
            f"{prefix}Bloco #{block['height']} precisa de "
            f"{required}/{len(validators)} assinaturas do set local, "
            f"tem {got}. Faltam: {', '.join(missing[:5])}. "
            f"({got_foreign} assinatura(s) estrangeira(s) ignorada(s); "
            f"trust_validators={n_trust}, bootstrap_local={n_bootstrap_local})."
        )

    def diagnose_validators(self) -> dict:
        trust_v = self._get_trust_validators()
        active_v = self._get_active_validators()
        local_pk = ""
        if self._local_validator_sk is not None:
            try:
                local_pk = self._local_validator_sk.pub_hex
            except Exception:
                pass
        return {
            "trust_validators": trust_v,
            "active_validators": active_v,
            "local_pk": local_pk,
            "local_in_trust": (local_pk in trust_v) if local_pk else False,
            "local_in_active": (local_pk in active_v) if local_pk else False,
            "n_trust": len(trust_v),
            "n_active": len(active_v),
            "n_bootstrap_local": max(0, len(active_v) - len(trust_v)),
            "n_synced_peers": self._count_synced_peers(),
            "required_sigs": self._required_signatures(active_v),
            "require_all_sigs": REQUIRE_ALL_SIGS,
            "validator_quorum": VALIDATOR_QUORUM,
            "consensus_strict_from": CONSENSUS_STRICT_FROM_HEIGHT,
            "min_peers_for_mining": MIN_PEERS_FOR_MINING,
            "peer_sync_tolerance": PEER_SYNC_TOLERANCE,
            "bootstrap_would_fire": (len(trust_v) < 2),
            "bootstrap_trust_threshold": BOOTSTRAP_TRUST_THRESHOLD,
            "bootstrap_skip_until": BRN_BOOTSTRAP_SKIP_SIGS_UNTIL,
            "assume_valid_until": BRN_ASSUME_VALID_UNTIL,
            "strict_multisig": BRN_STRICT_MULTISIG,
            "trust_fallback_to_top": BRN_TRUST_FALLBACK_TO_TOP,
        }

    def validate_block(self, block: dict, prev_block=None,
                        validators: Optional[list] = None) -> tuple:
        if block["height"] == 0 and prev_block is None:
            if (self.genesis_expected_hash
                    and block["hash"] != self.genesis_expected_hash):
                if self.db.height() == -1:
                    log.warning("[Blockchain] DB vazio — aceitando o Genesis do peer")
                    self.genesis_expected_hash = block["hash"]
                else:
                    return False, f"genesis nao corresponde ao esperado"

        expected_prev = (prev_block["hash"] if prev_block else self.db.tip_hash())
        if block["prev_hash"] != expected_prev:
            return False, "prev_hash incorreto"
        expected_height = ((prev_block["height"] + 1) if prev_block
                           else self.db.height() + 1)
        if block["height"] != expected_height:
            return False, "altura invalida"

        h_int = int(block["height"])

        # [v9.7.0] assume_valid SÓ vale antes do CONSENSUS_STRICT_FROM_HEIGHT
        if (not BRN_STRICT_MULTISIG
                and BRN_ASSUME_VALID_UNTIL > 0
                and 0 < h_int <= BRN_ASSUME_VALID_UNTIL
                and not self._is_strict_consensus_height(h_int)):
            try:
                h_calc = block_hash(
                    block["prev_hash"], block["merkle"], block["timestamp"],
                    block["nonce"], block["difficulty"],
                )
            except KeyError as e:
                return False, f"campo ausente em #{h_int}: {e}"
            if h_calc != block["hash"]:
                return False, f"hash incorreto (assume_valid) em #{h_int}"
            if h_int % 100 == 0 or h_int == 1:
                log.info(
                    "[ASSUME-VALID] #%d aceito (hash+prev_hash apenas; "
                    "%d/%d)", h_int, h_int, BRN_ASSUME_VALID_UNTIL,
                )
            return True, "ok (assume_valid)"

        if block["height"] > MTP_WINDOW:
            try:
                mtp = self.median_time_past(block["height"])
                if block["timestamp"] < mtp:
                    return False, (f"timestamp ({block['timestamp']}) < "
                                   f"MTP ({mtp})")
            except Exception as e:
                log.warning(f"[validate_block] Falha no MTP (tolerado): {e}")

        if not meets_difficulty(block["hash"], block["difficulty"]):
            return False, "PoW invalido"
        h = block_hash(block["prev_hash"], block["merkle"], block["timestamp"],
                       block["nonce"], block["difficulty"])
        if h != block["hash"]:
            return False, "hash incorreto"
        calc_merkle = compute_merkle_root([t["txid"] for t in block["transactions"]])
        if calc_merkle != block["merkle"]:
            return False, "merkle incorreto"

        ok_cp, msg_cp = _verify_checkpoint_for_block(block)
        if not ok_cp:
            return False, msg_cp

        if block["height"] > 0:
            ok_sig, msg_sig = self._validate_validators_sig(
                block, validators=validators)
            if not ok_sig:
                return False, msg_sig

        if block["height"] > 0 and self.require_auth_tag:
            if not self.network_secret:
                return False, "no exige auth_tag mas sem BRN_NETWORK_SECRET"
            if block["height"] > AUTH_TAG_START_HEIGHT:
                tag = block.get("auth_tag")
                if not tag:
                    return False, "bloco sem auth_tag"
                if not verify_auth_tag(block["height"], block["hash"], tag,
                                        self.network_secret):
                    return False, "auth_tag invalido (segredo errado?)"
            else:
                tag = block.get("auth_tag")
                if tag:
                    if not verify_auth_tag(block["height"], block["hash"], tag,
                                            self.network_secret):
                        return False, "auth_tag invalido em bloco legado"

        cb = block["transactions"][0]
        if cb["inputs"][0]["txid"] != "0" * 64:
            return False, "primeira tx nao e coinbase"
        if cb.get("txid") != txid(cb):
            return False, "coinbase txid invalido"
        if block["height"] > 0:
            for out in cb["outputs"]:
                if not out.get("pubkey"):
                    return False, "coinbase output sem pubkey"
        for inp in cb["inputs"]:
            if inp.get("signature"):
                return False, "coinbase input com assinatura"
        reward = self.current_reward(block["height"])
        fees = 0
        for i, t in enumerate(block["transactions"][1:], 1):
            if t["txid"] != txid(t):
                return False, "txid invalido"
            ok_tx, msg_tx = self.validate_tx(t, from_mempool=True)
            if not ok_tx:
                return False, f"tx #{i}: {msg_tx}"
            fees += self.tx_fee(t)
        total_cb = sum(o["amount"] for o in cb["outputs"])
        if total_cb > reward + fees:
            return False, "coinbase acima do permitido"

        if self._pbft is not None:
            enforce_this_block = (BRN_PBFT_ENFORCE
                                   and h_int >= BRN_PBFT_START_HEIGHT)
            if "pbft_commits" in block:
                try:
                    ok_pbft, why_pbft = self._pbft.validate_proof(block)
                    if not ok_pbft:
                        return False, f"pbft: {why_pbft}"
                except Exception as e:
                    log.warning("[PBFT] validate_proof exceção: %s", e)
                    if enforce_this_block:
                        return False, f"pbft: exceção {e}"
            elif enforce_this_block:
                return False, f"bloco #{h_int} sem prova PBFT (pbft_commits)"

        return True, "ok"

    # ============================================================
    # [v9.7.1 / P0-1] accept_block com apply_block_atomic
    # ============================================================
    def accept_block(self, block: dict,
                     validators: Optional[list] = None) -> tuple:
        """Valida, grava e aplica o bloco.

        [v9.7.1] Usa self.db.apply_block_atomic(block) quando
        disponível (db.py ≥ 9.9.0): UMA transação SQLite para o bloco
        inteiro. Fallback para o loop antigo (add_block + apply_tx +
        remove_mempool) em db.py < 9.9.0.

        Contratos (deploy/call) são aplicados DEPOIS do commit do
        bloco — são side-effects fora do DB de UTXO e podem ser
        reconstruídos em caso de reorg.
        """
        prev = self.db.get_block_by_hash(block["prev_hash"])
        ok, msg = self.validate_block(block, prev, validators=validators)
        if not ok:
            return False, msg

        try:
            existing = self.db.get_block(block["height"])
            if existing:
                return False, f"Bloco #{block['height']} já existe na blockchain"
        except Exception:
            pass

        # [P0-1] Aplicação atômica do bloco
        try:
            if hasattr(self.db, "apply_block_atomic"):
                self.db.apply_block_atomic(block)
            else:
                # Fallback db.py < 9.9.0 (loop antigo, ~3N commits)
                self.db.add_block(block)
                for i, t in enumerate(block["transactions"]):
                    coinbase = (i == 0)
                    self.db.apply_tx(t, block["height"], coinbase=coinbase)
                    if i > 0:
                        self.db.remove_mempool(t["txid"])
        except Exception as e:
            return False, f"Erro ao aplicar bloco #{block['height']}: {e}"

        if self.trust_net is not None and block["height"] > 0:
            try:
                sigs = block.get("validators_sig", []) or []
                seen = set()
                for entry in sigs:
                    if not isinstance(entry, dict):
                        continue
                    pk = (entry.get("pubkey") or "").strip().lower()
                    if not pk or pk in seen:
                        continue
                    seen.add(pk)
                    if hasattr(self.trust_net, "record_block_signed"):
                        self.trust_net.record_block_signed(
                            pk, block["height"],
                        )
            except Exception as e:
                log.debug(f"[accept_block] record_block_signed falhou: {e}")

        if (BRN_CHECKPOINT_AUTO_HEIGHT > 0
                and int(block["height"]) == BRN_CHECKPOINT_AUTO_HEIGHT):
            _create_auto_checkpoint(block)

        _maybe_sign_checkpoint(block)

        # Contratos: side-effects fora do DB de UTXO (aplicados após
        # o commit do bloco; podem ser reconstruídos em reorg).
        for i, t in enumerate(block["transactions"]):
            if i == 0:
                continue
            tx_data = t.get("data") or {}
            if (isinstance(tx_data, dict)
                    and tx_data.get("type") in ("deploy", "call")):
                try:
                    self._apply_contract_tx(t)
                except Exception as e:
                    print(f"[CONTRACT] tx {t['txid'][:16]}... falhou: {e}")

        return True, block["hash"]

    def _attach_auth_tag(self, block: dict) -> dict:
        tag = compute_auth_tag(block["height"], block["hash"], self.network_secret)
        if tag:
            block["auth_tag"] = tag
        return block

    def _fire_block_mined(self, block: dict) -> None:
        cb = self.on_block_mined
        if cb is None:
            return
        try:
            cb(block)
        except Exception as e:
            print(f"[on_block_mined] callback falhou: {e}")

    def _collect_signatures(self, block: dict,
                             validators: Optional[list] = None) -> list:
        if validators is None:
            validators = self._get_active_validators()
        if not validators:
            return []

        valid_set = set(validators)
        sigs: list = []
        seen: set = set()

        local_sk = self._local_validator_sk
        if local_sk is not None:
            entry = sign_block_as_validator(block, local_sk)
            if not entry:
                log.warning("[SIG] assinatura local falhou (chave inválida?)")
            else:
                pk = entry.get("pubkey", "")
                if pk in valid_set:
                    if verify_block_signature(pk, block, entry.get("signature", "")):
                        sigs.append(entry)
                        seen.add(pk)
                    else:
                        log.warning(f"[SIG] assinatura local inválida ({pk[:16]})")
                elif pk:
                    log.info(f"[SIG] pubkey local {pk[:16]} não é validador "
                             f"ativo — assinatura descartada")

        if self._sign_collector is not None:
            extra: list = []
            try:
                from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout
                _pool = ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix="sig-collect")
                try:
                    _fut = _pool.submit(self._sign_collector, block)
                    try:
                        extra = _fut.result(timeout=SIG_COLLECT_TIMEOUT) or []
                    except FutTimeout:
                        log.warning(
                            f"[SIG] _sign_collector timeout após "
                            f"{SIG_COLLECT_TIMEOUT:.1f}s "
                            f"(thread abandonada em background)"
                        )
                        extra = []
                finally:
                    _pool.shutdown(wait=False)
            except Exception as e:
                log.warning(f"[SIG] _sign_collector falhou: {e}")

            for entry in extra:
                if not isinstance(entry, dict):
                    continue
                pk = (entry.get("pubkey") or "").strip()
                sg = (entry.get("signature") or "").strip()
                if not pk or not sg:
                    continue
                if pk not in valid_set:
                    log.warning(f"[SIG] coletor devolveu pubkey desconhecida: "
                                f"{pk[:16]}")
                    continue
                if pk in seen:
                    continue
                if verify_block_signature(pk, block, sg):
                    sigs.append(entry)
                    seen.add(pk)
                else:
                    log.warning(f"[SIG] coletor devolveu assinatura inválida: "
                                f"{pk[:16]}")

        return sigs

    def mine_block(self, miner_address: str, miner_pubkey: str) -> dict:
        if not miner_pubkey:
            raise ValueError("mine_block: miner_pubkey é obrigatória")
        return self.mine_block_interruptible(miner_address, miner_pubkey, None)

    def mine_block_interruptible(self, miner_address: str, miner_pubkey: str,
                                  should_continue=None, progress_cb=None,
                                  *, manual: bool = True) -> dict:
        if not miner_pubkey:
            raise ValueError("mine_block_interruptible: miner_pubkey é obrigatória")

        height = self.db.height() + 1

        # ============================================================
        # [v9.7.2] GATE MANUAL (solo/local e pool) — altura EXATA
        # Aplicado quando manual=True e NÃO estamos numa sessão de
        # auto-mineração (chain._auto_mining_active=True).
        # Chamadas diretas a mine_block/mine_block_interruptible caem
        # aqui por padrão (manual=True) — garante que caminhos
        # alternativos NÃO contornem o gate.
        # ============================================================
        if manual and not getattr(self, "_auto_mining_active", False):
            gate = self.manual_mining_gate()
            if not gate["mining_allowed"]:
                log.warning(
                    "[MANUAL-GATE] Bloco #%d: mineração manual BLOQUEADA — %s "
                    "(local=%d rede=%d sync=%d/%d)",
                    height, gate["reason"], gate["local_height"],
                    gate["network_max_height"],
                    gate["synced_peer_count"], gate["required_peer_count"],
                )
                return None

        # ============================================================
        # [v9.7.0] GATE DE MINERAÇÃO ≥ CONSENSUS_STRICT_FROM_HEIGHT
        # Exige MIN_PEERS_FOR_MINING peers sincronizados ANTES de
        # gastar CPU no PoW.
        # ============================================================
        if self._is_strict_consensus_height(height):
            n_synced = self._count_synced_peers()
            need = self._min_peers_for_mining()
            if n_synced < need:
                log.warning(
                    "[CONSENSUS] Bloco #%d ≥ %d: mineração BLOQUEADA — "
                    "%d/%d peers sincronizados (tolerância ±%d). "
                    "Aguarde mais peers ou use BRN_MIN_PEERS_FOR_MINING.",
                    height, CONSENSUS_STRICT_FROM_HEIGHT,
                    n_synced, need, PEER_SYNC_TOLERANCE,
                )
                return None
            log.info(
                "[CONSENSUS] Bloco #%d ≥ %d: %d/%d peers sincronizados — "
                "mineração liberada (consenso estrito).",
                height, CONSENSUS_STRICT_FROM_HEIGHT, n_synced, need,
            )

        validators = self._get_active_validators()
        if BRN_STRICT_MULTISIG:
            log.info(
                "[STRICT] minerando com %d validador(es), quórum=%s",
                len(validators),
                "ALL" if REQUIRE_ALL_SIGS else VALIDATOR_QUORUM,
            )

        reward = self.current_reward(height)
        diff = self.current_difficulty()

        fila_para_pagar = None
        if (not self.rede_descentralizada and len(self.fila_mineracao) > 0):
            fila_para_pagar = self.fila_mineracao
        cb = make_coinbase(miner_address, miner_pubkey, height, reward,
                           fila_mineracao=fila_para_pagar)

        candidatas = self.db.all_mempool(limit=MAX_TX_PER_BLOCK - 1)
        selected = []
        gastos_neste_bloco = set()
        for t in candidatas:
            try:
                ok_tx, msg_tx = self.validate_tx(t, from_mempool=True)
                if not ok_tx:
                    continue
                conflito = False
                for inp in t.get("inputs", []):
                    key = (inp["txid"], int(inp["vout"]))
                    if key in gastos_neste_bloco:
                        conflito = True
                        break
                if conflito:
                    continue
                for inp in t.get("inputs", []):
                    gastos_neste_bloco.add((inp["txid"], int(inp["vout"])))
                selected.append(t)
            except Exception:
                continue
        txs = [cb] + selected
        merkle = compute_merkle_root([t["txid"] for t in txs])
        prev_hash = self.db.tip_hash()
        ts = int(time.time())
        nonce, h_hex, _ = _pow_search(
            prev_hash, merkle, ts, diff,
            should_continue=should_continue, progress_cb=progress_cb,
        )
        if nonce is None:
            return None

        block = {
            "height": height, "hash": h_hex, "prev_hash": prev_hash,
            "timestamp": ts, "nonce": nonce, "merkle": merkle,
            "difficulty": diff, "transactions": txs,
            "validators_sig": [],
        }
        self._attach_auth_tag(block)

        sigs = self._collect_signatures(block, validators=validators)
        block["validators_sig"] = sigs

        ok_sig, msg_sig = self._validate_validators_sig(
            block, validators=validators)
        if not ok_sig:
            log.warning(f"[MINER] bloco #{height} REJEITADO (multi-sig): {msg_sig}")
            return None

        if self._pbft is not None:
            try:
                decided = self._pbft.propose(block)
                if decided:
                    if not self._pbft.attach_proof(block):
                        _matched = False
                        try:
                            _lock = getattr(self._pbft, "lock", None)
                            _states = getattr(self._pbft, "states", None)
                            if _lock is not None and _states is not None:
                                with _lock:
                                    for (_v, _s), _st in _states.items():
                                        if (getattr(_st, "decided", False)
                                                and getattr(_st, "block_hash", None)
                                                == block.get("hash")):
                                            block["pbft_view"] = _st.view
                                            block["pbft_seq"] = _st.seq
                                            block["pbft_commits"] = [
                                                {"pubkey": _pk, "signature": _sg}
                                                for _pk, _sg in _st.commits.items()
                                            ]
                                            _matched = True
                                            break
                        except Exception as _e:
                            log.debug("[PBFT] fallback attach_proof falhou: %s", _e)

                        if not _matched:
                            log.warning(
                                f"[PBFT] bloco #{height} decidiu mas "
                                f"attach_proof falhou")
                            if (BRN_PBFT_ENFORCE
                                    and height >= BRN_PBFT_START_HEIGHT):
                                return None
                        else:
                            log.info(
                                f"[PBFT] bloco #{height} attach via fallback "
                                f"(seq avançou)")
                    else:
                        log.info("[PBFT] bloco #%d decidido com %d commit(s)",
                                 height, len(block.get("pbft_commits", [])))
                else:
                    if (BRN_PBFT_ENFORCE
                            and height >= BRN_PBFT_START_HEIGHT):
                        log.warning(f"[PBFT] bloco #{height} NÃO decidido — "
                                    f"descartando (ENFORCE=1)")
                        return None
                    else:
                        log.warning(f"[PBFT] bloco #{height} sem quórum PBFT — "
                                    f"continuando via multi-sig (ENFORCE=0)")
            except Exception as e:
                log.error("[PBFT] propose falhou para #%d: %s", height, e)
                if (BRN_PBFT_ENFORCE
                        and height >= BRN_PBFT_START_HEIGHT):
                    return None

        ok, msg = self.accept_block(block, validators=validators)
        if ok:
            self._fire_block_mined(block)
            return block
        log.warning(f"[MINER] bloco #{height} minerado mas REJEITADO: {msg}")
        return None

    def state_snapshot(self) -> dict:
        try:
            n_validators = len(self._get_active_validators())
        except Exception:
            n_validators = -1
        snap = {
            "height": self.get_latest_height(),
            "tip_hash": self.db.tip_hash(),
            "difficulty": self.current_difficulty(),
            "cumulative_work": self.cumulative_work(),
            "mempool": self.db.mempool_count(),
            "checkpoints": len(_checkpoints),
            "rede_descentralizada": self.rede_descentralizada,
            "fila_tamanho": len(self.fila_mineracao),
            "validators_active": n_validators,
            "n_synced_peers": self._count_synced_peers(),
            "required_sigs": self._required_signatures(
                self._get_active_validators()),
            "require_all_sigs": REQUIRE_ALL_SIGS,
            "validator_quorum": VALIDATOR_QUORUM,
            "consensus_strict_from": CONSENSUS_STRICT_FROM_HEIGHT,
            "min_peers_for_mining": MIN_PEERS_FOR_MINING,
            "peer_sync_tolerance": PEER_SYNC_TOLERANCE,
            "bootstrap_trust_threshold": BOOTSTRAP_TRUST_THRESHOLD,
            "bootstrap_skip_sigs_until": BRN_BOOTSTRAP_SKIP_SIGS_UNTIL,
            "assume_valid_until": BRN_ASSUME_VALID_UNTIL,
            "checkpoint_auto_height": BRN_CHECKPOINT_AUTO_HEIGHT,
            "strict_multisig": BRN_STRICT_MULTISIG,
            "trust_fallback_to_top": BRN_TRUST_FALLBACK_TO_TOP,
            "require_auth_tag": self.require_auth_tag,
            "auto_wire": BRN_AUTO_WIRE,
        }
        if self._pbft is not None:
            try:
                snap["pbft"] = self._pbft.status()
            except Exception:
                snap["pbft"] = {"error": "status falhou"}
        else:
            snap["pbft"] = {"enabled": False}
        return snap


def _reorg_to_method(self, new_blocks, max_depth=MAX_REORG_DEPTH,
                     allow_genesis_reorg=False):
    try:
        from reorg import reorg_to as _reorg_to
        res = _reorg_to(self, new_blocks, max_depth, allow_genesis_reorg)
        return res.to_tuple()
    except ImportError as e:
        return False, f"reorg indisponivel: {e}"


def _find_fork_method(self, remote_blocks, max_depth=1000):
    try:
        from reorg import find_fork_point as _find_fork
        return _find_fork(self, remote_blocks, max_depth)
    except ImportError:
        return -1


def _verify_chain_method(self, full=True):
    try:
        from chain_validator import verify_chain as _verify_ext
        return _verify_ext(self)
    except ImportError as e:
        class _FakeResult:
            valid = False
            errors = [f"chain_validator indisponivel: {e}"]
            def to_dict(self): return {"valid": False, "errors": self.errors}
        return _FakeResult()


def _verify_chain_dict_method(self):
    try:
        from chain_validator import verify_chain as _verify_ext
        return _verify_ext(self).to_dict()
    except ImportError as e:
        return {"valid": False, "errors": [f"chain_validator indisponivel: {e}"]}


Blockchain.reorg_to = _reorg_to_method
Blockchain.find_fork_point = _find_fork_method
Blockchain.verify_chain = _verify_chain_method
Blockchain.verify_chain_dict = _verify_chain_dict_method
print("reorg.py e chain_validator.py plugados em Blockchain (modo lazy)")