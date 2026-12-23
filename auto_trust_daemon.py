#!/usr/bin/env python3
"""
auto_trust_daemon.py — Mantém a Trust Network sincronizada com a realidade.

v3.1 (2026-12-23) — CORREÇÕES DE COMPATIBILIDADE:
  [FIX] CHAIN_ID removido do p2p_unified v6.7.17 — usa fallback
        getattr(p2p_unified, "CHAIN_ID", "mainnet")
  [FIX] _sincronizar_peers_db reconstruída (estava truncada no v3.0)
  [FIX] run_once() e run_forever() reconstruídos
  [FIX] _build_test_block() reconstruído
  [FIX] main() com --once e --dry-run completos
  [FIX] __main__ guard completo
  [KEEP] v3.0: last_seen do DB (não time.time()), local_pk como
        validator (150 score), backoff exponencial, BRN_LOCAL_PEER_ADDRS,
        BRN_TRUST_GHOST_AGE, BRN_TRUST_PROTECT_SCORE.
"""
import os
import sys
import time
import re
import argparse
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
os.chdir(BASE_DIR)

if os.path.exists("brn_network.env"):
    for line in open("brn_network.env", encoding="utf-8").read().splitlines():
        if line.strip() and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


# ============================================================
# CONFIG (env)
# ============================================================
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    try:
        v = int(os.environ.get(name, str(default)))
        return max(minimum, v)
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    try:
        v = float(os.environ.get(name, str(default)))
        return max(minimum, v)
    except (TypeError, ValueError):
        return default


LOOP_INTERVAL      = _env_int("BRN_TRUST_DAEMON_INTERVAL", 120, 10)
GHOST_AGE_S        = _env_int("BRN_TRUST_GHOST_AGE", 1800, 60)
PROTECT_SCORE      = _env_float("BRN_TRUST_PROTECT_SCORE", 1000.0, 0.0)
PROBE_TIMEOUT_S    = _env_float("BRN_TRUST_PROBE_TIMEOUT", 2.0, 0.5)
PROBE_BACKOFF_MAX  = _env_int("BRN_TRUST_PROBE_BACKOFF_MAX", 600, 60)

_LOCAL_ADDRS_ENV = os.environ.get("BRN_LOCAL_PEER_ADDRS", "127.0.0.1,::1")
LOCAL_ADDRS = tuple(a.strip() for a in _LOCAL_ADDRS_ENV.split(",") if a.strip())

VALIDATOR_SCORE    = 150.0
PK_RE              = re.compile(r"^0[23][0-9a-fA-F]{64}$")


def log(msg, level="INFO"):
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] [{level}] {msg}", flush=True)


def _is_local_addr(peer_addr: str) -> bool:
    if not peer_addr:
        return False
    for a in LOCAL_ADDRS:
        if a and a in peer_addr:
            return True
    return False


def _is_valid_pk(pk: str) -> bool:
    return bool(pk and PK_RE.match(pk))


def _load_local_wallet(password: str):
    """Tenta secure_store.load_current_wallet; fallback WalletManager."""
    if not password:
        return None

    try:
        from secure_store import load_current_wallet
        w = load_current_wallet(password)
        if w and w.get("ok"):
            pk = (w.get("public_key") or w.get("pub_hex") or "").strip().lower()
            if _is_valid_pk(pk):
                return {
                    "public_key": pk,
                    "private_key": w.get("private_key") or w.get("priv_hex") or "",
                    "source": "secure_store",
                }
    except Exception as e:
        log(f"secure_store.load_current_wallet falhou: {e}", "WARN")

    try:
        from wallet import WalletManager
    except Exception:
        return None

    if not hasattr(WalletManager, "load_encrypted_wallet"):
        return None

    names = []
    wdir = BASE_DIR / "wallets"
    if wdir.exists():
        for p in sorted(wdir.glob("*.wallet")):
            names.append(p.stem)

    for name in names:
        try:
            data = WalletManager.load_encrypted_wallet(name, password)
        except Exception as e:
            log(f"WalletManager.load_encrypted_wallet({name}) falhou: {e}", "DEBUG")
            continue
        if not data or not isinstance(data, dict):
            continue
        if data.get("ok") is False:
            continue
        pk = (data.get("public_key") or data.get("pub_hex") or "").strip().lower()
        if _is_valid_pk(pk):
            log(f"Carteira carregada via WalletManager: {name}", "OK")
            return {
                "public_key": pk,
                "private_key": data.get("private_key") or data.get("priv_hex") or "",
                "source": f"WalletManager:{name}",
            }

    return None


# ============================================================
# DAEMON
# ============================================================
class TrustDaemon:
    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.password = os.environ.get("BRN_NODE_PASSWORD", "").strip()
        self.is_origin = os.environ.get("BRN_IS_ORIGIN", "0") == "1"
        self._trust = None
        self._chain = None
        self._node_sk = None
        self._probe_backoff = {}

    # --------------------------------------------------------
    # Inicialização
    # --------------------------------------------------------
    def _init(self) -> bool:
        try:
            from db import ChainDB
            from trust_network import TrustNetwork
            from secure_store import load_node_identity
            from crypto import Ed25519PrivateKey
            from blockchain import Blockchain
        except ImportError as e:
            log(f"Erro de importação: {e}", "ERROR")
            return False

        if self.is_origin:
            if not self.password:
                log("BRN_NODE_PASSWORD vazio — não dá para carregar node_identity", "ERROR")
            else:
                try:
                    data = load_node_identity(self.password, "node_identity.enc")
                    if data and data.get("sk"):
                        self._node_sk = Ed25519PrivateKey.from_private_bytes(
                            bytes.fromhex(data["sk"]))
                        log("Identidade do Origin carregada (pode assinar o trust).", "OK")
                    else:
                        log("node_identity.enc sem 'sk' — trust NÃO será assinado", "WARN")
                except Exception as e:
                    log(f"Identidade do Origin falhou: {e}", "WARN")

            if self._node_sk is None:
                log(
                    "is_origin=True mas node_sk=None — trust_network.json "
                    "sairá SEM signature.",
                    "WARN",
                )

        try:
            self._chain = Blockchain("brn_v2_chain.db", auto_genesis=False)
        except Exception as e:
            log(f"Blockchain não abriu: {e}", "ERROR")
            return False

        try:
            self._trust = TrustNetwork(
                "trust_network.json",
                is_origin=self.is_origin,
                node_sk=self._node_sk,
            )
        except Exception as e:
            log(f"TrustNetwork não abriu: {e}", "ERROR")
            return False

        return True

    # --------------------------------------------------------
    # Local pk no trust
    # --------------------------------------------------------
    def _ensure_local_in_trust(self, changed_flag: list) -> str:
        if not self.password:
            log("Sem BRN_NODE_PASSWORD — não consigo inspecionar a carteira local.", "DEBUG")
            return ""

        w = _load_local_wallet(self.password)
        if not w:
            log(
                "Carteira local não carregou (senha errada? formato .wallet?). "
                "Local pk NÃO será adicionado ao trust.",
                "WARN",
            )
            return ""

        local_pk = w["public_key"]
        trust = self._trust

        try:
            from bech32 import address_from_pubkey
            addr = address_from_pubkey(bytes.fromhex(local_pk))
        except Exception:
            addr = "brn1_desconhecido"

        if local_pk not in trust.nodes:
            try:
                trust.register_node(
                    node_id=local_pk,
                    address=addr,
                    public_key=local_pk,
                    peer_addr=f"{LOCAL_ADDRS[0] if LOCAL_ADDRS else '127.0.0.1'}:6001",
                )
            except Exception as e:
                log(f"register_node(local) falhou: {e}", "ERROR")
                return local_pk

            n = trust.nodes[local_pk]
            n.trust_score = VALIDATOR_SCORE
            n.is_validator = True
            n.trust_level = "validator"
            n.connected = True
            n.last_seen = time.time()
            changed_flag[0] = True
            log(f"[ADD] Carteira local ({local_pk[:16]}...) → validador", "OK")
        else:
            n = trust.nodes[local_pk]
            if not getattr(n, "is_validator", False):
                n.is_validator = True
                changed_flag[0] = True
            if float(getattr(n, "trust_score", 0) or 0) < VALIDATOR_SCORE:
                n.trust_score = VALIDATOR_SCORE
                changed_flag[0] = True
            if not getattr(n, "connected", False):
                n.connected = True
                changed_flag[0] = True
            n.last_seen = time.time()

        return local_pk

    # --------------------------------------------------------
    # Probe sign_block com backoff
    # --------------------------------------------------------
    def _probe_peer_pubkey(self, peer_addr: str, test_block: dict) -> str:
        now = time.time()
        state = self._probe_backoff.get(peer_addr)
        if state and now < state[0]:
            return ""

        try:
            import p2p_unified
            P2PClient = p2p_unified.P2PClient
            # [FIX v3.1] CHAIN_ID pode não existir em v6.7.17+
            CHAIN_ID = getattr(p2p_unified, "CHAIN_ID", "mainnet")
        except ImportError:
            return ""
        except AttributeError:
            return ""

        try:
            ip, port_s = peer_addr.rsplit(":", 1)
            msg = {
                "type": "sign_block",
                "block": test_block,
                "_chain": CHAIN_ID,
                "_port": int(os.environ.get("BRN_P2P_PORT", "6001")),
            }
            resp, _ = P2PClient.send_message(
                ip, int(port_s), msg, timeout=PROBE_TIMEOUT_S)
        except Exception as e:
            log(f"probe {peer_addr} exception: {e}", "DEBUG")
            resp = None

        new_pk = ""
        if resp:
            new_pk = (resp.get("pubkey") or "").strip().lower()
            if not new_pk and resp.get("error"):
                m = re.search(r"my_pub=([0-9a-fA-F]+)", resp["error"])
                if m:
                    new_pk = m.group(1).lower()

        if _is_valid_pk(new_pk):
            self._probe_backoff.pop(peer_addr, None)
            log(f"  -> {peer_addr}: pubkey={new_pk[:16]}...", "OK")
            return new_pk

        prev_delay = state[1] if state else 0
        delay = max(120, prev_delay * 2) if prev_delay else 120
        delay = min(delay, PROBE_BACKOFF_MAX)
        self._probe_backoff[peer_addr] = (now + delay, delay)
        log(f"  -> {peer_addr}: probe falhou, próximo retry em {delay}s", "DEBUG")
        return ""

    # --------------------------------------------------------
    # [FIX v3.1] Bloco para probe sign_block
    # --------------------------------------------------------
    def _build_test_block(self) -> dict:
        """Bloco fictício válido para probe sign_block."""
        try:
            h = int(self._chain.db.height())
            tip = self._chain.db.tip_hash()
        except Exception:
            h = -1
            tip = "0" * 64
        return {
            "height": h + 1,
            "hash": "a" * 64,
            "prev_hash": tip,
            "timestamp": int(time.time()),
            "nonce": 0,
            "merkle": "b" * 64,
            "difficulty": 1,
            "transactions": [],
            "validators_sig": [],
        }

    # --------------------------------------------------------
    # [FIX v3.1] Sincronização dos peers do DB com trust
    # --------------------------------------------------------
    def _sincronizar_peers_db(self, changed_flag: list, local_pk: str) -> int:
        """Lê peers do DB (listar_peers) e atualiza trust.

        - last_seen do DB (não time.time()) — fix v3.0
        - connected baseado em active/age
        - is_validator=True, trust_score>=150 para peers alcançáveis
        - probe sign_block com backoff se pubkey desconhecida
        - preserva pubkeys já em trust.nodes
        - skip local addrs (BRN_LOCAL_PEER_ADDRS)

        Retorna número de peers atualizados.
        """
        try:
            db_peers = self._chain.db.listar_peers(apenas_ativos=False) or []
        except Exception as e:
            log(f"listar_peers falhou: {e}", "WARN")
            return 0

        now = time.time()
        trust = self._trust
        test_block = None  # lazy
        updated = 0

        for p in db_peers:
            if not isinstance(p, dict):
                continue
            addr = (p.get("address") or "").strip()
            if not addr:
                continue

            # Skip local
            if _is_local_addr(addr):
                continue

            # last_seen do DB
            try:
                db_last_seen = float(p.get("last_seen", 0) or 0)
            except (ValueError, TypeError):
                db_last_seen = 0.0

            # active/age
            age = (now - db_last_seen) if db_last_seen > 0 else -1
            is_connected = (age >= 0 and age < 300)

            # pubkey do DB
            pk = (p.get("public_key") or "").strip().lower()

            # Tenta probe se não tem pk válida
            if not _is_valid_pk(pk):
                if test_block is None:
                    test_block = self._build_test_block()
                probed_pk = self._probe_peer_pubkey(addr, test_block)
                if _is_valid_pk(probed_pk):
                    pk = probed_pk
                else:
                    # sem pk, ignora este peer (não dá para registrar)
                    continue

            # Registra/atualiza no trust
            try:
                if pk not in trust.nodes:
                    trust.register_node(
                        node_id=pk,
                        address=addr,
                        public_key=pk,
                        peer_addr=addr,
                    )
            except Exception as e:
                log(f"register_node({pk[:16]}) falhou: {e}", "WARN")
                continue

            n = trust.nodes.get(pk)
            if n is None:
                continue

            peer_changed = False

            # last_seen: espelha o DB (não time.time())
            old_last = float(getattr(n, "last_seen", 0) or 0)
            if db_last_seen > old_last:
                n.last_seen = db_last_seen
                peer_changed = True

            # connected
            old_conn = bool(getattr(n, "connected", False))
            if is_connected != old_conn:
                n.connected = is_connected
                peer_changed = True

            # trust_score + is_validator
            old_score = float(getattr(n, "trust_score", 0) or 0)
            old_is_val = bool(getattr(n, "is_validator", False))
            if is_connected:
                if old_score < VALIDATOR_SCORE:
                    n.trust_score = VALIDATOR_SCORE
                    peer_changed = True
                if not old_is_val:
                    n.is_validator = True
                    peer_changed = True
                if getattr(n, "trust_level", "") != "validator":
                    n.trust_level = "validator"
                    peer_changed = True

            # peer_addr
            if addr and getattr(n, "peer_addr", "") != addr:
                n.peer_addr = addr
                peer_changed = True

            # node_id do DB (se diferente)
            db_node_id = (p.get("node_id") or "").strip()
            if db_node_id and db_node_id != getattr(n, "node_id", ""):
                n.node_id = db_node_id
                peer_changed = True

            if peer_changed:
                changed_flag[0] = True
                updated += 1

        return updated

    # --------------------------------------------------------
    # [FIX v3.1] Run once
    # --------------------------------------------------------
    def run_once(self) -> dict:
        """Executa 1 ciclo de sincronização."""
        result = {
            "synced": 0,
            "updated_peers": 0,
            "removed": 0,
            "flushed": False,
            "dry_run": self.dry_run,
        }

        if self._chain is None or self._trust is None:
            if not self._init():
                return result

        changed_flag = [False]

        # 1. Local pk
        local_pk = self._ensure_local_in_trust(changed_flag)

        # 2. Peers do DB
        updated = self._sincronizar_peers_db(changed_flag, local_pk)
        result["updated_peers"] = updated

        # 3. remove_ghosts (protege local, origin, score >= PROTECT_SCORE)
        try:
            removed = self._trust.remove_ghosts(max_age_s=GHOST_AGE_S)
            if removed:
                result["removed"] = removed
                changed_flag[0] = True
                log(f"[GHOST] {removed} peer(s) removido(s) (age>{GHOST_AGE_S}s)",
                    "OK")
        except Exception as e:
            log(f"remove_ghosts falhou: {e}", "WARN")

        # 4. Flush se mudou
        if changed_flag[0] and not self.dry_run:
            try:
                self._trust.flush()
                result["flushed"] = True
                log("[FLUSH] trust_network.json atualizado", "OK")
            except Exception as e:
                log(f"flush falhou: {e}", "ERROR")

        result["synced"] = len(self._trust.nodes)
        return result

    # --------------------------------------------------------
    # [FIX v3.1] Loop principal
    # --------------------------------------------------------
    def run_forever(self) -> None:
        if not self._init():
            log("Init falhou — abortando", "ERROR")
            return

        log(f"[daemon] iniciado (interval={LOOP_INTERVAL}s, "
            f"ghost_age={GHOST_AGE_S}s, protect={PROTECT_SCORE})")
        log(f"[daemon] local_addrs={LOCAL_ADDRS}")

        while True:
            try:
                r = self.run_once()
                log(f"[CICLO] nodes={r['synced']} "
                    f"updated={r['updated_peers']} "
                    f"removed={r['removed']} flushed={r['flushed']}")
            except Exception as e:
                log(f"[CICLO] exceção: {e}", "ERROR")
            time.sleep(LOOP_INTERVAL)


# ============================================================
# [FIX v3.1] main()
# ============================================================
def main() -> int:
    ap = argparse.ArgumentParser(prog="auto_trust_daemon.py")
    ap.add_argument("--once", action="store_true",
                    help="Executa 1 ciclo e sai")
    ap.add_argument("--dry-run", action="store_true",
                    help="Não modifica arquivos (só loga)")
    args = ap.parse_args()

    daemon = TrustDaemon(dry_run=args.dry_run)

    if args.once:
        if not daemon._init():
            log("Init falhou", "ERROR")
            return 1
        r = daemon.run_once()
        log(f"[once] {r}", "OK")
        return 0

    daemon.run_forever()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log("Ctrl+C — encerrando", "INFO")
        sys.exit(130)
