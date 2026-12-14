"""verify.py — Verificação completa do ambiente BRN (v2.1)
================================================================
v2.1 (2026-12-13) — ALINHAMENTO COM db.py 9.9.0 + server.py 13.9.29:
  [FIX] EXPECTED_DB_COLUMNS estava congelado no schema pré-9.7.
        7 tabelas verificadas erradas (mempool, transactions, peers,
        blocks, utxos, l2_escrows, btc_used). Substituídas pelo schema
        REAL do db.py 9.9.0. verify.py não dá mais falso-positivo.
  [FIX] MODULES["server"] exigia `auto_registrar_carteira_atual`, que
        NÃO existe no server.py 13.9.29 (substituído por
        _install_sk_with_guard + api_nova_carteira +
        api_wallet_set_validator_sk). Movido para optional (compat com
        v13.9.27 e anteriores).
  [FIX] MODULES["server"] required atualizado para incluir todos os
        setters: set_peer_id, set_p2p_manager, set_pool_manager,
        set_trust_network, set_sk_validation_state, set_http_sync_state.
  [NEW] FILES: adicionados app_wallet_v3.py, crypto_native.py,
        trust_daemon.py, validator_manager.py, update_peers.py.
  [NEW] MODULES: trust_network (TrustNetwork, NodeRecord).
  [NEW] ENV_OPTIONAL: BRN_ORIGIN_PUBKEY, BRN_LOCAL_PUBKEY,
        BRN_WALLET_SK_OVERWRITE, BRN_FAST_SYNC_UNTIL,
        BRN_TRUST_PROBE_ENABLED.
  [KEEP] 100% do v2.0: carrega .env antes de importar; relay opcional;
        RelayManager como fallback em p2p_relay; assinatura de funções
        críticas; --strict; --no-db.
================================================================
"""
from __future__ import annotations

import argparse
import importlib
import inspect
import os
import sqlite3
import sys
from pathlib import Path


BASE = Path(__file__).resolve().parent


# ============================================================
# LOAD ENV ANTES DE TUDO
# ============================================================
def _load_env_file() -> int:
    """Carrega brn_network.env no os.environ. Deve ser chamado ANTES
    de qualquer import de módulo que dependa dessas variáveis."""
    env_file = BASE / "brn_network.env"
    if not env_file.exists():
        return 0
    loaded = 0
    try:
        text = env_file.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v
            loaded += 1
    return loaded


# ============================================================
# 1) ARQUIVOS ESPERADOS
# ============================================================
FILES = [
    # Núcleo
    ("crypto.py",               1500),
    ("crypto_native.py",        2500),   # [NEW v2.1] bindings C (opcional)
    ("bech32.py",               1000),
    ("secure_store.py",         3000),
    ("wallet.py",               4000),
    ("blockchain.py",           5000),
    ("db.py",                   4000),
    ("chain_validator.py",      2000),
    ("checkpoints.py",          1500),

    # P2P
    ("p2p_auth.py",             4000),
    ("p2p_cipher.py",           4000),
    ("p2p_secure.py",           2000),
    ("p2p_unified.py",          5000),
    ("discovery_v2.py",         3000),
    ("rendezvous_mongo.py",     4000),
    ("rendezvous_discovery.py", 1500),
    ("p2p_relay.py",            5000),
    ("sync_manager.py",         5000),

    # L2 / Contratos
    ("l2_manager.py",           4000),
    ("btc_config.py",           1000),
    ("btc_watcher.py",          3000),

    # Serviços
    ("server.py",               4000),
    ("explorer.py",             3000),
    ("miner_loop.py",           3000),
    ("brn_config.py",           2000),
    ("brn_logger.py",           1000),
    ("security.py",             1000),
    ("mongo_client.py",         1500),

    # Carteira / Daemons / Utilitários
    ("app_wallet_v3.py",       20000),   # [NEW v2.1] GUI pywebview
    ("trust_daemon.py",         3000),   # [NEW v2.1]
    ("validator_manager.py",   15000),   # [NEW v2.1]
    ("update_peers.py",         4000),   # [NEW v2.1]

    # Entrypoint / Metadata
    ("main.py",                 8000),
    ("version.py",               100),
]


# ============================================================
# 2) MÓDULOS E SÍMBOLOS ESPERADOS
# ============================================================
MODULES = {
    "crypto": (
        ["Ed25519PrivateKey", "Ed25519PublicKey", "sha256", "double_sha256",
         "hash160", "generate_private_key", "pubkey_from_priv",
         "pubkey_to_address", "sign_ecdsa", "verify_ecdsa"],
        ["sign_schnorr", "verify_schnorr"],
    ),
    "bech32": (
        ["address_from_pubkey", "validate_address",
         "bech32_encode", "bech32_decode"],
        [],
    ),
    "secure_store": (
        ["encrypt_blob", "decrypt_blob",
         "save_wallet", "load_wallet",
         "save_current_wallet", "load_current_wallet"],
        ["delete_identity", "WalletSession",
         "save_node_identity", "load_node_identity"],
    ),
    "wallet": (
        ["Wallet", "WalletManager", "HDWalletManager"],
        ["sign_transaction", "verify_transaction"],
    ),
    "blockchain": (
        ["Blockchain", "txid", "signing_hash", "make_coinbase",
         "compute_merkle_root", "block_hash", "meets_difficulty"],
        ["work_from_difficulty", "set_checkpoints", "set_checkpoint_priv",
         "AUTH_TAG_START_HEIGHT", "verify_auth_tag", "compute_auth_tag"],
    ),
    "db": (
        ["ChainDB"],
        ["Database", "DB", "get_db"],
    ),
    "chain_validator": (
        ["verify_chain", "verify_chain_dict"],
        ["VerifyResult", "validate_block", "verify_range",
         "find_fork_point", "_verify_tx_signature"],
    ),
    "checkpoints": (
        ["load_checkpoints", "sign_checkpoint", "verify_checkpoint",
         "save_checkpoints"],
        ["merge_checkpoints", "merge_from_file"],
    ),
    "trust_network": (                                         # [NEW v2.1]
        ["TrustNetwork", "NodeRecord"],
        ["MAX_VALIDATORS", "DEFAULT_DATA_FILE"],
    ),
    "p2p_auth": (
        ["auth_enabled", "auth_required", "build_auth", "verify_auth",
         "set_node_id_priv", "reload_config"],
        ["status", "info"],
    ),
    "p2p_cipher": (
        ["wrap_client", "wrap_server", "CipherSocket", "cipher_enabled"],
        ["info"],
    ),
    "p2p_secure": (
        ["handshake_client", "handshake_server", "SecureConn"],
        ["info"],
    ),
    "p2p_unified": (
        ["P2PManager", "P2PServer", "P2PClient"],
        ["PeerDiscovery"],
    ),
    "discovery_v2": (
        ["UDPDiscovery", "get_primary_ip", "get_all_local_ips",
         "same_subnet", "TOKEN"],
        ["MDNSDiscovery", "PeerLiveness"],
    ),
    "rendezvous_mongo": (
        ["RendezvousMongo"],
        [],
    ),
    "rendezvous_discovery": (
        ["RendezvousDiscovery"],
        [],
    ),
    "p2p_relay": (
        [],
        ["RelayManager", "RelayClient"],
    ),
    "sync_manager": (
        ["ChainSyncManager"],
        [],
    ),
    "l2_manager": (
        ["L2Manager", "L2Error"],
        ["sats_to_coin", "coin_to_sats"],
    ),
    "btc_config": (
        ["BTC_RECEIVE_ADDRESS", "BTC_NETWORK", "BRN_PER_BTC",
         "FEE_PERCENT", "BTC_MIN_CONFIRMATIONS", "MIN_BTC_SATS",
         "MAX_BTC_SATS"],
        ["validate", "info"],
    ),
    "btc_watcher": (
        ["BTCWatcher"],
        ["get_watcher"],
    ),
    "server": (
        # [FIX v2.1] Removeu `auto_registrar_carteira_atual` de
        # required — não existe no server.py 13.9.29. Adicionou
        # todos os setters da API de injeção.
        ["app", "set_chain", "set_peer_id",
         "set_p2p_manager", "set_pool_manager", "set_sync_manager",
         "set_trust_network", "set_sk_validation_state",
         "set_http_sync_state"],
        # Compat com versões anteriores (opcional, não bloqueia)
        ["auto_registrar_carteira_atual",
         "_install_sk_with_guard", "_add_validator_to_trust"],
    ),
    "explorer": (
        ["app"],
        ["set_chain"],
    ),
    "miner_loop": (
        ["get_miner", "Miner"],
        ["loop_mineracao", "iniciar_mineracao"],
    ),
    "brn_config": (
        ["Config"],
        ["DEFAULTS"],
    ),
    "brn_logger": (
        ["setup_logger", "get_logger"],
        [],
    ),
    "security": (
        ["require_rate_limit", "audit_log", "close_audit",
         "hash_short", "get_client_ip"],
        ["ensure_self_signed_cert"],
    ),
    "mongo_client": (
        ["mongo"],
        ["Mongo"],
    ),
    "main": (
        ["parse_args", "main"],
        ["load_or_create_node_identity", "_setup_relay", "_setup_sync"],
    ),
    "version": (
        ["VERSION", "BUILD_DATE", "GITHUB_USER", "GITHUB_REPO"],
        [],
    ),
}


# ============================================================
# 3) VARIÁVEIS DE AMBIENTE
# ============================================================
ENV_REQUIRED = [
    ("BRN_NETWORK_SECRET", "segredo da rede — IGUAL em todos os PCs"),
    ("BRN_NODE_PASSWORD",  "senha do nó (cifra identidade + miner wallet)"),
]

ENV_OPTIONAL = [
    ("BRN_WEB_PASS",            "senha da carteira web"),
    ("BRN_WALLET_SESSION_PASS", "senha da carteira ativa (current_wallet)"),
    ("BRN_ADMIN_TOKEN",         "token admin (opcional — protege /api/faucet)"),
    ("BRN_BOOTSTRAP_PEERS",     "peers iniciais (CSV: ip:porta,...)"),
    ("BRN_TRACKER",             "URL do tracker HTTP (opcional)"),
    ("BRN_RENDEZVOUS_URL",      "URL do rendezvous HTTP (opcional)"),
    ("BRN_POOL_URL",            "URL do pool (auto-mine)"),
    ("BRN_ORIGIN_PUBKEY",       "pubkey do Origin (pinagem forte do trust)"),  # [NEW]
    ("BRN_LOCAL_PUBKEY",        "pubkey local (pinagem do trust)"),            # [NEW]
    ("BRN_WALLET_SK_OVERWRITE", "1 = permite api_nova_carteira trocar SK"),    # [NEW]
    ("BRN_FAST_SYNC_UNTIL",     "altura até a qual pular validação completa"), # [NEW]
    ("BRN_TRUST_PROBE_ENABLED", "1 = TrustDaemon faz probe ativo"),           # [NEW]
    ("MONGO_PASS",              "senha do MongoDB Atlas (opcional)"),
    ("MONGO_HOST",              "host do MongoDB Atlas (opcional)"),
    ("MONGO_USER",              "usuário do MongoDB Atlas (opcional)"),
    ("MONGO_DB",                "nome do DB Mongo (default brn_analytics)"),
    ("TS_AUTH_KEY",             "chave do Tailscale (opcional)"),
    ("TS_TAILNET",              "nome da tailnet (opcional, só log)"),
]


# ============================================================
# 4) SCHEMA ESPERADO DO DB — ALINHADO COM db.py 9.9.0
# ============================================================
# [FIX v2.1] Schema anterior era pré-9.7 (tabela transactions,
# coluna raw em blocks, spent/spent_by em utxos, btc_used em vez
# de btc_txids_used, etc). Substituído pelo schema REAL de db.py
# 9.9.0 (verificado em _create_tables + _migrate_schema).
EXPECTED_DB_COLUMNS = {
    "blocks": {
        "height", "hash", "prev_hash", "timestamp", "nonce", "merkle",
        "difficulty", "cumulative_work", "data", "created_at",
    },
    "utxos": {
        "txid", "vout", "address", "amount", "pubkey", "height",
    },
    "tx_index": {
        "txid", "height",
    },
    "mempool": {
        "txid", "tx", "fee", "added_at",
    },
    "nonces": {
        "pubkey", "nonce",
    },
    "contracts": {
        "contract_id", "data", "created_at",
    },
    "l2_escrows": {
        "escrow_id", "creator", "buyer", "status", "btc_address",
        "btc_txid", "btc_amount_sats", "brn_amount_sats", "created_at",
        "expires_at", "l2_hash",
    },
    "btc_txids_used": {
        "btc_txid", "escrow_id", "used_at",
    },
    "peers": {
        "node_id", "address", "genesis_hash", "version", "height",
        "is_miner", "public_key", "score", "last_seen", "created_at",
    },
    "bootstrap_peers": {
        "id", "address", "priority", "enabled", "created_at",
    },
    "sync_status": {
        "key", "value", "updated_at",
    },
    "mining_gate": {
        "id", "gate_open", "reason", "opened_at", "closed_at",
        "updated_at",
    },
}

# Tabelas que DEVEM existir (para detectar DB pré-9.7 não migrado)
EXPECTED_TABLES = set(EXPECTED_DB_COLUMNS.keys())


# ============================================================
# HELPERS
# ============================================================
class Result:
    def __init__(self):
        self.errors: list = []
        self.warnings: list = []

    def err(self, msg: str):
        self.errors.append(msg)

    def warn(self, msg: str):
        self.warnings.append(msg)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


# ============================================================
# 1) ARQUIVOS
# ============================================================
def check_files(r: Result):
    print("\n1) Arquivos no disco")
    print("-" * 64)
    for nome, min_bytes in FILES:
        p = BASE / nome
        if not p.exists():
            print(f"  [X] {nome:<28} NÃO EXISTE")
            r.err(f"arquivo faltando: {nome}")
            continue
        size = p.stat().st_size
        if size < min_bytes:
            print(f"  [!] {nome:<28} {size} bytes (esperado >= {min_bytes})")
            r.warn(f"{nome} tem {size} bytes (minimo {min_bytes})")
        else:
            print(f"  [ok] {nome:<28} {size} bytes")

    contracts_dir = BASE / "contracts"
    if contracts_dir.is_dir():
        print(f"  [ok] contracts/                    (diretorio existe)")
        for f in ("__init__.py", "vm.py", "escrow_btc_brn.py", "factory.py"):
            if not (contracts_dir / f).exists():
                print(f"  [!] contracts/{f:<20} NÃO EXISTE")
                r.warn(f"contracts/{f} faltando")
    else:
        print(f"  [!] contracts/                    NÃO EXISTE")
        r.warn("pasta contracts/ nao existe")


# ============================================================
# 2) MÓDULOS
# ============================================================
def check_modules(r: Result):
    print("\n2) Importação de módulos e símbolos")
    print("-" * 64)

    if str(BASE) not in sys.path:
        sys.path.insert(0, str(BASE))

    for modname, (required, optional) in MODULES.items():
        try:
            mod = importlib.import_module(modname)
        except ImportError as e:
            print(f"  [X] {modname:<24} ImportError: {e}")
            r.err(f"{modname}: ImportError {e}")
            continue
        except Exception as e:
            print(f"  [X] {modname:<24} {type(e).__name__}: {e}")
            r.err(f"{modname}: {type(e).__name__} {e}")
            continue

        faltando = [s for s in required if not hasattr(mod, s)]
        if faltando:
            print(f"  [X] {modname:<24} faltam: {faltando}")
            r.err(f"{modname}: simbolos faltando {faltando}")
            continue

        faltando_opt = [s for s in optional if not hasattr(mod, s)]
        if faltando_opt:
            print(f"  [ok] {modname:<24} (opcionais ausentes: {faltando_opt})")
        else:
            print(f"  [ok] {modname:<24} todos os símbolos OK")


# ============================================================
# 3) ASSINATURAS CRÍTICAS
# ============================================================
def check_signatures(r: Result):
    print("\n3) Assinaturas de funções críticas")
    print("-" * 64)

    try:
        from secure_store import save_wallet, load_wallet
        params = list(inspect.signature(save_wallet).parameters)
        if params[:2] not in (["data", "password"],
                              ["wallet_data", "password"]):
            print(f"  [!] save_wallet{tuple(params)} — esperado (data, password, path)")
            r.warn(f"save_wallet tem assinatura inesperada: {params}")
        else:
            print(f"  [ok] secure_store.save_wallet{tuple(params)}")

        params = list(inspect.signature(load_wallet).parameters)
        if params[:1] != ["password"]:
            print(f"  [!] load_wallet{tuple(params)} — esperado (password, path)")
            r.warn(f"load_wallet tem assinatura inesperada: {params}")
        else:
            print(f"  [ok] secure_store.load_wallet{tuple(params)}")
    except Exception as e:
        print(f"  [!] secure_store: {e}")
        r.warn(f"nao consegui verificar secure_store: {e}")

    # secure_store.save_current_wallet — aceita AMBAS as ordens (v2026-11-08)
    try:
        from secure_store import save_current_wallet
        params = list(inspect.signature(save_current_wallet).parameters)
        if len(params) < 2:
            print(f"  [X] save_current_wallet{tuple(params)} — esperado (arg1, arg2)")
            r.err("save_current_wallet precisa aceitar 2 argumentos (password,data) ou (data,password)")
        else:
            print(f"  [ok] secure_store.save_current_wallet{tuple(params)}")
    except Exception as e:
        print(f"  [!] save_current_wallet: {e}")
        r.warn(f"save_current_wallet: {e}")

    try:
        from blockchain import Blockchain
        params = list(inspect.signature(Blockchain.__init__).parameters)
        if "auto_genesis" not in params:
            print(f"  [X] Blockchain.__init__ NAO tem auto_genesis")
            r.err("Blockchain.__init__ sem auto_genesis")
        else:
            print(f"  [ok] Blockchain.__init__ aceita auto_genesis")
    except Exception as e:
        print(f"  [!] Blockchain: {e}")
        r.warn(f"nao consegui inspecionar Blockchain: {e}")

    try:
        from wallet import Wallet
        if not hasattr(Wallet, "verify"):
            print(f"  [X] Wallet sem método verify")
            r.err("Wallet.verify faltando")
        else:
            print(f"  [ok] Wallet.verify existe")
    except Exception as e:
        print(f"  [!] Wallet: {e}")
        r.warn(f"Wallet: {e}")

    # server.py — v13.9.29 tem 9 setters de injeção
    try:
        import server
        required_setters = [
            "set_chain", "set_peer_id",
            "set_p2p_manager", "set_pool_manager", "set_sync_manager",
            "set_trust_network", "set_sk_validation_state",
            "set_http_sync_state",
        ]
        missing = [s for s in required_setters
                   if not hasattr(server, s)]
        if missing:
            print(f"  [X] server: setters faltando: {missing}")
            r.err(f"server sem setters: {missing}")
        else:
            print(f"  [ok] server: todos os {len(required_setters)} setters presentes")
    except Exception as e:
        print(f"  [!] server: {e}")
        r.warn(f"server: {e}")

    try:
        from p2p_unified import P2PManager
        params = set(inspect.signature(P2PManager.__init__).parameters)
        required = {"blockchain", "node_id_priv"}
        if not required.issubset(params):
            print(f"  [!] P2PManager.__init__{tuple(sorted(params))}")
            r.warn(f"P2PManager.__init__ tem parametros inesperados")
        else:
            print(f"  [ok] P2PManager.__init__ aceita {sorted(required)}")
    except Exception as e:
        print(f"  [!] P2PManager: {e}")
        r.warn(f"P2PManager: {e}")

    # trust_network.TrustNetwork — assinatura esperada
    try:
        from trust_network import TrustNetwork
        params = set(inspect.signature(TrustNetwork.__init__).parameters)
        required = {"data_file", "is_origin", "node_sk"}
        missing = required - params
        if missing:
            print(f"  [!] TrustNetwork.__init__ sem {sorted(missing)}")
            r.warn(f"TrustNetwork.__init__: faltam {sorted(missing)}")
        else:
            print(f"  [ok] TrustNetwork.__init__ aceita {sorted(required)}")

        # Métodos de runtime
        required_methods = [
            "probe_and_prune", "get_top_validators",
            "get_active_validators", "heartbeat", "sync_local_validator",
            "remove_ghosts", "flush", "shutdown",
        ]
        missing_m = [m for m in required_methods
                     if not hasattr(TrustNetwork, m)]
        if missing_m:
            print(f"  [!] TrustNetwork sem métodos: {missing_m}")
            r.warn(f"TrustNetwork métodos: faltam {missing_m}")
        else:
            print(f"  [ok] TrustNetwork: {len(required_methods)} métodos OK")
    except Exception as e:
        print(f"  [!] TrustNetwork: {e}")
        r.warn(f"TrustNetwork: {e}")


# ============================================================
# 4) DB SCHEMA — alinhado com db.py 9.9.0
# ============================================================
def check_db_schema(r: Result, db_path: str):
    print(f"\n4) Schema do DB: {db_path}")
    print("-" * 64)

    if not os.path.exists(db_path):
        print(f"  [!] DB não existe ainda (ok se for primeira execução)")
        r.warn(f"DB {db_path} não existe — primeira execução?")
        return

    try:
        conn = sqlite3.connect(db_path)
    except Exception as e:
        print(f"  [X] nao consegui abrir DB: {e}")
        r.err(f"DB abrir: {e}")
        return

    # Quais tabelas existem de fato?
    try:
        existentes = {
            row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    except Exception as e:
        print(f"  [X] erro lendo sqlite_master: {e}")
        r.err(f"sqlite_master: {e}")
        conn.close()
        return

    faltando_tabelas = EXPECTED_TABLES - existentes
    if faltando_tabelas:
        for t in sorted(faltando_tabelas):
            print(f"  [!] {t:<16} TABELA AUSENTE")
            r.warn(f"tabela {t} ausente")

    # Verifica colunas de cada tabela que existe
    for table, expected in EXPECTED_DB_COLUMNS.items():
        if table not in existentes:
            continue  # já avisado acima
        try:
            rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
            cols = {r[1] for r in rows}
            faltando = expected - cols
            extras = cols - expected
            if faltando:
                print(f"  [X] {table:<16} faltam: {sorted(faltando)}")
                r.err(f"{table} sem colunas: {sorted(faltando)}")
            elif extras:
                print(f"  [ok] {table:<16} {len(cols)} colunas "
                      f"(extras: {sorted(extras)})")
            else:
                print(f"  [ok] {table:<16} {len(cols)} colunas OK")
        except Exception as e:
            print(f"  [!] {table:<16} erro: {e}")
            r.warn(f"{table}: {e}")

    # Info extra: altura e versão do schema
    try:
        row = conn.execute("SELECT MAX(height) FROM blocks").fetchone()
        h = row[0] if row else None
        print(f"  [info] altura atual: {h}")
    except Exception:
        pass

    try:
        n_mempool = conn.execute(
            "SELECT COUNT(*) FROM mempool").fetchone()[0]
        n_peers = conn.execute("SELECT COUNT(*) FROM peers").fetchone()[0]
        print(f"  [info] mempool={n_mempool}  peers={n_peers}")
    except Exception:
        pass

    conn.close()


# ============================================================
# 5) ENV
# ============================================================
def check_env(r: Result):
    print("\n5) Variáveis de ambiente")
    print("-" * 64)

    for var, desc in ENV_REQUIRED:
        v = os.environ.get(var, "")
        if not v:
            print(f"  [X] {var:<26} NÃO DEFINIDA — {desc}")
            r.err(f"env obrigatória ausente: {var}")
        else:
            mostra = v if var == "BRN_NETWORK_SECRET" else f"{v[:4]}..."
            print(f"  [ok] {var:<26} = {mostra}")

    for var, desc in ENV_OPTIONAL:
        v = os.environ.get(var, "")
        if not v:
            print(f"  [ ] {var:<26} (opcional — {desc})")
        else:
            print(f"  [ok] {var:<26} definida")


# ============================================================
# 6) RESUMO
# ============================================================
def print_summary(r: Result) -> int:
    print()
    print("=" * 64)
    if r.ok and not r.warnings:
        print("  TUDO OK — pode rodar: python3 main.py --client-mode --headless")
        print("=" * 64)
        return 0
    if r.ok:
        print(f"  OK com {len(r.warnings)} aviso(s):")
        for w in r.warnings[:20]:
            print(f"    - {w}")
        print("=" * 64)
        return 0

    print(f"  {len(r.errors)} erro(s) — corrija antes de rodar")
    for e in r.errors[:20]:
        print(f"    [X] {e}")
    if r.warnings:
        print(f"\n  {len(r.warnings)} aviso(s):")
        for w in r.warnings[:10]:
            print(f"    - {w}")
    print("=" * 64)
    return 1


# ============================================================
# MAIN
# ============================================================
def main() -> int:
    ap = argparse.ArgumentParser(prog="verify.py")
    ap.add_argument("--db", default="brn_v2_chain.db",
                    help="caminho do DB (default brn_v2_chain.db)")
    ap.add_argument("--strict", action="store_true",
                    help="avisos contam como erro")
    ap.add_argument("--no-db", action="store_true",
                    help="pular checagem do DB")
    args = ap.parse_args()

    print("=" * 64)
    print("  BRN — Verificação completa (arquivos, módulos, DB, env)")
    print(f"  Base: {BASE}")
    print(f"  verify.py v2.1 (alinhado com db.py 9.9.0 + server.py 13.9.29)")
    print("=" * 64)

    # [FIX v2.0] Carrega .env ANTES de qualquer import de módulo
    loaded = _load_env_file()
    if loaded > 0:
        print(f"\n[env] brn_network.env carregado ({loaded} variáveis)")

    r = Result()

    check_files(r)
    check_modules(r)
    check_signatures(r)

    if not args.no_db:
        check_db_schema(r, args.db)

    check_env(r)

    code = print_summary(r)

    if args.strict and r.ok and r.warnings:
        return 1
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelado.")
        sys.exit(130)
