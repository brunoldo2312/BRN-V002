"""verify.py — Verificação completa do ambiente BRN (v2.2)
================================================================
v2.2 (2026-12-21) — DETECTA FALHAS SILENCIOSAS DO ECOSSISTEMA v3.x:
  [NEW] FILES: adiciona 5 arquivos críticos que faltavam:
        wallet_integrator.py (main.py importa), auto_wire.py
        (blockchain.py importa), brn_multisig.py (wallet_integrator
        importa), reorg.py (blockchain.py lazy-importa),
        miner_pool_client.py (server.py lazy-importa).
        Sem esses, o nó sobe mas multi-sig/consenso falha silencioso.
  [NEW] FILES_OPTIONAL: isolation_detector, mining_pool,
        pbft_consensus, auto_discovery, brn_miner, port_guard,
        server_fastapi — ausentes só geram warning (não erro).
  [NEW] MODULES: wallet_integrator, auto_wire, brn_multisig,
        reorg, auto_discovery, miner_pool_client.
  [NEW] MODULES_OPTIONAL: isolation_detector, mining_pool,
        pbft_consensus (import ausente vira warning).
  [FIX] P2PManager.__init__ aceita os dois padrões:
        v6.7.16 (chain, trust_net, port) e legacy
        (blockchain, node_id_priv, ...). Antes rejeitava v6.7.16
        com falso warning.
  [NEW] _check_crypto_native_sig_len(): teste funcional que
        detecta o bug de 65 bytes do crypto_native.py
        (out.raw sem [:64]). Sem isso, TODA assinatura ECDSA/Schnorr
        falha silenciosamente quando libbrn_crypto.so está presente.
  [NEW] _check_wallet_empty_rejection(): teste funcional que
        detecta o bug do wallet.py v3.1 (Wallet("") gerava chave
        nova silenciosamente). Fix é wallet.py v3.2.
  [FIX] MODULES["main"] optional: símbolos atualizados para os
        nomes reais do main.py v13.9.29 (_load_or_create_node_identity,
        _setup_p2p, _setup_trust, _setup_web_server).
  [NEW] ENV_OPTIONAL: BRN_PUBLIC_URL (túnel 3G), BRN_IS_ORIGIN,
        BRN_SEU_ENDERECO, BRN_SIG_SCHEME, BRN_STRICT_MULTISIG,
        BRN_VALIDATOR_SK_HEX.
  [KEEP] 100% do v2.1: schema db.py 9.9.0, server setters,
        TrustNetwork, save_current_wallet both-orders, etc.
================================================================
"""
from __future__ import annotations

__version__ = "2.2"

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
# 1) ARQUIVOS ESPERADOS (CRÍTICOS — ausentes = erro)
# ============================================================
FILES = [
    # Núcleo
    ("crypto.py",               1500),
    ("crypto_native.py",        2500),   # bindings C (opcional em runtime)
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

    # [NEW v2.2] Integradores e auto-wiring (críticos — sem eles o nó sobe mas quebra silencioso)
    ("wallet_integrator.py",    8000),   # main.py + server.py importam
    ("auto_wire.py",            3000),   # blockchain.py importa em Blockchain.__init__
    ("brn_multisig.py",         4000),   # wallet_integrator importa (ensure_multisig)
    ("reorg.py",                5000),   # blockchain.py lazy-importa em reorg_to
    ("miner_pool_client.py",    3000),   # server.py lazy-importa

    # Carteira / Daemons / Utilitários
    ("app_wallet_v3.py",       20000),   # GUI pywebview
    ("trust_daemon.py",         3000),
    ("validator_manager.py",   15000),
    ("update_peers.py",         4000),

    # Entrypoint / Metadata
    ("main.py",                 8000),
    ("version.py",               100),
]


# ============================================================
# 1b) ARQUIVOS OPCIONAIS (ausentes = warning, não erro)
# ============================================================
FILES_OPTIONAL = [
    ("isolation_detector.py",   2000),   # main.py faz try/except ImportError
    ("mining_pool.py",          4000),   # só usado se is_origin=True
    ("pbft_consensus.py",       3000),   # só se BRN_PBFT_ENABLED=1
    ("auto_discovery.py",       1000),   # tailscale discovery (opcional)
    ("brn_miner.py",            1000),   # aceleração C do PoW (fallback Python existe)
    ("port_guard.py",            500),   # checagem de portas (opcional)
    ("server_fastapi.py",       3000),   # fallback FastAPI (usa Flask se ausente)
]


# ============================================================
# 2) MÓDULOS E SÍMBOLOS ESPERADOS (CRÍTICOS)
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
    "trust_network": (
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
        ["P2PManager", "P2PClient"],
        ["P2PServer", "PeerDiscovery", "Metrics"],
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
        ["app", "set_chain", "set_peer_id",
         "set_p2p_manager", "set_pool_manager", "set_sync_manager",
         "set_trust_network", "set_sk_validation_state",
         "set_http_sync_state"],
        ["auto_registrar_carteira_atual",
         "_install_sk_with_guard", "_add_validator_to_trust",
         "_manual_mining_gate_payload"],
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
    # [NEW v2.2] Integradores críticos
    "wallet_integrator": (
        ["integrate", "integrate_and_propagate",
         "persist_sk_for_reboot", "needs_integration"],
        ["__version__"],
    ),
    "auto_wire": (
        ["wire_all"],
        ["make_default_collector"],
    ),
    "brn_multisig": (
        ["ensure_multisig"],
        [],
    ),
    "reorg": (
        ["reorg_to", "find_fork_point"],
        ["ReorgResult", "DEFAULT_MAX_DEPTH"],
    ),
    "miner_pool_client": (
        ["PoolClient", "get_pool_client"],
        ["set_pool_client"],
    ),
    "main": (
        ["parse_args", "main"],
        ["_load_or_create_node_identity", "_setup_sync",
         "_setup_p2p", "_setup_trust", "_setup_trust_daemon",
         "_start_web_server", "_auto_configure"],
    ),
    "version": (
        ["VERSION", "BUILD_DATE", "GITHUB_USER", "GITHUB_REPO"],
        [],
    ),
}


# ============================================================
# 2b) MÓDULOS OPCIONAIS
# ============================================================
MODULES_OPTIONAL = {
    "isolation_detector": (["IsolationDetector"], []),
    "mining_pool":        (["PoolManager"], []),
    "pbft_consensus":     (["PBFTConsensus"], []),
    "auto_discovery":     (["get_tailscale_peers", "auto_configure_bootstrap"], []),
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
    ("BRN_PUBLIC_URL",          "URL pública p/ 3G (Cloudflare/Ngrok)"),         # [NEW v2.2]
    ("BRN_IS_ORIGIN",           "1 = este nó é o Origin (pinned trust)"),         # [NEW v2.2]
    ("BRN_SEU_ENDERECO",        "IP:porta deste nó (update_peers + integrator)"), # [NEW v2.2]
    ("BRN_SIG_SCHEME",          "auto|schnorr|ecdsa (default auto)"),             # [NEW v2.2]
    ("BRN_STRICT_MULTISIG",     "1 = desativa todos os bypass de consenso"),      # [NEW v2.2]
    ("BRN_CONSENSUS_STRICT_FROM","altura a partir da qual consenso é estrito"),   # [NEW v2.2]
    ("BRN_VALIDATOR_SK_HEX",    "SK hex 64 chars (alt. a .validator_sk)"),        # [NEW v2.2]
    ("BRN_ORIGIN_PUBKEY",       "pubkey do Origin (pinagem forte do trust)"),
    ("BRN_LOCAL_PUBKEY",        "pubkey local (pinagem do trust)"),
    ("BRN_WALLET_SK_OVERWRITE", "1 = permite api_nova_carteira trocar SK"),
    ("BRN_FAST_SYNC_UNTIL",     "altura até a qual pular validação completa"),
    ("BRN_TRUST_PROBE_ENABLED", "1 = TrustDaemon faz probe ativo"),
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
    print("\n1) Arquivos no disco (críticos)")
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

    print("\n1b) Arquivos opcionais")
    print("-" * 64)
    for nome, min_bytes in FILES_OPTIONAL:
        p = BASE / nome
        if not p.exists():
            print(f"  [ ] {nome:<28} (opcional, ausente)")
            continue
        size = p.stat().st_size
        if size < min_bytes:
            print(f"  [!] {nome:<28} {size} bytes (esperado >= {min_bytes})")
            r.warn(f"{nome} tem {size} bytes (minimo {min_bytes})")
        else:
            print(f"  [ok] {nome:<28} {size} bytes")


# ============================================================
# 2) MÓDULOS
# ============================================================
def check_modules(r: Result):
    print("\n2) Importação de módulos e símbolos (críticos)")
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

    print("\n2b) Módulos opcionais")
    print("-" * 64)
    for modname, (required, optional) in MODULES_OPTIONAL.items():
        try:
            mod = importlib.import_module(modname)
        except ImportError:
            print(f"  [ ] {modname:<24} (opcional, ausente)")
            continue
        except Exception as e:
            print(f"  [!] {modname:<24} {type(e).__name__}: {e}")
            r.warn(f"{modname}: {type(e).__name__} {e}")
            continue

        faltando = [s for s in required if not hasattr(mod, s)]
        if faltando:
            print(f"  [!] {modname:<24} faltam: {faltando}")
            r.warn(f"{modname}: simbolos faltando {faltando}")
        else:
            print(f"  [ok] {modname:<24} OK")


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

    try:
        from secure_store import save_current_wallet
        params = list(inspect.signature(save_current_wallet).parameters)
        if len(params) < 2:
            print(f"  [X] save_current_wallet{tuple(params)} — esperado (arg1, arg2)")
            r.err("save_current_wallet precisa aceitar 2 argumentos")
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

    # server.py setters
    try:
        import server
        required_setters = [
            "set_chain", "set_peer_id",
            "set_p2p_manager", "set_pool_manager", "set_sync_manager",
            "set_trust_network", "set_sk_validation_state",
            "set_http_sync_state",
        ]
        missing = [s for s in required_setters if not hasattr(server, s)]
        if missing:
            print(f"  [X] server: setters faltando: {missing}")
            r.err(f"server sem setters: {missing}")
        else:
            print(f"  [ok] server: todos os {len(required_setters)} setters presentes")
    except Exception as e:
        print(f"  [!] server: {e}")
        r.warn(f"server: {e}")

    # [FIX v2.2] P2PManager aceita v6.7.16 (chain, trust_net, port) e legacy
    try:
        from p2p_unified import P2PManager
        params = set(inspect.signature(P2PManager.__init__).parameters)
        has_chain = ("chain" in params) or ("blockchain" in params)
        has_trust_or_priv = (
            ("trust_net" in params) or ("trust" in params)
            or ("node_id_priv" in params)
        )
        if not (has_chain and has_trust_or_priv):
            print(f"  [!] P2PManager.__init__{tuple(sorted(params))} — "
                  f"esperado (chain, trust_net, ...) ou (blockchain, node_id_priv, ...)")
            r.warn(f"P2PManager.__init__ tem parametros inesperados")
        else:
            matched = []
            if "chain" in params:
                matched.append("chain")
            elif "blockchain" in params:
                matched.append("blockchain")
            for n in ("trust_net", "trust", "node_id_priv"):
                if n in params:
                    matched.append(n)
                    break
            print(f"  [ok] P2PManager.__init__ aceita {matched}")
    except Exception as e:
        print(f"  [!] P2PManager: {e}")
        r.warn(f"P2PManager: {e}")

    # trust_network.TrustNetwork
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

    # [NEW v2.2] Teste funcional: crypto_native retorna 64 bytes?
    _check_crypto_native_sig_len(r)

    # [NEW v2.2] Teste funcional: Wallet("") é rejeitado?
    _check_wallet_empty_rejection(r)


def _check_crypto_native_sig_len(r: Result):
    """[NEW v2.2] Detecta o bug de 65 bytes do crypto_native.py.

    ctypes.create_string_buffer(64) aloca 64+1 bytes (terminador NUL).
    .raw retorna 65. crypto.py rejeita len != 64 → TODA assinatura
    ECDSA/Schnorr falha silenciosamente quando a lib C está presente.
    Fix: out.raw[:64] (crypto_native.py v2).
    """
    try:
        import crypto_native
    except ImportError:
        return
    try:
        if not crypto_native.is_available():
            return
    except Exception:
        return

    try:
        from crypto import generate_private_key, sha256
        priv = generate_private_key()
        msg = sha256(b"verify.py crypto_native check")
        sig_e = crypto_native.sign_ecdsa(priv, msg)
        sig_s = crypto_native.sign_schnorr(priv, msg)
        problems = []
        if len(sig_e) != 64:
            problems.append(f"sign_ecdsa len={len(sig_e)}")
        if len(sig_s) != 64:
            problems.append(f"sign_schnorr len={len(sig_s)}")
        if problems:
            print(f"  [X] crypto_native: {' / '.join(problems)} "
                  f"(esperado 64 bytes)")
            print(f"      → FIX: aplicar crypto_native.py v2 (out.raw[:64])")
            print(f"      → Sintoma sem fix: toda assinatura falha no verify")
            r.err(f"crypto_native sig len != 64: {problems}")
        else:
            print(f"  [ok] crypto_native: sign_ecdsa e sign_schnorr = 64 bytes")
    except Exception as e:
        print(f"  [!] crypto_native check: {e}")
        r.warn(f"crypto_native check: {e}")


def _check_wallet_empty_rejection(r: Result):
    """[NEW v2.2] Detecta o bug do wallet.py v3.1.

    Bug v3.1: Wallet(private_key_hex="") caía no `else` (generate_private_key)
    em vez de rejeitar. Resultado: current_wallet.json com private_key=""
    descartava a chave antiga silenciosamente e gerava nova aleatória.
    Fix: wallet.py v3.2 distingue None de "".
    """
    try:
        from wallet import Wallet
    except Exception:
        return

    try:
        try:
            w = Wallet(private_key_hex="")
            # Não levantou — bug v3.1 presente
            print(f"  [X] Wallet('') gerou chave nova silenciosamente (bug v3.1)")
            print(f"      → FIX: aplicar wallet.py v3.2")
            r.err("Wallet('') não rejeitado (bug v3.1)")
        except ValueError:
            print(f"  [ok] Wallet('') rejeitado (v3.2 fix ativo)")
        except Exception as e:
            print(f"  [!] Wallet('') exception inesperada: {e}")
            r.warn(f"Wallet('') comportamento inesperado: {type(e).__name__}: {e}")
    except Exception:
        pass


# ============================================================
# 4) DB SCHEMA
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

    for table, expected in EXPECTED_DB_COLUMNS.items():
        if table not in existentes:
            continue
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
        if len(r.warnings) > 20:
            print(f"    ... e mais {len(r.warnings) - 20}")
        print("=" * 64)
        return 0

    print(f"  {len(r.errors)} erro(s) — corrija antes de rodar")
    for e in r.errors[:20]:
        print(f"    [X] {e}")
    if len(r.errors) > 20:
        print(f"    ... e mais {len(r.errors) - 20} erro(s)")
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
    print(f"  verify.py v{__version__} "
          f"(alinhado com db.py 9.9.0 + server.py 13.9.31 + wallet v3.2)")
    print("=" * 64)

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