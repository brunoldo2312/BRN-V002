#!/usr/bin/env python3
"""validator_manager.py — Gerencia validadores e verifica assinatura de blocos.

v1.1 (2026-12-18) — FIX DE PROMOÇÃO E COMPAT TrustNetwork v3.15.2:
  [FIX CRÍTICO] mode_promote() escrevia node["status"]="trusted" e
        node["trust_score"]=1000 mas NÃO setava is_validator=True.
        TrustNetwork v3.15.2 usa node.is_validator (bool) para
        get_top_validators()/get_active_validators(). Sem is_validator,
        a promoção parecia funcionar (score=1000 no JSON) mas o nó
        NUNCA entrava em top5/active_validators — assinaturas
        continuavam falhando.
        Agora seta trust_level="validator" E is_validator=True.
  [FIX CRÍTICO] mode_promote() não removia "signature" e "origin_pubkey"
        ao modificar nodes. A assinatura ficava inválida e TrustNetwork
        descartava o arquivo no próximo --check (is_origin=False +
        sig inválida → data={}). Agora remove assinatura e adiciona
        client_written=True para permitir carga por qualquer nó.
  [FIX] classify() usava node.get("status") (campo legacy), mas
        TrustNetwork v3.15.2 usa trust_level. Agora prefere trust_level
        com fallback para status. Também adiciona campo is_validator
        derivado de node.get("is_validator") e is_trusted inclui esse
        flag (antes só olhava score ≥ 500).
  [FIX] mode_check() mostrava vazio em "top 5"/"ativos" quando a
        assinatura do arquivo era inválida sem explicação. Agora
        avisa o motivo e sugere --promote.
  [FIX] mode_test_local() chamava P2PServer(...) fora de try/except.
        Se p2p_unified tiver assinatura diferente (v6.7.16 usa
        P2PManager, não P2PServer), o script crashava. Agora captura
        e reporta erro limpo.
  [MELH] mode_check() alinha quórum exibido com blockchain.py:
        REQUIRE_ALL_SIGS=1 (default) → required = len(active);
        caso contrário usa VALIDATOR_QUORUM (default 0.67).

Modos:
    --check            Lista validadores, top 5, ativos, e quem qualifica
    --promote          Promove qualificados a validator (score 1000,
                       trust_level=validator, is_validator=True)
    --verify-signing   Verifica se últimos blocos têm 2+ assinaturas
    --test-peers       Testa cada peer: "você assina este bloco?"
    --test-local       Testa assinatura local (você assina?)
    --daemon           Loop a cada 30s (Ctrl+C para parar)
    --all              Roda check + promote + verify-signing + test-peers

Critérios para promoção (--promote):
    - last_seen < 300s (BRN_TRUST_ACTIVE_TTL)
    - pubkey com 66 chars hex (secp256k1 comprimida)
    - não está banned
    - não é já validator (is_validator=True ou trust_level=validator)

AVISO SOBRE ORIGIN: após --promote no Origin, o trust_network.json
perde a assinatura (nodes foram modificados). O Origin re-assina
automaticamente no próximo flush do TrustNetwork (~15s) SE o main.py
estiver rodando. Se o main.py do Origin estiver PARADO, rode-o uma
vez para re-assinar antes de outros nós sincronizarem.

A assinatura de blocos em si é AUTOMÁTICA via _handle_sign_block
(p2p_unified.py). Este programa VERIFICA e DIAGNOSTICA por que ela
pode estar falhando.
"""
import os
import sys
import json
import time
import argparse
import math
from pathlib import Path

BASE = Path(__file__).resolve().parent
os.chdir(BASE)

# Carrega .env
ENV_FILE = BASE / "brn_network.env"
if ENV_FILE.exists():
    try:
        with open(ENV_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f.read().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    except Exception as e:
        print(f"[env] aviso: {e}")

TRUST_FILE = BASE / "trust_network.json"
DB_FILE = BASE / "brn_v2_chain.db"
PEERS_FILE = BASE / "peers_discovered.json"

ACTIVE_TTL = int(os.environ.get("BRN_TRUST_ACTIVE_TTL", "300"))
MIN_SCORE_VALIDATOR = 500.0
PUBKEY_LEN = 66

SEP = "=" * 76
DASH = "-" * 76


def hdr(txt):
    print(f"\n{SEP}\n {txt}\n{SEP}")


def ok(msg):
    print(f"  [OK]    {msg}")


def warn(msg):
    print(f"  [WARN]  {msg}")


def err(msg):
    print(f"  [ERR]   {msg}")


def info(msg):
    print(f"  [INFO]  {msg}")


def load_trust():
    if not TRUST_FILE.exists():
        return {"nodes": {}}
    try:
        with open(TRUST_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        err(f"Erro lendo trust_network.json: {e}")
        return {"nodes": {}}


def save_trust(data):
    tmp = TRUST_FILE.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, TRUST_FILE)


def valid_pubkey(pk):
    if not pk or not isinstance(pk, str):
        return False
    if len(pk) != PUBKEY_LEN:
        return False
    try:
        int(pk, 16)
        return True
    except ValueError:
        return False


def classify(pk, node):
    """[FIX v1.1] Usa trust_level (campo TrustNetwork v3.15.2) com
    fallback para status (legacy). Inclui is_validator.
    """
    now = time.time()
    score = float(node.get("trust_score", 0) or 0)
    # trust_level é o campo real; status é legacy
    level = node.get("trust_level") or node.get("status") or "new"
    last_seen = float(node.get("last_seen", 0) or 0)
    age = now - last_seen if last_seen else 999999
    banned = bool(node.get("banned", False))
    is_validator_flag = bool(node.get("is_validator", False))

    is_active = (age < ACTIVE_TTL) and not banned
    is_valid = valid_pubkey(pk)
    is_trusted = (
        is_validator_flag
        or level in ("validator", "trusted")
        or score >= MIN_SCORE_VALIDATOR
    )

    return {
        "pubkey": pk,
        "short": pk[:16] + "...",
        "score": score,
        "status": level,             # mantém nome "status" na saída
        "is_validator": is_validator_flag,
        "age_s": int(age),
        "banned": banned,
        "is_active": is_active,
        "is_valid_pubkey": is_valid,
        "is_trusted": is_trusted,
        "qualifies": is_active and is_valid and not banned and not is_trusted,
    }


# ============================================================
# --check
# ============================================================
def mode_check():
    hdr("VALIDACOES ATUAIS")

    trust = load_trust()
    nodes = trust.get("nodes", {})

    if not nodes:
        warn("Nenhum no no trust_network.json")
        return

    print(f"  {'PUBKEY':<24} {'SCORE':>8} {'LEVEL':<10} {'VAL':<4} "
          f"{'IDADE':>10} {'ATIVO':<6} {'OK':<6} {'QUALIF':<6}")
    print(f"  {DASH}")

    qualificados = 0
    for pk, node in nodes.items():
        i = classify(pk, node)
        if i["qualifies"]:
            qualificados += 1
        print(f"  {i['short']:<24} {i['score']:>8.1f} {i['status']:<10} "
              f"{'SIM' if i['is_validator'] else 'NAO':<4} "
              f"{i['age_s']:>8}s {'SIM' if i['is_active'] else 'NAO':<6} "
              f"{'OK' if i['is_valid_pubkey'] else 'TRUNC':<6} "
              f"{'SIM' if i['qualifies'] else 'NAO':<6}")

    print()
    info(f"Total no trust          : {len(nodes)}")
    info(f"Qualificados p/ promocao: {qualificados} (ativo, pubkey valida, "
         f"nao banned, ainda nao validator)")

    # top5 do trust (inclui offline)
    print()
    print(f"  TOP 5 (get_top_validators — inclui offline, is_validator=True):")
    try:
        from trust_network import TrustNetwork
        tn = TrustNetwork(str(TRUST_FILE))
        top5 = tn.get_top_validators(count=5)
        if not top5 and len(nodes) > 0:
            warn("get_top_validators retornou vazio (TrustNetwork nao carregou nodes)")
            warn("  Possivel causa: assinatura invalida do trust_network.json")
            warn("  Rode --promote (remove assinatura e adiciona client_written=True)")
            warn("  ou re-assine pelo Origin (rodar main.py uma vez).")
        for i, pk in enumerate(top5, 1):
            print(f"    [{i}] {pk[:44]}...")
    except Exception as e:
        err(f"get_top_validators falhou: {e}")

    print()
    print(f"  ATIVOS (get_active_validators — last_seen < {ACTIVE_TTL}s + Origin):")
    try:
        from trust_network import TrustNetwork
        tn = TrustNetwork(str(TRUST_FILE))
        active = tn.get_active_validators(count=5)
        for i, pk in enumerate(active, 1):
            print(f"    [{i}] {pk[:44]}...")

        # [FIX v1.1] Alinha quórum com blockchain.py
        require_all = os.environ.get("BRN_REQUIRE_ALL_SIGS", "1") == "1"
        try:
            q = float(os.environ.get("BRN_VALIDATOR_QUORUM", "0.67"))
        except (ValueError, TypeError):
            q = 0.67
        if require_all:
            req = len(active)
            quorum_mode = "REQUIRE_ALL_SIGS=1 (todos)"
        else:
            req = max(1, math.ceil(len(active) * q)) if active else 0
            quorum_mode = f"BRN_VALIDATOR_QUORUM={q}"

        print()
        info(f"Modo de quorum: {quorum_mode}")
        info(f"required: {req}/{len(active)}  "
             f"(com {len(active)} validadores ativos)")
    except Exception as e:
        err(f"get_active_validators falhou: {e}")


# ============================================================
# --promote  [FIX v1.1]
# ============================================================
def mode_promote():
    hdr("PROMOVER VALIDADORES")

    is_origin = os.environ.get("BRN_IS_ORIGIN", "0") == "1"
    if is_origin:
        info("Este no e ORIGIN. Apos promover, trust_network.json perdera assinatura.")
        info("O Origin re-assina no proximo flush do TrustNetwork (~15s) SE o main.py")
        info("estiver rodando. Se estiver parado, rode-o uma vez para re-assinar.")

    trust = load_trust()
    nodes = trust.get("nodes", {})

    if not nodes:
        warn("Nenhum no no trust")
        return

    promovidos = 0
    for pk, node in nodes.items():
        i = classify(pk, node)

        if not i["is_valid_pubkey"]:
            warn(f"{i['short']} — pubkey invalida (len={len(pk)}, "
                 f"esperado {PUBKEY_LEN})")
            continue
        if i["banned"]:
            warn(f"{i['short']} — banned")
            continue
        if not i["is_active"]:
            warn(f"{i['short']} — inativo (last_seen {i['age_s']}s > "
                 f"{ACTIVE_TTL}s)")
            continue
        if i["is_trusted"]:
            info(f"{i['short']} — ja e validator (score={i['score']:.1f}, "
                 f"is_validator={i['is_validator']})")
            continue

        # [FIX v1.1] Promove com os campos REAIS do TrustNetwork v3.15.2
        old_score = i["score"]
        old_val = i["is_validator"]
        node["trust_score"] = 1000.0
        node["trust_level"] = "validator"      # usado por TrustNetwork
        node["is_validator"] = True            # ESSENCIAL para get_top_validators
        node.pop("status", None)               # campo legacy — remover
        node["promoted_at"] = time.time()
        node["last_seen"] = time.time()
        promovidos += 1
        ok(f"{i['short']} — PROMOVIDO "
           f"(score {old_score:.1f}->1000.0, is_validator {old_val}->True, "
           f"trust_level=validator)")

    if promovidos > 0:
        # [FIX v1.1] Remove assinatura (invalidada pelas modificacoes) e
        # adiciona client_written=True para TrustNetwork._load() aceitar
        # o arquivo em qualquer no (client ou origin).
        had_sig = "signature" in trust or "origin_pubkey" in trust
        trust.pop("signature", None)
        trust.pop("origin_pubkey", None)
        trust["client_written"] = True

        save_trust(trust)
        print()
        ok(f"{promovidos} no(s) promovido(s). trust_network.json atualizado.")
        if had_sig:
            warn("Assinatura do Origin REMOVIDA (nodes foram modificados).")
            if is_origin:
                warn("  ORIGIN: o main.py re-assina no proximo flush (~15s).")
                warn("  Se o main.py esta PARADO, rode-o uma vez para re-assinar.")
            else:
                warn("  CLIENTE: use trust_network.local.json nas proximas")
                warn("  operacoes, ou rode main.py para re-sincronizar do Origin.")
    else:
        print()
        info("Nenhum no precisava de promocao.")


# ============================================================
# --verify-signing
# ============================================================
def mode_verify_signing(n=20):
    hdr(f"VERIFICAR ASSINATURA — ultimos {n} blocos")

    try:
        from blockchain import Blockchain
        from trust_network import TrustNetwork
    except ImportError as e:
        err(f"Falha importando: {e}")
        return

    try:
        bc = Blockchain(str(DB_FILE), auto_genesis=False)
        tn = TrustNetwork(str(TRUST_FILE))
        bc.set_trust_net(tn)
    except Exception as e:
        err(f"Falha abrindo chain/trust: {e}")
        return

    try:
        h = bc.db.height()
        validators = bc._get_active_validators()
        required = bc._required_signatures(validators)

        info(f"Altura atual     : {h}")
        info(f"Validators ativos: {len(validators)}")
        info(f"Required         : {required}/{len(validators)}")

        if h < 0:
            warn("Sem blocos")
            return

        print()
        print(f"  {'ALTURA':<8} {'SIGS':<6} SIGNERS")
        print(f"  {DASH}")

        total_2plus = 0
        total_blocks = 0
        for hh in range(max(1, h - n + 1), h + 1):
            b = bc.db.get_block(hh)
            if not b:
                continue
            total_blocks += 1
            sigs = b.get("validators_sig", []) or []
            if len(sigs) >= 2:
                total
