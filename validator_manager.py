#!/usr/bin/env python3
"""validator_manager.py — Gerencia validadores e verifica assinatura de blocos.

v1.2 (2026-12-23) — RECONSTRUÇÃO + FIXES:
  [NEW] __version__ = "1.2"
  [RECONSTRUÍDO] mode_verify_signing() — finalizado (loop de blocos,
        contagem de 2+ sigs, print final, close do DB em finally).
  [RECONSTRUÍDO] mode_test_peers() — testa cada peer em top5: olha
        se assinou o último bloco.
  [RECONSTRUÍDO] mode_test_local() — testa assinatura local com
        a SK do env/.validator_sk.
  [RECONSTRUÍDO] mode_daemon(interval) — loop check+promote+verify.
  [RECONSTRUÍDO] mode_all() — check + promote + verify + test_peers
        + test_local.
  [RECONSTRUÍDO] main() com argparse + --version.
  [RECONSTRUÍDO] __main__ entry com KeyboardInterrupt handling.
  [FIX] PUBKEY_LEN agora é tupla (64, 66) — aceita Ed25519
        (TrustNetwork v3.15.4 aceita ambos). Antes só 66 (secp256k1),
        rejeitando nós com pubkey Ed25519.
  [FIX] classify() usa _safe_float() — não crasha com trust_score
        ou last_seen não-numéricos ("abc", [], None).
  [MELH] mode_check() carrega TrustNetwork UMA vez (não 2x).
  [MELH] mode_verify_signing() fecha bc.db em finally.

v1.1 (2026-12-18) — FIX DE PROMOÇÃO E COMPAT TrustNetwork v3.15.2:
  [FIX CRÍTICO] mode_promote() escrevia node["status"]="trusted" e
        node["trust_score"]=1000 mas NÃO setava is_validator=True.
        Agora seta trust_level="validator" E is_validator=True.
  [FIX CRÍTICO] mode_promote() não removia "signature" e "origin_pubkey"
        ao modificar nodes. Agora remove e adiciona client_written=True.
  [FIX] classify() usa trust_level (TrustNetwork v3.15.2) com
        fallback para status (legacy).
  [FIX] mode_check() avisa o motivo quando get_top_validators vazio.
  [FIX] mode_test_local() não crasha se P2PManager não for P2PServer.
  [MELH] mode_check() alinha quórum exibido com blockchain.py.

Modos:
    --check            Lista validadores, top 5, ativos, e quem qualifica
    --promote          Promove qualificados a validator
    --verify-signing   Verifica se últimos blocos têm 2+ assinaturas
    --verify-signing-n N   Número de blocos a analisar (default 20)
    --test-peers       Testa cada peer: "você assina este bloco?"
    --test-local       Testa assinatura local (você assina?)
    --daemon           Loop a cada 30s (Ctrl+C para parar)
    --daemon-interval S    Intervalo em segundos (default 30)
    --all              Roda check + promote + verify-signing + test-peers
                       + test-local
    --version          Mostra versão e sai

Critérios para promoção (--promote):
    - last_seen < 300s (BRN_TRUST_ACTIVE_TTL)
    - pubkey com 64 (Ed25519) ou 66 (secp256k1) chars hex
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

__version__ = "1.2"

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
# [FIX v1.2] aceita Ed25519 (64) e secp256k1 (66) — TrustNetwork v3.15.4
PUBKEY_LEN = (64, 66)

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


def _safe_float(v, default=0.0):
    """[NEW v1.2] float() seguro contra string não-numérica / None / list."""
    try:
        if v is None:
            return default
        return float(v)
    except (ValueError, TypeError):
        return default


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
    # [FIX v1.2] tupla (64, 66) em vez de só 66
    if len(pk) not in PUBKEY_LEN:
        return False
    try:
        int(pk, 16)
        return True
    except ValueError:
        return False


def classify(pk, node):
    """Usa trust_level (TrustNetwork v3.15.4) com fallback para
    status (legacy). Inclui is_validator.
    [FIX v1.2] _safe_float para trust_score e last_seen.
    """
    now = time.time()
    # [FIX v1.2] _safe_float (crashava com string/None)
    score = _safe_float(node.get("trust_score", 0), 0.0)
    level = node.get("trust_level") or node.get("status") or "new"
    last_seen = _safe_float(node.get("last_seen", 0), 0.0)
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
        "status": level,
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

    # [MELH v1.2] Carrega TrustNetwork UMA vez (era 2x)
    tn = None
    try:
        from trust_network import TrustNetwork
        tn = TrustNetwork(str(TRUST_FILE))
    except Exception as e:
        err(f"TrustNetwork indisponivel: {e}")

    print()
    print(f"  TOP 5 (get_top_validators — inclui offline, is_validator=True):")
    if tn is not None:
        try:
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
    if tn is not None:
        try:
            active = tn.get_active_validators(count=5)
            for i, pk in enumerate(active, 1):
                print(f"    [{i}] {pk[:44]}...")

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
# --promote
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

        old_score = i["score"]
        old_val = i["is_validator"]
        node["trust_score"] = 1000.0
        node["trust_level"] = "validator"
        node["is_validator"] = True
        node.pop("status", None)
        node["promoted_at"] = time.time()
        node["last_seen"] = time.time()
        promovidos += 1
        ok(f"{i['short']} — PROMOVIDO "
           f"(score {old_score:.1f}->1000.0, is_validator {old_val}->True, "
           f"trust_level=validator)")

    if promovidos > 0:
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
# --verify-signing  [RECONSTRUÍDO v1.2]
# ============================================================
def mode_verify_signing(n=20):
    hdr(f"VERIFICAR ASSINATURA — ultimos {n} blocos")

    try:
        from blockchain import Blockchain
        from trust_network import TrustNetwork
    except ImportError as e:
        err(f"Falha importando: {e}")
        return

    bc = None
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
                total_2plus += 1
            signers = []
            for s in sigs:
                if isinstance(s, dict):
                    pk = (s.get("pubkey") or "").strip()
                    if pk:
                        signers.append(pk[:16] + "...")
            signers_str = ", ".join(signers) if signers else "—"
            print(f"  {hh:<8} {len(sigs):<6} {signers_str}")

        print()
        info(f"Total blocos analisados : {total_blocks}")
        info(f"Com 2+ assinaturas      : {total_2plus}")
        if total_blocks > 0:
            pct = (total_2plus / total_blocks) * 100
            info(f"Percentual              : {pct:.1f}%")

        if required > 1:
            if total_2plus == total_blocks:
                ok(f"Todos os {total_blocks} blocos tem >= 2 assinaturas "
                   f"(required={required})")
            else:
                warn(f"{total_blocks - total_2plus} bloco(s) com < 2 assinaturas")
        else:
            info(f"required={required} — modo bootstrap, nao requer multi-sig")
    except Exception as e:
        err(f"Analise de blocos falhou: {e}")
    finally:
        # [MELH v1.2] close em finally — antes vazava handle em error
        if bc is not None:
            try:
                bc.db.close()
            except Exception:
                pass


# ============================================================
# --test-peers  [RECONSTRUÍDO v1.2]
# ============================================================
def mode_test_peers():
    """Testa cada peer em top5: 'você assinou o último bloco?'."""
    hdr("TESTE DE ASSINATURA POR PEER")

    try:
        from trust_network import TrustNetwork
        tn = TrustNetwork(str(TRUST_FILE))
    except Exception as e:
        err(f"TrustNetwork indisponivel: {e}")
        return

    validators = tn.get_top_validators(count=5)
    if not validators:
        warn("Nenhum validator em top5 para testar")
        return

    info(f"Analisando {len(validators)} validador(es) em top5...")

    bc = None
    try:
        from blockchain import Blockchain
        bc = Blockchain(str(DB_FILE), auto_genesis=False)
        bc.set_trust_net(tn)
    except Exception as e:
        err(f"Blockchain indisponivel: {e}")
        return

    try:
        h = bc.db.height()
        if h < 0:
            warn("Sem blocos para testar")
            return
        test_block = bc.db.get_block(h)
        if not test_block:
            warn(f"Bloco #{h} nao encontrado no DB")
            return

        # Coleta assinaturas do bloco
        sigs_by_pk = {}
        for s in (test_block.get("validators_sig") or []):
            if isinstance(s, dict):
                pk = (s.get("pubkey") or "").strip().lower()
                if pk:
                    sigs_by_pk[pk] = s.get("signature", "")

        info(f"Bloco #{h} tem {len(sigs_by_pk)} assinatura(s) "
             f"de {len(validators)} validator(es) em top5")
        print()
        print(f"  {'PUBKEY':<24} {'ASSINOU?':<10} {'SIG_LEN':<10} {'DIAG'}")
        print(f"  {DASH}")

        for pk in validators:
            pk_l = pk.lower()
            if pk_l in sigs_by_pk:
                sig = sigs_by_pk[pk_l]
                print(f"  {pk[:24]:<24} {'SIM':<10} {len(sig):<10} ok")
            else:
                print(f"  {pk[:24]:<24} {'NAO':<10} {'-':<10} "
                      f"nao co-assinou bloco #{h}")

        print()
        info(f"Bloco #{h} metadados:")
        info(f"  hash      : {str(test_block.get('hash',''))[:32]}...")
        info(f"  timestamp : {test_block.get('timestamp')}")
        info(f"  txs       : {len(test_block.get('transactions', []) or [])}")
        info(f"  difficulty: {test_block.get('difficulty')}")

        # Diagnóstico
        if len(sigs_by_pk) == 0:
            warn("Bloco sem assinaturas — multi-sig desabilitado ou "
                 "todos os peers offline")
        elif len(sigs_by_pk) < len(validators):
            missing = [pk for pk in validators if pk.lower() not in sigs_by_pk]
            warn(f"{len(missing)} validator(es) em top5 nao co-assinaram:")
            for pk in missing[:5]:
                warn(f"  - {pk[:32]}...")
    except Exception as e:
        err(f"Analise falhou: {e}")
    finally:
        if bc is not None:
            try:
                bc.db.close()
            except Exception:
                pass


# ============================================================
# --test-local  [RECONSTRUÍDO v1.2]
# ============================================================
def mode_test_local():
    """Testa se a SK local consegue assinar (sign+verify + bloco real)."""
    hdr("TESTE DE ASSINATURA LOCAL")

    # 1. Localiza SK local
    sk_hex = os.environ.get("BRN_VALIDATOR_SK_HEX", "").strip()
    source = "env:BRN_VALIDATOR_SK_HEX"
    if not sk_hex:
        seed = os.environ.get("BRN_VALIDATOR_SEED", "").strip()
        if seed:
            import hashlib as _hl
            sk_hex = _hl.sha256(seed.encode("utf-8")).hexdigest()
            source = "env:BRN_VALIDATOR_SEED"
    if not sk_hex:
        sk_file = BASE / ".validator_sk"
        if sk_file.exists():
            try:
                content = sk_file.read_text(encoding="utf-8").strip()
                sk_hex = content.split("|")[0].strip()
                source = "file:.validator_sk"
            except Exception as e:
                err(f"Falha lendo .validator_sk: {e}")
                return

    if not sk_hex:
        err("Nenhuma SK local configurada")
        info("Defina BRN_VALIDATOR_SK_HEX, BRN_VALIDATOR_SEED ou crie .validator_sk")
        return

    if len(sk_hex) != 64:
        err(f"SK com tamanho invalido: {len(sk_hex)} (esperado 64)")
        return

    info(f"SK source: {source}")

    # 2. Wallet + derivação
    try:
        from wallet import Wallet, get_sig_scheme
        w = Wallet(private_key_hex=sk_hex)
        info(f"Address : {w.address}")
        info(f"Pubkey  : {w.pub_hex}")
        info(f"Scheme  : {get_sig_scheme()}")
    except Exception as e:
        err(f"Wallet init falhou: {e}")
        return

    # 3. Sign/verify de mensagem
    try:
        import hashlib as _hl
        msg = _hl.sha256(b"test-sign-" + str(time.time()).encode()).digest()
        sig = w.sign(msg)
        ok_v = w.verify(msg, sig, w.pub_hex)
        if ok_v:
            ok(f"sign/verify OK (sig len={len(sig)})")
        else:
            err("sign/verify FALHOU — assinatura invalida")
    except Exception as e:
        err(f"sign falhou: {e}")

    # 4. Trust check
    try:
        from trust_network import TrustNetwork
        tn = TrustNetwork(str(TRUST_FILE))
        top5 = tn.get_top_validators(count=5)
        pk_lower = w.pub_hex.lower()
        in_top5 = any(p.lower() == pk_lower for p in top5)
        if in_top5:
            ok(f"pubkey esta em top5 ({len(top5)} validators)")
        else:
            warn(f"pubkey NAO esta em top5 — rode --promote")
            if top5:
                info(f"  top5 atual: {[p[:16]+'...' for p in top5]}")

        active5 = tn.get_active_validators(count=5)
        in_active = any(p.lower() == pk_lower for p in active5)
        if in_active:
            ok(f"pubkey esta em active5 ({len(active5)} validators)")
        else:
            warn(f"pubkey NAO esta em active5 — pode nao estar connected")
    except Exception as e:
        err(f"trust check falhou: {e}")

    # 5. Bloco real
    try:
        from blockchain import (
            Blockchain, sign_block_as_validator, verify_block_signature,
        )
        bc = Blockchain(str(DB_FILE), auto_genesis=False)
        try:
            h = bc.db.height()
            if h >= 0:
                b = bc.db.get_block(h)
                if b:
                    entry = sign_block_as_validator(b, w)
                    if entry and entry.get("pubkey") and entry.get("signature"):
                        ok(f"Bloco #{h}: assinatura local produzida "
                           f"(sig len={len(entry['signature'])})")
                        v = verify_block_signature(
                            w.pub_hex, b, entry["signature"]
                        )
                        if v:
                            ok(f"Bloco #{h}: assinatura verificada localmente")
                        else:
                            err(f"Bloco #{h}: assinatura NAO verificou")
                    else:
                        err(f"Bloco #{h}: sign_block_as_validator falhou")
            else:
                info("Sem blocos para teste local")
        finally:
            try:
                bc.db.close()
            except Exception:
                pass
    except Exception as e:
        warn(f"Teste em bloco real falhou: {e}")


# ============================================================
# --daemon  [RECONSTRUÍDO v1.2]
# ============================================================
def mode_daemon(interval: int = 30):
    hdr(f"DAEMON — auto-check + auto-promote + verify (a cada {interval}s)")
    info("Ctrl+C para sair")
    try:
        while True:
            try:
                mode_check()
                mode_promote()
                mode_verify_signing(n=10)
            except KeyboardInterrupt:
                raise
            except Exception as e:
                err(f"ciclo daemon falhou: {e}")
            info(f"proximo ciclo em {interval}s...")
            try:
                time.sleep(interval)
            except KeyboardInterrupt:
                raise
    except KeyboardInterrupt:
        print("\n[daemon] encerrado pelo usuario")


# ============================================================
# --all  [RECONSTRUÍDO v1.2]
# ============================================================
def mode_all():
    mode_check()
    mode_promote()
    mode_verify_signing(n=20)
    mode_test_peers()
    mode_test_local()


# ============================================================
# MAIN  [RECONSTRUÍDO v1.2]
# ============================================================
def main():
    p = argparse.ArgumentParser(
        prog="validator_manager.py",
        description="Gerenciador de validadores e diagnostico de assinatura",
    )
    p.add_argument("--check", action="store_true",
                   help="lista validadores, top5, ativos e quem qualifica")
    p.add_argument("--promote", action="store_true",
                   help="promove qualificados a validator (score=1000)")
    p.add_argument("--verify-signing", action="store_true",
                   help="verifica se ultimos blocos tem 2+ assinaturas")
    p.add_argument("--verify-signing-n", type=int, default=20, metavar="N",
                   help="quantos blocos analisar em --verify-signing (default 20)")
    p.add_argument("--test-peers", action="store_true",
                   help="testa cada peer em top5: assinou o ultimo bloco?")
    p.add_argument("--test-local", action="store_true",
                   help="testa assinatura local (sign/verify + bloco real)")
    p.add_argument("--daemon", action="store_true",
                   help="loop check+promote+verify a cada N segundos")
    p.add_argument("--daemon-interval", type=int, default=30, metavar="S",
                   help="intervalo do --daemon em segundos (default 30)")
    p.add_argument("--all", action="store_true",
                   help="roda check + promote + verify-signing + test-peers + test-local")
    p.add_argument("--version", action="store_true",
                   help="mostra versao e sai")
    args = p.parse_args()

    if args.version:
        print(f"validator_manager.py v{__version__}")
        return 0

    ran = False
    if args.check:
        mode_check(); ran = True
    if args.promote:
        mode_promote(); ran = True
    if args.verify_signing:
        mode_verify_signing(n=args.verify_signing_n); ran = True
    if args.test_peers:
        mode_test_peers(); ran = True
    if args.test_local:
        mode_test_local(); ran = True
    if args.daemon:
        mode_daemon(interval=args.daemon_interval); ran = True
    if args.all:
        mode_all(); ran = True

    if not ran:
        # Sem flags: roda --check por padrão (útil pra debug rápido)
        mode_check()

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelado pelo usuario.")
        sys.exit(130)