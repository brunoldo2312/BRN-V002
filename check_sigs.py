#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_cosign.py — VERIFICADOR DE ASSINATURAS E QUÓRUM
================================================================
Uso:
    python3 verify_cosign.py
    python3 verify_cosign.py --blocks 5
================================================================
"""
import urllib.request, json
import argparse

LOCAL_API = "http://127.0.0.1:5000"

def get_json(path):
    try:
        with urllib.request.urlopen(LOCAL_API + path, timeout=5) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": str(e)}


def verificar_bloco(bloco, required_sigs):
    h = bloco.get('height')
    hash_ = bloco.get('hash', '')
    sigs = bloco.get('validators_sig', []) or []
    pbft = bloco.get('pbft_commits', []) or []

    print(f"ÚLTIMO BLOCO   : #{h}")
    print(f"Hash           : {hash_[:32]}...")
    print(f"Prev Hash      : {bloco.get('prev_hash','')[:32]}...")
    print(f"Timestamp      : {bloco.get('timestamp')}")
    print(f"Dificuldade    : {bloco.get('difficulty')}")
    print(f"Transações     : {len(bloco.get('transactions', []))}")
    print("-" * 60)

    print(f"ASSINATURAS (validators_sig): {len(sigs)}")
    if not sigs:
        print("  (nenhuma)")
    else:
        for i, s in enumerate(sigs, 1):
            pk = s.get('pubkey', '')
            print(f"  [{i}] pubkey : {pk[:48]}...")

    print(f"COMMITS (PBFT): {len(pbft)}")
    if pbft:
        for i, s in enumerate(pbft, 1):
            pk = s.get('pubkey', '')
            print(f"  [{i}] pubkey : {pk[:48]}...")

    print("=" * 60)
    if len(sigs) == 0:
        print(" STATUS: FALHOU (Sem assinaturas)")
    elif len(sigs) >= required_sigs and required_sigs > 0:
        print(f" STATUS: OK (Multi-sig atingiu o quórum de {required_sigs})")
    else:
        print(f" STATUS: FALHOU (Tem {len(sigs)} assinaturas, mas precisa de {required_sigs})")

    if len(pbft) > 0:
        print(" PBFT: ATIVO (O bloco tem prova de consenso bizantino)")
    else:
        print(" PBFT: Vazio (Pode ser um bloco antigo ou PBFT desligado)")
    print("=" * 60)


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify_cosign.py")
    ap.add_argument("--blocks", type=int, default=1,
                    help="quantos blocos mais recentes verificar (default: 1)")
    args = ap.parse_args()

    print("=" * 60)
    print(" VERIFICADOR DE ASSINATURAS E QUÓRUM")
    print("=" * 60)

    # 1. Pega os validadores ativos e o quórum exigido
    val_info = get_json('/api/consensus/validators')
    required_sigs = 0
    if "error" not in val_info:
        required_sigs = val_info.get('required_sigs', 0)
        validators = val_info.get('validators', [])
        print(f"Validadores Ativos : {len(validators)}")
        print(f"Assinaturas Exigidas (Quórum): {required_sigs}")
    else:
        print(f"Erro ao consultar validadores: {val_info['error']}")
        return 1

    # 2. Pega os blocos mais recentes
    latest_blocks = get_json('/api/latest')
    if "error" in latest_blocks or not isinstance(latest_blocks, list) or not latest_blocks:
        print(f"Erro ao consultar blocos: {latest_blocks.get('error', 'vazio')}")
        return 1

    # Limita ao número de blocos solicitado
    for bloco in latest_blocks[:args.blocks]:
        print("-" * 60)
        verificar_bloco(bloco, required_sigs)

    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
