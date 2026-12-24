#!/usr/bin/env python3
"""
fix_origin_pubkey.py — Corrige automaticamente BRN_ORIGIN_PUBKEY no brn_network.env
Remove o prefixo 02 / 03 caso a pubkey tenha 66 caracteres e salva com 64.
"""
import os
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / "brn_network.env"

def limpar_pubkey(pubkey: str) -> str:
    """
    Limpa a pubkey:
    - Remove espaços, aspas, quebras de linha
    - Se tiver 66 caracteres e começar com 02 ou 03 → corta os dois primeiros
    - Retorna apenas os 64 hex válidos
    """
    p = pubkey.strip().strip('"').strip("'").lower()
    
    # Se tem 66 e começa com 02 ou 03 → remover o prefixo
    if len(p) == 66 and (p.startswith("02") or p.startswith("03")):
        corrigida = p[2:]
        print(f"[CORREÇÃO] Pubkey com 66 caracteres detectada!")
        print(f"           Original:  {p}")
        print(f"           Corrigida: {corrigida}")
        return corrigida
    
    # Se já tem 64, retorna como está
    if len(p) == 64:
        return p
        
    print(f"[AVISO] Pubkey tem comprimento inválido: {len(p)}")
    return p

def main():
    if not ENV_FILE.exists():
        print(f"[X] Arquivo {ENV_FILE} não encontrado!")
        return
        
    print("=" * 60)
    print(" CORRETOR AUTOMÁTICO BRN_ORIGIN_PUBKEY")
    print("=" * 60)
    
    linhas = ENV_FILE.read_text(encoding="utf-8").splitlines()
    alterado = False
    novas_linhas = []
    
    for linha in linhas:
        # Ignora comentários
        if linha.strip().startswith("#"):
            novas_linhas.append(linha)
            continue
            
        # Procura por BRN_ORIGIN_PUBKEY=
        m = re.match(r"^(BRN_ORIGIN_PUBKEY)\s*=\s*(.*)$", linha.strip())
        if m:
            chave, valor = m.groups()
            pubkey_limpa = limpar_pubkey(valor)
            if pubkey_limpa != valor.strip().strip('"').strip("'"):
                novas_linhas.append(f'{chave}="{pubkey_limpa}"')
                alterado = True
            else:
                novas_linhas.append(linha)
        else:
            novas_linhas.append(linha)
    
    if alterado:
        ENV_FILE.write_text("\n".join(novas_linhas) + "\n", encoding="utf-8")
        print("\n[OK] brn_network.env foi ATUALIZADO com a pubkey corrigida!")
        print("[!] Reinicie o main.py para que a correção surta efeito!")
    else:
        print("\n[!] Nenhuma alteração foi necessária.")

if __name__ == "__main__":
    main()
