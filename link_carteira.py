import os
import socket
import urllib.request
import json

def get_local_ip():
    """Pega o IP principal da máquina na rede (Tailscale ou LAN)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Não precisa conectar de verdade, só pega o IP da rota
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = '127.0.0.1'
    finally:
        s.close()
    return ip

def get_peer_id():
    """Pergunta ao servidor local qual é o peer_id atual."""
    port = os.environ.get("BRN_WEB_PORT", "5000")
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as r:
            data = json.loads(r.read())
            return data.get("peer_id", "")
    except Exception:
        return ""

if __name__ == "__main__":
    port = os.environ.get("BRN_WEB_PORT", "5000")
    ip = get_local_ip()
    peer_id = get_peer_id()
    
    print("=" * 60)
    print(" 🔗 LINK DE ACESSO À CARTEIRA BRN")
    print("=" * 60)
    
    if peer_id:
        print(f"\n✅ O seu nó está ONLINE e sincronizado.")
        print(f"   Peer ID atual: {peer_id}")
        print("\n👉 Use este link no celular ou navegador para fazer transferências:")
        print(f"   http://{ip}:{port}/wallet/{peer_id}")
    else:
        print(f"\n⚠️  O servidor web não respondeu na porta {port}.")
        print("   Verifique se o main.py está rodando.")
        print(f"\n👉 Mesmo assim, você pode tentar o link inteligente:")
        print(f"   http://{ip}:{port}/wallet")
        
    print("\n" + "=" * 60)