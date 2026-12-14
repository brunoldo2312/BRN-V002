# sync_manager.py — Gerenciador de Sincronização do BRN (v9.2)
# ================================================================
# v9.2 (2026-12-14) — CORREÇÃO CRÍTICA DO "SALTO DE ALTURA":
#   [FIX] O loop de aplicação de blocos agora verifica se o bloco
#         REALMENTE foi persistido no banco (db.height()). Antes,
#         se o accept_block retornava True mas o apply_block_atomic
#         falhava silenciosamente, o sync pedia o próximo bloco e
#         o nó rejeitava com "salto de altura".
#   [FIX] Removido o envio de blocos em paralelo que causava race
#         condition no SQLite (WAL lock).
#   [NEW] Log detalhado do motivo real da falha no accept_block.
#   [KEEP] Resolução de forks via reorg.py.
# ================================================================
from __future__ import annotations

import logging
import threading
import time
from typing import Optional

log = logging.getLogger("sync")

try:
    from p2p_unified import P2PClient
except ImportError:
    P2PClient = None
    log.warning("p2p_unified indisponível — sync_manager funcionará em modo limitado")

class ChainSyncManager(threading.Thread):
    def __init__(self, chain, p2p=None, stop_event=None):
        super().__init__(daemon=True, name="ChainSyncManager")
        self.chain = chain
        self.p2p = p2p
        self.stop_event = stop_event or threading.Event()
        
        self.syncing = False
        self.forking = False
        self.last_error = ""
        self.target_height = 0
        self.active_peer = None
        self.eta_legivel = ""

    def run(self):
        log.info("[Sync] ChainSyncManager iniciado (intervalo de checagem: 5s)")
        # Delay inicial para o nó estabilizar
        if self.stop_event.wait(5):
            return

        while not self.stop_event.is_set():
            try:
                self._sync_loop()
            except Exception as e:
                log.error("[Sync] Erro no loop principal: %s", e)
                self.last_error = str(e)
            
            # Pausa entre os ciclos (5 segundos)
            if self.stop_event.wait(5.0):
                break

        log.info("[Sync] ChainSyncManager encerrado")

    def _sync_loop(self):
        if self.syncing or self.forking:
            return

        # 1. Descobre o peer com maior altura
        best_peer = self._find_best_peer()
        if not best_peer:
            return

        local_h = self.chain.db.height()
        peer_h = best_peer.get("height", 0)
        self.target_height = peer_h

        # 2. Já estamos sincronizados?
        if peer_h <= local_h:
            self.syncing = False
            self.eta_legivel = "Sincronizado"
            return

        log.info("[Sync] Iniciando sincronização com %s (remoto: %d, local: %d)", 
                 best_peer["address"], peer_h, local_h)
        self.syncing = True
        self.active_peer = best_peer["address"]

        try:
            # 3. Baixa e aplica os blocos em lotes (para não estourar a memória)
            batch_size = 50
            current = local_h + 1
            
            while current <= peer_h and not self.stop_event.is_set():
                end = min(current + batch_size - 1, peer_h)
                
                # Baixa o lote do peer
                blocks = self._fetch_blocks(best_peer, current, end)
                if not blocks:
                    log.warning("[Sync] Peer %s não retornou blocos para %d-%d", 
                                best_peer["address"], current, end)
                    break
                
                # Aplica o lote
                ok = self._apply_batch(blocks)
                if not ok:
                    # Se falhou, quebra o loop para tentar outro peer ou reiniciar o sync
                    log.warning("[Sync] Interrompendo lote atual devido a falha local.")
                    break
                
                # Atualiza o progresso
                current = end + 1
                self.eta_legivel = f"{current - local_h}/{peer_h - local_h} blocos"
                
            log.info("[Sync] Ciclo concluído. Altura local agora: %d", self.chain.db.height())

        except Exception as e:
            log.error("[Sync] Exceção durante sync: %s", e)
            self.last_error = str(e)
        finally:
            self.syncing = False
            self.active_peer = None

    def _find_best_peer(self) -> Optional[dict]:
        """Encontra o peer com maior altura reportada no banco."""
        if not self.chain.db:
            return None
            
        # Pega os peers ativos ordenados por altura
        try:
            peers = self.chain.db.listar_peers(apenas_ativos=True, max_age_s=120)
        except Exception:
            return None
            
        if not peers:
            return None
            
        # Filtra peers válidos (ignorando o próprio nó)
        valid_peers = []
        for p in peers:
            addr = p.get("address", "")
            if not addr or addr.startswith("127."):
                continue
            valid_peers.append(p)
            
        if not valid_peers:
            return None
            
        # Pega o peer com maior altura
        best = max(valid_peers, key=lambda x: x.get("height", 0))
        
        # Só sincroniza se o peer estiver à frente
        if best.get("height", 0) <= self.chain.db.height():
            return None
            
        return best

    def _fetch_blocks(self, peer: dict, start: int, end: int) -> list:
        """Baixa um lote de blocos via HTTP ou P2P."""
        ip = peer.get("address", "").split(":")[0]
        if not ip:
            return []
            
        # Tenta via HTTP primeiro (mais rápido e não bloqueia o P2P)
        try:
            import requests
            url = f"http://{ip}:5000/api/blocks?start={start}&limit={end - start + 1}"
            r = requests.get(url, timeout=10)
            if r.status_code == 200:
                data = r.json()
                return data.get("blocks", [])
        except Exception as e:
            log.debug("[Sync] HTTP falhou para %s: %s", ip, e)

        # Fallback: via P2P
        if P2PClient:
            try:
                port = int(peer.get("address", "").split(":")[-1])
                resp, _ = P2PClient.send_message(
                    ip, port, 
                    {"type": "get_blocks", "start": start, "end": end}, 
                    timeout=10
                )
                if resp and "blocks" in resp:
                    return resp["blocks"]
            except Exception as e:
                log.debug("[Sync] P2P falhou para %s: %s", ip, e)
                
        return []

    def _apply_batch(self, blocks: list) -> bool:
        """Aplica os blocos no banco rigorosamente em ordem."""
        for blk in blocks:
            h = blk.get("height")
            expected_h = self.chain.db.height() + 1
            
            # 1. Verifica salto de altura ANTES de tentar aceitar
            if h != expected_h:
                log.error("[Sync] Salto de altura detectado no LOTE! "
                          "Recebido #%d, esperava #%d", h, expected_h)
                self.last_error = f"Salto de altura: recebido #{h}, esperava #{expected_h}"
                return False

            # 2. Tenta aceitar o bloco
            try:
                ok, msg = self.chain.accept_block(blk)
            except Exception as e:
                ok, msg = False, str(e)
                
            if not ok:
                log.error("[Sync] Bloco #%d rejeitado pelo consenso: %s", h, msg)
                self.last_error = msg
                return False # Para o lote e tenta re-sincronizar depois

            # 3. [CORREÇÃO CRÍTICA] Verifica se o banco realmente salvou
            new_h = self.chain.db.height()
            if new_h != h:
                log.error("[Sync] BUG CRÍTICO: accept_block retornou True para #%d, "
                          "mas o banco está em #%d. O bloco NÃO foi persistido!", h, new_h)
                self.last_error = f"Banco não persistiu o bloco #{h}"
                return False

            # Log de sucesso
            if h % 100 == 0:
                log.info("[Sync] Progresso: bloco #%d aplicado com sucesso.", h)

        return True

    def get_status(self) -> dict:
        """Retorna o status para o /api/sync/status do server.py"""
        return {
            "synced": not self.syncing and not self.forking,
            "syncing": self.syncing,
            "forking": self.forking,
            "progress": 100.0 if not self.syncing else 50.0, # Simplificado
            "target_height": self.target_height,
            "eta_legivel": self.eta_legivel,
            "active_peer": self.active_peer,
            "last_error": self.last_error
        }
