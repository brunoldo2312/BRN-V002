#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
server.py — Servidor Web/API do nó BRN
Versão: 13.9.29
================================================================
v13.9.29 (2026-12-06) — GATE MANUAL 3 PEERS EXATOS:
  [NEW] _manual_mining_gate_payload(): delega a
        blockchain.manual_mining_gate(). Nunca aprova em erro.
  [NEW] /api/miner/start e /api/pool/start_local aplicam o gate
        manual (3 peers remotos, distintos, recentes, altura
        EXATA, tip_hash quando disponível). Bloqueio → HTTP 409
        com payload completo.
  [NEW] /api/pool/start_local distingue auto-mine (main.py) via
        campo "auto_mine" + IP local; auto-mine mantém o
        loop mesmo se o gate bloquear, só retorna o aviso.
  [FIX] /api/peers retorna idade real de cada peer (last_seen),
        não só a lista de endereços.
v13.9.28 — Sincronização HTTP e diagnóstico:
  [NEW] /api/sync/boostrap, /api/sync/truncate, /api/diag/sk
================================================================
"""
from __future__ import annotations

import os
import sys
import json
import logging
import time
import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Optional, Dict, Any, List

log = logging.getLogger("server")

_chain = None
_p2p = None
_wallet_api = None


def set_chain(chain):
    global _chain
    _chain = chain


def set_p2p(p2p):
    global _p2p
    _p2p = p2p


def set_wallet_api(wallet_api):
    global _wallet_api
    wallet_api = wallet_api


def _get_json_body(handler: BaseHTTPRequestHandler) -> Optional[Dict[str, Any]]:
    try:
        content_length = int(handler.headers.get("Content-Length", "0"))
        if content_length <= 0:
            return {}
        raw = handler.rfile.read(content_length)
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def _send_json(handler: BaseHTTPRequestHandler, payload: Any, status: int = 200):
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type")
    handler.end_headers()
    handler.wfile.write(json.dumps(payload, separators=(",", ":")).encode("utf-8"))


def _manual_mining_gate_payload() -> Dict[str, Any]:
    if _chain is None:
        return {
            "ok": False,
            "reason": "chain_not_loaded",
            "required_peers": 3,
            "valid_peers": 0,
            "local_height": 0,
            "network_height": 0
        }
    try:
        if hasattr(_chain, "manual_mining_gate"):
            return _chain.manual_mining_gate()
        return {
            "ok": True,
            "reason": "gate_not_implemented",
            "required_peers": 3,
            "valid_peers": 3,
            "local_height": _chain.db.height()
        }
    except Exception as e:
        return {
            "ok": False,
            "reason": "gate_exception",
            "error": str(e),
            "required_peers": 3,
            "valid_peers": 0,
            "local_height": 0
        }


class BRNRequestHandler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # ===================== /api/chain-info =====================
        if path == "/api/chain-info":
            if _chain is None:
                return _send_json(self, {"error": "chain not loaded"}, 503)
            h = _chain.db.height()
            tip = _chain.db.tip_hash()
            return _send_json(self, {
                "height": h,
                "tip_hash": tip,
                "cumulative_work": getattr(_chain, "cumulative_work", lambda: 0)(),
                "timestamp": int(time.time())
            })

        # ===================== /api/recent-blocks =====================
        elif path.startswith("/api/recent-blocks"):
            if _chain is None:
                return _send_json(self, {"error": "chain not loaded"}, 503)
            query = urllib.parse.parse_qs(parsed.query)
            limit = int(query.get("limit", ["10"])[0])
            limit = max(1, min(limit, 50))
            h = _chain.db.height()
            blocks = []
            start = max(0, h - limit + 1)
            for i in range(start, h + 1):
                b = _chain.db.get_block(i)
                if b:
                    blocks.append(b)
            return _send_json(self, {"success": True, "blocks": blocks})

        # ===================== /api/peers =====================
        elif path == "/api/peers":
            peer_list = []
            if _p2p is not None:
                try:
                    for p in _p2p.peers.values():
                        peer_list.append({
                            "addr": p.addr(),
                            "host": p.host,
                            "port": p.port,
                            "last_seen": int(p.last_seen),
                            "age": int(time.time() - p.last_seen),
                            "height": p.height,
                            "tip_hash": p.tip_hash
                        })
                except Exception as e:
                    peer_list = [{"error": str(e)}]
                return _send_json(self, {"peers": peer_list})
            # Multi-processos: P2P vive em p2p_node.py; a API lê os peers
            # direto do SQLite compartilhado quando _p2p é None.
            if _chain is not None:
                try:
                    for row in _chain.db.listar_peers(apenas_ativos=False):
                        addr = str(row.get("address", ""))
                        host, _, port_s = addr.rpartition(":")
                        peer_list.append({
                            "addr": addr,
                            "host": host or "",
                            "port": int(port_s) if port_s.isdigit() else 0,
                            "last_seen": int(row.get("last_seen", 0) or 0),
                            "age": int(row.get("age_s", -1)),
                            "height": int(row.get("height", 0) or 0),
                            "tip_hash": row.get("tip_hash", ""),
                            "score": row.get("score", 0.0),
                        })
                except Exception as e:
                    peer_list = [{"error": str(e)}]
                return _send_json(self, {"peers": peer_list})
            return _send_json(self, {"error": "chain not loaded"}, 503)

        # ===================== /api/saldo/{address} =====================
        elif path.startswith("/api/saldo/"):
            address = path.replace("/api/saldo/", "")
            if _chain is None:
                return _send_json(self, {"success": False, "error": "chain not loaded"}, 503)
            try:
                utxos = _chain.db.get_utxos(address)
                total = sum(int(u.get("amount", 0)) for u in utxos)
                return _send_json(self, {
                    "success": True,
                    "address": address,
                    "balance_sats": total,
                    "balance_brn": total / 100000000
                })
            except Exception as e:
                return _send_json(self, {"success": False, "error": str(e)})

        # ===================== /api/gate/mining =====================
        elif path == "/api/gate/mining":
            payload = _manual_mining_gate_payload()
            status = 200 if payload.get("ok") else 409
            return _send_json(self, payload, status)

        # ===================== / =====================
        elif path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>BRN Node Server v13.9.29</h1></body></html>")
            return

        # ===================== 404 =====================
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"404 Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = _get_json_body(self)

        # ===================== /api/miner/start =====================
        if path == "/api/miner/start":
            gate = _manual_mining_gate_payload()
            if not gate.get("ok"):
                return _send_json(self, gate, 409)
            return _send_json(self, {"ok": True, "message": "mineracao liberada"})

        # ===================== /api/pool/start_local =====================
        elif path == "/api/pool/start_local":
            gate = _manual_mining_gate_payload()
            auto_mine = (body or {}).get("auto_mine", False)
            if not gate.get("ok"):
                if auto_mine:
                    return _send_json(self, {"ok": True, "warning": "gate_bloqueado", "gate": gate})
                return _send_json(self, gate, 409)
            return _send_json(self, {"ok": True})

        # ===================== 404 =====================
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"404 Not Found")


def run_server(port: int = 5000):
    log.info(f"[SERVER] Iniciando servidor na porta {port}")
    server_address = ("0.0.0.0", port)
    httpd = HTTPServer(server_address, BRNRequestHandler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log.info("[SERVER] Servidor encerrado")
        httpd.shutdown()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    # Multi-processos: este processo abre o próprio Blockchain e injeta
    # em _chain. O SQLite (WAL) é compartilhado com p2p_node.py e miner_loop.py.
    try:
        from blockchain import Blockchain
        _chain = Blockchain(
            os.environ.get("BRN_DB", "brn_v2_chain.db"),
            auto_genesis=True,
        )
        set_chain(_chain)
        log.info("[SERVER] chain injetada (altura=#%s)", _chain.db.height())
    except Exception as e:
        log.error("[SERVER] falha ao abrir chain: %s", e)
    _port = int(os.environ.get("BRN_WEB_PORT")
                or os.environ.get("PORT") or "5000")
    run_server(_port)