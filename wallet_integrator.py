"""wallet_integrator.py — Integra carteira e propaga para a rede (v2.5)
================================================================
v2.5 (2026-12-23) — FIXES DE ROBUSTEZ:
  [FIX] persist_sk_for_reboot: save_current_wallet pode retornar
        None (sucesso), dict{ok: True} ou dict{ok: False}. Antes,
        None causava AttributeError: 'NoneType' has no attribute
        'get' no `.get("ok")`.
  [FIX] _post_announce: valida isinstance(resp, dict) antes de
        .get(). Antes, resposta JSON não-dict (list/int/str) causava
        AttributeError: 'list' object has no attribute 'get'.
  [FIX] integrate(): usa o retorno de sync_local_validator() em
        vez de assumir sucesso. Antes, mesmo se sync_local_validator
        retornasse False (pubkey vazia após strip), in_trust
        ficava True.
  [FIX] integrate_and_propagate: acessa p2p.discovery.listar_peers()
        via getattr (p2p pode não ter discovery ou listar_peers).
        Antes, exceção de listar_peers era engolida mas
        broadcast_validator_registration já tinha sido chamado.
  [MELH] needs_integration: também verifica get_active_validators(5)
        (não só get_top_validators). Antes, um nó em top5 mas sem
        connected/last_seen recente passava o check mesmo sem
        poder co-assinar.
  [KEEP] 100% do v2.4: _post_announce com fallback de rotas,
        persist_sk_for_reboot com derivação, needs_promotion,
        propagate_route_used, strict=1, PBFT opcional.

v2.4 (2026-12-18) — FIX CRÍTICO DO 404 NA PROPAGAÇÃO:
  [FIX CRÍTICO] _post_announce() postava em /api/validator/announce
        que NÃO existe em server.py v13.9.28+. A rota real é
        /api/wallet/integrate.
  [FIX] persist_sk_for_reboot() derivava address/pubkey do
        current_wallet antigo em vez do sk_hex novo.
  [NEW] integrate() retorna needs_promotion.
  [NEW] integrate_and_propagate() expõe propagate_route_used.
================================================================
"""
from __future__ import annotations

import json
import logging
import os
import time
import requests
from typing import Optional

log = logging.getLogger("wallet_integrator")
__version__ = "2.5"


# ============================================================
# INTEGRAÇÃO LOCAL
# ============================================================
def integrate(
    chain,
    sk_hex: str,
    address: str = "",
    pubkey: str = "",
    p2p=None,
    trust=None,
    logger=None,
) -> dict:
    """
    Instala a SK local, registra no trust, instala o coletor de
    assinaturas (multi-sig) e, se habilitado, o motor PBFT.

    Retorna dict com:
      ok               — False se houve erro fatal (ou strict=1 e
                         multisig falhou). Sem strict, ok=True mesmo
                         com multisig_ready=False (mas com warning
                         claro).
      sk_installed     — SK instalada em chain._local_validator_sk?
      in_trust         — pubkey registrada no trust (is_validator
                         pode ser False — ver needs_promotion)?
      in_top5          — pubkey aparece em get_top_validators(5)?
      needs_promotion  — pubkey em trust mas NÃO em top5?
      multisig_ready   — collector foi REALMENTE instalado?
      pbft_ready       — chain._pbft não é None após set_pbft()?
      warnings, errors
    """
    L = logger or log
    result = {
        "ok": False, "pubkey": "", "address": "",
        "sk_installed": False, "in_trust": False, "in_top5": False,
        "needs_promotion": False,
        "multisig_ready": False, "pbft_ready": False,
        "warnings": [], "errors": [],
    }

    if chain is None:
        result["errors"].append("chain é None")
        return result
    if not sk_hex or len(sk_hex) != 64:
        result["errors"].append(f"sk_hex inválido (len={len(sk_hex or '')})")
        return result

    strict = os.environ.get("BRN_STRICT_MULTISIG", "0") == "1"

    # ─── 1. SK local ───
    from wallet import Wallet
    try:
        sk_obj = Wallet(private_key_hex=sk_hex)
        chain.set_local_validator_sk(sk_obj)
    except Exception as e:
        result["errors"].append(f"set_local_validator_sk: {e}")
        return result

    installed_pk = sk_obj.pub_hex.lower()
    result["pubkey"] = installed_pk
    result["sk_installed"] = True
    result["address"] = address or sk_obj.address

    # ─── 2. Trust local ───
    trust = trust or getattr(chain, "trust_net", None)
    if trust is None:
        result["warnings"].append("trust_net é None")
    else:
        try:
            if hasattr(trust, "sync_local_validator"):
                # [FIX v2.5] usa o retorno booleano em vez de assumir True
                ok_sync = trust.sync_local_validator(
                    installed_pk, result["address"], ""
                )
                if ok_sync is False:
                    result["warnings"].append(
                        "sync_local_validator retornou False — "
                        "pubkey pode estar vazia após strip"
                    )
                    result["in_trust"] = False
                else:
                    result["in_trust"] = True
            elif hasattr(trust, "register_node"):
                trust.register_node(
                    node_id=installed_pk,
                    address=result["address"],
                    public_key=installed_pk,
                )
                result["in_trust"] = True

            try:
                if hasattr(trust, "get_top_validators"):
                    top = trust.get_top_validators(count=5) or []
                    top_lower = [
                        str(p).lower() for p in top if p
                    ]
                    result["in_top5"] = installed_pk in top_lower
            except Exception:
                pass

            # needs_promotion: em trust mas não em top5
            if result["in_trust"] and not result["in_top5"]:
                result["needs_promotion"] = True
                L.warning(
                    "[integrator] ⚠️ pubkey %s… está em trust mas NÃO em "
                    "get_top_validators(5) — precisará de "
                    "`validator_manager.py --promote` (ou promoção "
                    "propagada do Origin) para co-assinar blocos.",
                    installed_pk[:16],
                )
        except Exception as e:
            result["errors"].append(f"trust sync: {e}")

    # ─── 3. Multi-sig (coletor de assinaturas) ───
    if p2p is None:
        result["warnings"].append(
            "p2p é None — não coletará sigs de peers (multi-sig "
            "ficará limitado à assinatura local)"
        )
        result["multisig_ready"] = False
    else:
        try:
            from brn_multisig import ensure_multisig
            ok_ms = ensure_multisig(
                chain, sk_obj, p2p, trust=trust, logger=L
            )
            result["multisig_ready"] = bool(ok_ms)
            if ok_ms:
                L.info(
                    "[integrator] ✅ multi-sig ATIVO — coletor instalado "
                    "em chain._sign_collector (pk=%s…)",
                    installed_pk[:16],
                )
            else:
                result["warnings"].append(
                    "ensure_multisig retornou False — coletor NÃO "
                    "instalado. Nó só assinará localmente; quórum "
                    "multi-validador vai falhar em blocos futuros."
                )
                L.warning(
                    "[integrator] ⚠️ multi-sig NÃO instalado "
                    "(ensure_multisig=False). O nó vai assinar apenas "
                    "localmente. Verifique chain.set_sign_collector e "
                    "p2p.discovery em brn_multisig.py."
                )
        except ImportError as e:
            result["multisig_ready"] = False
            result["warnings"].append(f"brn_multisig indisponível: {e}")
            L.error(
                "[integrator] brn_multisig.py NÃO encontrado — "
                "co-assinatura desativada. Coloque o arquivo na raiz "
                "do projeto. Detalhe: %s", e,
            )
        except Exception as e:
            result["multisig_ready"] = False
            result["warnings"].append(f"ensure_multisig exception: {e}")
            L.exception(
                "[integrator] ensure_multisig lançou exception: %s", e,
            )

    # strict=1 + multisig falhou → abortar ANTES de propagar
    if strict and not result["multisig_ready"]:
        result["errors"].append(
            "STRICT_MULTISIG=1 e multisig_ready=False — recusando "
            "prosseguir (propagar SK sem coletor deixa o bloco "
            "com 1/N sigs)"
        )
        return result

    # ─── 4. PBFT (opcional) ───
    if (getattr(chain, "_pbft", None) is None
            and os.environ.get("BRN_PBFT_ENABLED") == "1"):
        try:
            from pbft_consensus import PBFTConsensus
            from p2p_unified import P2PClient

            def _pbft_send(peer_addr, msg):
                try:
                    ip, port_s = peer_addr.rsplit(":", 1)
                    resp, _ = P2PClient.send_message(
                        ip, int(port_s), msg, timeout=15.0
                    )
                    return resp
                except Exception:
                    return None

            pbft = PBFTConsensus(chain, sk_obj, _pbft_send)
            chain.set_pbft(pbft)
            if getattr(chain, "_pbft", None) is pbft:
                result["pbft_ready"] = True
                L.info("[integrator] ✅ PBFT instalado")
            else:
                result["warnings"].append(
                    "set_pbft() não armazenou o motor (chain._pbft "
                    "continua None) — PBFT desativado"
                )
            if p2p is not None and getattr(p2p, "server", None):
                try:
                    p2p.server.set_pbft(pbft)
                except Exception as e:
                    L.debug("[integrator] p2p.server.set_pbft: %s", e)
        except ImportError as e:
            result["warnings"].append(f"PBFT indisponível: {e}")
        except Exception as e:
            result["warnings"].append(f"PBFT: {e}")
            L.warning("[integrator] PBFT init falhou: %s", e)

    # ─── 5. Veredito ───
    result["ok"] = (
        result["sk_installed"]
        and not result["errors"]
        and (not strict or result["multisig_ready"])
    )
    return result


# ============================================================
# DETECÇÃO DE ORIGIN
# ============================================================
def _chain_is_origin(chain) -> bool:
    if bool(getattr(chain, "is_origin", False)):
        return True
    return os.environ.get("BRN_IS_ORIGIN", "0") == "1"


# ============================================================
# PROPAGAÇÃO PARA O ORIGIN
# ============================================================
def _post_announce(origin_url: str, payload: dict,
                    timeout: float = 10.0) -> tuple:
    """POST para o Origin anunciando a pubkey local.

    Tenta /api/wallet/integrate PRIMEIRO (rota oficial em server.py
    v13.9.28+). Se 404, tenta /api/validator/announce (legacy).

    [FIX v2.5] Valida isinstance(resp, dict) antes de .get(). Antes,
    resposta JSON não-dict (list/int/str) causava AttributeError.

    Retorna (ok: bool, msg: str) com o motivo legível.
    """
    base = origin_url.rstrip("/")
    last_err = ""

    for path in ("/api/wallet/integrate", "/api/validator/announce"):
        url = base + path
        try:
            r = requests.post(url, json=payload, timeout=timeout)
        except requests.exceptions.ConnectTimeout:
            return False, f"{path}: connect timeout ({timeout}s)"
        except requests.exceptions.ReadTimeout:
            return False, f"{path}: read timeout ({timeout}s)"
        except requests.exceptions.ConnectionError as e:
            return False, f"{path}: connection: {e}"
        except Exception as e:
            return False, f"{path}: {type(e).__name__}: {e}"

        if r.status_code == 404:
            last_err = f"{path} → 404"
            continue

        try:
            resp = r.json()
        except Exception:
            return False, (
                f"HTTP {r.status_code} em {path} (resposta não-JSON)"
            )

        # [FIX v2.5] resp pode não ser dict (list/int/str/null)
        if not isinstance(resp, dict):
            return False, (
                f"HTTP {r.status_code} em {path} "
                f"(JSON não-dict: {type(resp).__name__})"
            )

        if resp.get("ok"):
            return True, (
                f"{path} registrou (top5={resp.get('in_top5')}, "
                f"persisted={resp.get('persisted')}, "
                f"via={resp.get('via_trust')})"
            )
        return False, resp.get(
            "msg", f"{path} recusou ({r.status_code})"
        )

    return False, f"nenhuma rota aceita pelo Origin ({last_err})"


def _peer_count(p2p) -> int:
    """[NEW v2.5] Conta peers de forma defensiva.

    p2p.discovery pode ser None ou não ter listar_peers. Antes,
    p2p.discovery.listar_peers() crashava em AttributeError e o
    except:pass escondia — peers_notified ficava 0 mentira mesmo
    com broadcast bem-sucedido.
    """
    if p2p is None:
        return 0
    disc = getattr(p2p, "discovery", None)
    if disc is not None and hasattr(disc, "listar_peers"):
        try:
            peers = disc.listar_peers() or []
            return len(peers) if isinstance(peers, list) else 0
        except Exception:
            return 0
    # fallback: algum atributo alternativo
    for attr in ("get_all_peer_addrs", "listar_peers"):
        fn = getattr(p2p, attr, None)
        if callable(fn):
            try:
                peers = fn() or []
                return len(peers) if isinstance(peers, list) else 0
            except Exception:
                return 0
    return 0


def integrate_and_propagate(
    chain, sk_hex: str, address: str = "", pubkey: str = "",
    p2p=None, trust=None, logger=None, origin_url: Optional[str] = None,
) -> dict:
    """
    Faz integrate() local e, se este nó for CLIENTE (não Origin),
    propaga a pubkey para o Origin via HTTP.

    Retorna dict adicional:
      propagated          — Origin confirmou registro?
      propagate_msg       — mensagem do Origin (inclui rota usada)
      propagate_route_used — qual rota funcionou
      peers_notified      — peers avisados via broadcast P2P
      trust_refreshed     — sync_trust_network() forçado e funcionou
    """
    L = logger or log
    result = integrate(chain, sk_hex, address=address, pubkey=pubkey,
                        p2p=p2p, trust=trust, logger=L)
    result["propagated"] = False
    result["propagate_msg"] = ""
    result["propagate_route_used"] = ""
    result["peers_notified"] = 0
    result["trust_refreshed"] = False

    if not result.get("ok"):
        result["propagate_msg"] = "integração local falhou"
        return result

    installed_pk = result["pubkey"]

    # Se é Origin, a pubkey já está no trust local — só broadcast P2P
    if _chain_is_origin(chain):
        L.info("[integrator] é Origin — pubkey já está no trust local")
        result["propagated"] = True
        result["propagate_msg"] = "origin local"
        result["propagate_route_used"] = "local"
        if p2p is not None and hasattr(p2p, "broadcast_validator_registration"):
            try:
                p2p.broadcast_validator_registration(
                    installed_pk, result["address"]
                )
                # [FIX v2.5] conta peers via helper defensivo
                result["peers_notified"] = _peer_count(p2p)
            except Exception as e:
                L.debug("[integrator] broadcast: %s", e)
        return result

    # Cliente: descobre Origin
    target_origin = (
        origin_url
        or os.environ.get("BRN_POOL_URL", "").strip().rstrip("/")
    )
    if not target_origin:
        bp = os.environ.get("BRN_BOOTSTRAP_PEERS", "").split(",")
        for p in bp:
            p = p.strip()
            if p:
                ip = p.split(":")[0].split("/")[0]
                target_origin = f"http://{ip}:5000"
                break

    if not target_origin:
        result["propagate_msg"] = "sem Origin configurado (BRN_POOL_URL vazio)"
        L.warning("[integrator] %s", result["propagate_msg"])
        return result

    L.info("[integrator] propagando pubkey para Origin %s", target_origin)
    payload = {
        "pubkey": installed_pk,
        "address": result["address"],
        "peer_addr": os.environ.get("BRN_SEU_ENDERECO", ""),
    }
    ok, msg = _post_announce(target_origin, payload)
    result["propagated"] = ok
    result["propagate_msg"] = msg

    if ok and "/api/wallet/integrate" in msg:
        result["propagate_route_used"] = "/api/wallet/integrate"
    elif ok and "/api/validator/announce" in msg:
        result["propagate_route_used"] = "/api/validator/announce"
    else:
        result["propagate_route_used"] = ""

    if ok:
        L.info("[integrator] Origin registrou pubkey: %s", msg)

        # Força refresh do trust (se sync_manager estiver ligado)
        try:
            sm = (
                getattr(chain, "_sync_manager", None)
                or getattr(chain, "sync_manager", None)
            )
            if sm is not None and hasattr(sm, "sync_trust_network"):
                sm._last_trust_sync = 0
                sm.sync_trust_network()
                result["trust_refreshed"] = True
        except Exception as e:
            L.debug("[integrator] trust refresh falhou: %s", e)

        if p2p is not None and hasattr(p2p, "broadcast_validator_registration"):
            try:
                p2p.broadcast_validator_registration(
                    installed_pk, result["address"]
                )
                # [FIX v2.5] conta peers via helper defensivo
                result["peers_notified"] = _peer_count(p2p)
            except Exception as e:
                L.debug("[integrator] broadcast: %s", e)
    else:
        L.warning(
            "[integrator] Origin recusou: %s "
            "(verifique se o Origin está rodando server.py v13.9.28+ "
            "com /api/wallet/integrate)",
            msg,
        )

    L.info(
        "[integrator] propagate — ok=%s rota=%s msg=%s refreshed=%s "
        "peers=%d multisig_ready=%s",
        result["propagated"], result["propagate_route_used"] or "?",
        msg, result["trust_refreshed"], result["peers_notified"],
        result["multisig_ready"],
    )
    return result


# ============================================================
# PERSISTÊNCIA E DETECÇÃO
# ============================================================
def persist_sk_for_reboot(sk_hex: str, password: str) -> bool:
    """Salva a SK em current_wallet.enc para o próximo boot.

    Deriva address e pubkey DE sk_hex via Wallet (fix v2.4).
    [FIX v2.5] save_current_wallet pode retornar None (sucesso),
    dict{ok: True} ou dict{ok: False}. Antes, None causava
    AttributeError no `.get("ok")`.
    """
    try:
        from secure_store import save_current_wallet
        from wallet import Wallet
        w = Wallet(private_key_hex=sk_hex)
        data = {
            "address": w.address,
            "private_key": sk_hex,
            "public_key": w.pub_hex,
        }
        r2 = save_current_wallet(password, data)
        # [FIX v2.5] None é sucesso (mesmo padrão de app_wallet_v3.py)
        if r2 is None:
            return True
        if isinstance(r2, dict):
            return bool(r2.get("ok"))
        # Tipo inesperado — não crashar, apenas reportar False
        return False
    except Exception:
        return False


def needs_integration(chain, expected_pubkey: str = "") -> bool:
    """
    True se a chain NÃO está pronta para assinar/co-assinar:
      - _local_validator_sk é None, OU
      - pubkey diverge da esperada, OU
      - pubkey não está em get_top_validators(5) OU get_active_validators(5).

    [MELH v2.5] Também verifica get_active_validators(5). Antes, um
    nó em top5 mas sem connected/last_seen recente passava o check
    mesmo sem poder co-assinar (blockchain usa _get_active_validators
    para required_signatures).

    ATENÇÃO: mesmo após integrate() retornar ok=True,
    needs_integration pode continuar True se o nó não foi promovido
    (--promote). Use result["in_top5"] / result["needs_promotion"]
    para decidir.
    """
    if chain is None:
        return True
    try:
        sk = getattr(chain, "_local_validator_sk", None)
        if sk is None:
            return True
        pk = sk.pub_hex.lower()
        if expected_pubkey and pk != expected_pubkey.lower():
            return True
        trust = getattr(chain, "trust_net", None)
        if trust is not None:
            # [MELH v2.5] Checa top5 E active5
            for method_name in ("get_top_validators",
                                "get_active_validators"):
                fn = getattr(trust, method_name, None)
                if not callable(fn):
                    continue
                try:
                    lst = fn(count=5) or []
                    lst_lower = [
                        str(p).lower() for p in lst if p
                    ]
                    if pk not in lst_lower:
                        return True
                except Exception:
                    pass
        return False
    except Exception:
        return True


# ============================================================
# AUTOTESTE
# ============================================================
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    print(f"wallet_integrator.py v{__version__}")
    print("=" * 60)

    # 1. _chain_is_origin
    class C:
        def __init__(self, v=False): self.is_origin = v

    os.environ.pop("BRN_IS_ORIGIN", None)
    assert _chain_is_origin(C(False)) is False
    assert _chain_is_origin(C(True)) is True
    os.environ["BRN_IS_ORIGIN"] = "1"
    assert _chain_is_origin(C(False)) is True
    os.environ.pop("BRN_IS_ORIGIN", None)
    print("  [ok] _chain_is_origin")

    # 2. _post_announce (URL inválida → falha rápida)
    ok, msg = _post_announce("http://127.0.0.1:1", {"pubkey": "x"}, timeout=0.5)
    assert ok is False, f"deveria falhar, got {ok}, {msg}"
    print(f"  [ok] _post_announce timeout: {msg[:80]}")

    # 3. _peer_count defensivo
    class P2PNoDiscovery:
        pass
    class P2PWithDisc:
        class discovery:
            @staticmethod
            def listar_peers(): return [1, 2, 3]
    assert _peer_count(None) == 0
    assert _peer_count(P2PNoDiscovery()) == 0
    assert _peer_count(P2PWithDisc()) == 3
    print("  [ok] _peer_count defensivo")

    # 4. needs_integration com chain vazia
    class FakeChain:
        _local_validator_sk = None
        trust_net = None

    assert needs_integration(FakeChain()) is True
    print("  [ok] needs_integration(sem SK) = True")

    print()
    print(" TODOS OS TESTES PASSARAM")
    print("=" * 60)