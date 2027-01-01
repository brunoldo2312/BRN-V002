"""peer_ai.py — Priorização inteligente de peers (v1.1)
================================================================
v1.1 (2026-12-23) — FIXES DE SCORE E ROBUSTEZ:
  [FIX] age_hours: peer sem `first_seen` no histórico NÃO
        recebe mais o penal 0.5x. Antes, first_seen default
        para `now` → age_hours=0 → 50% de score perdido
        silenciosamente. Agora, quando first_seen está ausente,
        o peer é tratado como "idade desconhecida" (sem penal).
  [FIX] is_tailscale: usa range CGNAT correto (100.64.0.0/10
        per RFC 6598) em vez de prefixo "100.". IPs como
        100.1.1.1 ou 100.3.3.3 não recebem mais o bônus de +5.
  [FIX] Priorização inteira crashava se UM peer do history
        tinha campo None/string (int(None), float("abc")).
        Agora usa _safe_int/_safe_float com fallback — um
        peer malformado é tratado como "sem histórico" e o
        resto é priorizado normalmente.
  [FIX] _peer_addr: porta não-numérica (str/None) não crasha
        mais; usa 6001 como default.
  [FIX] Comentário de latência: 1000ms=5pts, não 0. Faixa real:
        10ms=15, 100ms=10, 1000ms=5, 10000ms=0.
  [NEW] Self-test cobre: first_seen ausente, tailscale range,
        history com None, porta inválida.
  [KEEP] Fórmula e pesos: 30+20+15+15+10+10 = 100 (+5 bonus
        tailscale capped em 100). Determinístico, sem ML.

v1.0:
  Versão inicial.
================================================================
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

__version__ = "1.1"


# ============================================================
# Constantes
# ============================================================
# [FIX v1.1] Tailscale usa o range CGNAT 100.64.0.0/10 (RFC 6598),
# não 100.0.0.0/8. Calcular por octeto é mais rápido e mais
# legível do que parsear ipaddress.ip_address.
_TAILSCALE_CGNAT_FIRST = 100    # primeiro octeto
_TAILSCALE_CGNAT_SECOND_MIN = 64
_TAILSCALE_CGNAT_SECOND_MAX = 127


def _is_tailscale_ip(addr: str) -> bool:
    """True se o IP está no range CGNAT do Tailscale (100.64.0.0/10).

    [FIX v1.1] Antes usava `addr.startswith("100.")`, que pega
    também 100.0.0.0-100.63.255.255 e 100.128.0.0-100.255.255.255 —
    esses NÃO são Tailscale.
    """
    try:
        # addr pode ser "100.64.1.2:6001" ou "100.64.1.2"
        ip = addr.rsplit(":", 1)[0] if ":" in addr else addr
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        a, b = int(parts[0]), int(parts[1])
        return (
            a == _TAILSCALE_CGNAT_FIRST
            and _TAILSCALE_CGNAT_SECOND_MIN <= b <= _TAILSCALE_CGNAT_SECOND_MAX
        )
    except Exception:
        return False


# ============================================================
# Helpers seguros
# ============================================================
def _safe_float(v, default: float = 0.0) -> float:
    """[NEW v1.1] float() sem crashar em None/str/dict."""
    try:
        if v is None:
            return default
        return float(v)
    except (ValueError, TypeError):
        return default


def _safe_int(v, default: int = 0) -> int:
    """[NEW v1.1] int() sem crashar em None/str/dict."""
    try:
        if v is None:
            return default
        return int(v)
    except (ValueError, TypeError):
        return default


@dataclass
class PeerFeatures:
    """Features extraídas do histórico de tentativas."""
    addr: str = ""
    connect_success_rate: float = 0.5
    avg_handshake_ms: float = 200.0
    blocks_contributed: int = 0
    age_hours: float = 0.0
    last_seen_hours_ago: float = 0.0
    uptime_pct: float = 75.0
    height_delta: int = 0
    version: int = 1
    is_banned: bool = False
    is_tailscale: bool = False
    # [NEW v1.1] True quando first_seen veio do history (não default).
    # Usado para saber se podemos aplicar o penal de "peer novo".
    age_known: bool = False


def compute_peer_score(f: PeerFeatures) -> float:
    """
    Score 0-100. Determinístico.
    Fórmula auditável, sem LLM, sem ML caixa-preta.

    Pesos:
        30 pts — taxa de sucesso
        20 pts — uptime
        15 pts — recência (decay exponencial, meia-vida 24h)
        15 pts — latência (log scale: 10ms=15, 100ms=10, 1s=5, 10s=0)
        10 pts — altura próxima
        10 pts — contribuição histórica
        +5 pts — bônus Tailscale (100.64.0.0/10)
    """
    if f.is_banned:
        return 0.0

    score = 0.0

    # 1. Taxa de sucesso (peso: 30)
    rate = max(0.0, min(1.0, float(f.connect_success_rate)))
    score += rate * 30.0

    # 2. Uptime (peso: 20)
    uptime = max(0.0, min(100.0, float(f.uptime_pct)))
    score += (uptime / 100.0) * 20.0

    # 3. Recência (peso: 15) — meia-vida de 24h
    hours = max(0.0, float(f.last_seen_hours_ago))
    recency = math.exp(-hours / 24.0)
    score += recency * 15.0

    # 4. Latência (peso: 15) — 10ms=15, 100ms=10, 1000ms=5, 10000ms=0
    lat = max(0.1, float(f.avg_handshake_ms))
    latency_pts = max(0.0, 15.0 - 5.0 * math.log10(max(1.0, lat / 10.0)))
    score += latency_pts

    # 5. Altura (peso: 10)
    delta = max(0, int(f.height_delta))
    score += max(0.0, 10.0 - delta)

    # 6. Contribuição (peso: 10, teto em 100 blocos)
    contrib = max(0, int(f.blocks_contributed))
    score += min(10.0, contrib / 10.0)

    # 7. Bônus Tailscale (+5) — só para 100.64.0.0/10
    if f.is_tailscale:
        score += 5.0

    # 8. Penalidade por peer muito novo (pode ser bot)
    # [FIX v1.1] Só aplica se a idade é CONHECIDA. Antes, um peer
    # sem `first_seen` no histórico (default `now`) caía aqui e
    # perdia 50% do score sem motivo.
    if f.age_known:
        if f.age_hours < 1.0:
            score *= 0.5
        elif f.age_hours < 6.0:
            score *= 0.8

    return round(min(100.0, max(0.0, score)), 2)


def _peer_addr(p: dict) -> str:
    """Extrai 'ip:port' de um dict de peer em vários formatos."""
    if not isinstance(p, dict):
        return str(p) if p else ""
    addr = p.get("address")
    if addr:
        return str(addr)
    ip = p.get("ip")
    if ip:
        # [FIX v1.1] porta não-numérica não crasha mais
        raw_port = p.get("port", p.get("tcp_port", 6001))
        port = _safe_int(raw_port, 6001)
        return f"{ip}:{port}"
    return ""


def prioritize_peers(
    peers: list,
    history: dict,
    local_height: int,
    top_n: int = 20,
) -> list:
    """
    Ordena peers por score e retorna os top_n.
    Histórico por addr:
        {"tries", "successes", "avg_ms", "blocks",
         "first_seen", "last_seen", "banned"}

    [FIX v1.1] Campos None/string no history não crasham mais —
    peer malformado é tratado como "sem histórico".
    """
    now = time.time()
    scored = []

    for p in peers:
        addr = _peer_addr(p)
        if not addr:
            continue

        h = history.get(addr, {}) if isinstance(history, dict) else {}
        if not isinstance(h, dict):
            h = {}

        # [FIX v1.1] _safe_int em vez de int() cru
        tries = _safe_int(h.get("tries"), 0)
        successes = _safe_int(h.get("successes"), 0)
        rate = (successes / tries) if tries > 0 else 0.5

        # [FIX v1.1] Só usa first_seen se veio do history —
        # antes default era `now` → age=0 → 50% de score perdido.
        first_seen_raw = h.get("first_seen")
        if first_seen_raw is not None:
            first_seen = _safe_float(first_seen_raw, now)
            age_hours = max(0.0, (now - first_seen) / 3600.0)
            age_known = True
        else:
            age_hours = 0.0
            age_known = False

        last_seen = _safe_float(h.get("last_seen"), now)
        last_hours = max(0.0, (now - last_seen) / 3600.0)

        uptime_pct = rate * 100.0 if tries >= 3 else 75.0

        try:
            p_height = _safe_int(p.get("height"), 0) if isinstance(p, dict) else 0
        except Exception:
            p_height = 0

        features = PeerFeatures(
            addr=addr,
            connect_success_rate=rate,
            avg_handshake_ms=_safe_float(h.get("avg_ms"), 200.0),
            blocks_contributed=_safe_int(h.get("blocks"), 0),
            age_hours=age_hours,
            last_seen_hours_ago=last_hours,
            uptime_pct=uptime_pct,
            height_delta=abs(p_height - local_height),
            version=_safe_int(h.get("version"), 1),
            is_banned=bool(h.get("banned", False)),
            # [FIX v1.1] range CGNAT correto, não prefixo "100."
            is_tailscale=_is_tailscale_ip(addr),
            age_known=age_known,
        )

        scored.append((compute_peer_score(features), p, features))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [p for _score, p, _f in scored[:max(1, top_n)]]


# ============================================================
# Self-test
# ============================================================
if __name__ == "__main__":
    import sys

    print("=" * 60)
    print(f" peer_ai.py v{__version__} — self-test")
    print("=" * 60)

    failures = []

    def _check(name, fn):
        try:
            fn()
            print(f"  [ok]   {name}")
        except AssertionError as e:
            print(f"  [FAIL] {name}: {e}")
            failures.append(name)
        except Exception as e:
            print(f"  [ERR]  {name}: {e}")
            failures.append(name)

    # ---- 1. Peer bom ----
    def t1():
        good = PeerFeatures(
            addr="100.111.253.8:6001",
            connect_success_rate=0.98,
            avg_handshake_ms=45.0,
            blocks_contributed=500,
            age_hours=72.0,
            age_known=True,
            last_seen_hours_ago=0.05,
            uptime_pct=98.0,
            height_delta=0,
            is_tailscale=True,
        )
        s = compute_peer_score(good)
        assert s > 80, f"score baixo: {s}"
        print(f"         score={s} (esperado > 80)")
    _check("peer BOM > 80", t1)

    # ---- 2. Peer zumbi ----
    def t2():
        zombie = PeerFeatures(
            addr="100.64.149.63:6001",
            connect_success_rate=0.0,
            avg_handshake_ms=9999.0,
            blocks_contributed=0,
            age_hours=48.0,
            age_known=True,
            last_seen_hours_ago=720.0,
            uptime_pct=0.0,
            height_delta=100,
        )
        s = compute_peer_score(zombie)
        assert s < 20, f"score alto: {s}"
        print(f"         score={s} (esperado < 20)")
    _check("peer ZUMBI < 20", t2)

    # ---- 3. Banned = 0 ----
    def t3():
        banned = PeerFeatures(addr="1.2.3.4:6001", is_banned=True)
        s = compute_peer_score(banned)
        assert s == 0.0, f"banned deveria ser 0, foi {s}"
    _check("peer BANNED = 0", t3)

    # ---- 4. Priorização básica ----
    def t4():
        peers = [
            {"address": "100.111.253.8:6001", "height": 5000},
            {"address": "100.64.151.67:6001", "height": 4990},
            {"address": "100.84.11.48:6001",  "height": 5004},
        ]
        history = {
            # primeiro: bom (com first_seen)
            "100.111.253.8:6001": {
                "tries": 50, "successes": 49, "avg_ms": 40,
                "blocks": 300, "last_seen": time.time(),
                "first_seen": time.time() - 86400 * 3,
            },
            # segundo: zumbi
            "100.64.151.67:6001": {
                "tries": 50, "successes": 0, "avg_ms": 9999,
                "blocks": 0, "last_seen": time.time() - 86400,
                "first_seen": time.time() - 86400 * 2,
            },
            # terceiro: bom sem first_seen (bug v1.0: perdia 50%)
            "100.84.11.48:6001": {
                "tries": 50, "successes": 48, "avg_ms": 55,
                "blocks": 200, "last_seen": time.time(),
            },
        }
        top = prioritize_peers(peers, history, local_height=5004, top_n=2)
        addrs = [p["address"] for p in top]
        assert "100.64.151.67:6001" not in addrs, "zumbi não foi filtrado"
        assert "100.84.11.48:6001" in addrs, \
            "peer sem first_seen deveria estar no top2 (bug v1.0)"
    _check("priorização + peer sem first_seen não perde 50%", t4)

    # ---- 5. Tailscale range correto (CGNAT 100.64.0.0/10) ----
    def t5():
        # 100.1.1.1 NÃO é tailscale (fora do range)
        assert not _is_tailscale_ip("100.1.1.1:6001")
        # 100.3.3.3 também não
        assert not _is_tailscale_ip("100.3.3.3:6001")
        # 100.63.255.255 está logo antes do range
        assert not _is_tailscale_ip("100.63.255.255:6001")
        # 100.64.0.1 é o começo do range
        assert _is_tailscale_ip("100.64.0.1:6001")
        # 100.111.253.8 é tailscale
        assert _is_tailscale_ip("100.111.253.8:6001")
        # 100.127.255.255 é o fim do range
        assert _is_tailscale_ip("100.127.255.255:6001")
        # 100.128.0.1 está depois do range
        assert not _is_tailscale_ip("100.128.0.1:6001")
        # não-IP
        assert not _is_tailscale_ip("not-an-ip")
        assert not _is_tailscale_ip("")
    _check("is_tailscale range CGNAT correto", t5)

    # ---- 6. History com None/string não crasha ----
    def t6():
        peers = [{"address": "100.64.0.1:6001", "height": 5000}]
        history = {
            "100.64.0.1:6001": {
                "tries": None,        # era crash no v1.0
                "successes": "abc",   # era crash
                "avg_ms": None,       # era crash
                "blocks": {},         # era crash
                "first_seen": "??",   # era crash
                "last_seen": None,    # era crash
            }
        }
        # Deve retornar lista sem crash
        top = prioritize_peers(peers, history, local_height=5000, top_n=5)
        assert len(top) == 1
        assert top[0]["address"] == "100.64.0.1:6001"
    _check("history com None/string não crasha", t6)

    # ---- 7. Porta não-numérica não crasha ----
    def t7():
        peers = [
            {"ip": "100.64.0.1", "port": "abc"},
            {"ip": "100.64.0.2", "port": None},
            {"ip": "100.64.0.3"},              # sem porta
            {"ip": "100.64.0.4", "port": 8080},  # normal
        ]
        history = {}
        top = prioritize_peers(peers, history, local_height=5000, top_n=10)
        assert len(top) == 4, f"esperado 4, got {len(top)}"
    _check("_peer_addr com porta inválida", t7)

    # ---- 8. Fórmula de latência (comentário corrigido) ----
    def t8():
        # 10ms → 15 pts
        f_10 = PeerFeatures(avg_handshake_ms=10.0)
        s_10 = compute_peer_score(f_10)
        # 1000ms → ~5 pts de latência (não 0)
        f_1000 = PeerFeatures(avg_handshake_ms=1000.0)
        s_1000 = compute_peer_score(f_1000)
        # 10000ms → 0 pts
        f_10000 = PeerFeatures(avg_handshake_ms=10000.0)
        s_10000 = compute_peer_score(f_10000)
        # A diferença de score deve ser monotônica decrescente
        assert s_10 > s_1000 > s_10000
    _check("fórmula de latência monotônica decrescente", t8)

    print()
    print("=" * 60)
    if failures:
        print(f" FALHAS: {len(failures)} teste(s)")
        for f in failures:
            print(f"   - {f}")
        sys.exit(1)
    print(" TODOS OS TESTES PASSARAM")
    print("=" * 60)