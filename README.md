# MANUAL DO NÓ BRN — BrunoCoin

**Versão do manual:** 1.0 · **Data:** 2027-01-01
**Aplicável a:** nó BRN v13.9.34 (main), blockchain v9.7.6, db v9.9.1, server v13.9.32-rev2

---

## 1. Visão geral

BRN (BrunoCoin) é uma blockchain PoW com consenso **multi-sig** entre validadores. Cada nó:

- Mantém uma cadeia local em SQLite (`brn_v2_chain.db`).
- Aceita blocos validados por PoW, merkle root, auth_tag (HMAC) e assinaturas de validadores.
- Sincroniza com peers via P2P (TCP `:6001`) e HTTP (`:5000`).
- Expõe API HTTP (`server.py`) e dashboards web.
- Suporta L2 (BTC → BRN) via escrow monitorado por `btc_watcher.py`.
- Tem rede de confiança (Trust Network) que gerencia reputação e validadores.

### Papéis do nó

| Papel | Descrição | `BRN_IS_ORIGIN` |
|---|---|---|
| **Origin** | Produz blocos, mantém PoolManager, distribui recompensas | `1` |
| **Cliente** | Sincroniza do Origin, pode minerar em pool, co-assinar blocos | `0` |

---

## 2. Estrutura de arquivos

### Entrypoints

| Arquivo | Função |
|---|---|
| `main.py` | Entrypoint principal do nó (v13.9.34) |
| `run_brn.py` | Supervisor 24/7 com auto-restart (v2.0) |
| `server.py` | API HTTP Flask (v13.9.32-rev2) |
| `server_fastapi.py` | Ponte FastAPI + rotas `/wallet`, `/peers`, `/monitor` (v13.9.22) |
| `explorer.py` | Explorador de blocos (`:8080`) |
| `p2p_node.py` | Processo P2P standalone (alternativa ao P2P embutido) |
| `btc_watcher.py` | Monitor de depósitos BTC para L2 (v2.1) |

### Core

| Arquivo | Função |
|---|---|
| `blockchain.py` | Núcleo da blockchain (v9.7.6) — PoW, validação, reorg |
| `db.py` | Camada SQLite (v9.9.1) — blocos, UTXOs, mempool, peers |
| `crypto.py` | Primitivas (v3.3) — Schnorr BIP-340, ECDSA RFC6979 |
| `wallet.py` | Carteira (v3.3) — chave privada, endereço `brn1...` |
| `bech32.py` | Codificação de endereços (v2.1) |
| `checkpoints.py` | Checkpoints assinados (v1.2) |
| `reorg.py` | Reorganização de cadeia (v2.5) |

### Rede

| Arquivo | Função |
|---|---|
| `p2p_unified.py` | P2P Manager (TCP `:6001`) |
| `p2p_auth.py` | Autenticação Ed25519 dos peers (v4.1) |
| `p2p_node.py` | Processo P2P standalone (v1.1) |
| `sync_manager.py` | Sync em background via `accept_block` |
| `sync_all_peers.py` | Sync CLI multi-peer (v3.0) |
| `auto_discovery.py` | Descoberta via Tailscale (v2.1) |
| `peer_ai.py` | Priorização de peers (v1.1) |
| `rendezvous_discovery.py` | Fachada de rendezvous (v1.1) |
| `rendezvous_mongo.py` | Rendezvous via MongoDB (v1.2) |
| `rendezvous_http.py` | Rendezvous via HTTP tracker (v1.1) |

### Validação e consenso

| Arquivo | Função |
|---|---|
| `trust_network.py` | Reputação de validadores (v3.15.4) |
| `trust_daemon.py` | Daemon de heartbeat do trust |
| `validator_manager.py` | Gestão de validadores (v1.2) |
| `brn_multisig.py` | Coletor de assinaturas multi-sig |
| `wallet_integrator.py` | Propaga pubkey ao Origin (v2.6) |
| `pbft_consensus.py` | Motor PBFT opcional |

### Operação e diagnóstico

| Arquivo | Função |
|---|---|
| `check_network.py` | Diagnóstico completo (v3.2) |
| `brn_autoconfig.py` | Auto-configuração de bootstrap (v2.1) |
| `update_peers.py` | Heartbeat em `peers.json` (v3.1) |
| `monitor_mineracao.py` | Monitor CLI em tempo real (v1.1) |
| `security.py` | Rate limiting + audit log (v6.4) |
| `isolation_detector.py` | Detecção de isolamento de rede |

### Dashboards HTML

| Arquivo | Rota | Função |
|---|---|---|
| `monitor.html` | `/monitor` | Monitor de rede (peers, trust, consenso) |
| `node_panel.html` | `/node-panel` | Painel de controle do nó |
| `sync_dashboard.html` | `/api/sync/live` | Sync + validadores + env vars |
| `index_wallet.html` | `/wallet/{pid}` | Carteira web (GUI) |
| `/peers` | direto | Menu de peers (HTML gerado) |

### L2 (BTC → BRN)

| Arquivo | Função |
|---|---|
| `l2_manager.py` | Gerencia ordens BTC → BRN (v1.2) |
| `btc_watcher.py` | Monitor de depósitos BTC (v2.1) |
| `contracts/factory.py` | Fábrica de escrows |
| `contracts/escrow_btc_brn.py` | Modelo do escrow |

---

## 3. Instalação

### Requisitos

- Python **3.10+**
- SQLite 3.35+

### Dependências Python

# BRN Tracker

Tracker HTTP público para **descoberta** de peers da rede BRN.
Ele não valida blocos nem transações: só guarda `host:port` recentes.
Toda conexão P2P (blocos, txs) é direta entre os nós; o tracker é apenas uma
agenda pública com TTL.

- Versão atual: **v3.1.0**
- Stack: Flask + gunicorn (1 worker, threads), snapshot JSON local
- Status: `GET /health` · `GET /version`

## Endpoints

| Método | Endpoint | Descrição |
|---|---|---|
| POST | `/anunciar` | Nó se anuncia (`address`, `uuid`/`node_id`, `height`, `work`) |
| GET  | `/peers` | Lista de strings `["ip:port", ...]` |
| GET  | `/peers?full=1` | Lista de dicts com `uuid`, `height`, `work`, `last_seen`, `hits` |
| GET  | `/stats` | Contadores, uptime, versão |
| GET  | `/health` | Healthcheck (`ok`, `uptime_s`) |
| GET  | `/version` | `service`, `version`, `uptime_s` |
| GET  | `/` | Info em texto |

### Exemplo de announce

```bash
curl -X POST http://SEU_TRACKER:10000/anunciar \
  -H "Content-Type: application/json" \
  -d '{"address":"203.0.113.10:6001","uuid":"no-abc","height":12345,"work":999999}'
```

Resposta: `{"ok": true, "total": N, "ttl": 600, "server_ts": ...}`.

## Como um nó usa (cliente `rendezvous_http.py`)

1. A cada intervalo, `POST /anunciar` com IP público + porta P2P.
2. No mesmo intervalo, `GET /peers?full=1` e tenta conexão direta nos novos.
3. O cliente filtra o próprio autoanúncio e deduplica por TTL local.

Variáveis do cliente (lado do nó):

| Variável | Padrão | Efeito |
|---|---|---|
| `BRN_HTTP_RDV_INTERVAL` | `60` | Intervalo entre announce/fetch (s) |
| `BRN_HTTP_RDV_TTL` | `600` | Janela de deduplicação local (s) |
| `BRN_HTTP_RDV_INITIAL_DELAY` | `5` | Espera inicial no boot |
| `BRN_HTTP_RDV_TIMEOUT` | `8.0` | Timeout HTTP (s) |
| `BRN_PUBLIC_IP` | deteção automática | IP anunciado (essencial atrás de NAT) |

## Configuração do servidor

| Variável | Padrão | Efeito |
|---|---|---|
| `PORT` / `BRN_TRACKER_PORT` | `10000` | Porta HTTP |
| `BRN_TRACKER_TTL` | `600` | TTL do peer (s) |
| `BRN_TRACKER_CLEANUP` | `60` | Intervalo de limpeza (s) |
| `BRN_TRACKER_MAX_PEERS` | `5000` | Total máximo de entradas |
| `BRN_TRACKER_RATE` | `30` | Req/min por IP em `/anunciar` e `/peers` |
| `BRN_TRACKER_MAX_PER_IP` | `8` | Peers distintos por IP anunciante |
| `BRN_TRACKER_ALLOW_PRIVATE` | `0` | `1` aceita LAN/Tailscale (não use em tracker público) |
| `BRN_TRUSTED_PROXIES` | vazio | IP/CIDR de proxies que podem enviar `X-Forwarded-For` |
| `BRN_TRACKER_DATA` | `data/peers.json` | Snapshot persistente dos peers |

## Deploy

### Render / Railway

1. Fork do repo → New Web Service → runtime Python 3.
2. Build: `pip install -r requirements.txt`
3. Start: `gunicorn tracker:app --workers 1 --threads 8 --timeout 60 --bind 0.0.0.0:$PORT`
4. Em rede privada/Tailscale, adicionar `BRN_TRACKER_ALLOW_PRIVATE=1`.

### Docker

```bash
docker build -t brn-tracker .
docker run -d -p 10000:10000 -e BRN_TRACKER_ALLOW_PRIVATE=0 brn-tracker
```

### Local

```bash
pip install -r requirements.txt
python tracker.py            # http://127.0.0.1:10000
python rendezvous_http.py     # dry-run do cliente (não precisa de tracker)
```

## Segurança (leia antes de expor na internet)

- O tracker é **não confiável**: qualquer nó pode anunciar endereços. Os nós
  devem validar blocos/assinaturas na conexão P2P; nunca confiar em metadados
  (`height`, `work`) vindos do tracker.
- Por padrão, IPs privados, loopback e link-local são **rejeitados**; só use
  `BRN_TRACKER_ALLOW_PRIVATE=1` em rede fechada (Tailscale/VPN).
- Rate limit por IP; atrás de proxy, configure `BRN_TRUSTED_PROXIES` para ler
  `X-Forwarded-For` sem risco de spoofing.
- Corpo de announce limitado a 64 KiB; teto de 8 peers por IP anunciante.
- O snapshot `data/peers.json` não contém segredos; não exponha o diretório.

## Pendências de manutenção

- Adicionar arquivo `LICENSE` (repositório hoje sem licença definida).
- Testes automatizados + GitHub Actions (smoke de `/anunciar`, `/peers`, `/health`).
- Endpoint opcional `POST /purge` com token para operação de emergência.
- Métricas Prometheus (`/metrics`) e estatística de latência.
- Coerência de porta com o repo `BRN-V002`: este padrão é `10000`; o nó usa
  `BRN_TRACKER_URL` explícito, então não há conflito, mas documente o endereço
  público nos nós.
# Verificação: quais arquivos do BRN-V002 ainda precisam ser atualizados

**Base da verificação:** commit `be60392` ("Atualizar o reorg.py") em `github.com/brunoldo2312/BRN-V002`, consultado via clone local atualizado em 27/nov.
**Objetivo:** mapear, além dos 5 arquivos do patch anterior (README, API.md, 2 workflows, requirements.txt), todo arquivo que ainda está desatualizado ou inconsistente.

## Resumo executivo

| Categoria | Itens pendentes | Situação |
|---|---|---|
| A. Versão do Python / runtime (Docker, CI, devcontainer, docs) | 9 | Mistura 3.8+ / 3.11 / 3.12; nenhum alvo único |
| B. Listas de dependências (README, scripts .sh/.bat, requirements) | 5 | `requirements.txt` está completo; listas manuais defasadas |
| C. Metadados e config (version.py, badges, workflow inválido, start.sh) | 7 | Vários factuais (erro de nome/referência) |
| D. `db.py` v9.8.x vs diagnóstico anterior (10 itens) | 4 feitos, 6 pendentes | Ver tabela D |
| E. Segurança/higiene (já conhecidos, sem mudança desde 20/nov) | 7 | Sem regressão, sem correção |

> Patch mecânico anexo (`brn_patch_correcoes_mecanicas.patch`) cobre apenas 2 correções factuais de risco zero (item C1 e C2). Os demais itens dependem de uma decisão (qual versão do Python alvo) ou de mudança de arquitetura (Tabela D/E).

---

## A. Versão do Python e runtime — hoje há 3 versões convivendo

| # | Arquivo:linha | Estado atual | Precisa |
|---|---|---|---|
| A1 | `README.md:77` | "Instale o Python **3.8+**" | Alinhar ao alvo único (README é a porta de entrada) |
| A2 | `API.md:7` | Badge `python-3.11%2B-blue` | Alinhar ao alvo único |
| A3 | `.github/workflows/BRNCOIN.yml:21` | `python-version: "3.11"` | **Workflow novo, não entrava no patch anterior**; alinhar |
| A4 | `.github/workflows/contract-checks.yml:30` | `python-version: "3.12"` | Alinhar (hoje é o único em 3.12) |
| A5 | `.github/workflows/network-config-check.yml:38` | `python-version: "3.11"` | Alinhar |
| A6 | `Dockerfile:2` | `FROM python:3.11-slim` | Alinhar à imagem do alvo |
| A7 | `.devcontainer/devcontainer.json:4` | `mcr.microsoft.com/devcontainers/python:1-3.11-bookworm` | Alinhar |
| A8 | `requirements.txt:5` | Comentário "Python alvo: **3.11** (Dockerfile); compatível com 3.10–3.13" | Atualizar comentário quando o alvo for definido |
| A9 | `iniciar_cliente.bat` / `INICIA.SH` | Não travam versão; checagem genérica `python --version` | OK, mas instalam dependências que divergem do requirements (ver Tabela B) |

**Decisão necessária (não dá para "atualizar no escuro"):**
- **Recomendação prática:** unificar em **3.12** agora (todos os pins já têm wheels: `cryptography~=50.0`, `pymongo~=4.20`, `fastapi~=0.165`, `uvicorn~=0.54`, `bitcoinlib~=0.7`) e usar matrix no CI (3.12 e 3.13).
- Migrar para **3.14** só depois que o CI verde provar que `bitcoinlib`, `pywebview` e os pins atuais instalam em 3.14; hoje não há workflow que teste isso.
- Não deixar README em "3.8+" enquanto Docker/CI usam 3.11/3.12: usuário que instalar 3.8 pode quebrar em imports modernos (o código usa `from __future__ import annotations` e sintaxe `X | Y`, compatível com ≥3.10 na prática).

## B. Dependências — `requirements.txt` está completo; os comandos manuais não

Auditoria de imports feita nos `.py`: todos os módulos de terceiros efetivamente importados (`bitcoinlib`, `pysocks`, `pywebview`, `pymongo`, etc.) estão cobertos no `requirements.txt` ✅. O problema está nas listas escritas à mão.

| # | Arquivo:linha | Estado | Correção |
|---|---|---|---|
| B1 | `README.md:83` (Windows `pip install`) | Lista só `flask flask-cors cryptography argon2-cffi orjson requests mnemonic pywebview` | Faltam: `requests[socks]`/`pysocks`, `pymongo`, `fastapi`, `uvicorn[standard]`, `waitress`, `bitcoinlib`. Melhor: trocar por `pip install -r requirements.txt` |
| B2 | `README.md:100` (Linux `pip3 install`) | Lista ainda mais curta (sem `pywebview`, sem os do B1) | Mesma solução B1 |
| B3 | `INICIA.SH:38` | `PKGS="fastapi uvicorn uvloop flask flask-cors waitress requests orjson cryptography argon2-cffi mnemonic pymongo"` | Faltam `pysocks` (proxy SOCKS5 usado em `p2p_unified.py`/`isolation_detector.py`), `bitcoinlib` (ponte offramp), `zeroconf` (opcional, `discovery_v2.py:367`); `requests` deveria vir `requests[socks]` |
| B4 | `iniciar_cliente.bat:105` | Lista inclui `pythonnet` (**não importado em nenhum `.py`**) e `zeroconf` (só importação opcional); falta `pysocks`; linhas 98–101 fixam `anyio<4.15.0` e `starlette<0.40.0`, que **não constam do requirements.txt** | Remover `pythonnet`; adicionar `pysocks`; mover os pins de anyio/starlette para o requirements ou removê-los do script |
| B5 | `requirements.txt` | `waitress~=3.0` declarado, mas **nenhum `.py` faz `import waitress`** (o servidor usa `uvicorn`; `server.py` não referencia waitress) | Verificar uso restante ou remover da lista |

## C. Metadados e config — correções factuais (parte já no patch anexo)

| # | Arquivo:linha | Problema | Ação |
|---|---|---|---|
| C1 | `version.py:6` | `GITHUB_REPO = "LRN-L1-L2"` — nome de repo errado (o repo é `BRN-V002`) | **Corrigido no patch anexo** → `"BRN-V002"` |
| C2 | `README.md:84` e `README.md:103` | Instruem copiar `brn_network.env.exemplo`; o arquivo que existe é **`brn_network.env.example`** (comando de copy falha) | **Corrigido no patch anexo** |
| C3 | `API.md:8` vs repositório | Badge `license-MIT-green`, mas **não existe arquivo LICENSE**; `README.md:186` diz "Consulte o arquivo LICENSE para detalhes" que não existe | Ou adicionar LICENSE real, ou remover o badge e a referência |
| C4 | `.github/workflows/copilot-setup-steps.yml` | Arquivo começa com texto de conversa em prosa, **não é YAML válido de Actions**; nunca executa | Renomear para `.md` (documentação) ou excluir |
| C5 | `.devcontainer/devcontainer.json` | `postAttachCommand` roda `streamlit run main.py`: `streamlit` não está no requirements e `main.py` não é app Streamlit | Remover o comando ou trocar por `python3 main.py` |
| C6 | `Dockerfile:24` + `start.sh:25` | Docker usa `WORKDIR /app` e `CMD ["./start.sh"]`, mas `start.sh` faz `cd /opt/render/project/src` (caminho da Render) — quebra fora da Render | Detectar PATH ou parametrizar; validar `docker build` local |
| C7 | `API.md:6` vs código | Badge `version-9.2.0`, enquanto `main.py`/`server.py` andam em v9.9.x e `version.py` em 13.7.12 | Padronizar versão única (há 3 fontes de versão no repo) |

## D. `db.py` v9.8.x — status do diagnóstico anterior (10 itens)

| # | Melhoria recomendada | Estado atual | Evidência |
|---|---|---|---|
| D1 | Writer com `synchronous=FULL` | ❌ **Não feito** | `db.py:178` aplica `synchronous = NORMAL` a toda conexão, inclusive de escrita |
| D2 | Mempool sair do disco (efêmera → memória) | ❌ **Não feito** | Tabela `mempool` persistida (`db.py:263`, `:383`); `add_mempool` faz INSERT (`db.py:874`) |
| D3 | Checagem de integridade de blobs / `PRAGMA integrity_check` | ❌ **Não feito** | Nenhuma ocorrência em `db.py` ou `backup_manager.py` |
| D4 | Pool de 2–4 conexões de leitura | ❌ Não há pool | `_get_connection()` abre e fecha conexão por chamada (`db.py:142–208`); funciona, mas sem reuso |
| D5 | `PRAGMA optimize` / ANALYZE no fechamento | ✅ **Parcial** | `PRAGMA optimize` adotado no fechamento (`db.py:1392`); `ANALYZE` não |
| D6 | `wal_autocheckpoint` + `journal_size_limit` | ✅ **Feito** | `db.py:182–183`: checkpoint 1000; limite 64 MB |
| D7 | Reader em `mode=ro` | ✅ **Feito** | URI `file:...?mode=ro` com fallback (`db.py:154–171`) |
| D8 | `PRAGMA user_version` para migrations | ❌ **Não feito** | Nenhuma referência a `user_version` |
| D9 | Backup online consistente (`conn.backup()` / `VACUUM INTO`) | ⚠️ **Parcial** | `backup_manager.py` empacota arquivos `.db` + `-wal` + `-shm` em ZIP; cópia pode sair inconsistente se o nó estiver escrevendo; sem API online do SQLite |
| D10 | LMDB/RocksDB acima de ~1000 writes/s | ⏸️ Não aplicado (prematuro) | Continua SQLite; adequado ao volume atual (height ~4,8 mil) |

**Também já adotado desde o diagnóstico inicial:** índices novos (`idx_mempool_added_at`, `tx_index(height)`, `utxos(height)`), `VACUUM` fora de transação (`db.py:207–212`), UPSERT na mempool, writer com `BEGIN IMMEDIATE`.

## E. Segurança/higiene — sem mudança desde 20/nov (confirmado no código atual)

| # | Item | Estado |
|---|---|---|
| E1 | PBFT desligado por padrão (`BRN_PBFT_ENABLED`/`BRN_PBFT_ENFORCE` default "0") | Confirmado: `pbft_consensus.py:78–79`; `blockchain.py:113–114` |
| E2 | `BRN_STRICT_MULTISIG` default "0" e bypass `BOOTSTRAP_SKIP_SIGS_UNTIL`/`ASSUME_VALID_UNTIL` | Confirmado: `blockchain.py:102–118`; `main.py:379–381` os seta no fast-sync |
| E3 | Cofre BTC com **uma única WIF**, sem multisig/threshold | Confirmado: `btc_sender.py:34–48` (`Key(self.wif, ...)`); `btc_config.py:87–112` |
| E4 | Sem LICENSE no repositório (ver C3) | Confirmado: ausente |
| E5 | Binários e artefatos sensíveis rastreados no repo público | `git ls-files`: 5 DLLs, 2 `.so`, `sync_manager.py.bak`, `audit.log`, `miner_wallet.enc`; `.gitignore` ignora `*.log` mas não `*.enc`, e os arquivos já estão versionados |
| E6 | README ainda instruído a enviar BTC real, com endereço mainnet fixo | Confirmado no README (linhas ~17 e seção de ponte) |
| E7 | Taxa de ponte arbitrária (1 BTC = 10.000 BRN) sem oráculo | Inalterado em `l2_manager.py`/`btc_config.py` |

---

## Prioridade sugerida

**P0 — rápido e factual (já parcialmente no patch anexo)**
1. Aplicar `brn_patch_correcoes_mecanicas.patch` (C1, C2).
2. Trocar os comandos manuais de pip do README por `pip install -r requirements.txt` (B1, B2).
3. Resolver C3: adicionar LICENSE de verdade ou remover badge/referência.
4. Decidir e aplicar o alvo único de Python (A1–A8).

**P1 — coerência operacional**
5. Alinhar `INICIA.SH` (B3) e `iniciar_cliente.bat` (B4) ao `requirements.txt`; remover `pythonnet`/pins órfãos.
6. Corrigir C5 (devcontainer) e C6 (start.sh no Docker); validar build local.
7. C7: fonte única de versão (usar `version.py` nos badges/API).

**P2 — arquitetura e segurança (não há atalho de patch)**
8. D1/D2/D8/D9: writer FULL, mempool em memória, `user_version`, backup online.
9. E1–E3: strict multisig default, PBFT só quando houver quórum real, cofre BTC multisig.
10. E5: remover do rastreamento `miner_wallet.enc`, `audit.log`, binários compilados e `.bak`; adicionar `*.enc` ao `.gitignore`.

**Observação:** o patch anexo não toca código de consenso, banco ou ponte — é seguro para aplicar em cima de qualquer clone recente. Os itens de P2 exigem decisão de projeto e não devem ser aplicados por patch mecânico.