# DNSGuard

DNS monitoring for one Windows PC, in four steps:
signatures, rules, autoencoder, Random Forest (with SHAP explanations).

Needs: Windows 11, Docker Desktop, Python 3.12+, Npcap.
All commands are PowerShell, run in this folder.

## Start
1. `copy .env.example .env`, then change the password, token and resolvers
   (`ipconfig /all` shows your DNS servers).
2. `docker compose up -d --build` (the first build downloads PyTorch and takes a while).
3. Windows side:

       py -m venv .venv
       .venv\Scripts\pip install -r requirements-windows.txt
       $env:API_TOKEN = "the value from .env"

4. `.venv\Scripts\python agent\capture.py` (as administrator if capture is refused)
5. In a second terminal, set `API_TOKEN` again:
   `.venv\Scripts\python gui\dashboard.py`

## Try it without real traffic
Set `TRUSTED_RESOLVERS=192.168.1.1` in `.env`, run `docker compose up -d`, then:

    docker compose run --rm ml python train.py --synthetic
    docker compose restart ml
    .venv\Scripts\python tools\demo.py

Afterwards run `docker compose down -v` to erase the fake events and models
(this also erases saved alerts), and restore your real resolvers.

## Train on your own traffic
Capture normal browsing for several days. Export every day or so, because
Redis keeps only about 100,000 events:

    docker compose run --rm ml python export.py
    docker compose run --rm ml python train.py
    docker compose restart ml
    docker compose run --rm ml python evaluate.py

Training needs at least 2,000 replies; aim for 10,000 or more.

## Signatures
Edit `signatures\blocklist.txt`, or download from URLhaus with a free abuse.ch key:

    $env:URLHAUS_AUTH_KEY = "your key"
    .venv\Scripts\python tools\update_signatures.py
    docker compose restart analyzer

## Reading alerts
- high: blocklist match or conflicting replies
- medium: a weaker rule, and a model agrees (or no model is trained yet)
- low: a weaker rule alone, or only a model

A conflicting-reply alert is raised on the second reply. The forged one may be
the first, so compare both answer sets.

## Tests
    pip install -r requirements-dev.txt
    $env:PYTHONPATH="agent;backend"; pytest tests
