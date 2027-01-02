# DNSGuard

DNS monitoring for one Windows PC, in four steps:
signatures, rules, autoencoder, Random Forest (with SHAP explanations).

Needs: Windows 11, Docker Desktop, Python 3.12+, Npcap.
All commands are PowerShell, run in this folder.

## The app (easiest way)
Install Docker Desktop, Python 3.12+, Npcap, and Wireshark (only for large captures).
Double-click `setup.bat` once, then `DNSGuard.bat`.
In the app: Settings (detect DNS, Save), Overview (Start system, Start capture),
then use the Live traffic, Alerts and Training pages (Ctrl+1 to Ctrl+5 switch pages).
Output from each task is under "Show log". The app follows Windows light or dark mode.
If capture is refused, right-click `DNSGuard.bat` and run it as administrator.

The commands below do the same by hand.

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

Afterwards run `docker compose down -v` to erase the fake events, delete the files in `models\`
(`down -v` also erases saved alerts), and restore your real resolvers.

## Train on your own traffic
Capture normal browsing for several days. Export every day or so, because
Redis keeps only about 100,000 events:

    docker compose run --rm ml python export.py
    docker compose run --rm ml python train.py
    docker compose restart ml
    docker compose run --rm ml python evaluate.py

Training needs at least 2,000 replies; aim for 10,000 or more.

## Train on the GPU, pretrain, and track with MLflow
Training runs on Windows (not in Docker), so it can use the GPU. Python 3.12+.

    py -m venv .venv-train
    .venv-train\Scripts\activate
    pip install torch --index-url https://download.pytorch.org/whl/cu128
    pip install -r requirements-train.txt
    python -c "import torch; print(torch.cuda.is_available())"

If that index has no build for your Python, take the current command from
https://pytorch.org/get-started/locally/

1. Pretrain on a benign public capture (converted with `tools\pcap_to_events.py`;
   that script needs `pip install scapy requests`):

       python backend\train.py --data datasets\cic_benign.jsonl --out models\pretrained --run-name pretrain

2. Export your own traffic, then fine-tune:

       docker compose run --rm ml python export.py
       $env:TRUSTED_RESOLVERS = "the value from .env"
       python backend\train.py --data datasets\normal.jsonl --pretrained models\pretrained\autoencoder.pt --extra-data datasets\cic_benign.jsonl --out models --run-name finetune

3. Train without pretraining as a control, then compare both on the same data:

       python backend\train.py --data datasets\normal.jsonl --out models\scratch --run-name scratch
       python backend\evaluate.py --data datasets\normal.jsonl --models models --run-name eval-finetune
       python backend\evaluate.py --data datasets\normal.jsonl --models models\scratch --run-name eval-scratch

4. `docker compose restart ml` to use the new models.
5. `mlflow ui --backend-store-uri sqlite:///mlflow.db`, then open http://127.0.0.1:5000

The Random Forest cannot be fine-tuned: `--extra-data` trains it on both datasets.
So `models` and `models\scratch` differ in the forest too; compare the
"autoencoder" rows to judge pretraining.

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
