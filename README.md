# DNSGuard

**See when something on your network lies to your PC about where a website is, and see what
every program on your PC is really using.**

Each time you open a website, your PC asks a DNS server for its address. A forged answer can
send you to a fake site without any visible sign. DNSGuard checks those answers as they arrive
and tells you which ones look wrong, and why. It is a Windows desktop app that runs on your own
computer.

![DNSGuard overview page with status, totals and a chart of DNS replies](docs/screenshots/overview.png)

## Why use it

- **Spot forged DNS answers.** Get a Windows notification when a reply looks suspicious.
- **Understand every alert.** Each one shows the rule it broke and what the models noticed.
- **Know what slows your PC down.** See which programs use the most RAM, CPU, disk and internet.
- **See where your time goes.** Daily and monthly reports include screen time per program.
- **Know what runs deepest in Windows.** List every loaded driver, its maker and its signature.
- **Keep your data.** Traffic, alerts and usage records stay on your PC. There is no account.
- **It learns your network.** Train the models on your own normal traffic.

## Install

You need Windows 11 and an internet connection. The first setup downloads several gigabytes.

**1. Install these programs**

| Program | Why |
|---|---|
| [Docker Desktop](https://www.docker.com/products/docker-desktop/) | Runs the analysis |
| [Python 3.12 or newer](https://www.python.org/downloads/) | Runs the app |
| [Npcap](https://npcap.com/#download) | Reads network packets |
| [Git](https://git-scm.com/downloads) | Downloads DNSGuard (or use "Download ZIP" on GitHub) |
| [Wireshark](https://www.wireshark.org/download.html) (optional) | Speeds up converting large capture files |

**2. Download and set up DNSGuard** (in PowerShell, once)

    git clone https://github.com/RoaringRoyel/guardmydns.git
    cd guardmydns
    .\setup.bat

**3. Start it**

    .\DNSGuard.bat

From now on you can also double-click `DNSGuard.bat`.

**4. First use**

1. Open Docker Desktop and wait until it is running.
2. In DNSGuard, open **Settings**, press **Detect my DNS servers**, then **Save**.
3. Open **Overview** and press **Start system**. The first start takes a while.
4. When it says "Running", press **Start capture**.

To see what alerts look like, press **Send demo attacks** on the Overview page. This adds fake
traffic to your records, so do not train on it afterwards.

### If something does not work

| Problem | What to do |
|---|---|
| The system does not start | Check that Docker Desktop is running, then press **Show log** |
| Capture is refused or stops | Close the app, right-click `DNSGuard.bat`, **Run as administrator** |
| "The backend rejected the API token" | Press **Start system** again |
| Capture runs but no replies appear | Your browser may use encrypted DNS; see [Limits](#limits) |

## Features

Switch pages with Ctrl+1 to Ctrl+6. The screenshots show made-up sample data.

### Overview
- Start and stop the system and the capture, and see whether both are running.
- Last reply, flagged replies, and high and medium alerts at a glance.
- Chart of normal and flagged replies over time.
- Follows Windows light or dark mode. This is dark mode; the light one is at the top.

![The overview page in dark mode](docs/screenshots/dark-mode.png)

### Live traffic
- Every recent DNS reply with its domain, DNS server, answer and status.
- Filter by domain or address, show flagged replies only, or pause the list.

![Live traffic page listing recent DNS replies](docs/screenshots/live-traffic.png)

### Alerts
- Filter by domain or severity, and select an alert to see why it was raised.
- Windows notifications for high and medium alerts.

| Severity | Meaning |
|---|---|
| High | The domain or address is on the blocklist, or two replies to one question disagree |
| Medium | A weaker rule matched, and a model agrees (or no model is trained yet) |
| Low | Only a weaker rule, or only a model |

For conflicting replies the alert comes with the second one. The forged reply may be the first,
so compare both answers.

![Alerts page with the explanation of a high severity alert](docs/screenshots/alerts.png)

### Processes
**Live:** CPU, RAM, disk, download and upload of every program, and which uses the most.

![Live use of CPU, RAM, disk and network by program](docs/screenshots/processes-live.png)

**Reports:** daily and monthly totals with screen time, a chart, and CSV export.

![Daily report](docs/screenshots/report-daily.png)

![Monthly report](docs/screenshots/report-monthly.png)

**Kernel access:** loaded drivers with maker and signature, and the programs that have the
right to load drivers. Run as administrator to check system processes too.

![Kernel access: programs and loaded drivers](docs/screenshots/kernel-access.png)

### Training
- Export your traffic or convert a capture file, then train, test and load new models.
- Optional: pretrain on public data, use an NVIDIA graphics card, and compare runs in MLflow.

![Training page with five steps](docs/screenshots/training.png)

### Settings
- Detect your DNS servers, and choose how long alerts are kept (30 days by default).

![Settings page](docs/screenshots/settings.png)

## How it detects attacks

Every reply goes through four steps:

1. **Signatures:** is the domain or address on the blocklist?
2. **Rules:** did it come from an unexpected DNS server, without a question, with a private
   address for a public name, or does it contradict an earlier reply?
3. **Autoencoder:** does it look unlike your normal traffic?
4. **Random Forest:** does it look like a forged reply? SHAP values show what decided it.

Steps 1 and 2 work right away. Steps 3 and 4 need [training](#train-on-your-own-traffic) first.
The included blocklist holds only a test entry, so [fill it](#update-the-blocklist).

## Limits

- **It warns, it does not block.** A flagged reply still reaches your PC.
- **It cannot read encrypted DNS** (DNS over HTTPS or TLS), which many browsers can use. Only
  ordinary DNS on UDP port 53 is checked.
- An alert is a reason to look closer, not proof of an attack. No alert is not proof of safety.
- Program usage is recorded only while DNSGuard is open.
- Screen time is the time a program's window is in front. It pauses when the PC is locked or
  after 10 minutes without keyboard or mouse use, so long videos are undercounted.
- Traffic is counted on the adapter that leads to the internet. Packets whose program cannot be
  found are listed as "(unidentified)".

## Your data

| What | Where | How to remove it |
|---|---|---|
| DNS events and alerts | Docker volumes on your PC | `docker compose down -v` erases all of them |
| Exported traffic | `datasets\` | Delete the files |
| Program usage: names and totals only | `data\activity.db` | Close the app, delete the `data` folder |
| Generated passwords | `.env` | Never share this file |

Exported traffic shows which sites you visited. Git ignores all of these files. To stop
recording program usage, untick **Record program usage** on the Processes page.

---

# Advanced use

The app does most of this with buttons. These are the steps by hand, in PowerShell, from
the project folder.

## Run without the app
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

## Train on the GPU and track with MLflow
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

## Update the blocklist
Edit `signatures\blocklist.txt`, or download from URLhaus with a free abuse.ch key:

    $env:URLHAUS_AUTH_KEY = "your key"
    .venv\Scripts\python tools\update_signatures.py
    docker compose restart analyzer

In the app, the **Update blocklist** button needs the same `URLHAUS_AUTH_KEY` variable, set
before the app starts.

## Project layout

| Folder | Contents |
|---|---|
| `gui\` | The desktop app |
| `agent\` | DNS capture, usage recorder and driver scan; they run on Windows |
| `backend\` | Rules, models, training and API; they run in Docker |
| `signatures\` | The blocklist |
| `tools\` | Demo traffic, capture conversion, blocklist download |
| `tests\` | Automated tests |

## Tests
    pip install -r requirements-dev.txt -r requirements-windows.txt
    $env:PYTHONPATH="agent;backend"; pytest tests
