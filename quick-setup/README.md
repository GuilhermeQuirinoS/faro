# FARO — Quick Setup

Organized setup scripts for all supported operating systems. Each platform has its
own `install`, `start`, and `stop` scripts — pick your OS and follow the
instructions below.

## 📂 Structure

```
quick-setup/
├── README.md              # this file
├── linux/
│   ├── install.sh         # one-command installer (Docker, Python, .env, deps)
│   ├── start.sh           # start API (+ optional TUI)
│   └── stop.sh            # stop and clean up containers
├── macos/
│   ├── install.sh         # one-command installer (Homebrew, Docker Desktop, Python)
│   ├── start.sh           # start API (+ optional TUI)
│   └── stop.sh            # stop and clean up containers
└── windows/
    ├── install.ps1        # one-command installer (winget, Docker Desktop, Python)
    ├── start.ps1          # start API (+ optional TUI)
    └── stop.ps1           # stop and clean up containers
```

## 🐧 Linux (Ubuntu, Debian, Fedora, Arch)

```bash
# One-command install (from anywhere):
curl -sSL https://raw.githubusercontent.com/GuilhermeQuirinoS/faro/main/quick-setup/linux/install.sh | bash

# Or locally:
chmod +x quick-setup/linux/install.sh && ./quick-setup/linux/install.sh

# Start / Stop:
./quick-setup/linux/start.sh            # start the API
./quick-setup/linux/start.sh --tui      # start + TUI cockpit
./quick-setup/linux/stop.sh             # stop everything
```

**What `install.sh` does:**
1. Auto-detects your distro (apt/dnf/pacman)
2. Installs Docker + Docker Compose if missing (via `get.docker.com`)
3. Installs Python 3.11+ if missing (via your package manager)
4. Prompts for API keys and creates `.env` (all keys optional)
5. Creates runtime directories (`data/`, `evidence/`, `reports/`)
6. Installs the FARO Python package (`pip install -e .`)

## 🍎 macOS (Ventura+, Apple Silicon & Intel)

```bash
# One-command install (from anywhere):
curl -sSL https://raw.githubusercontent.com/GuilhermeQuirinoS/faro/main/quick-setup/macos/install.sh | bash

# Or locally:
chmod +x quick-setup/macos/install.sh && ./quick-setup/macos/install.sh

# Start / Stop:
./quick-setup/macos/start.sh            # start the API
./quick-setup/macos/start.sh --tui      # start + TUI cockpit
./quick-setup/macos/stop.sh             # stop everything
```

**What `install.sh` does:**
1. Installs Homebrew if missing
2. Guides you through Docker Desktop installation (via `brew --cask` or manual)
3. Installs Python 3.12 via Homebrew if missing
4. Prompts for API keys and creates `.env` (all keys optional)
5. Creates runtime directories
6. Installs the FARO Python package

> **Note:** Docker Desktop is a manual step on macOS. The script pauses and
> waits for you to install and start it before continuing.

## 🪟 Windows (10/11, PowerShell 5.1+)

```powershell
# Clone the repo first (or download and extract the ZIP):
git clone https://github.com/GuilhermeQuirinoS/faro.git
cd faro

# Run the installer (from an elevated PowerShell for auto-installs):
.\quick-setup\windows\install.ps1

# Start / Stop:
.\quick-setup\windows\start.ps1              # start the API
.\quick-setup\windows\start.ps1 -Tui         # start + TUI cockpit
.\quick-setup\windows\stop.ps1               # stop everything
```

**What `install.ps1` does:**
1. Clones the repo (or uses the current directory)
2. Checks Docker Desktop (attempts `winget install` if missing)
3. Checks Python 3.11+ (attempts `winget install Python.Python.3.12` if missing)
4. Prompts for API keys and creates `.env` (all keys optional)
5. Creates runtime directories
6. Installs the FARO Python package (`pip install -e .`)

> **Note:** Run from an **elevated** PowerShell (Run as Administrator) if you
> want `winget` to auto-install Docker Desktop and Python. Without elevation,
> the script will still check and guide you through manual installation.

## 🚀 After Setup

Once the platform is running, the API is at **http://localhost:8000**.

| Endpoint | Description |
|---|---|
| `GET /health` | Health check |
| `GET /datasets/available` | List datasets in `data/raw` |
| `POST /pipeline/run` | Run the forensic pipeline |
| `POST /investigate` | Run the AI agent |
| `GET /case/summary` | Case overview |
| `GET /agent/summary` | AI findings |
| `/docs` | Swagger UI |

**Launch the TUI cockpit:**
```bash
# Linux / macOS:
FARO_API_URL=http://localhost:8000 python -m faro.tui.app

# Windows PowerShell:
$env:FARO_API_URL='http://localhost:8000'; python -m faro.tui.app
```

**Platform architecture:**
```
┌──────────────┐     HTTP      ┌─────────────────────────┐
│  TUI (host)  │ ────────────→ │  Docker container        │
│  Textual     │               │  FastAPI :8000           │
│  cockpit     │               │  Polars · DuckDB · Agent │
└──────────────┘               │  data/ evidence/ reports │
                               └─────────────────────────┘
```

## 🔧 Requirements Summary

| | Linux | macOS | Windows |
|---|---|---|---|
| **Docker** | Auto-installed | Docker Desktop | Docker Desktop |
| **Python 3.11+** | Auto-installed (apt/dnf/pacman) | Auto-installed (Homebrew) | Auto-installed (winget) |
| **Shell** | bash (native) | bash/zsh (native) | PowerShell 5.1+ |
| **Disk** | ~2 GB (Docker image + deps) | ~2 GB | ~2 GB |
| **API keys** | Optional — all degrade gracefully | Optional | Optional |

## 🛑 Stopping

```bash
# Linux / macOS:
./quick-setup/<os>/stop.sh

# Windows:
.\quick-setup\windows\stop.ps1
```

Containers are removed but your data survives — `data/`, `evidence/`, and
`reports/` are mounted as Docker volumes and persist on disk.
