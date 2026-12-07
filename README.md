# NmapX: Local Nmap Security Assessment Platform

NmapX is a web interface that runs **real Nmap** on your own computer. You pick a target and options in the browser, the backend runs Nmap, and you watch the output live, browse parsed results, explore a network map, and export reports.

**Stack:** FastAPI (Python) · SQLite · WebSockets · a single-file HTML/JS frontend.

> ⚠️ **Responsible use:** scan only networks and systems you own or have written permission to test. Unauthorized scanning can be illegal.

---

## Table of contents

1. [Quick start](#quick-start)
2. [Running as a normal user vs superuser](#running-as-a-normal-user-vs-superuser)
3. [How a scan works](#how-a-scan-works)
4. [Why `validate.py` exists](#why-validatepy-exists)
5. [Features](#features)
6. [File structure](#file-structure)
7. [Where your data lives](#where-your-data-lives)
8. [Configuration](#configuration)
9. [API overview](#api-overview)
10. [Security model](#security-model)
11. [Performance notes](#performance-notes)
12. [Tests](#tests)
13. [Troubleshooting](#troubleshooting)
14. [FAQ](#faq)
15. [Disclaimer](#disclaimer)

---

## Quick start

**Requirements:** Python 3.9+, Nmap on your `PATH`, a modern browser.

```bash
# 1. Install Nmap
brew install nmap                 # macOS
sudo apt install nmap             # Debian / Ubuntu / Kali
# Windows: https://nmap.org/download

# 2. Install the Python packages (virtual environment recommended)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 3. Run
python app.py
```

Open **http://127.0.0.1:8731**. The terminal prints a line like:

```
NmapX → http://127.0.0.1:8731   nmap=/opt/homebrew/bin/nmap  root=False  full-shell=False  open-files-limit=10240
```

`root=True` means it is running with superuser privileges.

---

## Running as a normal user vs superuser

You can start NmapX either way. The difference is **which Nmap scans are possible**, because some scan types need raw network sockets, which only root can open.

### Commands

| Goal | Command |
|---|---|
| Normal user, default port 8731 | `python app.py` |
| Normal user, custom port | `python app.py 9000` |
| Superuser, using your virtual environment | `sudo -E .venv/bin/python app.py` |
| Superuser, system Python, custom port | `sudo python3 app.py 9000` |
| Superuser, port from an environment variable | `sudo env NMAPX_PORT=9000 python3 app.py` |

Notes:
- `NMAPX_PORT=9000 sudo python3 app.py` does **not** work, because `sudo` strips environment variables. Use `sudo env ...` or pass the port as an argument.
- With plain `sudo python3`, root's Python is used. If you get `ModuleNotFoundError: fastapi`, run `sudo pip3 install -r requirements.txt` (add `--break-system-packages` on newer systems) or use the virtual environment's Python as shown above.
- The port must be between 1 and 65535.

### What works in each mode

| Capability | Normal user | Superuser (root) |
|---|---|---|
| TCP connect scan `-sT` | ✅ | ✅ |
| TCP SYN scan `-sS` | ❌ | ✅ |
| UDP scan `-sU` | ❌ | ✅ |
| ACK / NULL / FIN / Xmas `-sA -sN -sF -sX` | ❌ | ✅ |
| OS detection `-O` (and `-A`) | ❌ | ✅ |
| Host discovery | ✅ (slower TCP probes) | ✅ (ARP on local network, fast) |
| Service detection `-sV`, default scripts `-sC` | ✅ | ✅ |
| Fragmentation `-f`, `--mtu`, decoys `-D`, MAC spoof, idle scan | ❌ | ✅ (plus lab acknowledgement) |
| `sudo ...` inside the built-in terminal | ❌ (refused) | ✅ |

In normal-user mode the dashboard shows a warning. The dashboard's **All ports** button uses `-sT` as a normal user and automatically switches to the faster `-sS` as root.

### Switching between modes

You can switch freely. When started with `sudo`, NmapX gives the `data/` folder back to your normal user when it starts and exits, so a later non-sudo run can still write to it. If you ever see a "readonly database" error, see [Troubleshooting](#troubleshooting).

---

## How a scan works

```
 Browser (static/index.html)
    │  1. POST /api/scans  {flags, target, ack, confirm}   + access token
    ▼
 app.py  ──2──►  validate.parse()  ── rejects anything not on the allow-list
    │                    │
    │                    └─ returns clean flags[], targets[], lab_flags
    │ 3. build argv:  nmap <flags> -v --stats-every 3s -oX data/<id>.xml <targets>
    │ 4. start Nmap with asyncio.create_subprocess_exec  (no shell)
    ▼
 Nmap process ──stdout/stderr lines──► app.py ──5──► WebSocket /ws ──► live output in the browser
    │
    │ 6. Nmap exits → app.py reads data/<id>.xml and parses hosts, ports, services, OS, hops, scripts
    ▼
 SQLite (data/nmapx.db): command, status, output, parsed result   ──7──► "end" message over WebSocket
    │
    ▼
 Browser updates: results tables, history, dashboard counts, Network Map
```

Step by step:

1. **Request.** You click a button. The page sends the flags and target to `/api/scans`.
2. **Validation.** `validate.py` checks every argument against an allow-list. Anything unknown or dangerous is rejected with a readable message. Nothing runs yet.
3. **Command building.** The backend adds `-v`, `--stats-every 3s` (for progress lines) and `-oX <id>.xml` (Nmap's own XML result).
4. **Execution.** Nmap is started directly, **without a shell**, so characters like `;` or `$()` have no special meaning. Several scans can run in parallel.
5. **Live output.** Each output line is sent to every open browser tab over the WebSocket.
6. **Parsing.** When Nmap finishes, the XML is parsed into hosts, ports, service versions, OS guesses, traceroute hops and script output.
7. **Storage and refresh.** The result is saved in SQLite and the page updates. If the Network Map is open, it redraws itself.

You can **Stop** a running scan at any time. A scan ends as `done`, `error` or `stopped`.

### What counts as an "online" host

`-Pn` tells Nmap to skip host discovery, so Nmap reports **every** address as up. NmapX therefore counts a host as online only if it really answered: an ARP/ping response, an open/closed/unfiltered port, a MAC address, an OS guess or traceroute hops. The Host Discovery page always runs a ping scan (`-sn`) and does not allow `-Pn`.

### Host memory

NmapX remembers what earlier scans learned about each IP: OS guess, service versions, hostname, MAC. When a later scan of the same IP lacks that information (for example a firewall scan after a service/OS scan), the gaps are filled in and marked `↺ ... (from earlier scan)`, with a link to the source scan. This information may be outdated; re-scan to refresh it.

---

## Why `validate.py` exists

`validate.py` is the **security gate**. The web page sends plain text such as `-sV -p 80 192.168.1.1` to the backend. If the backend passed that text straight to Nmap (or to a shell), anyone able to send a request could run arbitrary commands on your computer, for example `1.1.1.1; rm -rf /`.

`validate.parse()` makes sure that only commands you explicitly allowed can reach Nmap:

1. It splits the text safely with `shlex`.
2. Each argument must be on the allow-list:
   - **Plain flags** (`-sS`, `-sV`, `-O`, `--traceroute`, …) must be in `FLAGS`.
   - **Pattern flags** (`-T4`, `-PS80,443`, `-PO1`) must match `PATS`.
   - **Flags with values** (`-p`, `--top-ports`, `--exclude`, `--script`, …) must be in `VAL`, and the value must match a strict pattern.
   - **Targets** may only contain letters, digits and `. : / - _`.
   - **Everything else is rejected**, including file-writing or risky flags such as `-oN`, `--script-args` and `--datadir`.
3. It enforces safety rules:
   - Lab-only flags (`-f`, `--mtu`, `-D`, `--spoof-mac`, `-sI`) need the "authorized lab" acknowledgement.
   - `--mtu` must be a multiple of 8.
   - `--script` needs explicit confirmation.
   - At least one target (or `-iL`) is required. This is where "Enter at least one target" comes from.
4. It returns clean `(flags, targets, lab_flags)` that `app.py` passes to Nmap as separate arguments.

**It is required:** `app.py` imports it, so the app will not start without it. To allow another Nmap flag, add it to `FLAGS` (no value) or `VAL` (needs a value and a pattern), keep the pattern strict, and run the tests.

---

## Features

| Area | What it does |
|---|---|
| **Dashboard** | Quick Discover / Services / OS / All-ports scans, recent targets, live scans, counters. |
| **Host Discovery** | ARP, ICMP echo/timestamp, TCP SYN/ACK and IP-protocol pings, traceroute, exclusions. Discovery only (`-sn`). |
| **Port Scanning** | TCP/UDP port states with reasons, port lists/ranges, top ports. |
| **Scan Techniques** | NULL, FIN, Xmas, ACK, idle scans. |
| **Service Detection** | Version detection (`-sV`), default scripts (`-sC`), aggressive mode (`-A`). |
| **OS Detection** | Operating-system fingerprinting (an estimate, not exact). |
| **Firewall Analysis** | Runs SYN, ACK, Connect and UDP scans and compares them side by side to hint at filtering. |
| **Advanced Scanning** | Fragmentation, decoys, MAC spoofing. Lab only, acknowledgement required, written to an audit table. |
| **Timing & Performance** | T0–T5 templates and `--scan-delay`. |
| **Network Map** | Pan/zoom map of hosts that answered, grouped by subnet, with traceroute hops. Updates automatically when a scan finishes and removes hosts a later scan finds down. Click a device to scan it. |
| **Script Browser** | Search Nmap NSE scripts, filter by category, see an impact level, why each category is used and example usage, then run a script (with confirmation). |
| **Command Builder** | Build and validate a command, with presets. |
| **Terminal** | Local allow-listed commands with a stop button. |
| **Active Scans / History / Reports** | Live parallel scans, searchable history, JSON / XML / CSV / TXT downloads (PDF via the browser's Print → Save as PDF). |
| **Settings** | Theme, default timing, skip DNS lookups, import/export settings, delete all scans, reset everything. |

---

## File structure

```
nmapx/
├── app.py                 # Backend: API, WebSocket, scan runner, XML parser, database
├── validate.py            # Allow-list validation of every Nmap argument (required)
├── requirements.txt       # Python dependencies
├── README.md              # This file
├── .gitignore             # Keeps data/, caches and virtual environments out of Git
├── static/
│   └── index.html         # The entire frontend (HTML, CSS, JavaScript). Served at "/"
├── tests/
│   └── test_validate.py   # Optional tests for validate.py
└── data/                  # Created at runtime (not committed)
    ├── nmapx.db           # SQLite: scans, audit log, settings and presets
    └── <scan-id>.xml      # Nmap's raw XML output, one file per scan
```

| File | Purpose | Required to run? |
|---|---|---|
| `app.py` | Starts the server, runs and tracks scans, stores results | Yes |
| `validate.py` | Security allow-list for every Nmap argument | Yes |
| `static/index.html` | The user interface (`app.py` reads it from this exact path) | Yes |
| `requirements.txt` | Lists FastAPI, Uvicorn and pytest | For installing |
| `tests/test_validate.py` | Checks that `validate.py` still blocks bad input | No |
| `data/` | Your history and results | Created automatically |
| `__pycache__/` | Python's auto-generated speed-up files; safe to delete | No |

---

## Where your data lives

- **`data/nmapx.db`** has three tables: `scans` (history, output, parsed results), `audit` (lab-only options used; never cleared by the app) and `kv` (settings and presets).
- **`data/<scan-id>.xml`** is Nmap's own XML for each scan. It powers the XML download and is not cleaned automatically, because it is your record. The history page shows the latest 300 scans.
- **To clear it:** Settings → **Delete all scans** (removes every scan and XML file, keeps presets and the audit log), or **Reset everything** (also resets settings). You can also delete scans one by one, or the XML files by hand (only the XML download of those scans stops working).
- **Never commit `data/`** to Git. It contains details of your network.

---

## Configuration

| Setting | How | Default |
|---|---|---|
| Port | First command-line argument, or `NMAPX_PORT` | `8731` |
| Full shell terminal | `NMAPX_SHELL=1` | off |
| Default timing, theme, mode, skip DNS | Settings page | T3, ocean, beginner, on |

**Full shell mode** removes the terminal's allow-list and runs any command you type. Leave it off unless you fully understand the risk.

---

## API overview

All endpoints need the per-launch token (header `X-Token` or `?token=`). The page receives it automatically.

| Method & path | Purpose |
|---|---|
| `POST /api/validate` | Check a command without running it |
| `POST /api/scans` | Validate and start a scan |
| `GET /api/scans` | List scans (latest 300) |
| `POST /api/scans/{id}/stop` | Stop a running scan |
| `DELETE /api/scans/{id}` | Delete one scan |
| `DELETE /api/scans` | Delete all scans (refused while something is running) |
| `GET /api/scans/{id}/report?fmt=json\|xml\|csv\|txt` | Download a report |
| `POST /api/term` | Run an allow-listed terminal command |
| `GET /api/status` | Nmap version, OS, root status, open-files limit |
| `GET /api/scripts?q=&cat=` | Search NSE scripts |
| `GET /api/scripts/{name}` | Script description, categories, usage |
| `GET/PUT /api/kv/{key}` | Settings and presets |
| `WS /ws` | Live output and scan start/end events |

---

## Security model

- Listens on **`127.0.0.1` only**; it is never exposed to the network.
- A **random token** is generated on every launch and required by every API call and the WebSocket.
- **Host and Origin checks** block DNS-rebinding attacks.
- **No shell.** Nmap is started with a fixed argument list after `validate.py` approves it.
- Lab-only options require acknowledgement and are logged; `--script` requires confirmation.
- The terminal runs only allow-listed commands with strict argument checks (`ip` is read-only). Typed `nmap` commands go through the same validator and count as deliberate, so they skip the acknowledgement prompts.
- The scan history may contain sensitive network information. Keep `data/` private.

This is a local tool for one user. Do not put it behind a public reverse proxy.

---

## Performance notes

- **macOS** limits each process to 256 open files, which slows connect scans (`-sT`), `-sV` and large port ranges. NmapX raises the limit to 10240 at startup (shown in the startup line).
- **DNS lookups** are skipped by default (`-n`), because reverse DNS can be very slow. Turn this off in Settings if you want hostnames.
- **Run as root** for ARP discovery and SYN scans, which are much faster than the unprivileged fallbacks.
- **`-Pn` on a whole subnet** port-scans every address, including ones that do not exist, and can take many minutes. Run Host Discovery first, then scan the live hosts.
- Quiet hosts that silently drop packets make Nmap slow down and retry; this is normal Nmap behaviour.

---

## Tests

```bash
pip install pytest
pytest tests
```

The tests cover `validate.py` only: valid commands are accepted and injection attempts, forbidden flags and missing acknowledgements are rejected. They never run Nmap. Scan behaviour needs a live Nmap, so test manually against `scanme.nmap.org` (follow their usage rules) or your own lab.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `attempt to write a readonly database`, or "data folder is not writable" | An earlier `sudo` run created `data/` as root. Run `sudo chown -R $(whoami) data`. |
| `ModuleNotFoundError: fastapi` when using `sudo` | Use `sudo -E .venv/bin/python app.py`, or `sudo pip3 install -r requirements.txt`. |
| `Address already in use` | Choose another port: `python app.py 9000`. |
| "Nmap not found" | Install Nmap and check that `nmap --version` works in your terminal. |
| SYN, UDP or OS scans fail | Start with `sudo` (see above). |
| "Enter at least one target" | The target box is empty. The grey text is only a hint. |
| A scan looks stuck | Open the raw output and look for progress lines. `-Pn` on a /24 is slow. Use **Stop** if needed. |
| `-Pn` shows every host as up | That is how `-Pn` works. NmapX only counts hosts that actually answered. |
| A version shows `↺ ... (from earlier scan)` | This scan did not detect it, so the value from an earlier scan of the same host is shown. Re-run Service Detection to refresh it. |

---

## FAQ

**Do I need to run it as root?** No, but many scan types need it (see the table above).

**Is `validate.py` optional?** No. Without it the app does not start, and it is what keeps the web page from running arbitrary commands.

**Can I delete `__pycache__/`?** Yes, it is regenerated. Run `python3 -B app.py` to stop it appearing.

**Is my data sent anywhere?** No. Everything stays on your computer in `data/`. The NSE "external" category scripts can contact third-party services if you choose to run them.

**Can others on my network open the page?** No, it binds to `127.0.0.1` only.

---

## Disclaimer

NmapX is for education and authorized security assessment only. You are responsible for how you use it. Scan only systems you own or have explicit written permission to test. The authors accept no liability for misuse.