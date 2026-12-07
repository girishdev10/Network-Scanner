# NmapX: Local Nmap Security Assessment Platform

A web interface that runs **real Nmap** on your own computer. Backend: FastAPI + SQLite + WebSockets. Frontend: one HTML file.

> **Responsible use:** scan only networks and systems you own or have written permission to test.

## Security design

- Listens on `127.0.0.1` only, never on the network.
- A random access token is generated on every launch and required by every API call and the WebSocket.
- Host and Origin headers are checked (blocks DNS-rebinding).
- **No shell is ever used.** Every Nmap argument is checked against an allow-list in `validate.py` before Nmap starts.
- Lab-only options (`-f`, `--mtu`, `-D`, `--spoof-mac`, `-sI`) need an explicit acknowledgement and are written to an audit table.
- `--script` needs an explicit confirmation.
- The built-in terminal only runs allow-listed, read-only commands.

## Requirements

- Python 3.9 or newer
- Nmap installed and on your `PATH`
- A modern browser

## Install

1. Install Nmap
   - macOS: `brew install nmap`
   - Debian/Ubuntu/Kali: `sudo apt install nmap`
   - Windows: https://nmap.org/download
2. Install the Python packages (a virtual environment is recommended)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
python app.py                  # normal user, port 8731
python app.py 9000             # choose a port
sudo -E .venv/bin/python app.py        # root, using the virtual environment
sudo python3 app.py 9000               # root, system Python, port 9000
sudo env NMAPX_PORT=9000 python3 app.py   # port via environment variable under sudo
```

Open http://127.0.0.1:8731 (or your chosen port).

**Root is needed for:** SYN scans (`-sS`), UDP (`-sU`), OS detection (`-O`), ACK/NULL/FIN/Xmas scans, ARP discovery, fragmentation and decoys. Without root, discovery falls back to slower TCP probes and the dashboard shows a warning.

You can switch freely between normal and `sudo` runs. When started with `sudo`, NmapX hands the `data/` folder back to your normal user.

## Features

- **Dashboard:** quick Discover / Services / OS / All-ports scans, with a recent-targets list.
- **Host Discovery:** ARP, ICMP, TCP SYN/ACK and protocol pings, traceroute. This page always runs a ping scan (`-sn`) and does not allow `-Pn`.
- **Port Scanning, Scan Techniques, Service Detection, OS Detection**
- **Firewall Analysis:** compares SYN, ACK, Connect and UDP results side by side.
- **Advanced Scanning (lab only):** fragments, decoys, MAC spoofing, audit-logged.
- **Timing & Performance:** T0 to T5 and `--scan-delay`.
- **Network Map:** pan/zoom topology of hosts that really answered. It updates automatically when a scan finishes, and a host a later scan finds down is removed. Tap a device to scan it.
- **Host memory:** what earlier scans learned about an IP (OS, service versions, hostname, MAC) is filled into later scans of the same IP. Filled values are marked `↺ ... (from earlier scan)`.
- **Script Browser:** search Nmap NSE scripts, filter by category, see an impact level, what each category is for, example usage, and run a script with confirmation.
- **Command Builder** with validation and presets.
- **Terminal:** allow-listed local commands with a stop button.
- **Live scans:** parallel scans with streaming output over WebSocket.
- **History and reports:** JSON, XML (Nmap's own `-oX`), CSV and TXT. PDF: use the browser's Print, then Save as PDF.
- **Settings:** theme, default timing, skip-DNS option, import/export, delete all scans, reset everything.

## Good to know

- **`-Pn` (skip discovery):** Nmap then reports every address as "up". NmapX counts a host as online only if it actually answered (an open, closed or unfiltered port, a MAC address, an OS guess or traceroute hops).
- **Speed on macOS:** macOS allows only 256 open files per process, which slows connect scans. NmapX raises the limit at startup. DNS lookups are skipped by default (`-n`); turn this off in Settings if you want hostnames.
- **Stored data:** `data/nmapx.db` holds history, settings, presets and the audit log. `data/*.xml` are the raw Nmap results for the XML download. Use Settings → **Delete all scans** to clear them. The audit log is kept.

## Project layout

```
nmapx/
├── app.py              # backend: API, WebSocket, scan runner, database
├── validate.py         # allow-list validation of every Nmap argument (required)
├── requirements.txt
├── static/
│   └── index.html      # the whole frontend
├── tests/
│   └── test_validate.py   # optional tests for validate.py
├── data/               # created at runtime: database + scan XML (not committed)
├── .gitignore
└── README.md
```

`app.py` serves `static/index.html`, so keep that path.

## Tests

```bash
pip install pytest
pytest tests
```

These test the validator only. Scan behaviour needs a live Nmap; test manually against `scanme.nmap.org` (see their rules) or your own lab.

## Troubleshooting

| Problem | Fix |
|---|---|
| `attempt to write a readonly database` or "data folder is not writable" | An earlier `sudo` run created `data/` as root. Run `sudo chown -R $(whoami) data`. |
| `ModuleNotFoundError: fastapi` under `sudo` | Use the venv's Python (`sudo -E .venv/bin/python app.py`) or `sudo pip3 install -r requirements.txt`. |
| `Address already in use` | Pick another port: `python app.py 9000`. |
| "Nmap not found" | Install Nmap and make sure `nmap` works in your terminal. |
| A scan seems stuck | Check the raw output for progress. `-Pn` on a whole subnet port-scans every address and can take many minutes. Use Stop at any time. |
| SYN, OS or UDP scans fail | Run as root (see Run). |

## Optional: full shell mode

Setting `NMAPX_SHELL=1` removes the terminal's allow-list and runs any command you type. **Leave it off** unless you fully understand the risk.

## Disclaimer

For education and authorized security assessment only. You are responsible for how you use it.