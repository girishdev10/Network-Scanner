"""NmapX backend: FastAPI + SQLite + WebSockets. Binds to 127.0.0.1 only. Run: python app.py  (sudo for raw-socket scans)"""
import asyncio, csv, io, json, os, platform, re, secrets, shlex, shutil, sqlite3, subprocess, time, uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from fastapi import FastAPI, Depends, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, PlainTextResponse, Response, FileResponse
from pydantic import BaseModel
from validate import parse, Bad

# macOS starts every process with only 256 open files. Nmap needs one per parallel probe, so connect
# scans (-sT), -sV and big port ranges crawl there. Raise the limit; child nmap processes inherit it.
try:
    import resource
    _soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    _want = 10240 if _hard == resource.RLIM_INFINITY else min(10240, _hard)
    if _soft < _want: resource.setrlimit(resource.RLIMIT_NOFILE, (_want, _hard))
    FD_LIMIT = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
except Exception:                               # Windows has no `resource` module
    FD_LIMIT = None

BASE = Path(__file__).parent; DATA = BASE / "data"; DATA.mkdir(exist_ok=True)
TOKEN = secrets.token_urlsafe(24); SYS = platform.system(); NMAP = shutil.which("nmap")
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
UNRESTRICTED = os.environ.get("NMAPX_SHELL") == "1"   # full shell mode (off by default)
CWD = [str(Path.home())]
def fix_owner():
    """Started with sudo? Hand data/ back to the real user so a later normal (non-sudo) run can still write to it."""
    u, g = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if IS_ROOT and u and g:
        for p in [DATA, *DATA.rglob("*")]:
            try: os.chown(p, int(u), int(g))
            except OSError: pass
fix_owner(); import atexit; atexit.register(fix_owner)
_f = DATA / "nmapx.db"
if not IS_ROOT and (not os.access(DATA, os.W_OK) or (_f.exists() and not os.access(_f, os.W_OK))):
    raise SystemExit(f"The data folder is not writable (probably created by an earlier 'sudo' run).\nFix once with:  sudo chown -R $(whoami) \"{DATA}\"")
db = sqlite3.connect(DATA / "nmapx.db", check_same_thread=False)
db.executescript("""create table if not exists scans(id text primary key,kind text,target text,cmd text,started real,
ended real,status text,exit_code int,output text,result text);
create table if not exists audit(ts real,scan_id text,flags text);
create table if not exists kv(k text primary key,v text);""")
app = FastAPI(title="NmapX"); clients: set = set(); jobs: dict = {}

@app.middleware("http")
async def host_guard(req, call):            # blocks DNS-rebinding
    if req.headers.get("host", "").split(":")[0] not in ("127.0.0.1", "localhost"):
        return PlainTextResponse("forbidden", 403)
    return await call(req)

def auth(x_token: str = Header(None), token: str = Query(None)):
    if not secrets.compare_digest(x_token or token or "", TOKEN):
        raise HTTPException(401, "Bad token")

async def broadcast(m):
    for ws in list(clients):
        try: await ws.send_text(json.dumps(m))
        except Exception: clients.discard(ws)

def parse_xml(p):
    root = ET.parse(p).getroot(); hosts = []
    for h in root.findall("host"):
        d = dict(ip="", mac="", vendor="", status=h.find("status").get("state"), reason=h.find("status").get("reason", ""), hostnames=[], ports=[],
                 os=[], hops=[], scripts=[])
        for a in h.findall("address"):
            if a.get("addrtype") == "mac": d["mac"], d["vendor"] = a.get("addr"), a.get("vendor", "")
            else: d["ip"] = a.get("addr")
        d["hostnames"] = [n.get("name") for n in h.findall("hostnames/hostname")]
        for p_ in h.findall("ports/port"):
            st, sv = p_.find("state"), p_.find("service")
            ver = " ".join(x for x in (sv.get("product"), sv.get("version"), sv.get("extrainfo")) if x) if sv is not None else ""
            d["ports"].append(dict(port=int(p_.get("portid")), proto=p_.get("protocol"), state=st.get("state"),
                reason=st.get("reason"), service=sv.get("name", "") if sv is not None else "", version=ver))
            for sc in p_.findall("script"): d["scripts"].append(dict(id=sc.get("id"), port=p_.get("portid"), out=sc.get("output")))
        for sc in h.findall("hostscript/script"): d["scripts"].append(dict(id=sc.get("id"), port="", out=sc.get("output")))
        for m in h.findall("os/osmatch"):
            c = m.find("osclass")
            d["os"].append(dict(name=m.get("name"), acc=m.get("accuracy"), type=c.get("type") if c is not None else ""))
        for hop in h.findall("trace/hop"):
            d["hops"].append(dict(ttl=int(hop.get("ttl")), ip=hop.get("ipaddr"), rtt=hop.get("rtt"), host=hop.get("host")))
        hosts.append(d)
    si = root.find("scaninfo"); hs = root.find("runstats/hosts")
    up = int(hs.get("up", 0)) if hs is not None else sum(h["status"] == "up" for h in hosts)
    total = int(hs.get("total", 0)) if hs is not None else len(hosts)
    return dict(hosts=hosts, method=si.get("type") if si is not None else "", up=up, total=total)

async def run_job(jid, argv, kind, target, cmdline, xml=None):
    t0 = time.time(); jobs[jid] = dict(proc=None, out=[], stop=False)
    db.execute("insert into scans(id,kind,target,cmd,started,status) values(?,?,?,?,?,?)", (jid, kind, target, cmdline, t0, "running")); db.commit()
    await broadcast(dict(t="start", id=jid, kind=kind, target=target, cmd=cmdline, started=t0, status="running"))
    try:
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, stdin=asyncio.subprocess.DEVNULL, cwd=CWD[0])
    except Exception as e:
        proc = None; jobs[jid]["out"].append(["err", f"Cannot start: {e}"]); await broadcast(dict(t="line", id=jid, s="err", l=f"Cannot start: {e}"))
    if proc:
        jobs[jid]["proc"] = proc
        async def pump(r, tag):
            async for raw in r:
                l = raw.decode(errors="replace").rstrip("\r\n"); jobs[jid]["out"].append([tag, l])
                await broadcast(dict(t="line", id=jid, s=tag, l=l))
        await asyncio.gather(pump(proc.stdout, "out"), pump(proc.stderr, "err")); rc = await proc.wait()
    else: rc = 127
    status = "stopped" if jobs[jid]["stop"] else ("done" if rc == 0 else "error")
    result = None
    if xml and Path(xml).exists():
        try: result = parse_xml(xml)
        except Exception as e: jobs[jid]["out"].append(["err", f"XML parse: {e}"])
    out = jobs[jid]["out"][-5000:]; t1 = time.time()
    db.execute("update scans set ended=?,status=?,exit_code=?,output=?,result=? where id=?", (t1, status, rc, json.dumps(out), json.dumps(result), jid)); db.commit()
    await broadcast(dict(t="end", id=jid, status=status, ended=t1, exit_code=rc, result=result)); jobs.pop(jid, None)

class Req(BaseModel):
    target: str = ""; flags: str = ""; ack: bool = False; confirm: bool = False

def nmap_ready():
    if not NMAP: raise HTTPException(400, "Nmap not found. Install: brew install nmap | sudo apt install nmap | https://nmap.org/download")

@app.post("/api/validate", dependencies=[Depends(auth)])
def validate(r: Req):
    try: f, t, lab = parse(f"{r.flags} {r.target}", r.ack, r.confirm)
    except Bad as e: raise HTTPException(400, str(e))
    return dict(argv=["nmap", *f, *t], lab=sorted(lab))

@app.post("/api/scans", dependencies=[Depends(auth)])
async def start(r: Req):
    nmap_ready()
    try: f, t, lab = parse(f"{r.flags} {r.target}", r.ack, r.confirm)
    except Bad as e: raise HTTPException(400, str(e))
    jid = uuid.uuid4().hex[:8]; xml = DATA / f"{jid}.xml"
    if lab: db.execute("insert into audit values(?,?,?)", (time.time(), jid, " ".join(sorted(lab)))); db.commit()
    argv = [NMAP, *f, "-v", "--stats-every", "3s", "-oX", str(xml), *t]
    asyncio.create_task(run_job(jid, argv, "scan", " ".join(t) or "(file)", "nmap " + shlex.join([*f, *t]), xml))
    return dict(id=jid)

@app.get("/api/scans", dependencies=[Depends(auth)])
def scans():
    rows = db.execute("select id,kind,target,cmd,started,ended,status,exit_code,output,result from scans where kind='scan' order by started desc limit 300").fetchall()
    return [dict(id=r[0], kind=r[1], target=r[2], cmd=r[3], started=r[4], ended=r[5], status=("stopped" if r[6] == "running" and r[0] not in jobs else r[6]),
                 exit_code=r[7], out=json.loads(r[8] or "[]"), result=json.loads(r[9] or "null")) for r in rows]

@app.post("/api/scans/{sid}/stop", dependencies=[Depends(auth)])
def stop(sid: str):
    j = jobs.get(sid)
    if not j or not j["proc"]: raise HTTPException(404, "Not running")
    j["stop"] = True; j["proc"].terminate(); return {"ok": True}

@app.delete("/api/scans/{sid}", dependencies=[Depends(auth)])
def delete(sid: str):
    if sid in jobs: raise HTTPException(400, "Stop the scan first")
    db.execute("delete from scans where id=?", (sid,)); db.commit()
    (DATA / f"{re.sub(r'[^a-f0-9]', '', sid)}.xml").unlink(missing_ok=True); return {"ok": True}

@app.delete("/api/scans", dependencies=[Depends(auth)])
def delete_all():
    """Remove every scan (and terminal run) plus their saved XML in one go. The audit table is kept on purpose."""
    if jobs: raise HTTPException(400, "Stop the running scans/commands first")
    n = db.execute("select count(*) from scans").fetchone()[0]
    db.execute("delete from scans"); db.commit()
    for p in DATA.glob("*.xml"): p.unlink(missing_ok=True)
    return {"ok": True, "deleted": n}

@app.get("/api/scans/{sid}/report", dependencies=[Depends(auth)])
def report(sid: str, fmt: str = "json"):
    r = db.execute("select cmd,output,result from scans where id=?", (sid,)).fetchone()
    if not r: raise HTTPException(404, "No such scan")
    res = json.loads(r[2] or "null") or {"hosts": []}
    if fmt == "xml":
        p = DATA / f"{re.sub(r'[^a-f0-9]', '', sid)}.xml"
        if not p.exists(): raise HTTPException(404, "XML missing")
        return FileResponse(p, media_type="application/xml", filename=f"scan-{sid}.xml")
    if fmt == "txt": body, mt = "\n".join(l for _, l in json.loads(r[1] or "[]")), "text/plain"
    elif fmt == "csv":
        b = io.StringIO(); w = csv.writer(b); w.writerow(["host", "port", "proto", "state", "service", "version", "reason"])
        for h in res["hosts"]:
            for p in h["ports"]: w.writerow([h["ip"], p["port"], p["proto"], p["state"], p["service"], p["version"], p["reason"]])
        body, mt = b.getvalue(), "text/csv"
    else: body, mt = json.dumps(dict(command=r[0], **res), indent=2), "application/json"
    return Response(body, media_type=mt, headers={"Content-Disposition": f'attachment; filename="scan-{sid}.{fmt}"'})

# ---------- local terminal (allow-listed commands, no shell) ----------
class TReq(BaseModel): cmd: str
SAFE = re.compile(r"^[\w@%+=:,./\-]+$")
WINMAP = {"pwd": ["cmd", "/c", "cd"], "ls": ["cmd", "/c", "dir"], "traceroute": ["tracert"], "ifconfig": ["ipconfig"]}
@app.post("/api/term", dependencies=[Depends(auth)])
async def term(r: TReq):
    try: toks = shlex.split(r.cmd)
    except ValueError as e: raise HTTPException(400, str(e))
    if not toks: raise HTTPException(400, "Empty command")
    if UNRESTRICTED:
        if toks[0] == "cd":                      # remember the working directory between commands
            p = Path(os.path.expanduser(toks[1] if len(toks) > 1 else "~"))
            p = p if p.is_absolute() else Path(CWD[0]) / p
            if not p.is_dir(): raise HTTPException(400, f"No such directory: {p}")
            CWD[0] = str(p.resolve()); jid = uuid.uuid4().hex[:8]
            asyncio.create_task(run_job(jid, ["cmd", "/c", "cd"] if SYS == "Windows" else ["pwd"], "term", "cd", r.cmd)); return dict(id=jid)
        argv = ["cmd", "/c", r.cmd] if SYS == "Windows" else [os.environ.get("SHELL", "/bin/bash"), "-c", r.cmd]
        jid = uuid.uuid4().hex[:8]; asyncio.create_task(run_job(jid, argv, "term", toks[0], r.cmd)); return dict(id=jid)
    if toks[0] == "sudo":
        if not IS_ROOT: raise HTTPException(400, "Backend is not running as root. Restart it with: sudo python app.py")
        toks = toks[1:]
    c, a = toks[0], toks[1:]
    if c not in {"nmap", "ifconfig", "ip", "ping", "traceroute", "tracert", "netstat", "lsof", "arp", "pwd", "ls", "whoami", "hostname", "uname", "ipconfig", "date"}:
        raise HTTPException(400, f"'{c}' is not in the terminal allow-list")
    if c == "nmap":
        try: f, t, _ = parse(" ".join(a), True, True)
        except Bad as e: raise HTTPException(400, str(e))
        nmap_ready(); argv = [NMAP, *f, *t]
    else:
        if any(not SAFE.fullmatch(x) or ".." in x for x in a): raise HTTPException(400, "Unsafe argument")
        if c == "ip" and (not a or a[0] not in ("addr", "a", "route", "r", "neigh", "n", "link", "l") or set(a) & {"add", "del", "delete", "set", "flush", "change", "replace"}):
            raise HTTPException(400, "Only read-only 'ip addr|route|neigh|link show' is allowed")
        if c == "ifconfig" and len(a) > 1: raise HTTPException(400, "ifconfig: interface name only")
        if c == "arp" and a not in ([], ["-a"], ["-n"], ["-an"]): raise HTTPException(400, "arp: -a / -n only")
        if c == "ping" and not any(x in ("-c", "-n", "-t") for x in a): a = (["-n", "4"] if SYS == "Windows" else ["-c", "4"]) + a
        argv = (WINMAP.get(c, [c]) if SYS == "Windows" else [c]) + a
        if not shutil.which(argv[0]): raise HTTPException(400, f"'{argv[0]}' is not available on this system")
    jid = uuid.uuid4().hex[:8]; asyncio.create_task(run_job(jid, argv, "term", c, r.cmd)); return dict(id=jid)

# ---------- misc ----------
@app.get("/api/status", dependencies=[Depends(auth)])
def status():
    v = ""
    if NMAP:
        try: v = subprocess.run([NMAP, "--version"], capture_output=True, text=True, timeout=5).stdout.splitlines()[0]
        except Exception: pass
    return dict(nmap=NMAP, version=v, os=SYS, root=IS_ROOT, scripts=str(sdir() or ""), fd_limit=FD_LIMIT)

def sdir():
    for d in ("/opt/homebrew/share/nmap/scripts", "/usr/local/share/nmap/scripts", "/usr/share/nmap/scripts",
              "C:/Program Files (x86)/Nmap/scripts", "C:/Program Files/Nmap/scripts"):
        if Path(d).is_dir(): return Path(d)

@app.get("/api/scripts", dependencies=[Depends(auth)])
def scripts(q: str = "", cat: str = ""):
    d = sdir()
    if not d or not (d / "script.db").exists(): raise HTTPException(404, "Nmap scripts directory not found")
    out = []
    for line in (d / "script.db").read_text(errors="ignore").splitlines():
        m = re.search(r'filename = "([^"]+)\.nse".*categories = \{([^}]*)\}', line)
        if not m: continue
        cats = re.findall(r'"(\w+)"', m[2])
        if (not cat or cat in cats) and q.lower() in (m[1] + m[2]).lower(): out.append(dict(name=m[1], cats=cats))
    return out[:200]

@app.get("/api/scripts/{name}", dependencies=[Depends(auth)])
def script_doc(name: str):
    d = sdir(); safe = re.sub(r"[^\w.-]", "", name)      # (no backslash inside an f-string: needs Python 3.12+)
    p = d / f"{safe}.nse" if d else None
    if not p or not p.exists(): raise HTTPException(404, "No such script")
    txt = p.read_text(errors="ignore"); m = re.search(r"description\s*=\s*\[\[(.*?)\]\]", txt, re.S)
    cm = re.search(r"categories\s*=\s*\{([^}]*)\}", txt)
    usage, grab = [], False                               # the script's own "@usage" example lines
    for ln in txt.splitlines():
        s = ln.strip()
        if not s.startswith("--"): grab = False; continue
        body = s[2:].strip()
        if body.startswith("@usage"): grab = True; continue
        if body.startswith("@"): grab = False; continue
        if grab and body and len(usage) < 12: usage.append(body)
    return dict(name=name, path=str(p), description=(m[1].strip() if m else "No description block."),
                cats=re.findall(r'"(\w+)"', cm[1]) if cm else [], usage=usage)

@app.get("/api/kv/{k}", dependencies=[Depends(auth)])
def kv_get(k: str):
    r = db.execute("select v from kv where k=?", (k,)).fetchone(); return json.loads(r[0]) if r else None
@app.put("/api/kv/{k}", dependencies=[Depends(auth)])
async def kv_put(k: str, req: Request):
    v = await req.json()
    db.execute("insert or replace into kv values(?,?)", (k, json.dumps(v))); db.commit(); return {"ok": True}

@app.websocket("/ws")
async def ws(ws: WebSocket, token: str = ""):
    if token != TOKEN or ws.headers.get("origin", "").split("//")[-1].split(":")[0] not in ("127.0.0.1", "localhost"):
        await ws.close(code=4401); return
    await ws.accept(); clients.add(ws)
    try:
        while True: await ws.receive_text()
    except WebSocketDisconnect: pass
    finally: clients.discard(ws)

@app.get("/", response_class=HTMLResponse)
def index(): return (BASE / "static" / "index.html").read_text().replace("__TOKEN__", TOKEN)

if __name__ == "__main__":
    import sys, uvicorn
    try: PORT = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("NMAPX_PORT", 8731))
    except ValueError: sys.exit("Port must be a number, e.g. python3 app.py 9000")
    if not 1 <= PORT <= 65535: sys.exit("Port must be between 1 and 65535, e.g. python3 app.py 9000")
    print(f"NmapX → http://127.0.0.1:{PORT}   nmap={NMAP}  root={IS_ROOT}  full-shell={UNRESTRICTED}  open-files-limit={FD_LIMIT}")
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")