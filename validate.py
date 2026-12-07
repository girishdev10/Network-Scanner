"""Strict allow-list validation for every Nmap argument. No shell is ever used."""
import re, shlex
PATH = r"[\w./~\-]+"
FLAGS = set("-sS -sT -sU -sA -sN -sF -sX -sn -sV -sC -A -O -Pn -PR -PE -PP -n -R -r -F -f -v -vv "
            "--reason --traceroute --open -p- -6".split())
PATS = [re.compile(p) for p in (r"-P[SA][\d,\-]*", r"-PO[\d,]*", r"-T[0-5]")]
VAL = {"-p": r"[\dTU:,\-]+", "--top-ports": r"\d{1,5}", "--scan-delay": r"\d+(ms|s|m|h)?",
       "--exclude": r"[\w.,/:\-]+", "--exclude-file": PATH, "-iL": PATH, "--mtu": r"\d+",
       "-D": r"[\w.,:]+", "--spoof-mac": r"[\w:]+", "-sI": r"[\w.\-:]+", "--script": r"[\w,.\-*]+"}
LAB = {"-f", "--mtu", "-D", "--spoof-mac", "-sI"}      # lab-only: need explicit acknowledgement + audit
TARGET = re.compile(r"^[A-Za-z0-9_.:/\-]+$")

class Bad(ValueError):
    pass

def parse(text, ack=False, confirm=False):
    """-> (flags, targets, lab_flags_used). Raises Bad with a user-friendly message."""
    try:
        toks = shlex.split(text)
    except ValueError as e:
        raise Bad(f"Cannot parse command: {e}")
    if toks and toks[0] == "nmap":
        toks = toks[1:]
    flags, targets, used, i = [], [], set(), 0
    while i < len(toks):
        t = toks[i]
        if t in FLAGS or any(p.fullmatch(t) for p in PATS):
            flags.append(t); used.add(t); i += 1
        elif t in VAL:
            if i + 1 >= len(toks):
                raise Bad(f"{t} needs a value")
            v = toks[i + 1]
            if not re.fullmatch(VAL[t], v):
                raise Bad(f"Invalid value for {t}: {v!r}")
            if t == "--mtu" and int(v) % 8:
                raise Bad("--mtu must be a multiple of 8")
            flags += [t, v]; used.add(t); i += 2
        elif not t.startswith("-"):
            for x in t.split(","):
                if x:
                    if not TARGET.fullmatch(x):
                        raise Bad(f"Invalid target: {x!r}")
                    targets.append(x)
            i += 1
        else:
            raise Bad(f"Flag not allowed or unknown: {t}")
    lab = used & LAB
    if lab and not ack:
        raise Bad("Fragment/decoy/MAC-spoof/idle options require the authorized-lab acknowledgement")
    if "--script" in used and not confirm:
        raise Bad("--script requires explicit confirmation: scripts interact with target services")
    if not targets and "-iL" not in used:
        raise Bad("Enter at least one target")
    return flags, targets, lab
