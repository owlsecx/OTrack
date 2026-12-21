

from .deps import HAVE_REQUESTS, Path, _req, _urllib, ipaddress, json, os, re, socket, subprocess
from .constants_app import TOOL, VERSION
from .results import rb_print
from .ui import C, _head, _hit, _info

# ════════════════════════════════════════════════════════════════
#  NETWORK HELPERS
# ════════════════════════════════════════════════════════════════

_IP_PROVIDERS = [
    ("https://api.ipify.org",        "ipify"),
    ("https://ifconfig.me/ip",       "ifconfig.me"),
    ("https://icanhazip.com",        "icanhazip"),
    ("https://api4.my-ip.io/ip",     "my-ip.io"),
    ("https://checkip.amazonaws.com","amazonaws"),
    ("https://ipecho.net/plain",     "ipecho.net"),
]


def _get_public_ip() -> tuple:
    """Return (ip_str, source_name). Falls back through multiple providers."""
    for url, src in _IP_PROVIDERS:
        try:
            if HAVE_REQUESTS:
                r  = _req.get(url, timeout=6,
                              headers={"User-Agent": f"{TOOL}/{VERSION}"})
                ip = r.text.strip()
            else:
                req = _urllib.Request(
                    url, headers={"User-Agent": f"{TOOL}/{VERSION}"})
                with _urllib.urlopen(req, timeout=6) as resp:
                    ip = resp.read().decode().strip()
            # Validate it's a real IPv4
            socket.inet_aton(ip)
            return ip, src
        except Exception:
            continue
    return "Unreachable", "none"


def _geo_ip(ip: str) -> dict:
    """GeoIP via ipapi.co — no API key required."""
    try:
        url = f"https://ipapi.co/{ip}/json/"
        if HAVE_REQUESTS:
            r = _req.get(url, timeout=8,
                         headers={"User-Agent": f"{TOOL}/{VERSION}"})
            return r.json()
        req = _urllib.Request(
            url, headers={"User-Agent": f"{TOOL}/{VERSION}"})
        with _urllib.urlopen(req, timeout=8) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return {}


def _run(cmd: list, timeout: int = 15) -> str:
    try:
        return subprocess.check_output(
            cmd, text=True,
            stderr=subprocess.DEVNULL,
            timeout=timeout).strip()
    except Exception:
        return ""


def _reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "(no PTR)"


def _service_name(port: int) -> str:
    try:
        return socket.getservbyport(port)
    except Exception:
        return "unknown"


def _is_ipv4(s: str) -> bool:
    try:
        socket.inet_aton(s)
        return True
    except Exception:
        return False


def _check_port(host: str, port: int, timeout: float) -> tuple:
    """Threaded TCP probe. Returns (port, status_str)."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return port, "OPEN"
    except socket.timeout:
        return port, "TIMEOUT"
    except ConnectionRefusedError:
        return port, "CLOSED"
    except OSError:
        return port, "ERROR"


def _net_type(net) -> str:
    na = net.network_address
    if na.is_private:    return "Private"
    if na.is_loopback:   return "Loopback"
    if na.is_multicast:  return "Multicast"
    if na.is_link_local: return "Link-local"
    if na.is_reserved:   return "Reserved"
    return "Public"


def tool_home() -> Path:
    base = os.environ.get("OTRACK_HOME")
    if not base:
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            base = str(Path(xdg) / "otrack")
        else:
            base = str(Path.home() / ".local" / "share" / "otrack")
    return Path(base)


def default_report_dir() -> str:
    return str(tool_home() / "reports")


def _prepare_dir(path: str) -> str:
    folder = Path(os.path.expanduser(path or default_report_dir()))
    folder.mkdir(parents=True, exist_ok=True)
    home = tool_home()
    try:
        if folder == home or home in folder.parents:
            current = folder
            while True:
                os.chmod(current, 0o700)
                if current == home:
                    break
                current = current.parent
    except OSError:
        pass
    return str(folder)


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o600)


def resolve_report_dir(name: str) -> Path:
    raw = (name or "").strip()
    if not raw:
        return Path(_prepare_dir(default_report_dir()))
    path = Path(os.path.expanduser(raw))
    if path.is_absolute():
        path.mkdir(parents=True, exist_ok=True)
        return path
    return Path(_prepare_dir(str(tool_home() / Path(raw).name)))


def safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", name or "")[:80].strip("._")
    return cleaned or "otrack"


def iter_hosts(raw: str, limit: int):
    """Walk a single IP or CIDR and stop at *limit* without listing the rest."""
    text = raw.strip()
    if "/" not in text:
        ipaddress.ip_address(text)
        return [text], False
    net = ipaddress.ip_network(text, strict=False)
    hosts = []
    truncated = False
    for index, host in enumerate(net.hosts()):
        if index >= limit:
            truncated = True
            break
        hosts.append(str(host))
    if not hosts and net.num_addresses == 1:
        hosts = [str(net.network_address)]
    return hosts, truncated


def network_facts(raw: str) -> dict:
    """CIDR facts without building the host list."""
    net = ipaddress.ip_network(raw.strip(), strict=False)
    is_v6 = isinstance(net, ipaddress.IPv6Network)
    if net.num_addresses == 1:
        usable = 1
        first = last = str(net.network_address)
    elif (is_v6 and net.prefixlen == 127) or (not is_v6 and net.prefixlen == 31):
        usable = 2
        first = str(net.network_address)
        last = str(net.network_address + 1)
    else:
        usable = net.num_addresses - 2
        first = str(net.network_address + 1)
        last = str(net.broadcast_address - 1)
    return {
        "net": net,
        "is_v6": is_v6,
        "usable": usable,
        "first": first,
        "last": last,
    }


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


_HOP_RE = re.compile(r"^\s*(\d+)\s+(.*\S)\s*$")


def route_card(lines, target: str = "") -> dict:
    """Grade a traceroute transcript. It does not send packets."""
    hops = []
    for line in lines:
        match = _HOP_RE.match(str(line).strip())
        if not match:
            continue
        addrs = []
        for token in match.group(2).split():
            token = token.strip("(),")
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            addrs.append(token)
        hops.append(addrs)
    total = len(hops)
    answered = sum(1 for addrs in hops if addrs)
    private = 0
    seen = []
    for addrs in hops:
        hop_private = False
        for addr in addrs:
            seen.append(addr)
            ip = ipaddress.ip_address(addr)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                hop_private = True
        if hop_private:
            private += 1
    try:
        target_ip = str(ipaddress.ip_address((target or "").strip()))
    except ValueError:
        target_ip = ""
    reached = bool(target_ip) and target_ip in seen
    notes = []
    if not total:
        score = 0
        letter = "F"
        notes.append("No hops")
    else:
        score = round(100 * answered / total)
        letter = _grade(score)
        unanswered = total - answered
        if unanswered:
            notes.append(f"{unanswered} unanswered hop(s)")
        if private:
            notes.append(f"{private} private hop(s)")
        if target_ip and reached:
            notes.append("Target answered")
        elif target_ip:
            notes.append("Target not seen on the path")
            if letter == "A":
                letter = "B"
                notes.append("Grade capped because the target was not seen")
    return {
        "score": score,
        "grade": letter,
        "hops": total,
        "answered": answered,
        "unanswered": total - answered,
        "private": private,
        "reached": reached,
        "notes": notes,
    }


def _print_route_card(card: dict) -> None:
    _head("ROUTE CARD", C.YELLOW)
    _hit("Score", f"{card['score']}/100  {card['grade']}")
    _hit("Hops", str(card["hops"]))
    _hit("Answered", str(card["answered"]))
    _hit("Unanswered", str(card["unanswered"]))
    _hit("Private hops", str(card["private"]))
    _hit("Target seen", "Yes" if card["reached"] else "No")
    for note in card["notes"]:
        _info(note)
        rb_print(f"Route note: {note}")
    rb_print(
        f"Route card: {card['score']}/100 {card['grade']}  "
        f"hops={card['hops']} answered={card['answered']}"
    )
