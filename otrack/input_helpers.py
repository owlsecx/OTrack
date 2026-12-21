

from .deps import ipaddress, re, socket, urllib
from .constants_app import MAX_PORTS
from .ui import C, _warn, color

# ════════════════════════════════════════════════════════════════
#  INPUT HELPERS
# ════════════════════════════════════════════════════════════════

def _ask(prompt: str, required: bool = True, default: str = "") -> str:
    hint = color(f" [{default}]", C.DIM) if default else ""
    while True:
        try:
            raw = input(color(f"  [»] {prompt}", C.CYAN) + hint +
                        color(": ", C.CYAN)).strip()
        except EOFError:
            print()
            return default if default else ""
        if raw:
            return raw
        if default:
            return default
        if not required:
            return ""
        _warn("Input cannot be empty.")


def _clean_target(raw: str) -> str:
    """Accept a hostname or IP. Reject flags, spaces, and paths."""
    text = (raw or "").strip()
    if not text or text.startswith("-") or any(ch in text for ch in " \t\r\n/\\"):
        raise ValueError("Invalid target.")
    if text.startswith("[") and text.endswith("]"):
        ipaddress.ip_address(text[1:-1])
        return text
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    if ".." in text or not re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", text):
        raise ValueError("Invalid target.")
    return text


def _valid_host(raw: str) -> str:
    host = _clean_target(raw)
    try:
        socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ValueError(f"Cannot resolve: {host}")
    return host


def _clean_port(raw: str, default: int) -> int:
    text = (raw or "").strip()
    if not text:
        return default
    if not text.isdigit():
        raise ValueError("Invalid port.")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValueError(f"Port out of range: {port}")
    return port


def _host_from_input(raw: str) -> str:
    """Hostname from a bare name or an http(s) URL. Drops userinfo."""
    text = (raw or "").strip()
    if "://" in text:
        parsed = urllib.parse.urlparse(text)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Invalid target.")
        return parsed.hostname
    return _clean_target(text)


def _http_request_target(raw: str):
    """HEAD target. Only http or https, and only the real hostname."""
    text = (raw or "").strip()
    if "://" not in text:
        text = "https://" + text
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Use an http or https address.")
    host = parsed.hostname
    path = parsed.path or "/"
    if parsed.query:
        path = path + "?" + parsed.query
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    url = f"{parsed.scheme}://{host}"
    if parsed.port:
        url += f":{parsed.port}"
    url += parsed.path or "/"
    if parsed.query:
        url += "?" + parsed.query
    return url, host, port, path, parsed.scheme


def _route_target(host: str) -> str:
    """IP to compare with traceroute -n hops. Empty when it is not an address."""
    text = (host or "").strip().strip("[]")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(text, None, socket.AF_INET)
    except socket.gaierror:
        return ""
    if not infos:
        return ""
    return infos[0][4][0]


def _parse_ports(raw: str) -> list:
    """Parse comma-sep list with optional dash ranges.
    Examples: 22,80,443  |  1-1024  |  80,443,8000-9000
    """
    ports, seen = [], set()

    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue

        if "-" in token:
            parts = token.split("-", 1)
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                lo, hi = int(parts[0]), int(parts[1])
                if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
                    raise ValueError(f"Invalid range: {token}")
                for n in range(lo, hi + 1):
                    if n not in seen:
                        ports.append(n)
                        seen.add(n)
            else:
                raise ValueError(f"Bad token: '{token}'")
        elif token.isdigit():
            n = int(token)
            if not 1 <= n <= 65535:
                raise ValueError(f"Port out of range: {n}")
            if n not in seen:
                ports.append(n)
                seen.add(n)
        else:
            raise ValueError(f"Invalid port: '{token}'")

    if not ports:
        raise ValueError("No valid ports specified.")
    if len(ports) > MAX_PORTS:
        raise ValueError(
            f"Too many ports ({len(ports)}). Maximum is {MAX_PORTS}.")
    return sorted(ports)


def _back():
    """Quick return-to-menu on error."""
    print()
    try:
        input(color("  [↩] Press Enter to return to main menu…", C.YELLOW))
    except EOFError:
        print()
