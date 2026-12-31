from .deps import Dict, List, ThreadPoolExecutor, Tuple, ipaddress, json, re, socket, ssl, urllib
from .certificate import read_certificate
from .constants_app import TOOL, VERSION
from .ui import printable

# ════════════════════════════════════════════════════════════════
#  LOOKUPS AT PUBLIC SERVICES
# ════════════════════════════════════════════════════════════════

AGENT = f"{TOOL}/{VERSION}"


def fetch(url: str, timeout: float) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as reply:
        return reply.read(1 << 20).decode("utf-8", errors="replace")


# ── GeoIP ─────────────────────────────────────────────────────────

def geo_ip(ip: str) -> Dict[str, str]:
    """Location and network of a public address, {} when nobody answers."""
    try:
        data = json.loads(fetch(f"https://ipapi.co/{ip}/json/", 8))
        if data.get("country_name"):
            keys = {"Country": "country_name", "Region": "region", "City": "city", "Postal": "postal",
                    "Latitude": "latitude", "Longitude": "longitude", "ISP / Org": "org", "ASN": "asn",
                    "Timezone": "timezone", "Currency": "currency_name"}
            return {k: printable(data.get(v) or "–") for k, v in keys.items()}
    except (OSError, ValueError, AttributeError):
        pass
    try:
        data = json.loads(fetch(f"https://ipwho.is/{ip}", 8))
        if data.get("success"):
            net, zone = data.get("connection") or {}, data.get("timezone") or {}
            return {k: printable(v or "–") for k, v in {
                "Country": data.get("country"), "Region": data.get("region"), "City": data.get("city"),
                "Postal": data.get("postal"), "Latitude": data.get("latitude"), "Longitude": data.get("longitude"),
                "ISP / Org": net.get("org"), "ASN": f"AS{net['asn']}" if net.get("asn") else "",
                "Timezone": zone.get("id")}.items()}
    except (OSError, ValueError, AttributeError):
        pass
    return {}


# ── Reverse DNS ───────────────────────────────────────────────────

NO_PTR = "(no PTR)"


def reverse_dns(ip: str) -> str:
    try:
        return printable(socket.gethostbyaddr(ip)[0])
    except OSError:
        return NO_PTR


def reverse_many(ips: List[str]) -> Dict[str, str]:
    """All names at the same time; a silent name server delays only once."""
    with ThreadPoolExecutor(max_workers=32) as pool:
        return dict(zip(ips, pool.map(reverse_dns, ips)))


# ── WHOIS ─────────────────────────────────────────────────────────

def _whois_ask(server: str, query: str, timeout: float) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.sendall((query + "\r\n").encode("idna" if query.isascii() is False else "ascii"))
        chunks: List[bytes] = []
        while True:
            chunk = s.recv(8192)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    # control characters from a server must not reach the terminal
    return "".join(c if c.isprintable() or c in "\n\t" else " " for c in text.replace("\r", ""))


def _whois_server(tld: str, timeout: float) -> str:
    """The server IANA names for a top-level domain, "" when there is none."""
    for line in _whois_ask("whois.iana.org", tld, timeout).splitlines():
        if line.lower().startswith("whois:"):
            return line.split(":", 1)[1].strip()
    return ""


def whois(target: str, timeout: float = 12) -> Tuple[str, str]:
    """(server, text) for a domain or an address; raises OSError. The registry
    is asked directly, the whois command is not needed."""
    try:
        ipaddress.ip_address(target)
        server = ""
        for line in _whois_ask("whois.iana.org", target, timeout).splitlines():
            if line.lower().startswith(("refer:", "whois:")):
                server = line.split(":", 1)[1].strip()
                break
        if not server:
            raise OSError("no registry is responsible for this address")
        return server, _whois_ask(server, ("n + " if "arin" in server else "") + target, timeout)
    except ValueError:
        pass
    labels = target.lower().rstrip(".").encode("idna").decode("ascii").split(".")
    server = _whois_server(labels[-1], timeout)
    if server:
        text = ""
        # www.example.com belongs to example.com
        for i in range(max(1, len(labels) - 1)):
            name = ".".join(labels[i:])
            query = {"whois.denic.de": "-T dn " + name, "whois.jprs.jp": name + "/e",
                     "whois.verisign-grs.com": "domain " + name}.get(server, name)
            text = _whois_ask(server, query, timeout)
            if re.search(r"(?im)^\s*(registrar|domain name|domain|created|status|nserver|name server|\[domain name\])\W*[:\]].*\S", text) \
                    and not re.search(r"(?i)no match|not found|no entries|status:\s*free|no object", text):
                return server, text
        return server, text
    # some registries have only the successor of WHOIS
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        try:
            data = json.loads(fetch(f"https://rdap.org/domain/{name}", timeout))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            raise OSError(f"RDAP: HTTP {e.code}") from e
        except ValueError as e:
            raise OSError("RDAP: unexpected answer") from e
        lines = [f"Domain Name: {name}", *(f"Status: {x}" for x in data.get("status") or [])]
        names = {"registration": "Creation Date", "last changed": "Updated Date", "expiration": "Expiry Date"}
        lines += [f"{names[e['eventAction']]}: {e.get('eventDate')}" for e in data.get("events") or []
                  if e.get("eventAction") in names]
        for entity in data.get("entities") or []:
            if "registrar" in (entity.get("roles") or []):
                lines += [f"Registrar: {f[3]}" for f in (entity.get("vcardArray") or ["", []])[1] if f[0] == "fn"]
        lines += [f"Name Server: {n.get('ldhName')}" for n in data.get("nameservers") or []]
        return "rdap.org", "\n".join(printable(x) for x in lines)
    raise OSError("not registered, or the registry answers neither WHOIS nor RDAP")


# ── TLS ───────────────────────────────────────────────────────────

def tls_facts(host: str, port: int, timeout: float = 12) -> Dict:
    """Certificate and connection; "problem" says why it is not trusted."""
    problem = ""
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    return {"cert": read_certificate(tls.getpeercert(binary_form=True)), "protocol": tls.version(),
                            "cipher": tls.cipher(), "problem": problem}
        except ssl.SSLCertVerificationError as e:
            problem = e.verify_message or str(e)
    raise OSError(problem)
