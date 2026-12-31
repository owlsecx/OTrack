from .deps import Path, ThreadPoolExecutor, as_completed, datetime, http, ipaddress, os, platform, re, shutil, socket, ssl, subprocess, timezone, urllib
from .constants_app import MAX_PTR, MAX_SWEEP, MAX_THREADS, TOOL, VERSION
from .input_helpers import _http_request_target, _route_target
from .lookups import NO_PTR, geo_ip, reverse_dns, reverse_many, tls_facts, whois
from .network_helpers import _check_port, _get_public_ip, _is_ipv4, _net_type, _print_route_card, _run, _service_name, iter_hosts, local_address, neighbours, network_facts, route_card
from .results import RB, rb_print
from .ui import C, SEP, _err, _head, _hit, _info, _ok, _warn, color, printable


class cancelling_pool(ThreadPoolExecutor):
    """Thread pool that drops the waiting jobs when Ctrl+C is pressed."""

    def __init__(self, workers):
        super().__init__(max_workers=workers)

    def __exit__(self, kind, value, trace):
        self.shutdown(wait=kind is None, cancel_futures=kind is not None)
        return False


# ════════════════════════════════════════════════════════════════
#  MODULE 1 — PUBLIC IP + GEO
# ════════════════════════════════════════════════════════════════

def action_public_ip():
    _head("YOUR PUBLIC IP ADDRESS", C.YELLOW)

    _info("Fetching public IP address …")
    ip, src = _get_public_ip()
    print()

    if ip == "Unreachable":
        _err("Could not reach any IP lookup service.")
        return False
    else:
        _hit("Public IP",   ip,  C.GREEN)
        _hit("Via",         src, C.DIM)
        rdns = reverse_dns(ip)
        _hit("Reverse DNS", rdns, C.CYAN)
        rb_print(f"Public IP   : {ip}")
        rb_print(f"Via         : {src}")
        rb_print(f"Reverse DNS : {rdns}")
        RB.set_data("public_ip",   ip)
        RB.set_data("reverse_dns", rdns)
        RB.set_data("provider",    src)

        # GeoIP
        print()
        _info("Fetching GeoIP information …")
        geo = geo_ip(ip)
        if geo:
            _head("GEO LOCATION", C.CYAN)
            for lbl, val in geo.items():
                _hit(lbl, val, C.WHITE)
                rb_print(f"{lbl:<14}: {val}")
            RB.set_data("geo", geo)
        else:
            _warn("GeoIP service unavailable.")

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 2 — LOCAL SYSTEM INFO
# ════════════════════════════════════════════════════════════════

def action_local_info():
    _head("LOCAL SYSTEM & NETWORK INFO", C.YELLOW)

    # ── System ────────────────────────────────────────────────
    _head("SYSTEM", C.CYAN)
    sys_fields = [
        ("Hostname",  platform.node()),
        ("OS",        f"{platform.system()} {platform.release()}"),
        ("Full Ver",  platform.version()[:60]),
        ("Arch",      platform.machine()),
        ("Processor", (platform.processor() or "–")[:55]),
        ("Python",    platform.python_version()),
        ("User",      os.getenv("USER") or os.getenv("USERNAME") or "–"),
        ("PID",       str(os.getpid())),
        ("Uptime",    _uptime()),
    ]
    for lbl, val in sys_fields:
        _hit(lbl, val, C.WHITE)
        rb_print(f"{lbl:<14}: {val}")

    # ── Network Interfaces ────────────────────────────────────
    _head("NETWORK INTERFACES", C.CYAN)
    iface_out = _run(["ip", "addr", "show"])
    interfaces, servers = {}, []
    if iface_out:
        current = None
        for line in iface_out.splitlines():
            stripped = line.strip()
            if re.match(r"^\d+:", line):
                # Interface line
                iface_match = re.match(r"^\d+:\s+([^:@\s]+)", line)
                current = iface_match.group(1) if iface_match else "?"
                flags   = re.search(r"<([^>]*)>", line)
                # UP alone means enabled; LOWER_UP that a cable or network is there
                state   = "UP" if flags and "LOWER_UP" in flags[1].split(",") else "DOWN"
                s_col   = C.GREEN if state == "UP" else C.RED
                print()
                print(f"  {color(current, C.WHITE + C.BOLD)}  "
                      f"{color(f'[{state}]', s_col)}")
                rb_print(f"\n  [{state}] {current}")
                interfaces[current] = {"state": state, "mac": "", "addresses": []}
            elif "inet " in stripped:
                ip_cidr = stripped.split()[1]
                ip_only = ip_cidr.split("/")[0]
                rdns    = reverse_dns(ip_only)
                _hit("  IPv4",   ip_cidr, C.GREEN)
                interfaces[current]["addresses"].append(ip_cidr)
                _hit("  PTR",    rdns,    C.DIM)
                rb_print(f"    IPv4: {ip_cidr}   PTR: {rdns}")
            elif "inet6" in stripped:
                ip6 = stripped.split()[1]
                _hit("  IPv6", ip6, C.BLUE)
                interfaces[current]["addresses"].append(ip6)
                rb_print(f"    IPv6: {ip6}")
            elif "link/" in stripped:
                parts = stripped.split()
                mac   = parts[1] if len(parts) > 1 else "–"
                _hit("  MAC", mac, C.MAGENTA)
                interfaces[current]["mac"] = mac
                rb_print(f"    MAC : {mac}")
    else:
        _warn("ip command not available — trying fallback.")
        try:
            addrs = socket.getaddrinfo(socket.gethostname(), None)
            ips   = sorted({a[4][0] for a in addrs if ":" not in a[4][0]})
            for ip in ips:
                _hit(ip, reverse_dns(ip), C.GREEN)
        except Exception:
            _err("Could not enumerate local interfaces.")

    # ── Routing Table ─────────────────────────────────────────
    _head("ROUTING TABLE", C.CYAN)
    gw = _run(["ip", "route", "show"])
    if gw:
        for line in gw.splitlines()[:12]:
            _hit("Route", line.strip(), C.WHITE)
            rb_print(f"Route: {line.strip()}")
    else:
        gw = _run(["netstat", "-nr"])
        if gw:
            for line in gw.splitlines()[1:8]:
                _hit("Route", line.strip()[:65], C.WHITE)

    # ── DNS Servers ───────────────────────────────────────────
    _head("DNS SERVERS", C.CYAN)
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        for line in resolv.read_text(errors="ignore").splitlines():
            ls = line.strip()
            if ls.startswith("nameserver"):
                parts = ls.split()
                if len(parts) >= 2:
                    _hit("Nameserver", parts[1], C.CYAN)
                    rb_print(f"Nameserver: {parts[1]}")
                    servers.append(parts[1])
            elif ls.startswith("search"):
                _hit("Search",    " ".join(ls.split()[1:]), C.DIM)
            elif ls.startswith("domain"):
                _hit("Domain",    " ".join(ls.split()[1:]), C.DIM)
            elif ls.startswith("options"):
                _hit("Options",   " ".join(ls.split()[1:]), C.DIM)
    else:
        _info("resolv.conf not found.")

    # ── ARP Table ─────────────────────────────────────────────
    _head("ARP TABLE", C.CYAN)
    table = neighbours()
    for address, mac, iface, state in table[:40]:
        _hit(address, f"{mac}  {iface}  {state}", C.CYAN)
        rb_print(f"ARP: {address} → {mac}  {iface}  {state}")
    if not table:
        _info("No neighbours known.")
    RB.set_data("system", dict(sys_fields))
    RB.set_data("interfaces", interfaces)
    RB.set_data("routes", gw.splitlines())
    RB.set_data("nameservers", servers)
    RB.set_data("neighbours", [dict(zip(("address", "mac", "interface", "state"), x)) for x in table])
    return True


def _uptime() -> str:
    return _run(["uptime", "-p"]) or "–"


# ════════════════════════════════════════════════════════════════
#  MODULE 3 — DNS LOOKUP (A/AAAA/MX/NS/TXT/CNAME/SOA)
# ════════════════════════════════════════════════════════════════

def action_dns(host):
    _head("DNS LOOKUP", C.YELLOW)


    print()
    _info(f"Resolving  {color(host, C.WHITE)} …")
    rb_print(f"\nTarget : {host}")

    # ── A / AAAA ──────────────────────────────────────────────
    _head("A  /  AAAA  RECORDS", C.CYAN)
    ips4, ips6, problem = [], [], ""
    try:
        results = socket.getaddrinfo(host, None)
        ips4 = sorted({r[4][0] for r in results if r[0] == socket.AF_INET})
        ips6 = sorted({r[4][0] for r in results if r[0] == socket.AF_INET6})
    except (OSError, UnicodeError) as e:
        problem = getattr(e, "strerror", None) or str(e)
        _info(f"No address: {problem}")
        rb_print(f"A/AAAA : none ({problem})")
    for ip in ips4:
        _hit("A    ", ip, C.GREEN)
        rb_print(f"A     : {ip}")
    for ip in ips6:
        _hit("AAAA ", ip, C.BLUE)
        rb_print(f"AAAA  : {ip}")
    RB.set_data("target",       host)
    RB.set_data("a_records",    ips4)
    RB.set_data("aaaa_records", ips6)

    # ── PTR ───────────────────────────────────────────────────
    if ips4:
        _head("REVERSE DNS  (PTR)", C.CYAN)
        for ip, rdns in reverse_many(ips4[:8]).items():
            _hit(ip, rdns, C.DIM)
            rb_print(f"PTR   {ip:<18}: {rdns}")

    # ── Additional record types via dig ──────────────────────
    tool = "dig" if shutil.which("dig") else "host" if shutil.which("host") else ""
    if not tool:
        _warn("Neither dig nor host is installed: no other record types (package dnsutils)")
    found_any = bool(ips4 or ips6)

    for rtype, col_ in [("MX",    C.ORANGE),
                         ("NS",    C.CYAN),
                         ("TXT",   C.DIM),
                         ("CNAME", C.MAGENTA),
                         ("SOA",   C.YELLOW)]:
        if tool == "dig":
            recs = _run(["dig", "+short", "+time=3", "+tries=2", rtype, host])
            # messages about a failed question start with a semicolon
            lines = [printable(l.strip()) for l in recs.splitlines() if l.strip() and not l.startswith(";")]
        elif tool:
            recs = _run(["host", "-t", rtype, host])
            lines = [printable(l.strip()) for l in recs.splitlines()
                     if l.startswith(host) and not re.search(r"has no |not found", l)]
        else:
            break
        if not lines:
            continue
        found_any = True
        _head(f"{rtype} RECORDS", C.CYAN)
        for line in lines:
            _hit(rtype, line, col_)
            rb_print(f"{rtype:<8}: {line}")
        RB.set_data(rtype.lower(), lines)
    if not found_any:
        _err(f"No records found for {host}")
        return False

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 4 — TCP PORT SCANNER  (multi-threaded)
# ════════════════════════════════════════════════════════════════

def action_ports(host, ports, timeout=1.5):
    _head("TCP PORT SCANNER", C.YELLOW)

    threads = min(MAX_THREADS, len(ports), 200)

    print()
    _info(
        f"Scanning {color(str(len(ports)), C.WHITE)} port(s) on "
        f"{color(host, C.WHITE)}  "
        f"[threads={threads}, timeout={timeout}s]"
    )
    print()
    rb_print(f"Target  : {host}")
    rb_print(f"Ports   : {len(ports)}   Timeout: {timeout}s   Threads: {threads}")
    rb_print("")

    results = []
    try:
        socket.getaddrinfo(host, None)
    except OSError as e:
        _err(f"Cannot resolve: {host} ({e.strerror})")
        return False
    with cancelling_pool(threads) as ex:
        fts = {ex.submit(_check_port, host, p, timeout): p for p in ports}
        for future in as_completed(fts):
            port, status = future.result()
            results.append((port, status))
            if status == "OPEN":
                svc = _service_name(port)
                print(
                    f"  {color('[ OPEN ]', C.GREEN + C.BOLD)}  "
                    f"{color(str(port).rjust(5), C.CYAN)}  "
                    f"{color(f'/{svc}', C.MAGENTA)}"
                )
                rb_print(f"[ OPEN ]  {str(port).rjust(5)}  /{svc}")

    # Sort and print non-open results
    results.sort(key=lambda x: x[0])
    open_n, closed_n, timeout_n, error_n = 0, 0, 0, 0

    for port, status in results:
        svc = _service_name(port)
        if status == "OPEN":
            open_n += 1
        elif status == "TIMEOUT":
            timeout_n += 1
            print(
                f"  {color('[TIMEOUT]', C.YELLOW)}  "
                f"{color(str(port).rjust(5), C.CYAN)}  "
                f"{color(f'/{svc}', C.DIM)}"
            )
            rb_print(f"[TIMEOUT]  {str(port).rjust(5)}  /{svc}")
        elif status == "CLOSED":
            closed_n += 1
        elif status == "ERROR":
            error_n += 1

    print()
    print(SEP)
    _ok(
        f"Open: {color(str(open_n), C.GREEN)}  "
        f"Closed: {color(str(closed_n), C.DIM)}  "
        f"Timeout: {color(str(timeout_n), C.YELLOW)}  "
        f"Error: {color(str(error_n), C.RED)}"
    )
    rb_print(
        f"\nSummary → Open: {open_n}  Closed: {closed_n}  "
        f"Timeout: {timeout_n}  Error: {error_n}"
    )

    open_ports = [p for p, s in results if s == "OPEN"]
    RB.set_data("target",        host)
    RB.set_data("open_ports",    open_ports)
    RB.set_data("closed_count",  closed_n)
    RB.set_data("timeout_count", timeout_n)
    RB.set_data("error_count",   error_n)

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 5 — REVERSE DNS
# ════════════════════════════════════════════════════════════════

def action_rdns(raw):
    _head("REVERSE DNS LOOKUP", C.YELLOW)

    try:
        ips, truncated = iter_hosts(raw, MAX_PTR)
    except ValueError:
        _err(f"Invalid IP or CIDR: {raw}")
        return False
    if not ips:
        _err(f"Invalid IP or CIDR: {raw}")
        return False

    print()
    if truncated:
        _warn(f"Stopped at {MAX_PTR} addresses.")
    _info(f"Resolving PTR for {color(str(len(ips)), C.WHITE)} IP(s) …")
    print()
    rb_print(f"Input : {raw}  ({len(ips)} hosts)")
    rb_print("")

    resolved = 0
    ptr_data = {}

    for ip, rdns in reverse_many(ips).items():
        has   = rdns != NO_PTR
        rcol  = C.GREEN if has else C.DIM
        print(f"  {color(ip.ljust(20), C.CYAN)}{color(rdns, rcol)}")
        rb_print(f"  {ip:<20}{rdns}")
        if has:
            resolved += 1
            ptr_data[ip] = rdns

    print()
    print(SEP)
    _ok(f"Resolved: {color(str(resolved), C.GREEN)} / {len(ips)}")
    rb_print(f"\nResolved: {resolved} / {len(ips)}")
    RB.set_data("resolved_count", resolved)
    RB.set_data("total",          len(ips))
    RB.set_data("ptr_records",    ptr_data)

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 6 — TRACEROUTE
# ════════════════════════════════════════════════════════════════

def action_trace(host, max_hops=20):
    _head("TRACEROUTE", C.YELLOW)

    print()
    _info(f"Tracing route to  {color(host, C.WHITE)}  (max {max_hops} hops) …")
    print()
    rb_print(f"Traceroute → {host}  (max hops: {max_hops})\n")

    is_win = platform.system() == "Windows"
    cmd    = (["tracert", "-d", "-h", str(max_hops), host]
               if is_win
               else ["traceroute", "-n", "-m", str(max_hops), host])

    proc = None
    trace_lines = []
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for line in proc.stdout:
            line = line.rstrip()
            if not line:
                continue
            trace_lines.append(line)
            # Colorize tokens
            colored = ""
            for token in line.split():
                if _is_ipv4(token):
                    colored += color(token, C.CYAN) + " "
                elif re.match(r"^\d+\.\d+", token):   # ms timing
                    colored += color(token, C.GREEN) + " "
                elif token == "*":
                    colored += color("*", C.DIM) + " "
                elif token.isdigit():
                    colored += color(token, C.YELLOW) + " "
                else:
                    colored += color(token, C.WHITE) + " "
            print(f"  {colored}", flush=True)
            rb_print(f"  {line}")
        proc.wait()

    except FileNotFoundError:
        _err("The traceroute command is not installed (package traceroute).")
        return False
    except KeyboardInterrupt:
        if proc is not None:
            proc.terminate()
        print()
        _warn("Traceroute interrupted.")
    except Exception as e:
        _err(f"Traceroute error: {e}")

    if trace_lines:
        card = route_card(trace_lines, _route_target(host))
        _print_route_card(card)
        RB.set_data("target", host)
        RB.set_data("hops", trace_lines)
        RB.set_data("route_card", card)

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 7 — FULL NETWORK IDENTITY
# ════════════════════════════════════════════════════════════════

def action_myinfo():
    _head("FULL NETWORK IDENTITY", C.YELLOW)

    # Local
    _head("LOCAL", C.CYAN)
    hostname = socket.gethostname()
    _hit("Hostname", hostname,                           C.WHITE)
    _hit("OS",       f"{platform.system()} {platform.release()}")
    _hit("Arch",     platform.machine())
    _hit("Python",   platform.python_version())
    rb_print(f"Hostname : {hostname}")
    rb_print(f"OS       : {platform.system()} {platform.release()}")

    local_ip = local_address()
    if local_ip:
        rdns_l = reverse_dns(local_ip)
        _hit("Local IP",  local_ip, C.GREEN)
        _hit("Local PTR", rdns_l,   C.DIM)
        rb_print(f"Local IP : {local_ip}   PTR: {rdns_l}")
    else:
        _warn("No network: this machine has no address for the outside.")
    RB.set_data("hostname", hostname)
    RB.set_data("local_ip", local_ip)

    # Public
    _head("PUBLIC", C.CYAN)
    _info("Fetching public IP …")
    pub_ip, src = _get_public_ip()
    if pub_ip != "Unreachable":
        _hit("Public IP",  pub_ip, C.GREEN)
        _hit("Via",        src,    C.DIM)
        rdns_p = reverse_dns(pub_ip)
        _hit("Public PTR", rdns_p, C.DIM)
        rb_print(f"Public IP: {pub_ip}   PTR: {rdns_p}")

        _info("Fetching GeoIP …")
        geo = geo_ip(pub_ip)
        for lbl in ("Country", "City", "ISP / Org", "Timezone"):
            if geo.get(lbl):
                _hit(lbl, geo[lbl], C.CYAN)
                rb_print(f"{lbl:<10}: {geo[lbl]}")
        RB.set_data("public_ip", pub_ip)
        RB.set_data("geo", geo)
    else:
        _warn("Could not determine public IP.")

    # DNS
    _head("DNS SERVERS", C.CYAN)
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        for line in resolv.read_text(errors="ignore").splitlines():
            if line.strip().startswith("nameserver"):
                parts = line.split()
                if len(parts) >= 2:
                    _hit("Nameserver", parts[1], C.CYAN)
                    rb_print(f"Nameserver: {parts[1]}")

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 8 — PING HOST
# ════════════════════════════════════════════════════════════════

def action_ping(host, count=4):
    _head("PING HOST", C.YELLOW)

    print()
    _info(f"Pinging  {color(host, C.WHITE)}  × {count} …")
    print()
    rb_print(f"Ping: {host}   count={count}\n")

    is_win = platform.system() == "Windows"
    cmd    = (["ping", "-n", str(count), host]
               if is_win
               else ["ping", "-c", str(count), host])

    proc = None
    lines = []
    lines = []
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for line in proc.stdout:
            line = printable(line.rstrip())
            if not line:
                continue
            lines.append(line)
            lower = line.lower()
            if "time=" in lower or "time<" in lower:
                col_ = C.GREEN
            elif "request timeout" in lower or "100% packet loss" in lower:
                col_ = C.RED
            elif "min/avg/max" in lower or "minimum" in lower:
                col_ = C.CYAN
            elif "transmitted" in lower or "packets" in lower:
                col_ = C.YELLOW
            elif "unreachable" in lower or "failed" in lower:
                col_ = C.RED
            else:
                col_ = C.WHITE
            print(f"  {color(line, col_)}", flush=True)
            rb_print(f"  {line}")
        proc.wait()

    except FileNotFoundError:
        _err("The ping command is not installed (package iputils-ping).")
        return False
    except KeyboardInterrupt:
        if proc is not None:
            proc.terminate()
        _warn("Ping interrupted.")

    text   = "\n".join(lines)
    counts = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", text)
    times  = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)", text)
    RB.set_data("target", host)
    if counts:
        RB.set_data("sent", int(counts[1]))
        RB.set_data("received", int(counts[2]))
    if times:
        RB.set_data("rtt_ms", dict(zip(("min", "avg", "max"), map(float, times.groups()))))
    if not counts or not int(counts[2]):
        _warn("No answer.")
        return False
    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 9 — SSL / TLS CERTIFICATE INSPECTOR
# ════════════════════════════════════════════════════════════════

def action_ssl(host, port=443):
    _head("SSL / TLS CERTIFICATE INSPECTOR", C.YELLOW)

    print()
    _info(f"Connecting to  {color(host, C.WHITE)} : {color(str(port), C.CYAN)} …")
    print()
    rb_print(f"SSL Check: {host}:{port}\n")

    try:
        facts = tls_facts(host, port)
    except ConnectionRefusedError:
        _err(f"Connection refused on port {port}.")
        return False
    except socket.timeout:
        _err("Connection timed out.")
        return False
    except (OSError, ValueError, IndexError) as e:
        _err(f"No TLS certificate: {getattr(e, 'reason', None) or getattr(e, 'strerror', None) or e}")
        return False

    cert, cipher = facts["cert"], facts["cipher"]
    days_left = (cert["not_after"] - datetime.now(timezone.utc)).days
    _head("CERTIFICATE", C.CYAN)
    cert_fields = [
        ("Common Name",  cert["subject"].get("CN", "–")),
        ("Organization", cert["subject"].get("O",  "–")),
        ("Country",      cert["subject"].get("C",  "–")),
        ("Issued By",    cert["issuer"].get("CN",  "–")),
        ("Issuer Org",   cert["issuer"].get("O",   "–")),
        ("Serial #",     cert["serial"]),
        ("Public Key",   cert["key"]),
        ("Signature",    cert["signature"]),
        ("Not Before",   cert["not_before"].strftime("%Y-%m-%d %H:%M UTC")),
        ("Not After",    cert["not_after"].strftime("%Y-%m-%d %H:%M UTC")),
    ]
    for lbl, val in cert_fields:
        _hit(lbl, val, C.WHITE)
        rb_print(f"{lbl:<14}: {val}")
    _hit("Days to Expiry", str(days_left), C.GREEN if days_left > 30 else C.YELLOW if days_left > 7 else C.RED)
    rb_print(f"Days to Expiry: {days_left}")
    trust = facts["problem"] or "valid, issued by a known authority"
    _hit("Trust", trust, C.RED if facts["problem"] else C.GREEN)
    rb_print(f"Trust         : {trust}")

    _head("TLS CONNECTION", C.CYAN)
    for lbl, val in (("Protocol", facts["protocol"] or "–"), ("Cipher", cipher[0] if cipher else "–"),
                     ("Key Bits", str(cipher[2]) if cipher else "–")):
        _hit(lbl, val, C.WHITE)
        rb_print(f"{lbl:<14}: {val}")
    if cert["san"]:
        _head("SUBJECT ALT NAMES", C.CYAN)
        for name in cert["san"]:
            _hit("  " + name.split(":", 1)[0], name.split(":", 1)[1], C.DIM)
            rb_print(f"  SAN {name}")
    RB.set_data("host",     host)
    RB.set_data("protocol", facts["protocol"])
    RB.set_data("cipher",   cipher[0] if cipher else None)
    RB.set_data("sans",     [n.split(":", 1)[1] for n in cert["san"]])
    RB.set_data("cert",     dict(cert_fields))
    RB.set_data("days_left", days_left)
    RB.set_data("trusted",  not facts["problem"])
    RB.set_data("problem",  facts["problem"])
    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 10 — HTTP HEADER INSPECTOR
# ════════════════════════════════════════════════════════════════

_SEC_HEADERS = {
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
}

def _open_page(host, port, path, scheme, trusted=True):
    """(connection, response, certificate is trusted). HEAD first; some
    servers know only GET."""
    for method in ("HEAD", "GET"):
        while True:
            if scheme == "https":
                ctx = ssl.create_default_context()
                if not trusted:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=12)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=12)
            try:
                conn.request(method, path, headers={
                    "User-Agent": f"{TOOL}/{VERSION}",
                    "Accept":     "*/*",
                    "Connection": "close",
                })
                resp = conn.getresponse()
                break
            except ssl.SSLCertVerificationError:
                conn.close()
                trusted = False
        if method == "GET" or resp.status not in (400, 403, 404, 405, 501):
            break
        conn.close()
    return conn, resp, trusted


def action_http_headers(raw):
    _head("HTTP HEADER INSPECTOR", C.YELLOW)

    try:
        url, host, port, path, scheme = _http_request_target(raw)
    except ValueError as e:
        _err(str(e))
        return False

    print()
    _info(f"Asking  {color(url, C.WHITE)} …")
    print()
    rb_print(f"URL: {url}\n")
    conn = None
    try:
        trusted = True
        for _ in range(6):
            conn, resp, trusted = _open_page(host, port, path, scheme, trusted)
            place = resp.getheader("Location")
            if resp.status not in (301, 302, 303, 307, 308) or not place:
                break
            # the headers that protect a visitor are those of the last page
            conn.close()
            url, host, port, path, scheme = _http_request_target(urllib.parse.urljoin(url, place))
            _info(f"{resp.status} → {color(printable(url), C.WHITE)}")
            rb_print(f"Redirect {resp.status}: {printable(url)}")
        else:
            raise ValueError("more than 5 redirects")
        if not trusted:
            _warn("The certificate of this site is not trusted.")
            rb_print("Certificate: not trusted")
        # Status
        _head("RESPONSE STATUS", C.CYAN)
        s_col = (C.GREEN  if resp.status < 300 else
                 C.YELLOW if resp.status < 400 else C.RED)
        _hit("Status Code", str(resp.status), s_col)
        _hit("Reason",      printable(resp.reason or "–"), C.WHITE)
        rb_print(f"Status: {resp.status} {printable(resp.reason)}")

        # Headers
        _head("ALL HEADERS", C.CYAN)
        headers_dict = {}
        for hdr, val in resp.getheaders():
            hdr, val = printable(hdr), printable(val)
            hdr_l = hdr.lower()
            col_  = C.LIME if hdr_l in _SEC_HEADERS else C.WHITE
            _hit(hdr, val[:80], col_)
            rb_print(f"{hdr}: {val}")
            headers_dict[hdr] = f"{headers_dict[hdr]}, {val}" if hdr in headers_dict else val

        # Security assessment
        _head("SECURITY HEADERS ASSESSMENT", C.CYAN)
        present, missing = [], []
        for sh in sorted(_SEC_HEADERS):
            if any(h.lower() == sh for h in headers_dict):
                _ok(color(sh, C.LIME))
                present.append(sh)
            else:
                _warn(f"Missing → {color(sh, C.RED)}")
                missing.append(sh)

        score = int((len(present) / len(_SEC_HEADERS)) * 100)
        scol  = C.GREEN if score >= 75 else C.YELLOW if score >= 50 else C.RED
        print()
        _hit("Security Score", f"{score}%  ({len(present)}/{len(_SEC_HEADERS)} headers)", scol)
        rb_print(f"\nSecurity Score: {score}%  ({len(present)}/{len(_SEC_HEADERS)})")

        RB.set_data("url",          url)
        RB.set_data("status",       resp.status)
        RB.set_data("headers",      headers_dict)
        RB.set_data("sec_present",  present)
        RB.set_data("sec_missing",  missing)
        RB.set_data("sec_score",    score)

    except (OSError, ValueError, http.client.HTTPException) as e:
        _err(f"HTTP error: {e or type(e).__name__}")
        return False
    finally:
        if conn is not None:
            conn.close()

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 11 — WHOIS LOOKUP
# ════════════════════════════════════════════════════════════════

_WHOIS_IMPORTANT = {
    "domain name", "registrar", "creation date", "updated date",
    "registry expiry date", "expiry date", "name server", "dnssec",
    "registrant", "admin", "tech", "status", "netname", "netrange",
    "country", "orgname", "org-name", "inetnum", "inet6num",
    "organization", "address", "phone", "email",
}

def action_whois(target):
    _head("WHOIS LOOKUP", C.YELLOW)

    print()
    _info(f"Running WHOIS for  {color(target, C.WHITE)} …")
    print()
    rb_print(f"WHOIS: {target}\n")

    try:
        server, result = whois(target)
    except (OSError, UnicodeError) as e:
        _err(f"WHOIS: {e}")
        return False
    _hit("Asked", server, C.DIM)
    rb_print(f"Server: {server}\n")
    for line in result.splitlines():
        ls = line.strip()
        if not ls or ls.startswith("%") or ls.startswith("#"):
            continue
        key = ls.split(":")[0].strip().lower()
        if any(k in key for k in _WHOIS_IMPORTANT):
            col_ = C.CYAN
        elif ":" in ls:
            col_ = C.WHITE
        else:
            col_ = C.DIM
        print(f"  {color(ls, col_)}")
        rb_print(f"  {ls}")

    RB.set_data("target",    target)
    RB.set_data("server",    server)
    RB.set_data("raw_whois", result)

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 12 — SUBNET / CIDR CALCULATOR
# ════════════════════════════════════════════════════════════════

def action_subnet(raw):
    _head("SUBNET / CIDR CALCULATOR", C.YELLOW)

    rb_print(f"Input: {raw}\n")

    try:
        facts = network_facts(raw)
    except ValueError as e:
        _err(f"Invalid CIDR: {e}")
        return False

    net     = facts["net"]
    is_v6   = facts["is_v6"]
    n_hosts = facts["usable"]

    _head("NETWORK INFORMATION", C.CYAN)
    fields = [
        ("Network Address", str(net.network_address)),
        ("Broadcast Addr",  str(net.broadcast_address) if not is_v6 else "N/A (IPv6)"),
        ("Subnet Mask",     str(net.netmask) if not is_v6 else f"/{net.prefixlen}"),
        ("Prefix Length",   f"/{net.prefixlen}"),
        ("Total Addresses", f"{net.num_addresses:,}"),
        ("Usable Hosts",    f"{n_hosts:,}"),
        ("IP Version",      f"IPv{net.version}"),
        ("Address Type",    _net_type(net)),
        ("First Host",      facts["first"]),
        ("Last Host",       facts["last"]),
    ]

    for lbl, val in fields:
        _hit(lbl, val, C.WHITE)
        rb_print(f"{lbl:<20}: {val}")

    # Binary notation for IPv4
    if not is_v6 and net.prefixlen <= 32:
        _head("BINARY NOTATION", C.CYAN)
        na_bin  = ".".join(f"{int(o):08b}" for o in
                            str(net.network_address).split("."))
        msk_bin = ".".join(f"{int(o):08b}" for o in
                            str(net.netmask).split("."))
        _hit("Network (bin)",  na_bin,  C.DIM)
        _hit("Netmask (bin)",  msk_bin, C.DIM)
        rb_print(f"Network (bin) : {na_bin}")
        rb_print(f"Netmask (bin) : {msk_bin}")

    # Sub-subnetting
    if net.prefixlen <= 28:
        new_prefix = net.prefixlen + 2
        _head(f"SUBNETS  (split into /{new_prefix})", C.CYAN)
        for i, subnet in enumerate(net.subnets(new_prefix=new_prefix)):
            if i >= 8:
                _info("… (truncated at 8 subnets)")
                break
            sub_hosts = network_facts(str(subnet))["usable"]
            _hit(f"  Subnet {i+1}", f"{subnet}  ({sub_hosts:,} usable hosts)", C.CYAN)
            rb_print(f"  Subnet {i+1}: {subnet}  ({sub_hosts} usable)")

    RB.set_data("network",      str(net))
    RB.set_data("prefix",       net.prefixlen)
    RB.set_data("usable_hosts", n_hosts)
    RB.set_data("type",         _net_type(net))

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 13 — BANNER GRAB
# ════════════════════════════════════════════════════════════════

_BANNER_HINTS = [
    ("openssh",     "SSH Server",  "OpenSSH"),
    ("dropbear",    "SSH Server",  "Dropbear SSH"),
    ("apache",      "Web Server",  "Apache HTTPD"),
    ("nginx",       "Web Server",  "nginx"),
    ("iis",         "Web Server",  "Microsoft IIS"),
    ("lighttpd",    "Web Server",  "lighttpd"),
    ("caddy",       "Web Server",  "Caddy"),
    ("vsftpd",      "FTP Server",  "vsftpd"),
    ("proftpd",     "FTP Server",  "ProFTPD"),
    ("pure-ftpd",   "FTP Server",  "Pure-FTPd"),
    ("postfix",     "SMTP",        "Postfix"),
    ("exim",        "SMTP",        "Exim"),
    ("sendmail",    "SMTP",        "Sendmail"),
    ("dovecot",     "IMAP/POP3",   "Dovecot"),
    ("courier",     "IMAP/POP3",   "Courier"),
    ("mysql",       "Database",    "MySQL"),
    ("postgresql",  "Database",    "PostgreSQL"),
    ("mongodb",     "Database",    "MongoDB"),
    ("redis",       "Cache/DB",    "Redis"),
    ("openssl",     "TLS Library", "OpenSSL"),
    ("ubuntu",      "OS Hint",     "Ubuntu Linux"),
    ("debian",      "OS Hint",     "Debian Linux"),
    ("centos",      "OS Hint",     "CentOS Linux"),
    ("fedora",      "OS Hint",     "Fedora Linux"),
    ("windows",     "OS Hint",     "Windows Server"),
]

def action_banner_grab(host, port=22):
    _head("SERVICE BANNER GRAB", C.YELLOW)

    print()
    _info(f"Connecting to  {color(host, C.WHITE)} : {color(str(port), C.CYAN)} …")
    print()
    rb_print(f"Banner grab: {host}:{port}\n")

    try:
        s = socket.create_connection((host, port), timeout=10)
        if port in (443, 465, 636, 853, 990, 993, 995, 8443):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        s.settimeout(5)
        banner_data = b""
        try:
            if port in (80, 8080, 8000, 443, 8443):
                s.sendall(
                    b"HEAD / HTTP/1.1\r\nHost: " +
                    host.encode() +
                    b"\r\nConnection: close\r\n\r\n"
                )
            elif port in (21, 22, 25, 110, 143, 389, 465, 587, 993, 995, 3306):
                pass  # receive greeting only
            else:
                s.sendall(b"\r\n")
            while len(banner_data) <= 8192:
                chunk = s.recv(2048)
                if not chunk:
                    break
                banner_data += chunk
                s.settimeout(1.5)       # the rest, if any, follows at once
        except OSError:
            pass
        finally:
            s.close()

        if banner_data:
            _head("RAW BANNER", C.CYAN)
            decoded = "\n".join(printable(x) for x in banner_data.decode("utf-8", errors="replace").splitlines())
            shown = 0
            for line in decoded.splitlines()[:40]:
                if line.strip():
                    print(f"  {color(line[:100], C.WHITE)}")
                    rb_print(f"  {line[:100]}")
                    shown += 1
            if shown == 0:
                hex_preview = banner_data[:64].hex()
                _info(f"Binary data — hex: {hex_preview}")

            # Fingerprint
            _head("FINGERPRINT", C.CYAN)
            lower   = decoded.lower()
            found   = []
            for sig, category, name in _BANNER_HINTS:
                if re.search(rf"\b{re.escape(sig)}", lower):
                    _hit(category, name, C.CYAN)
                    rb_print(f"  {category}: {name}")
                    found.append({"category": category, "name": name})
            if not found:
                _info("No known fingerprints matched.")
            RB.set_data("banner",   decoded[:2000])
            RB.set_data("hints",    found)
        else:
            _warn("Port is open but returned no banner data.")
        RB.set_data("target", host)
        RB.set_data("port", port)

    except socket.timeout:
        _err("Connection timed out.")
        return False
    except ConnectionRefusedError:
        _err(f"Port {port} is closed / refused.")
        return False
    except OSError as e:
        _err(f"Error: {e}")
        return False

    return True


# ════════════════════════════════════════════════════════════════
#  MODULE 14 — PING SWEEP
# ════════════════════════════════════════════════════════════════

def action_ping_sweep(raw):
    _head("PING SWEEP", C.YELLOW)


    try:
        hosts, truncated = iter_hosts(raw, MAX_SWEEP)
        net = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError as e:
        _err(f"Invalid CIDR: {e}")
        return False
    if not hosts:
        _err(f"Invalid CIDR: {raw}")
        return False
    if truncated:
        _warn(f"Stopped at {MAX_SWEEP} hosts.")

    _info(f"Sweeping {color(str(len(hosts)), C.WHITE)} hosts in  "
          f"{color(str(net), C.CYAN)} …")
    print()
    rb_print(f"Ping sweep: {net}  ({len(hosts)} hosts)\n")

    if not shutil.which("ping"):
        _err("The ping command is not installed (package iputils-ping).")
        return False

    def _ping_one(ip_str):
        try:
            return subprocess.run(["ping", "-c", "1", "-W", "1", ip_str], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=3).returncode == 0
        except subprocess.TimeoutExpired:
            return False

    with cancelling_pool(50) as ex:
        alive = list(ex.map(_ping_one, hosts))
    up_hosts = [h for h, up in zip(hosts, alive) if up]
    for ip_str, rdns in reverse_many(up_hosts).items():
        print(f"  {color('[UP]', C.GREEN + C.BOLD)}  "
              f"{color(ip_str.ljust(18), C.CYAN)}"
              f"{color(rdns, C.DIM)}")
        rb_print(f"[UP]  {ip_str:<18}{rdns}")
    print()
    print(SEP)
    _ok(f"Hosts up: {color(str(len(up_hosts)), C.GREEN)} / {len(hosts)}")
    rb_print(f"\nHosts up: {len(up_hosts)} / {len(hosts)}")
    RB.set_data("subnet",    str(net))
    RB.set_data("up_hosts",  up_hosts)
    RB.set_data("total",     len(hosts))

    return True
