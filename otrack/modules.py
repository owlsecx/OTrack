

from .deps import Path, ThreadPoolExecutor, as_completed, datetime, http, ipaddress, os, platform, re, socket, ssl, subprocess
from .banner import banner
from .constants_app import MAX_PORTS, MAX_PTR, MAX_SWEEP, MAX_THREADS, TOOL, VERSION
from .input_helpers import _ask, _back, _clean_port, _clean_target, _host_from_input, _http_request_target, _parse_ports, _route_target, _valid_host
from .network_helpers import _check_port, _geo_ip, _get_public_ip, _is_ipv4, _net_type, _print_route_card, _reverse_dns, _run, _service_name, iter_hosts, network_facts, route_card
from .results import RB, rb_print
from .save_dialog import _pause_save
from .ui import C, SEP, _err, _head, _hit, _info, _ok, _warn, color

# ════════════════════════════════════════════════════════════════
#  MODULE 1 — PUBLIC IP + GEO
# ════════════════════════════════════════════════════════════════

def action_public_ip():
    RB.clear()
    RB.set_module("public_ip")
    banner()
    _head("YOUR PUBLIC IP ADDRESS", C.YELLOW)

    _info("Fetching public IP address …")
    ip, src = _get_public_ip()
    print()

    if ip == "Unreachable":
        _err("Could not reach any IP lookup service.")
        rb_print("Public IP : UNREACHABLE")
    else:
        _hit("Public IP",   ip,  C.GREEN)
        _hit("Via",         src, C.DIM)
        rdns = _reverse_dns(ip)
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
        geo = _geo_ip(ip)
        if geo and "country_name" in geo:
            _head("GEO LOCATION", C.CYAN)
            geo_fields = [
                ("Country",   geo.get("country_name", "–")),
                ("Region",    geo.get("region",        "–")),
                ("City",      geo.get("city",          "–")),
                ("Postal",    geo.get("postal",        "–")),
                ("Latitude",  str(geo.get("latitude",  "–"))),
                ("Longitude", str(geo.get("longitude", "–"))),
                ("ISP / Org", geo.get("org",           "–")),
                ("ASN",       geo.get("asn",           "–")),
                ("Timezone",  geo.get("timezone",      "–")),
                ("Currency",  geo.get("currency_name", "–")),
            ]
            for lbl, val in geo_fields:
                _hit(lbl, val, C.WHITE)
                rb_print(f"{lbl:<14}: {val}")
            RB.set_data("geo", dict(geo_fields))
        else:
            _warn("GeoIP service unavailable.")

    print()
    print(SEP)
    _pause_save("public_ip")


# ════════════════════════════════════════════════════════════════
#  MODULE 2 — LOCAL SYSTEM INFO
# ════════════════════════════════════════════════════════════════

def action_local_info():
    RB.clear()
    RB.set_module("local_info")
    banner()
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
    if iface_out:
        current = None
        for line in iface_out.splitlines():
            stripped = line.strip()
            if re.match(r"^\d+:", line):
                # Interface line
                iface_match = re.match(r"^\d+:\s+(\S+):", line)
                current = iface_match.group(1) if iface_match else "?"
                state   = "UP" if "UP" in line else "DOWN"
                s_col   = C.GREEN if state == "UP" else C.RED
                print()
                print(f"  {color(current, C.WHITE + C.BOLD)}  "
                      f"{color(f'[{state}]', s_col)}")
                rb_print(f"\n  [{state}] {current}")
            elif "inet " in stripped:
                ip_cidr = stripped.split()[1]
                ip_only = ip_cidr.split("/")[0]
                rdns    = _reverse_dns(ip_only)
                _hit("  IPv4",   ip_cidr, C.GREEN)
                _hit("  PTR",    rdns,    C.DIM)
                rb_print(f"    IPv4: {ip_cidr}   PTR: {rdns}")
            elif "inet6" in stripped:
                ip6 = stripped.split()[1]
                _hit("  IPv6", ip6, C.BLUE)
                rb_print(f"    IPv6: {ip6}")
            elif "link/" in stripped:
                parts = stripped.split()
                mac   = parts[1] if len(parts) > 1 else "–"
                _hit("  MAC", mac, C.MAGENTA)
                rb_print(f"    MAC : {mac}")
    else:
        _warn("ip command not available — trying fallback.")
        try:
            addrs = socket.getaddrinfo(socket.gethostname(), None)
            ips   = sorted({a[4][0] for a in addrs if ":" not in a[4][0]})
            for ip in ips:
                _hit(ip, _reverse_dns(ip), C.GREEN)
        except Exception:
            _err("Could not enumerate local interfaces.")

    # ── Routing Table ─────────────────────────────────────────
    _head("ROUTING TABLE", C.CYAN)
    gw = _run(["ip", "route", "show"])
    if gw:
        for line in gw.splitlines()[:12]:
            _hit("Route", line.strip()[:65], C.WHITE)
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
    arp = _run(["arp", "-n"])
    if not arp:
        arp = _run(["ip", "neigh", "show"])
    if arp:
        for line in arp.splitlines()[1:15]:
            parts = line.split()
            if len(parts) >= 3:
                _hit(parts[0], parts[2], C.CYAN)
                rb_print(f"ARP: {parts[0]} → {parts[2]}")
    else:
        _info("ARP table unavailable.")

    print()
    print(SEP)
    _pause_save("local_info")


def _uptime() -> str:
    try:
        ut = _run(["uptime", "-p"])
        return ut if ut else "–"
    except Exception:
        return "–"


# ════════════════════════════════════════════════════════════════
#  MODULE 3 — DNS LOOKUP (A/AAAA/MX/NS/TXT/CNAME/SOA)
# ════════════════════════════════════════════════════════════════

def action_dns():
    RB.clear()
    RB.set_module("dns_lookup")
    banner()
    _head("DNS LOOKUP", C.YELLOW)

    try:
        raw  = _ask("Domain or hostname")
        host = _valid_host(raw)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    print()
    _info(f"Resolving  {color(host, C.WHITE)} …")
    rb_print(f"\nTarget : {host}")

    # ── A / AAAA ──────────────────────────────────────────────
    _head("A  /  AAAA  RECORDS", C.CYAN)
    try:
        results = socket.getaddrinfo(host, None)
        ips4 = sorted({r[4][0] for r in results if r[0] == socket.AF_INET})
        ips6 = sorted({r[4][0] for r in results if r[0] == socket.AF_INET6})
        all_ips = ips4 + ips6

        for ip in ips4:
            _hit("A    ", ip, C.GREEN)
            rb_print(f"A     : {ip}")
        for ip in ips6:
            _hit("AAAA ", ip, C.BLUE)
            rb_print(f"AAAA  : {ip}")

        RB.set_data("a_records",    ips4)
        RB.set_data("aaaa_records", ips6)
    except Exception as e:
        _err(f"DNS resolution failed: {e}")
        _back()
        return

    # ── PTR ───────────────────────────────────────────────────
    _head("REVERSE DNS  (PTR)", C.CYAN)
    for ip in ips4[:8]:
        rdns = _reverse_dns(ip)
        _hit(ip, rdns, C.DIM)
        rb_print(f"PTR   {ip:<18}: {rdns}")

    # ── Additional record types via dig ──────────────────────
    dig_available = bool(_run(["which", "dig"]))

    for rtype, col_ in [("MX",    C.ORANGE),
                         ("NS",    C.CYAN),
                         ("TXT",   C.DIM),
                         ("CNAME", C.MAGENTA),
                         ("SOA",   C.YELLOW)]:
        if dig_available:
            recs = _run(["dig", "+short", rtype, host])
        else:
            recs = _run(["host", "-t", rtype, host])

        if not recs:
            continue
        lines = [l for l in recs.splitlines() if l.strip()]
        if not lines:
            continue

        _head(f"{rtype} RECORDS", C.CYAN)
        for line in lines[:10]:
            _hit(rtype, line.strip()[:72], col_)
            rb_print(f"{rtype:<8}: {line.strip()}")
        RB.set_data(rtype.lower(), lines)

    print()
    print(SEP)
    _pause_save("dns_lookup")


# ════════════════════════════════════════════════════════════════
#  MODULE 4 — TCP PORT SCANNER  (multi-threaded)
# ════════════════════════════════════════════════════════════════

def action_ports():
    RB.clear()
    RB.set_module("port_scan")
    banner()
    _head("TCP PORT SCANNER", C.YELLOW)

    try:
        raw  = _ask("Target hostname or IP")
        host = _valid_host(raw)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    print()
    print(color("  Port syntax examples:", C.DIM))
    print(color("    22,80,443            — specific ports",          C.DIM))
    print(color("    1-1024               — range",                   C.DIM))
    print(color("    80,443,8000-9000     — mixed",                   C.DIM))
    print(color(f"   Maximum: {MAX_PORTS} ports per scan", C.DIM))
    print()

    try:
        ports_raw = _ask("Ports")
        ports     = _parse_ports(ports_raw)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    try:
        timeout = float(_ask("Timeout per port (seconds)", default="1.5"))
        timeout = max(0.2, min(timeout, 15.0))
    except ValueError:
        timeout = 1.5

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
    with ThreadPoolExecutor(max_workers=threads) as ex:
        fts = {ex.submit(_check_port, host, p, timeout): p for p in ports}
        done = 0
        for future in as_completed(fts):
            port, status = future.result()
            results.append((port, status))
            done += 1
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

    print()
    _pause_save("port_scan")


# ════════════════════════════════════════════════════════════════
#  MODULE 5 — REVERSE DNS
# ════════════════════════════════════════════════════════════════

def action_rdns():
    RB.clear()
    RB.set_module("reverse_dns")
    banner()
    _head("REVERSE DNS LOOKUP", C.YELLOW)

    raw = _ask("IP address or CIDR  (e.g. 1.2.3.4  or  10.0.0.0/28)")
    try:
        ips, truncated = iter_hosts(raw, MAX_PTR)
    except ValueError:
        _err(f"Invalid IP or CIDR: {raw}")
        _back()
        return
    if not ips:
        _err(f"Invalid IP or CIDR: {raw}")
        _back()
        return

    print()
    if truncated:
        _warn(f"Stopped at {MAX_PTR} addresses.")
    _info(f"Resolving PTR for {color(str(len(ips)), C.WHITE)} IP(s) …")
    print()
    rb_print(f"Input : {raw}  ({len(ips)} hosts)")
    rb_print("")

    resolved = 0
    ptr_data = {}

    for ip in ips:
        rdns  = _reverse_dns(ip)
        has   = rdns != "(no PTR)"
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

    print()
    _pause_save("reverse_dns")


# ════════════════════════════════════════════════════════════════
#  MODULE 6 — TRACEROUTE
# ════════════════════════════════════════════════════════════════

def action_trace():
    RB.clear()
    RB.set_module("traceroute")
    banner()
    _head("TRACEROUTE", C.YELLOW)

    try:
        raw  = _ask("Target hostname or IP")
        host = _valid_host(raw)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    try:
        max_hops = int(_ask("Max hops", default="20"))
        max_hops = max(5, min(max_hops, 64))
    except ValueError:
        max_hops = 20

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
            print(f"  {colored}")
            rb_print(f"  {line}")
        proc.wait()

    except FileNotFoundError:
        _warn("traceroute command not found.")
        _info("The traceroute command is not installed.")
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
        RB.set_data("route_card", card)

    print()
    print(SEP)
    _pause_save("traceroute")


# ════════════════════════════════════════════════════════════════
#  MODULE 7 — FULL NETWORK IDENTITY
# ════════════════════════════════════════════════════════════════

def action_myinfo():
    RB.clear()
    RB.set_module("network_identity")
    banner()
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

    try:
        local_ip = socket.gethostbyname(hostname)
        rdns_l   = _reverse_dns(local_ip)
        _hit("Local IP",  local_ip, C.GREEN)
        _hit("Local PTR", rdns_l,   C.DIM)
        rb_print(f"Local IP : {local_ip}   PTR: {rdns_l}")
    except Exception:
        pass

    # Public
    _head("PUBLIC", C.CYAN)
    _info("Fetching public IP …")
    pub_ip, src = _get_public_ip()
    if pub_ip != "Unreachable":
        _hit("Public IP",  pub_ip, C.GREEN)
        _hit("Via",        src,    C.DIM)
        rdns_p = _reverse_dns(pub_ip)
        _hit("Public PTR", rdns_p, C.DIM)
        rb_print(f"Public IP: {pub_ip}   PTR: {rdns_p}")

        _info("Fetching GeoIP …")
        geo = _geo_ip(pub_ip)
        if geo and "country_name" in geo:
            for lbl, key in [("Country",  "country_name"),
                              ("City",     "city"),
                              ("ISP/Org",  "org"),
                              ("Timezone", "timezone")]:
                val = geo.get(key, "–")
                _hit(lbl, val, C.CYAN)
                rb_print(f"{lbl:<10}: {val}")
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

    print()
    print(SEP)
    _pause_save("network_identity")


# ════════════════════════════════════════════════════════════════
#  MODULE 8 — PING HOST
# ════════════════════════════════════════════════════════════════

def action_ping():
    RB.clear()
    RB.set_module("ping")
    banner()
    _head("PING HOST", C.YELLOW)

    try:
        raw  = _ask("Target hostname or IP")
        host = _valid_host(raw)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    try:
        count = int(_ask("Ping count", default="4"))
        count = max(1, min(count, 50))
    except ValueError:
        count = 4

    print()
    _info(f"Pinging  {color(host, C.WHITE)}  × {count} …")
    print()
    rb_print(f"Ping: {host}   count={count}\n")

    is_win = platform.system() == "Windows"
    cmd    = (["ping", "-n", str(count), host]
               if is_win
               else ["ping", "-c", str(count), host])

    proc = None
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
            print(f"  {color(line, col_)}")
            rb_print(f"  {line}")
        proc.wait()

    except FileNotFoundError:
        _err("ping command not found.")
    except KeyboardInterrupt:
        if proc is not None:
            proc.terminate()
        _warn("Ping interrupted.")
    except Exception as e:
        _err(str(e))

    print()
    print(SEP)
    _pause_save("ping")


# ════════════════════════════════════════════════════════════════
#  MODULE 9 — SSL / TLS CERTIFICATE INSPECTOR
# ════════════════════════════════════════════════════════════════

def action_ssl():
    RB.clear()
    RB.set_module("ssl_inspector")
    banner()
    _head("SSL / TLS CERTIFICATE INSPECTOR", C.YELLOW)

    raw = _ask("Hostname  (e.g. owlsec.org)")
    try:
        host = _host_from_input(raw)
        port = _clean_port(_ask("Port", default="443"), 443)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    print()
    _info(f"Connecting to  {color(host, C.WHITE)} : {color(str(port), C.CYAN)} …")
    print()
    rb_print(f"SSL Check: {host}:{port}\n")

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=12) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert   = ssock.getpeercert()
                proto  = ssock.version()
                cipher = ssock.cipher()

        subject = dict(x[0] for x in cert.get("subject", []))
        issuer  = dict(x[0] for x in cert.get("issuer",  []))

        _head("CERTIFICATE", C.CYAN)
        cert_fields = [
            ("Common Name",  subject.get("commonName",        "–")),
            ("Organization", subject.get("organizationName",  "–")),
            ("Country",      subject.get("countryName",       "–")),
            ("Issued By",    issuer.get("commonName",         "–")),
            ("Issuer Org",   issuer.get("organizationName",   "–")),
            ("Serial #",     str(cert.get("serialNumber",     "–"))),
            ("Not Before",   cert.get("notBefore",            "–")),
        ]
        for lbl, val in cert_fields:
            _hit(lbl, val, C.WHITE)
            rb_print(f"{lbl:<14}: {val}")

        # Expiry with color
        not_after = cert.get("notAfter", "")
        _hit("Not After", not_after, C.WHITE)
        rb_print(f"Not After     : {not_after}")
        try:
            exp_dt    = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (exp_dt - datetime.utcnow()).days
            ecol      = C.GREEN if days_left > 30 else C.YELLOW if days_left > 7 else C.RED
            _hit("Days to Expiry", str(days_left), ecol)
            rb_print(f"Days to Expiry: {days_left}")
        except Exception:
            pass

        _head("TLS CONNECTION", C.CYAN)
        tls_fields = [
            ("Protocol",   proto or "–"),
            ("Cipher",     cipher[0] if cipher else "–"),
            ("Key Bits",   str(cipher[2]) if cipher else "–"),
        ]
        for lbl, val in tls_fields:
            _hit(lbl, val, C.WHITE)
            rb_print(f"{lbl:<14}: {val}")

        # SANs
        sans = cert.get("subjectAltName", [])
        if sans:
            _head("SUBJECT ALT NAMES", C.CYAN)
            for typ, name in sans[:25]:
                _hit(f"  {typ}", name, C.DIM)
                rb_print(f"  SAN {typ}: {name}")

        RB.set_data("host",     host)
        RB.set_data("protocol", proto)
        RB.set_data("cipher",   cipher[0] if cipher else None)
        RB.set_data("sans",     [n for _, n in sans])
        RB.set_data("cert",     {k: v for k, v in cert_fields})

    except ssl.SSLCertVerificationError as e:
        _err(f"Certificate verification failed: {e}")
    except ssl.SSLError as e:
        _err(f"SSL error: {e}")
    except ConnectionRefusedError:
        _err(f"Connection refused on port {port}.")
    except socket.timeout:
        _err("Connection timed out.")
    except Exception as e:
        _err(f"Unexpected error: {e}")

    print()
    print(SEP)
    _pause_save("ssl_inspector")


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

def action_http_headers():
    RB.clear()
    RB.set_module("http_headers")
    banner()
    _head("HTTP HEADER INSPECTOR", C.YELLOW)

    raw = _ask("URL or hostname  (e.g. https://owlsec.org)")
    try:
        url, host, port, path, scheme = _http_request_target(raw)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    print()
    _info(f"Sending HEAD request to  {color(url, C.WHITE)} …")
    print()
    rb_print(f"URL: {url}\n")

    conn = None
    try:
        if scheme == "https":
            ctx  = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port,
                                               context=ctx, timeout=12)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=12)

        conn.request("HEAD", path, headers={
            "User-Agent": f"{TOOL}/{VERSION}",
            "Accept":     "*/*",
            "Connection": "close",
        })
        resp = conn.getresponse()

        # Status
        _head("RESPONSE STATUS", C.CYAN)
        s_col = (C.GREEN  if resp.status < 300 else
                 C.YELLOW if resp.status < 400 else C.RED)
        _hit("Status Code", str(resp.status), s_col)
        _hit("Reason",      resp.reason or "–", C.WHITE)
        rb_print(f"Status: {resp.status} {resp.reason}")

        # Headers
        _head("ALL HEADERS", C.CYAN)
        headers_dict = {}
        for hdr, val in resp.getheaders():
            hdr_l = hdr.lower()
            col_  = C.LIME if hdr_l in _SEC_HEADERS else C.WHITE
            _hit(hdr, val[:80], col_)
            rb_print(f"{hdr}: {val}")
            headers_dict[hdr] = val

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

    except Exception as e:
        _err(f"HTTP error: {e}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    print()
    print(SEP)
    _pause_save("http_headers")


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

def action_whois():
    RB.clear()
    RB.set_module("whois")
    banner()
    _head("WHOIS LOOKUP", C.YELLOW)

    raw = _ask("Domain or IP address")
    try:
        target = _clean_target(raw)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    print()
    _info(f"Running WHOIS for  {color(target, C.WHITE)} …")
    print()
    rb_print(f"WHOIS: {target}\n")

    result = _run(["whois", target], timeout=30)
    if not result:
        _err("whois returned no data or is not installed.")
        _info("The whois command is not installed.")
        _back()
        return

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
        print(f"  {color(ls[:82], col_)}")
        rb_print(f"  {ls[:82]}")

    RB.set_data("target",    target)
    RB.set_data("raw_whois", result[:6000])

    print()
    print(SEP)
    _pause_save("whois")


# ════════════════════════════════════════════════════════════════
#  MODULE 12 — SUBNET / CIDR CALCULATOR
# ════════════════════════════════════════════════════════════════

def action_subnet():
    RB.clear()
    RB.set_module("subnet_calculator")
    banner()
    _head("SUBNET / CIDR CALCULATOR", C.YELLOW)

    raw = _ask("CIDR notation  (e.g. 192.168.1.0/24  or  10.0.0.0/8)")
    print()
    rb_print(f"Input: {raw}\n")

    try:
        facts = network_facts(raw)
    except ValueError as e:
        _err(f"Invalid CIDR: {e}")
        _back()
        return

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
            sub_hosts = subnet.num_addresses - 2
            _hit(f"  Subnet {i+1}", f"{subnet}  ({sub_hosts} usable hosts)", C.CYAN)
            rb_print(f"  Subnet {i+1}: {subnet}  ({sub_hosts} usable)")

    RB.set_data("network",      str(net))
    RB.set_data("prefix",       net.prefixlen)
    RB.set_data("usable_hosts", n_hosts)
    RB.set_data("type",         _net_type(net))

    print()
    print(SEP)
    _pause_save("subnet_calculator")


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

def action_banner_grab():
    RB.clear()
    RB.set_module("banner_grab")
    banner()
    _head("SERVICE BANNER GRAB", C.YELLOW)

    try:
        raw  = _ask("Target hostname or IP")
        host = _valid_host(raw)
        port = _clean_port(_ask("Port", default="22"), 22)
    except ValueError as e:
        _err(str(e))
        _back()
        return

    print()
    _info(f"Connecting to  {color(host, C.WHITE)} : {color(str(port), C.CYAN)} …")
    print()
    rb_print(f"Banner grab: {host}:{port}\n")

    try:
        s = socket.create_connection((host, port), timeout=10)
        s.settimeout(5)
        banner_data = b""

        try:
            if port in (80, 8080, 8000):
                s.sendall(
                    b"HEAD / HTTP/1.1\r\nHost: " +
                    host.encode() +
                    b"\r\nConnection: close\r\n\r\n"
                )
            elif port in (443, 8443):
                # Try HTTPS upgrade probe
                s.sendall(
                    b"HEAD / HTTP/1.1\r\nHost: " +
                    host.encode() +
                    b"\r\nConnection: close\r\n\r\n"
                )
            elif port in (21, 25, 110, 143, 389, 3306):
                pass  # receive greeting only
            else:
                s.sendall(b"\r\n")

            while True:
                chunk = s.recv(2048)
                if not chunk:
                    break
                banner_data += chunk
                if len(banner_data) > 8192:
                    break
        except socket.timeout:
            pass
        finally:
            s.close()

        if banner_data:
            _head("RAW BANNER", C.CYAN)
            decoded = banner_data.decode("utf-8", errors="replace")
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
                if sig in lower:
                    _hit(category, name, C.CYAN)
                    rb_print(f"  {category}: {name}")
                    found.append({"category": category, "name": name})
            if not found:
                _info("No known fingerprints matched.")
            RB.set_data("banner",   decoded[:2000])
            RB.set_data("hints",    found)
        else:
            _warn("Port is open but returned no banner data.")

    except socket.timeout:
        _err("Connection timed out.")
    except ConnectionRefusedError:
        _err(f"Port {port} is closed / refused.")
    except Exception as e:
        _err(f"Error: {e}")

    print()
    print(SEP)
    _pause_save("banner_grab")


# ════════════════════════════════════════════════════════════════
#  MODULE 14 — PING SWEEP
# ════════════════════════════════════════════════════════════════

def action_ping_sweep():
    RB.clear()
    RB.set_module("ping_sweep")
    banner()
    _head("PING SWEEP", C.YELLOW)

    raw = _ask("CIDR subnet  (e.g. 192.168.1.0/24)")
    print()

    try:
        hosts, truncated = iter_hosts(raw, MAX_SWEEP)
        net = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError as e:
        _err(f"Invalid CIDR: {e}")
        _back()
        return
    if not hosts:
        _err(f"Invalid CIDR: {raw}")
        _back()
        return
    if truncated:
        _warn(f"Stopped at {MAX_SWEEP} hosts.")

    _info(f"Sweeping {color(str(len(hosts)), C.WHITE)} hosts in  "
          f"{color(str(net), C.CYAN)} …")
    print()
    rb_print(f"Ping sweep: {net}  ({len(hosts)} hosts)\n")

    up_hosts = []
    is_win   = platform.system() == "Windows"

    def _ping_one(ip_str):
        if is_win:
            cmd = ["ping", "-n", "1", "-w", "500", ip_str]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", ip_str]
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=3)
            return r.returncode == 0
        except Exception:
            return False

    with ThreadPoolExecutor(max_workers=50) as ex:
        fts = {ex.submit(_ping_one, str(h)): str(h) for h in hosts}
        for fut in as_completed(fts):
            ip_str = fts[fut]
            alive  = fut.result()
            if alive:
                rdns = _reverse_dns(ip_str)
                print(f"  {color('[UP]', C.GREEN + C.BOLD)}  "
                      f"{color(ip_str.ljust(18), C.CYAN)}"
                      f"{color(rdns, C.DIM)}")
                rb_print(f"[UP]  {ip_str:<18}{rdns}")
                up_hosts.append(ip_str)

    print()
    print(SEP)
    _ok(f"Hosts up: {color(str(len(up_hosts)), C.GREEN)} / {len(hosts)}")
    rb_print(f"\nHosts up: {len(up_hosts)} / {len(hosts)}")
    RB.set_data("subnet",    str(net))
    RB.set_data("up_hosts",  up_hosts)
    RB.set_data("total",     len(hosts))

    print()
    _pause_save("ping_sweep")
