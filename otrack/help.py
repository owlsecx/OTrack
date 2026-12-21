

from .banner import banner
from .constants_app import DEV, MAX_PORTS, MAX_THREADS, SITE, VERSION
from .ui import C, color, strip_ansi

# ════════════════════════════════════════════════════════════════
#  HELP — Full documentation in-terminal
# ════════════════════════════════════════════════════════════════

def show_help():
    banner()

    # Inner box content width
    IW = 60

    def _hline(txt="", txt_col=C.WHITE, prefix="  │  "):
        inner = prefix + txt
        plain = strip_ansi(inner)
        pad   = " " * max(0, IW - len(plain) - 2)
        print(color("  ║", C.CYAN) + inner + pad + color("║", C.CYAN))

    def _hsep(col=C.CYAN):
        print(color("  ╠" + "═"*IW + "╣", col))

    def _htitle(title, col=C.YELLOW):
        txt  = f"  ║  ┌─ {title} "
        pad  = " " * max(0, IW - len(txt) + 3)
        print(color(txt, col + C.BOLD) + pad + color("║", C.CYAN))

    def _hitem(txt, col=C.WHITE):
        inner = "  │  " + txt
        plain = strip_ansi(inner)
        pad   = " " * max(0, IW - len(plain) - 2)
        print(color("  ║", C.CYAN) + color(inner, col) + pad + color("║", C.CYAN))

    # Top border
    print(color("  ╔" + "═"*IW + "╗", C.CYAN + C.BOLD))
    _hline()
    # ASCII mini-logo
    _hline(color("   ⬡  OTrack — Help & Documentation", C.MAGENTA + C.BOLD), prefix="")
    _hline(color(f"      {VERSION}  ·  {SITE}  ·  {DEV}", C.DIM), prefix="")
    _hline()
    _hsep()

    # PURPOSE
    _hline()
    _htitle("PURPOSE", C.YELLOW)
    for ln in [
        "OTrack is a defensive network diagnostics suite for",
        "sysadmins and security professionals working on systems",
        "they own or are explicitly authorised to test.",
        "All results can be exported to TXT, JSON, or HTML.",
    ]:
        _hitem(ln, C.WHITE)
    _hline()
    _hsep(C.DIM)

    # MODULES
    _hline()
    _htitle("MODULES", C.CYAN)
    modules = [
        (" [1]", "Public IP",       "Fetch IP + GeoIP (country/ISP/ASN)"),
        (" [2]", "Local Info",      "OS, interfaces, routes, ARP, DNS"),
        (" [3]", "DNS Lookup",      "A/AAAA/MX/NS/TXT/CNAME/SOA"),
        (" [4]", "Port Scanner",    "Threaded TCP — supports ranges"),
        (" [5]", "Reverse DNS",     "PTR lookup, stops at 100"),
        (" [6]", "Traceroute",      "Hop path plus a route card"),
        (" [7]", "Net Identity",    "Local + public + GeoIP summary"),
        (" [8]", "Ping",            "ICMP ping (configurable count)"),
        (" [9]", "SSL Inspector",   "Cert details, cipher, expiry, SANs"),
        ("[10]", "HTTP Headers",    "Headers + security score"),
        ("[11]", "WHOIS Lookup",    "Domain/IP registration data"),
        ("[12]", "Subnet Calc",     "CIDR breakdown, binary, subnets"),
        ("[13]", "Banner Grab",     "TCP service fingerprinting"),
        ("[14]", "Ping Sweep",      "ICMP sweep, stops at 254"),
    ]
    for key, name, desc in modules:
        row = (color(key, C.GREEN) + "  " +
               color(f"{name:<18}", C.WHITE + C.BOLD) +
               color(desc, C.DIM))
        _hitem(row, C.RESET)
    _hline()
    _hsep(C.DIM)

    # SAVING
    _hline()
    _htitle("SAVING RESULTS", C.MAGENTA)
    for ln in [
        "After every module you are prompted to save output.",
        "  [1] TXT  — plain-text report",
        "  [2] JSON — structured machine-readable data",
        "  [3] HTML — styled dark-theme browser report",
        "  [4] ALL  — write all three formats at once",
        "  [0] Skip — discard and continue",
        "Default directory: ~/.local/share/otrack/reports",
        "Relative names stay in the report directory.",
    ]:
        _hitem(ln, C.WHITE)
    _hline()
    _hsep(C.DIM)

    # PORT SCANNER
    _hline()
    _htitle("PORT SCANNER SYNTAX", C.ORANGE)
    for ln in [
        "Comma-separated:   22,80,443",
        "Dash ranges:       1-1024",
        "Mixed:             80,443,8000-9000,27017",
        f"Maximum ports:     {MAX_PORTS} per scan",
        f"Max threads:       {MAX_THREADS} concurrent",
    ]:
        _hitem(ln, C.WHITE)
    _hline()
    _hsep(C.DIM)

    # REQUIREMENTS
    _hline()
    _htitle("REQUIREMENTS & DEPENDENCIES", C.BLUE)
    for ln in [
        "Python 3.8+    (no required pip packages)",
        "traceroute     optional system command",
        "whois          optional system command",
        "Optional:      pip install requests",
    ]:
        _hitem(ln, C.WHITE)
    _hline()
    _hsep(C.DIM)

    # LEGAL
    _hline()
    _htitle("LEGAL & ETHICS", C.RED)
    for ln in [
        "Authorised use ONLY — on systems you own or have",
        "explicit written permission to test.",
        "Unauthorised network scanning is illegal in most",
        "jurisdictions. owlsec.org takes no responsibility",
        "for any misuse of this tool.",
    ]:
        _hitem(ln, C.WHITE)
    _hline()

    # Bottom border
    print(color("  ╚" + "═"*IW + "╝", C.CYAN + C.BOLD))
    print()
    try:
        input(color("  [↩] Press Enter to return to main menu…", C.YELLOW))
    except EOFError:
        print()
