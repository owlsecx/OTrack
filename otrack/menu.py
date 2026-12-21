

from .deps import sys, time
from .banner import banner
from .constants_app import DEV, SITE, VERSION
from .help import show_help
from .modules import action_banner_grab, action_dns, action_http_headers, action_local_info, action_myinfo, action_ping, action_ping_sweep, action_ports, action_public_ip, action_rdns, action_ssl, action_subnet, action_trace, action_whois
from .ui import C, SEP, _warn, clear, color

# ════════════════════════════════════════════════════════════════
#  MAIN MENU
# ════════════════════════════════════════════════════════════════

_MENU = [
    ("1",  "Public IP",       "IP address + GeoIP location"),
    ("2",  "Local Info",      "OS, interfaces, routes, ARP"),
    ("3",  "DNS Lookup",      "A/AAAA/MX/NS/TXT/CNAME/SOA"),
    ("4",  "Port Scanner",    "Threaded TCP scan, ranges OK"),
    ("5",  "Reverse DNS",     "IP or CIDR → PTR records"),
    ("6",  "Traceroute",      "Path plus a route card"),
    ("7",  "Net Identity",    "Local + public + GeoIP summary"),
    ("8",  "Ping",            "ICMP ping, configurable count"),
    ("9",  "SSL Inspector",   "Certificate, cipher, expiry, SANs"),
    ("10", "HTTP Headers",    "Headers + security header score"),
    ("11", "WHOIS Lookup",    "Domain/IP registration data"),
    ("12", "Subnet Calc",     "CIDR breakdown & subnet split"),
    ("13", "Banner Grab",     "TCP service fingerprinting"),
    ("14", "Ping Sweep",      "ICMP sweep, stops at 254"),
]

_DISPATCH = {
    "1" : action_public_ip,
    "2" : action_local_info,
    "3" : action_dns,
    "4" : action_ports,
    "5" : action_rdns,
    "6" : action_trace,
    "7" : action_myinfo,
    "8" : action_ping,
    "9" : action_ssl,
    "10": action_http_headers,
    "11": action_whois,
    "12": action_subnet,
    "13": action_banner_grab,
    "14": action_ping_sweep,
}


def main_menu():
    while True:
        banner()

        # Two-column layout (7 left, 7 right)
        left_items  = _MENU[:7]
        right_items = _MENU[7:]

        for i in range(max(len(left_items), len(right_items))):
            # ─── Left column
            if i < len(left_items):
                k, n, d = left_items[i]
                l_str = (
                    color(f"  [{k:>2}]", C.GREEN) +
                    color(f" {n:<18}", C.WHITE + C.BOLD) +
                    color(d[:28], C.DIM)
                )
            else:
                l_str = " " * 52

            # ─── Right column
            if i < len(right_items):
                k, n, d = right_items[i]
                r_str = (
                    color(f"  [{k:>2}]", C.GREEN) +
                    color(f" {n:<18}", C.WHITE + C.BOLD) +
                    color(d[:28], C.DIM)
                )
            else:
                r_str = ""

            print(l_str + r_str)

        print()
        print(SEP)

        # Footer row
        h_key = color("[H]", C.YELLOW + C.BOLD)
        x_key = color("[X]", C.RED   + C.BOLD)
        print(
            f"  {h_key} {color('Help & Docs', C.YELLOW)}"
            f"{'':>30}"
            f"{x_key} {color('Exit OTrack', C.RED)}"
        )
        print()
        print(SEP)

        try:
            choice = input(color("  [»] Select module: ", C.CYAN)).strip().upper()
        except EOFError:
            choice = "X"

        if choice in _DISPATCH:
            _DISPATCH[choice]()
        elif choice == "H":
            show_help()
        elif choice in ("X", "Q", "EXIT", "QUIT", "0"):
            clear()
            print(color(f"""
  ╔══════════════════════════════════════════════════════╗
  ║                                                      ║
  ║   OTrack {VERSION}  session closed.                       ║
  ║   {SITE:<20}  ·  {DEV:<16}  ║
  ║                                                      ║
  ╚══════════════════════════════════════════════════════╝
""", C.CYAN))
            sys.exit(0)
        else:
            _warn("Invalid selection — enter a number [1–14], H, or X.")
            time.sleep(0.5)
