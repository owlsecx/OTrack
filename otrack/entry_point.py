from .deps import Path, argparse, atexit, os, signal, sys, threading
from .actions import ACTIONS, read_values, run_action
from .constants_app import MAX_PORTS, MAX_PTR, MAX_SWEEP, TOOL, VERSION
from .menu import main_menu
from .network_helpers import network_facts, route_card
from .results import RB
from .save_dialog import save_as
from .ui import C, _err, color


# ════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ════════════════════════════════════════════════════════════════


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=TOOL, description=f"{TOOL} {VERSION} — defensive network diagnostics",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=f"""commands:
  ip                       public address and its location
  local                    system, interfaces, routes, name servers, neighbours
  identity                 local and public address in short
  dns NAME                 A, AAAA, MX, NS, TXT, CNAME, SOA
  rdns IP|CIDR             names of addresses (at most {MAX_PTR})
  ports HOST PORTS [SEC]   TCP scan, e.g. 22,80,8000-8100 (at most {MAX_PORTS})
  banner HOST [PORT]       what a service says
  ping HOST [COUNT]
  sweep CIDR               which addresses answer ping (at most {MAX_SWEEP})
  trace HOST [HOPS]        route with a route card
  ssl HOST [PORT]          certificate, trust, expiry
  http URL                 headers and security score
  whois NAME|IP            registration data
  subnet CIDR              calculator

examples:
  OTrack ssl owlsec.org
  OTrack ports 192.168.1.1 1-500 -o router.html
  OTrack dns owlsec.org --json

Without a command the menu opens.
Exit status: 0 = done, 1 = failed (also: no answer, certificate not trusted),
             2 = wrong use.""")
    p.add_argument("command", nargs="?", choices=list(ACTIONS), metavar="command", help="see below")
    p.add_argument("values", nargs="*", help="target and further values of the command")
    p.add_argument("-o", "--output", metavar="FILE", help="save the result: .txt .json or .html")
    p.add_argument("--json", action="store_true", help="print only the result as JSON")
    p.add_argument("--self-test", action="store_true", help="check the calculations offline")
    p.add_argument("--version", "-V", action="version", version=f"{TOOL} {VERSION}")
    return p


def self_test() -> int:
    checks = {
        "IPv4 network": network_facts("192.168.1.77/24")["last"] == "192.168.1.254",
        "point-to-point network": network_facts("10.0.0.0/31")["usable"] == 2,
        "IPv6 network": network_facts("2001:db8::/126")["usable"] == 4,
        "port list": read_values("banner", ["127.0.0.1", "25"]) == ["127.0.0.1", 25],
        "route card": route_card([" 1  10.0.0.1  1 ms", " 2  * * *", " 3  192.0.2.9  9 ms"], "192.0.2.9")["score"] == 67,
    }
    for name, good in checks.items():
        print(f"  [{' OK ' if good else 'FAIL'}] {name}")
    return 0 if all(checks.values()) else 1


def run_cli(argv) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.output and Path(args.output).suffix.lower() not in (".txt", ".json", ".html"):
        parser.error("--output needs a name ending in .txt, .json or .html")
    if args.self_test:
        return self_test()
    if not args.command:
        parser.error("give a command")
    try:
        values = read_values(args.command, args.values)
    except ValueError as e:
        _err(str(e))
        return 1
    if args.json:
        screen, sys.stdout = sys.stdout, open(os.devnull, "w")
        try:
            good = run_action(args.command, values)
        finally:
            sys.stdout.close()
            sys.stdout = screen
        print(RB.to_json(), end="")
    else:
        good = run_action(args.command, values)
        print()
    if args.output and not save_as(args.output):
        return 1
    return 0 if good and RB.value("trusted", True) else 1


def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def main():
    single_interrupt()
    try:
        if len(sys.argv) > 1:
            return run_cli(sys.argv[1:])
        main_menu()
        return 0
    except KeyboardInterrupt:
        print(color(f"\n  [ ! ] {TOOL} interrupted by user.\n", C.YELLOW))
        # lookups that are still on their way must not hold the program
        sys.stdout.flush()
        os._exit(130)


def main_guard():
    sys.exit(main())
