

from .deps import sys
from .constants_app import TOOL, VERSION
from .menu import main_menu
from .ui import C, clear, color

# ════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ════════════════════════════════════════════════════════════════

def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("--version", "-V"):
        print(f"{TOOL} {VERSION}")
        return 0
    if args and args[0] in ("-h", "--help", "help"):
        print(f"{TOOL} {VERSION}")
        print("Defensive network diagnostics. Run with no arguments for the menu.")
        print("Reverse DNS stops at 100. Ping sweep stops at 254.")
        print("Traceroute prints a route card from the hop list.")
        return 0
    try:
        main_menu()
    except KeyboardInterrupt:
        clear()
        print(color("\n  [ ! ] OTrack interrupted by user.\n", C.YELLOW))
        return 0
    return 0


def main_guard():
    sys.exit(main())
