

from .constants_app import DEV, SITE, TOOL, VERSION, YEAR
from .ui import C, SEP, clear, color

# ════════════════════════════════════════════════════════════════
#  BANNER
# ════════════════════════════════════════════════════════════════

def banner():
    clear()
    print(color(r"""
   ██████╗ ████████╗██████╗  █████╗  ██████╗██╗  ██╗
  ██╔═══██╗╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝
  ██║   ██║   ██║   ██████╔╝███████║██║     █████╔╝
  ██║   ██║   ██║   ██╔══██╗██╔══██║██║     ██╔═██╗
  ╚██████╔╝   ██║   ██║  ██║██║  ██║╚██████╗██║  ██╗
   ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝""", C.CYAN))
    print()
    print(
        color(f"  {TOOL}", C.MAGENTA + C.BOLD) +
        color("  ·  Defensive Network Diagnostics Suite  ", C.WHITE) +
        color(f" {VERSION} ", C.YELLOW + C.BOLD)
    )
    print(
        color(f"  {DEV}", C.CYAN) +
        color(f"  ·  {SITE}  ·  {YEAR}", C.DIM)
    )
    print()
    print(SEP)
    print()
