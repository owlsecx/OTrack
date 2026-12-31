

from .deps import os, re, sys

# ════════════════════════════════════════════════════════════════
#  COLOR SYSTEM
# ════════════════════════════════════════════════════════════════

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    PURPLE  = "\033[38;5;135m"
    TEAL    = "\033[38;5;51m"
    LIME    = "\033[38;5;154m"
    PINK    = "\033[38;5;213m"
    GOLD    = "\033[38;5;220m"

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

def color(text, clr):
    return clr + str(text) + C.RESET if USE_COLOR else str(text)

def printable(text):
    """Text from the network without control characters."""
    return "".join(ch if ch.isprintable() or ch == "\t" else "?" for ch in str(text))

def strip_ansi(text):
    return re.sub(r'\033\[[0-9;]*m', '', str(text))

def clear():
    if os.environ.get("OTRACK_NO_CLEAR") or not sys.stdout.isatty():
        return
    if os.name == "nt":
        os.system("cls")
        return
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()

# Separator lines
SEP  = color("  " + "─" * 62, C.CYAN)
SEP2 = color("  " + "═" * 62, C.MAGENTA)

def _ok(msg):
    print(f"  {color('[ ✔ ]', C.GREEN)}  {msg}")

def _warn(msg):
    print(f"  {color('[ ! ]', C.ORANGE)}  {msg}")

def _err(msg):
    print(f"  {color('[ ✘ ]', C.RED)}  {msg}")

def _info(msg):
    print(f"  {color('[ » ]', C.CYAN)}  {msg}")

def _hit(label, value, col=C.WHITE):
    lbl = color(f"  {label:<22}", C.DIM)
    val = color(str(value), col)
    print(lbl + val)

def _head(title, col=C.YELLOW):
    width  = 60
    border = "═" * max(0, width - len(title) - 5)
    print()
    print(color(f"  ╔══ {title} {border}", col + C.BOLD))
    print()
