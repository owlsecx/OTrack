

from .deps import Path, datetime
from .network_helpers import _write_private, default_report_dir, resolve_report_dir, safe_name
from .results import RB
from .ui import C, SEP, _err, _info, _ok, color, strip_ansi

# ════════════════════════════════════════════════════════════════
#  SAVE DIALOG — shown after every action
# ════════════════════════════════════════════════════════════════

def save_as(name: str) -> bool:
    """Write the last result; the ending of the name decides the format."""
    path = Path(name).expanduser()
    body = {".txt": RB.to_txt, ".json": RB.to_json, ".html": RB.to_html}[path.suffix.lower()]()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    except OSError as e:
        _err(f"Not saved: {e}")
        return False
    _ok(f"Saved → {color(str(path), C.CYAN)}")
    return True


def _save_dialog(module: str):
    """Interactive prompt: choose format, directory, filename, then write."""
    print()
    print(SEP)
    print()
    # Box
    BW = 58   # inner content width
    def _brow(content="", col=C.WHITE):
        plain = strip_ansi(content)
        pad   = " " * max(0, BW - len(plain))
        print(color("  ║ ", C.YELLOW) + content + pad + color("║", C.YELLOW))

    print(color("  ╔" + "═"*BW + "═╗", C.YELLOW + C.BOLD))
    _brow(color(f"  SAVE RESULTS — {module.upper()}", C.YELLOW + C.BOLD))
    print(color("  ╠" + "═"*BW + "═╣", C.YELLOW))
    _brow()
    _brow(color("   [1]", C.GREEN) + color("  TXT  ", C.WHITE + C.BOLD) +
          color("·  plain-text report", C.DIM))
    _brow(color("   [2]", C.GREEN) + color("  JSON ", C.WHITE + C.BOLD) +
          color("·  structured machine-readable data", C.DIM))
    _brow(color("   [3]", C.GREEN) + color("  HTML ", C.WHITE + C.BOLD) +
          color("·  styled browser report", C.DIM))
    _brow(color("   [4]", C.GOLD) + color("  ALL  ", C.WHITE + C.BOLD) +
          color("·  save all three formats at once", C.DIM))
    _brow(color("   [0]", C.DIM)  + color("  Skip ", C.DIM) +
          color("·  do not save", C.DIM))
    _brow()
    print(color("  ╚" + "═"*BW + "═╝", C.YELLOW + C.BOLD))
    print()

    try:
        raw_choice = input(color("  [»] Format [0-4]: ", C.CYAN)).strip()
    except EOFError:
        print()
        return
    fmt_map = {
        "1": ["txt"],
        "2": ["json"],
        "3": ["html"],
        "4": ["txt", "json", "html"],
    }
    formats = fmt_map.get(raw_choice)
    if not formats:
        _info("Results not saved.")
        return

    # ── Directory ────────────────────────────────────────────
    print()
    print(color(f"  Default directory → {default_report_dir()}", C.DIM))
    try:
        raw_dir = input(color(
            "  [»] Save directory (Enter = default): ", C.CYAN)).strip()
    except EOFError:
        print()
        return

    try:
        save_dir = resolve_report_dir(raw_dir)
    except OSError as e:
        _err(f"Cannot create directory: {e}")
        return

    # ── Filename prefix ──────────────────────────────────────
    ts_slug  = datetime.now().strftime("%Y%m%d_%H%M%S")
    mod_slug = safe_name(module.lower().replace(" ", "_"))
    def_name = f"otrack_{mod_slug}_{ts_slug}"
    print()
    try:
        raw_name  = input(color(
            f"  [»] Filename prefix (Enter = {def_name}): ", C.CYAN)).strip()
    except EOFError:
        print()
        return
    base_name = safe_name(raw_name) if raw_name else def_name

    # ── Write ────────────────────────────────────────────────
    print()
    saved = []
    bodies = {"txt": RB.to_txt, "json": RB.to_json, "html": RB.to_html}
    for fmt in formats:
        path = save_dir / f"{base_name}.{fmt}"
        try:
            _write_private(path, bodies[fmt]())
            _ok(f"Saved → {color(str(path), C.CYAN)}")
            saved.append(str(path))
        except OSError as e:
            _err(f"Failed to write {fmt.upper()}: {e}")

    if saved:
        print()
        _info(f"Files written: {color(str(len(saved)), C.GREEN)}")


def _pause_save(module: str):
    """End-of-action wrapper: save dialog then return-to-menu pause."""
    _save_dialog(module)
    print()
    try:
        input(color("  [↩] Press Enter to return to main menu…", C.YELLOW))
    except EOFError:
        print()
