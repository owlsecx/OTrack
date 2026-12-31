

from .deps import datetime, html, json
from .htmlkit import html_page, html_search, html_table
from .constants_app import DEV, SITE, TOOL, VERSION
from .ui import strip_ansi

# ════════════════════════════════════════════════════════════════
#  RESULTS BUFFER  — captures every action's output for export
# ════════════════════════════════════════════════════════════════

class ResultsBuffer:
    """Collects plain-text lines and structured data for export."""

    def __init__(self):
        self._lines  = []
        self._data   = {}
        self._module = "generic"

    def set_module(self, name: str):
        self._module = name

    def set_data(self, key, value):
        self._data[key] = value

    def value(self, key, default=None):
        return self._data.get(key, default)

    def add(self, line: str):
        self._lines.append(strip_ansi(line))

    def clear(self):
        self._lines.clear()
        self._data.clear()

    # ── Export formats ────────────────────────────────────────

    def to_txt(self) -> str:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        hdr = (
            f"{'═'*64}\n"
            f"  {TOOL} {VERSION}  ·  {self._module.upper()}  ·  {ts}\n"
            f"  {SITE}  ·  {DEV}\n"
            f"{'═'*64}\n\n"
        )
        return hdr + "\n".join(self._lines) + "\n"

    def to_json(self) -> str:
        payload = {
            "tool"      : TOOL,
            "version"   : VERSION,
            "module"    : self._module,
            "timestamp" : datetime.now().isoformat(timespec="seconds"),
            "developer" : DEV,
            "website"   : SITE,
            "results"   : self._data if self._data
                          else {"raw_output": self._lines},
        }
        return json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n"

    def to_html(self) -> str:
        """Fields as a table with a filter; the order of the lines is kept."""
        rows = []
        for line in self._lines:
            text = line.strip()
            if not text:
                continue
            label, found, value = text.partition(": ")
            if found and len(label) <= 40:
                rows.append([label.strip(), (html.escape(value.strip()), "b")])
            else:
                rows.append(["", (html.escape(text), "b")])
        title = self._module.replace("_", " ").title()
        return html_page(TOOL, VERSION, f"{DEV} · {SITE}", title,
                         [("Date", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))],
                         html_search("Filter…") + html_table(["Field", "Value"], rows, find=True))

# Global results buffer — one per action lifecycle
RB = ResultsBuffer()


def rb_print(line=""):
    """Put a line into the report; the screen has its own, coloured form."""
    RB.add(line)
