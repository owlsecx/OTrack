from .banner import banner
from .constants_app import MAX_PORTS
from .input_helpers import _ask, _clean_port, _clean_target, _host_from_input, _parse_ports, _valid_host
from .modules import (
    action_banner_grab, action_dns, action_http_headers, action_local_info, action_myinfo, action_ping,
    action_ping_sweep, action_ports, action_public_ip, action_rdns, action_ssl, action_subnet, action_trace,
    action_whois)
from .results import RB
from .ui import _err

# ════════════════════════════════════════════════════════════════
#  ACTIONS — for the menu and the command line
# ════════════════════════════════════════════════════════════════


def number(low, high, kind=int):
    """Reader for a number between two limits."""
    def read(text):
        try:
            value = kind(text)
        except ValueError:
            raise ValueError(f"not a number: {text}") from None
        if not low <= value <= high:
            raise ValueError(f"must be between {low} and {high}: {text}")
        return value
    return read


def port(text):
    return _clean_port(text, 0)


def domain(text):
    """Name for DNS and WHOIS; it needs no address."""
    text = text.strip()
    return _host_from_input(text) if "://" in text else _clean_target(text)


# command: (menu key, name of the result, function, [(question, reader, default)])
ACTIONS = {
    "ip":       ("1",  "public_ip",         action_public_ip, []),
    "local":    ("2",  "local_info",        action_local_info, []),
    "dns":      ("3",  "dns_lookup",        action_dns, [("Domain or hostname", domain, "")]),
    "ports":    ("4",  "port_scan",         action_ports, [
        ("Target hostname or IP", _valid_host, ""),
        (f"Ports, e.g. 22,80,8000-8100 (at most {MAX_PORTS})", _parse_ports, ""),
        ("Timeout per port (seconds)", number(0.2, 15, float), "1.5")]),
    "rdns":     ("5",  "reverse_dns",       action_rdns, [("IP address or CIDR  (e.g. 1.2.3.4  or  10.0.0.0/28)", str, "")]),
    "trace":    ("6",  "traceroute",        action_trace, [
        ("Target hostname or IP", _valid_host, ""), ("Max hops", number(1, 64), "20")]),
    "identity": ("7",  "network_identity",  action_myinfo, []),
    "ping":     ("8",  "ping",              action_ping, [
        ("Target hostname or IP", _valid_host, ""), ("Ping count", number(1, 50), "4")]),
    "ssl":      ("9",  "ssl_inspector",     action_ssl, [("Hostname  (e.g. owlsec.org)", _host_from_input, ""), ("Port", port, "443")]),
    "http":     ("10", "http_headers",      action_http_headers, [("URL or hostname  (e.g. https://owlsec.org)", str, "")]),
    "whois":    ("11", "whois",             action_whois, [("Domain or IP address", domain, "")]),
    "subnet":   ("12", "subnet_calculator", action_subnet, [("CIDR notation  (e.g. 192.168.1.0/24  or  10.0.0.0/8)", str, "")]),
    "banner":   ("13", "banner_grab",       action_banner_grab, [("Target hostname or IP", _valid_host, ""), ("Port", port, "22")]),
    "sweep":    ("14", "ping_sweep",        action_ping_sweep, [("CIDR subnet  (e.g. 192.168.1.0/24)", str, "")]),
}


def run_action(command: str, values: list) -> bool:
    """Run one action with ready values; its report is in RB afterwards."""
    _, name, function, _ = ACTIONS[command]
    RB.clear()
    RB.set_module(name)
    return bool(function(*values))


def read_values(command: str, texts: list) -> list:
    """Values of the command line; raises ValueError."""
    questions = ACTIONS[command][3]
    if len(texts) > len(questions):
        raise ValueError(f"too much for {command}: {' '.join(texts[len(questions):])}")
    values = []
    for i, (question, reader, default) in enumerate(questions):
        text = texts[i] if i < len(texts) else default
        if not text:
            raise ValueError(f"{command} needs: {question}")
        values.append(reader(text))
    return values


def interactive(key: str) -> bool:
    """Menu entry: ask, then run. False when there is nothing to save."""
    command = next(c for c, a in ACTIONS.items() if a[0] == key)
    banner()
    try:
        values = [reader(_ask(question, default=default)) for question, reader, default in ACTIONS[command][3]]
    except ValueError as e:
        _err(str(e))
        return False
    return run_action(command, values)
