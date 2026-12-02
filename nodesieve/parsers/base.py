"""Shared URI parsing, protocol detection, host/port extraction, and node naming."""

import base64
import re
from typing import Dict, List, Optional, Sequence, Tuple
import unicodedata
from urllib.parse import parse_qs, quote, unquote

from nodesieve.parsers.hysteria2 import HYSTERIA2_SCHEMES, parse_hysteria2

SHARE_SCHEMES = frozenset(("vless", "trojan", "ss", *HYSTERIA2_SCHEMES))
_FLAG_TAIL = re.compile(r"\s*[\U0001F1E6-\U0001F1FF]{2}.*$")
_NON_SYMBOL_EMOJIS = frozenset((0x203C, 0x2049, 0x2139, 0x3030, 0x303D))
_KEYCAP_BASES = frozenset("0123456789#*")


def b64decode_str(text: str) -> str:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8")


def parse_share_link(url: str) -> Optional[Tuple[str, str, str, int, Dict[str, str]]]:
    """Parse a non-Hysteria2 share link into (scheme, user, server, port, query), or None."""
    core, _, query_text = url.split("#", 1)[0].partition("?")
    scheme, sep, authority = core.partition("://")
    if not sep:
        return None
    scheme = scheme.lower()
    query = {k: v[0] for k, v in parse_qs(query_text, keep_blank_values=True).items()}
    authority = authority.rstrip("/")
    try:
        if scheme == "ss" and "@" not in authority:
            authority = b64decode_str(authority)
        user, at, host_port = authority.rpartition("@")
        if not at:
            return None
        host, colon, port_s = host_port.rpartition(":")
        if not colon or not host:
            return None
        server, port = host.strip("[]"), int(port_s)
    except (ValueError, UnicodeDecodeError):
        return None
    if not server or not 0 < port <= 65535:
        return None
    return scheme, unquote(user), server, port, query


def normalize_share_link(node: object) -> Optional[str]:
    """Validate a single-line supported share link and normalize its fragment encoding."""
    if not isinstance(node, str) or any(ord(c) < 32 or ord(c) == 127 for c in node):
        return None
    core, sep, fragment = node.strip().partition("#")
    if any(c.isspace() for c in core) or core.partition("://")[0].lower() not in SHARE_SCHEMES:
        return None
    return core + ("#" + quote(unquote(fragment), safe="") if sep else "")


def node_key(node: str) -> str:
    """Deduplication key ignoring display names and Hysteria 2 scheme aliases."""
    core = node.partition("#")[0]
    scheme, _, rest = core.partition("://")
    return "hysteria2://" + rest if scheme.lower() in HYSTERIA2_SCHEMES else core


def get_flag_emoji(country_code: str) -> str:
    if not country_code or len(country_code) != 2:
        return ""
    cc = country_code.upper()
    return chr(ord(cc[0]) + 127397) + chr(ord(cc[1]) + 127397)


def get_node_name(node_uri: str) -> str:
    return unquote(node_uri.split("#", 1)[1]) if "#" in node_uri else "Unknown Node"


def is_header_node(node_uri: str) -> bool:
    """True for subscription section dividers / auto-select placeholders."""
    name = get_node_name(node_uri)
    return "Авто" in name or "⬇" in name


def _emoji_match_key(text: str) -> str:
    return unicodedata.normalize("NFC", text).replace("\ufe0f", "").replace("\ufe0e", "")


def _is_regional_indicator(ch: str) -> bool:
    return 0x1F1E6 <= ord(ch) <= 0x1F1FF


def _is_valid_emoji(token: str) -> bool:
    if not token or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in token):
        return False
    has_base = False
    i, n = 0, len(token)
    while i < n:
        ch = token[i]
        cp = ord(ch)
        if ch in _KEYCAP_BASES:
            if i + 1 < n and token[i + 1] == "\u20e3":
                has_base = True
                i += 2
                continue
            if i + 2 < n and token[i + 1] in ("\ufe0e", "\ufe0f") and token[i + 2] == "\u20e3":
                has_base = True
                i += 3
                continue
            return False
        if cp in (0xFE0E, 0xFE0F, 0x200D) or 0xE0020 <= cp <= 0xE007F:
            i += 1
            continue
        if (cp >= 0x80 and unicodedata.category(ch).startswith("S")) or 0x1F000 <= cp <= 0x1FAFF or cp in _NON_SYMBOL_EMOJIS:
            has_base = True
            i += 1
            continue
        return False
    return has_base


def normalize_excluded_emojis(raw: object) -> List[str]:
    """Validate and deduplicate configured emojis (treating variation selectors as equivalent)."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("excluded_emojis must be a list of emojis")
    result: List[str] = []
    seen_keys = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("Each excluded emoji must be a non-empty string")
        cleaned = item.strip()
        if any(ord(c) < 32 or ord(c) == 127 for c in item) or not _is_valid_emoji(cleaned):
            raise ValueError(
                f"Invalid excluded emoji '{item}': pass emoji characters (comma-separated on the CLI, e.g. '⭐,🔥')."
            )
        key = _emoji_match_key(cleaned)
        if key and key not in seen_keys:
            seen_keys.add(key)
            result.append(cleaned)
    return result


def _contains_emoji_key(normalized_name: str, key: str) -> bool:
    if len(key) == 2 and _is_regional_indicator(key[0]) and _is_regional_indicator(key[1]):
        run_len = 0
        for idx, ch in enumerate(normalized_name):
            if _is_regional_indicator(ch):
                if run_len % 2 == 1 and normalized_name[idx - 1] == key[0] and ch == key[1]:
                    return True
                run_len += 1
            else:
                run_len = 0
        return False
    return key in normalized_name


def has_excluded_emoji(node_uri: str, excluded_emojis: Sequence[str]) -> bool:
    """True when the decoded node name contains any configured excluded emoji."""
    if not excluded_emojis or "#" not in node_uri:
        return False
    name = unquote(node_uri.split("#", 1)[1])
    if not name:
        return False
    norm_name = _emoji_match_key(name)
    for emoji in excluded_emojis:
        key = _emoji_match_key(emoji.strip())
        if key and _contains_emoji_key(norm_name, key):
            return True
    return False


def extract_node_protocol(node_uri: str) -> str:
    if "://" not in node_uri:
        return "VPN"
    proto = node_uri.split("://", 1)[0].upper()
    return {"SHADOWSOCKS": "SS", "HY2": "HYSTERIA2"}.get(proto, proto)


def extract_host_port(node_uri: str) -> Tuple[Optional[str], Optional[int]]:
    """Extract (host, port) from any supported proxy URI."""
    if extract_node_protocol(node_uri) == "HYSTERIA2":
        link = parse_hysteria2(node_uri)
        return (link.server, link.port) if link else (None, None)
    parsed = parse_share_link(node_uri)
    return (parsed[2], parsed[3]) if parsed else (None, None)


def format_descriptive_node_name(
    node: str,
    country_code: Optional[str],
    country_name: Optional[str],
    ip_str: str,
    speed_mbps: Optional[float] = None,
) -> str:
    """Build a clean, idempotent descriptive display name for a validated node."""
    proto = extract_node_protocol(node)
    orig_tag = "Node"
    if "#" in node:
        raw = unquote(node.split("#", 1)[1])
        m = re.search(r"\[[A-Za-z0-9_-]+:\s*([^\[\]]+)\]", raw, flags=re.IGNORECASE)
        if m:
            cleaned = m.group(1).strip()
            while inner := re.match(r"^\[[A-Za-z0-9_-]+:\s*(.+)\]$", cleaned, flags=re.IGNORECASE):
                cleaned = inner.group(1).strip()
        else:
            cleaned = re.sub(r"^\s*\[(?:⚡|[\d\.]+\s*MB/s|[A-Za-z0-9_-]+).*?\]\s*", "", raw, flags=re.IGNORECASE)
            cleaned = re.sub(r"^[\U0001F1E6-\U0001F1FF]{2}[-\s]*", "", cleaned).split("|")[0].strip()
        orig_tag = _FLAG_TAIL.sub("", cleaned).strip() or "Node"

    flag = get_flag_emoji(country_code) if country_code else "🌐"
    c_name = (country_name or country_code or "Unknown").replace(" ", "-")
    parts = [f"[{proto}: {orig_tag}] {flag} {c_name}"]
    if speed_mbps is not None and speed_mbps > 0:
        parts.append(f"⚡ {speed_mbps:.1f} MB/s")
    if ip_str:
        parts.append(ip_str)
    return " | ".join(parts)
