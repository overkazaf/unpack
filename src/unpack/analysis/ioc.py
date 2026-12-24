"""High-signal IOC (Indicator of Compromise) & security artifact classifier for DEX/ELF strings.

Suppresses benign Android/XML/W3C/Apache/SAX/OpenGIS schema, Java class-name, SDK version,
and Brotli/HTML/JSON blob noise while accurately extracting and classifying C2 URLs,
IPv4/IPv6 endpoints, suspicious domains, hardcoded secrets/API keys/JWTs/private keys,
anti-analysis probes, weak cryptography configurations, and dynamic code loading indicators.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Maximum window scanned inside giant embedded dictionary/HTML/JSON literals
_MAX_SCAN_WINDOW = 16384
_CLEAN_RAW_MAX_LEN = 160

# Fast single-pass C-engine pre-filter rejecting ~97% of plain DEX identifiers in <1 us.
_FAST_IOC_TRIGGER_RE = re.compile(
    r"(?:"
    r"://|[0-9]\.[0-9]|(?-i:\.[a-z]{2,8}$)|[:=]|-----BEGIN"
    r"|AKIA|ASIA|AIza|eyJ|gh[pousr]_|github_pat_|xox[baprs]-|[sr]k_live_"
    r"|/su(?:/|\b)|frida|gum-js|linjector|27042|/proc/self|tracerpid|xposed|lsposed|magisk|zygisk|shamiko"
    r"|debuggable|qemu|generic_x86"
    r"|ecb|cbc|des/|rc4|arc4|arcfour|sha1prng|ivparameterspec"
    r"|dexclassloader|delegatelastclassloader|dexfile|defineclass|system\.load|runtime\.getruntime"
    r")",
    re.IGNORECASE,
)

# URL pattern covering HTTP(S), WebSocket (ws/wss), and FTP endpoints
URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s'\"<>`\\|^`{}]{4,}", re.IGNORECASE)

# Strict IPv4 pattern: octets 0..255, rejecting ASN.1 OIDs, v1.2.3.4, and 26.6.0.23O770 builds
IP_RE = re.compile(
    r"(?<![A-Za-z0-9._\-])"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?![A-Za-z0-9._\-])"
)

# IPv4 with optional :port capture for endpoint context analysis
_IP_CONTEXT_RE = re.compile(
    r"(?<![A-Za-z0-9._\-])"
    r"((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))"
    r"(?::(\d{1,5}))?"
    r"(?![A-Za-z0-9._\-])"
)

# Case-sensitive, token-bounded high-confidence structured secrets
# (requires real Base64 body after PEM header so bare BouncyCastle parser constants don't fire)
_STRUCTURED_SECRET_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9+/])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9+/=])"
    r"|(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9_\-])"
    r"|(?i:-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)[\r\n\s]+[A-Za-z0-9+/=]{16,}"
    r"|(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_\-])"
    r"|(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,}(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{40,}(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_\-])xox[baprs]-[0-9A-Za-z\-]{16,}(?![A-Za-z0-9_\-])"
    r"|(?<![A-Za-z0-9_])(?:sk|rk)_live_[0-9A-Za-z]{20,}(?![A-Za-z0-9_])"
    r"|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"
    r")"
)

# Key/value credential assignment matcher (rejects camelCase log tags like doOnNewToken: / mInitToken = mInitToken)
_CRED_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?P<key>(?:api|app|auth|access|client|refresh|private|secret|link|ws|sign|admin)"
    r"[_-]?(?:key|secret|token|password|passwd)|secret|token|password|passwd)\b"
    r"(?:"
    r"\s*=\s*(?P<q1>['\"]?)(?P<val1>[A-Za-z0-9_\-+=/@.!#$%]{8,128})(?P=q1)"
    r"|['\"]?\s*:\s*(?P<q2>['\"])(?P<val2>[A-Za-z0-9_\-+=/@.!#$%]{8,128})(?P=q2)"
    r")",
    re.IGNORECASE,
)

# Public combined SECRET_RE retained for backward compatibility with external callers
SECRET_RE = re.compile(
    f"(?:{_STRUCTURED_SECRET_RE.pattern}|(?<![A-Za-z0-9])"
    r"(?:(?:api|app|auth|access|client|refresh|private|secret|link|ws|sign|admin)"
    r"[_-]?(?:key|secret|token|password|passwd)|(?i:secret|token|password|passwd))\b"
    r"(?:\s*=\s*['\"]?(?!(?i:null|none|true|false|undefined|https?)\b)[A-Za-z0-9_\-+=/]{8,}"
    r"|['\"]?\s*:\s*['\"](?!(?i:null|none|true|false|undefined|https?)\b)[A-Za-z0-9_\-+=/]{8,}['\"])"
    r")"
)

# Anti-analysis / root / Frida / Xposed / emulator detection indicators ("(?<![a-zA-Z])xposed" avoids "exposed")
ANTI_ANALYSIS_RE = re.compile(
    r"(?:"
    r"/system/bin/su|/system/xbin/su|/system/sbin/su|/sbin/su|/su/bin/su"
    r"|frida-server|frida-gadget|frida-agent|libfrida|re\.frida|(?<![a-zA-Z])frida(?!y)|gum-js-loop|linjector|:27042\b"
    r"|/proc/self/maps|/proc/self/status|/proc/self/task|TracerPid"
    r"|(?<![a-zA-Z])xposed|edxposed|lsposed|de\.robv\.android\.xposed"
    r"|magisk|zygisk|shamiko|com\.topjohnwu\.magisk"
    r"|ro\.debuggable|ro\.kernel\.qemu|generic_x86"
    r")",
    re.IGNORECASE,
)

# Weak cryptography transformations & insecure PRNG/digest modes
WEAK_CRYPTO_RE = re.compile(
    r"(?:"
    r"\bAES/ECB(?:/[A-Za-z0-9]+)?\b"
    r"|\bDES(?:ede)?/(?:ECB|CBC)(?:/[A-Za-z0-9]+)?\b"
    r"|\bDES\b(?=/)"
    r"|\b(?:RC4|ARC4|ARCFOUR|Blowfish/ECB)\b"
    r"|\bSHA1PRNG\b"
    r"|IvParameterSpec\(\s*\"0{8,}"
    r")",
    re.IGNORECASE,
)

# Dynamic code loading, native library side-loading & reflective execution strings
DYNAMIC_LOAD_RE = re.compile(
    r"(?:"
    r"L?dalvik[./]system[./](?:DexClassLoader|InMemoryDexClassLoader|DelegateLastClassLoader|DexFile);?"
    r"|java\.lang\.ClassLoader\.defineClass"
    r"|System\.load(?:Library)?\b"
    r"|Runtime\.getRuntime\(\)\.exec"
    r")",
)

# Benign XML / Android / W3C / Apache / SAX / Adobe / Sun / DASH-IF / Exif XMP schema & SDK doc URIs
_BENIGN_URL_PREFIXES: tuple[str, ...] = (
    "http://schemas.android.com/",
    "https://schemas.android.com/",
    "http://www.w3.org/",
    "https://www.w3.org/",
    "http://w3.org/",
    "http://xml.org/sax/",
    "https://xml.org/sax/",
    "http://xmlpull.org/",
    "https://xmlpull.org/",
    "http://javax.xml.",
    "https://javax.xml.",
    "http://apache.org/xml/",
    "https://apache.org/xml/",
    "http://www.apache.org/licenses/",
    "https://www.apache.org/licenses/",
    "http://jakarta.apache.org/",
    "http://commons.apache.org/",
    "http://java.sun.com/dtd/",
    "http://java.sun.com/xml/",
    "https://java.sun.com/xml/",
    "http://ns.adobe.com/",
    "https://ns.adobe.com/",
    "http://ns.google.com/",
    "https://ns.google.com/",
    "http://ns.oplus.com/",
    "http://ns.vivo.com/",
    "http://ns.xiaomi.com/",
    "http://dashif.org/",
    "https://dashif.org/",
    "http://g.co/dev/",
    "https://g.co/dev/",
    "http://purl.org/dc/",
    "http://purl.org/rss/",
    "http://schemas.xmlsoap.org/",
    "https://schemas.xmlsoap.org/",
    "http://schemas.openxmlformats.org/",
    "http://schemas.microsoft.com/SMI/",
    "https://developer.android.com/",
    "http://developer.android.com/",
    "https://kotlinlang.org/",
)

_WELL_KNOWN_PUBLIC_DNS_IPS = frozenset(
    {
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "114.114.114.114",
        "114.114.114.110",
        "223.5.5.5",
        "223.6.6.6",
    }
)

_VERSION_CONTEXT_RE = re.compile(
    r"(?:\b(?:version|ver|sdk|build|release|alpha|beta|snapshot|cronet|webkit|chrome)\b|ve-nle)",
    re.IGNORECASE,
)

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PRINTF_HOST_PREFIX_RE = re.compile(r"^%(?:\d+\$)?s\.", re.IGNORECASE)

# Standalone domain matcher (strictly lowercase DNS labels + known TLD, excluding Java classes/files)
_DOMAIN_CANDIDATE_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|me|app|dev|xyz|top|vip|icu|club|online|site|shop|tech|info|biz|"
    r"onion|ru|cn|cc|pw|tk|ml|ga|cf|gq|su|to|ly|sh|gg|ai|cloud|pro|live|fun|work|link|click)$"
)
DOMAIN_RE = _DOMAIN_CANDIDATE_RE

_JAVA_PACKAGE_ROOTS: tuple[str, ...] = (
    "java.",
    "javax.",
    "android.",
    "androidx.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "com.android.",
    "com.google.android.",
    "com.google.common.",
    "com.google.gson.",
    "com.google.protobuf.",
    "org.apache.",
    "org.json.",
    "org.xml.",
    "org.w3c.",
    "org.slf4j.",
    "org.jetbrains.",
    "okhttp3.",
    "okio.",
    "retrofit2.",
)

_FILE_EXT_SUFFIXES: tuple[str, ...] = (
    ".dex", ".cdex", ".oat", ".vdex", ".apk", ".apks", ".xapk", ".jar", ".aar", ".so", ".elf",
    ".xml", ".json", ".html", ".htm", ".css", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".ico", ".ttf", ".otf", ".mp3", ".mp4",
    ".wav", ".ogg", ".txt", ".log", ".cfg", ".ini", ".properties", ".gradle", ".java", ".kt",
    ".kts", ".cpp", ".cxx", ".cc", ".hpp", ".hxx", ".c", ".h", ".py", ".go", ".rs",
    ".class", ".smali", ".bin", ".dat", ".db", ".sqlite", ".zip", ".gz", ".tar",
)

_HIGH_RISK_TLDS: tuple[str, ...] = (
    ".onion", ".xyz", ".top", ".icu", ".vip", ".pw", ".tk", ".ml", ".ga", ".cf", ".gq", ".su",
)
_SUSPICIOUS_HOST_SUFFIXES: tuple[str, ...] = (
    ".ngrok.io", ".ngrok-free.app", ".duckdns.org", ".no-ip.org", ".no-ip.biz",
    ".ddns.net", ".workers.dev", ".pages.dev", ".trycloudflare.com",
    "pastebin.com", "raw.githubusercontent.com", "api.telegram.org",
)

_CRED_PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "null", "none", "true", "false", "undefined", "empty", "default",
    "changeme", "placeholder", "redacted", "example", "your_",
    "http://", "https://", "ws://", "wss://", "file://", "content://",
    "android.", "java.", "kotlin.", "com.", "org.",
)


@dataclass(frozen=True)
class IocFinding:
    """Structured threat-intelligence classification for a single string artifact."""

    value: str
    category: str           # Primary 5-bucket contract: url | ip | secret | anti_analysis | plain
    extended_category: str  # Rich bucket: url | ip | domain | secret | anti_analysis | weak_crypto | dynamic_loading
    subcategory: str
    severity: str           # critical | high | medium | low | info
    confidence: float
    matched_value: str = ""

    def __post_init__(self) -> None:
        if not self.matched_value:
            object.__setattr__(self, "matched_value", self.value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "category": self.category,
            "extended_category": self.extended_category,
            "subcategory": self.subcategory,
            "severity": self.severity,
            "confidence": round(self.confidence, 2),
        }


def _parse_ipv4_octets(ip: str) -> tuple[int, int, int, int] | None:
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    out: list[int] = []
    for p in parts:
        if not p or len(p) > 3 or not p.isascii() or not p.isdigit():
            return None
        if len(p) > 1 and p[0] == "0":
            return None
        v = int(p)
        if v > 255:
            return None
        out.append(v)
    return (out[0], out[1], out[2], out[3])


def _is_rfc1918_private_ip(octets: tuple[int, int, int, int]) -> bool:
    a, b, _c, _d = octets
    return a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)


def _is_reserved_or_non_routable_ip(octets: tuple[int, int, int, int]) -> bool:
    """Return True for 0.x.x.x, 127.x.x.x loopback, 169.254.x.x link-local, and 224..255.x.x.x."""
    a, b, _c, _d = octets
    return a == 0 or a == 127 or a >= 224 or (a == 169 and b == 254)


def _clean_and_validate_url(raw_url: str) -> tuple[str, str] | None:
    """Normalize trailing prose punctuation on ``raw_url`` and validate its host.

    Returns ``(clean_url, lowercase_host)`` or ``None`` if the URL host is malformed
    (e.g. ``http://interested``, ``http://get_sdk_version``, ``http://127.0.0.1:``).
    """
    url = raw_url.rstrip(".,;!'\"]}>")
    while url.endswith(")") and "(" not in url:
        url = url[:-1].rstrip(".,;!'\"]}>")
    if "://" not in url:
        return None
    _scheme, rest = url.split("://", 1)
    if ("/" in rest or "?" in rest or "#" in rest) and url.endswith(":"):
        url = url[:-1]
        _scheme, rest = url.split("://", 1)
    if not rest:
        return None
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not authority:
        return None
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if not authority:
        return None

    # IPv6 bracketed literal: [::1]:8080
    if authority.startswith("["):
        end_b = authority.find("]")
        if end_b <= 1:
            return None
        ipv6_body = authority[1:end_b]
        if ":" not in ipv6_body or not all(c in "0123456789abcdefABCDEF:.%" for c in ipv6_body):
            return None
        tail = authority[end_b + 1 :]
        if tail:
            if not tail.startswith(":"):
                return None
            port_s = tail[1:]
            if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
                return None
        return url, f"[{ipv6_body.lower()}]"

    if ":" in authority:
        host, port_s = authority.split(":", 1)
        if not port_s or not port_s.isascii() or not port_s.isdigit():
            return None
        if not (1 <= int(port_s) <= 65535):
            return None
    else:
        host = authority

    host_l = host.lower().rstrip(".")
    if not host_l or len(host_l) > 253:
        return None
    if host_l == "localhost":
        return url, host_l

    if _parse_ipv4_octets(host_l) is not None:
        return url, host_l

    # Allow leading printf host placeholder in template URLs like https://%1$s.m.wikipedia.org/...
    domain_check = _PRINTF_HOST_PREFIX_RE.sub("", host_l)
    labels = domain_check.split(".")
    if len(labels) < 2:
        return None
    tld = labels[-1]
    if not (2 <= len(tld) <= 24 and tld.isascii() and tld.isalpha()):
        return None
    if not all(_DNS_LABEL_RE.match(lbl) for lbl in labels):
        return None
    # Reject multi-octet numeric pseudo-domains like http://4.2.4.cn while keeping 163.com / 360.cn
    if len(labels) >= 3 and all(lbl.isdigit() for lbl in labels[:-1]):
        return None
    return url, host_l


def _is_benign_url(clean_url: str) -> bool:
    low = clean_url.lower()
    return any(low.startswith(pref) for pref in _BENIGN_URL_PREFIXES)


def is_benign_schema_url(value: str) -> bool:
    """Return True if ``value`` contains >=1 valid URL and EVERY valid URL is a benign schema URI."""
    raw_matches = URL_RE.findall(value[:_MAX_SCAN_WINDOW])
    if not raw_matches:
        return False
    valid_urls: list[str] = []
    for raw_u in raw_matches:
        validated = _clean_and_validate_url(raw_u)
        if validated is not None:
            valid_urls.append(validated[0])
    if not valid_urls:
        return False
    return all(_is_benign_url(u) for u in valid_urls)


def _is_noisy_wrapper(raw: str) -> bool:
    return (
        len(raw) > _CLEAN_RAW_MAX_LEN
        or "\n" in raw
        or "\r" in raw
        or ("<" in raw and ">" in raw)
        or (raw.lstrip().startswith(("{", "[")) and len(raw) > 80)
    )


def _match_secret(raw: str, scan_text: str, low_scan: str) -> tuple[str, str, str, float] | None:
    """Return ``(display_value, subcategory, severity, confidence)`` for genuine secrets, else None."""
    if (
        "akia" in low_scan
        or "asia" in low_scan
        or "aiza" in low_scan
        or "private key-----" in low_scan
        or "eyj" in low_scan
        or "gh" in low_scan
        or "xox" in low_scan
        or "_live_" in low_scan
        or ":aa" in low_scan
    ):
        m = _STRUCTURED_SECRET_RE.search(scan_text)
        if m is not None:
            tok = m.group(0)
            up = tok.upper()
            if "PRIVATE KEY-----" in up:
                sub, sev, conf = "private_key", "critical", 0.99
            elif tok.startswith(("AKIA", "ASIA")):
                sub, sev, conf = "aws_access_key", "critical", 0.98
            elif tok.startswith("AIza"):
                sub, sev, conf = "gcp_api_key", "high", 0.95
            elif tok.startswith("eyJ"):
                sub, sev, conf = "jwt_token", "high", 0.95
            elif tok.startswith(("gh", "github_pat_")):
                sub, sev, conf = "github_token", "critical", 0.98
            elif tok.startswith("xox"):
                sub, sev, conf = "slack_token", "critical", 0.98
            elif "_live_" in tok:
                sub, sev, conf = "stripe_secret_key", "critical", 0.99
            else:
                sub, sev, conf = "telegram_bot_token", "critical", 0.97
            disp = tok if _is_noisy_wrapper(raw) else raw.strip()
            return disp[:240], sub, sev, conf

    if ("=" not in scan_text and ":" not in scan_text) or not (
        "key" in low_scan or "secret" in low_scan or "token" in low_scan or "pass" in low_scan
    ):
        return None

    for cm in _CRED_ASSIGN_RE.finditer(scan_text):
        key = cm.group("key")
        quoted = bool(cm.group("q1") or cm.group("q2"))
        cred_val = cm.group("val1") or cm.group("val2") or ""
        low_val = cred_val.lower()
        if any(low_val.startswith(p) for p in _CRED_PLACEHOLDER_PREFIXES):
            continue
        if low_val == key.lower() or len(set(cred_val)) <= 2:
            continue
        # Reject unquoted pure-alphabetic variable/method identifiers (e.g. token = transactionId)
        if not quoted and cred_val.isalpha():
            continue
        # Reject values immediately followed by another assignment/colon (log formatting labels)
        end_pos = cm.end()
        if end_pos < len(scan_text) and scan_text[end_pos : end_pos + 2].lstrip().startswith((":", "=")):
            continue
        matched_expr = cm.group(0).strip()
        disp = matched_expr if _is_noisy_wrapper(raw) else raw.strip()
        return disp[:240], "hardcoded_credential", "high", 0.85

    return None


def _is_url_c2_like(clean_url: str, host_l: str) -> bool:
    if any(host_l.endswith(t) for t in _HIGH_RISK_TLDS):
        return True
    for h in _SUSPICIOUS_HOST_SUFFIXES:
        bare = h.lstrip(".")
        if host_l == bare or host_l.endswith("." + bare):
            return True
    if "discord.com/api/webhooks" in clean_url.lower():
        return True
    octets = _parse_ipv4_octets(host_l)
    return octets is not None and not _is_reserved_or_non_routable_ip(octets)


def _extract_valid_ip_endpoint(raw: str, scan_text: str) -> tuple[str, bool] | None:
    """Return ``(display_value, is_private)`` for a genuine IPv4 endpoint, filtering SDK versions."""
    for m in _IP_CONTEXT_RE.finditer(scan_text):
        ip = m.group(1)
        port_s = m.group(2)
        octets = _parse_ipv4_octets(ip)
        if octets is None or _is_reserved_or_non_routable_ip(octets):
            continue

        start, end = m.span()
        # Reject semantic version tags like "1.0.0.3-thirdparty", "1.4.32.15-alpha.5", "22.3.0.5/release"
        tail = scan_text[end : end + 16]
        if tail.startswith("-") and len(tail) > 1 and tail[1].isalnum():
            continue
        if re.match(r"^/(?:release|debug|alpha|beta|rc|snapshot)\b", tail, re.IGNORECASE):
            continue

        has_valid_port = bool(port_s and 1 <= int(port_s) <= 65535)
        if port_s and not has_valid_port:
            continue

        # Check surrounding 36-char context for SDK/version labels when no explicit :port is present
        if not has_valid_port:
            ctx_window = scan_text[max(0, start - 32) : min(len(scan_text), end + 24)]
            if _VERSION_CONTEXT_RE.search(ctx_window):
                continue

        is_private = _is_rfc1918_private_ip(octets)
        is_well_known_dns = ip in _WELL_KNOWN_PUBLIC_DNS_IPS
        has_uri_or_path_ctx = (
            has_valid_port
            or (start >= 2 and scan_text[start - 2 : start] == "//")
            or (tail.startswith("/") and len(tail) > 1 and tail[1].isalnum())
        )

        if not (is_private or is_well_known_dns or has_uri_or_path_ctx):
            # Distinguish bare 4-integer SDK/Cronet/WebView/VE version numbers
            # (e.g. "2.4.20.2", "4.0.77.1", "25.7.0.1", "18.1.2.1", "22.9.0.92") from public IPs.
            a, b, c, d = octets
            if (
                (a <= 9 and b <= 30)
                or (a <= 35 and b <= 15 and c == 0)
                or (a <= 35 and b <= 12 and c <= 12 and d <= 20)
            ):
                continue

        matched_ep = f"{ip}:{port_s}" if has_valid_port else ip
        stripped = raw.strip()
        disp = (
            matched_ep
            if (_is_noisy_wrapper(raw) or len(stripped) > 64)
            else stripped
        )
        return disp, is_private

    return None


def _is_likely_domain(value: str) -> bool:
    """Identify standalone lowercase FQDNs while rejecting Java classes, filenames, and numeric versions."""
    s = value.strip()
    if len(s) < 4 or len(s) > 253 or " " in s or "/" in s or ";" in s or "\n" in s:
        return False
    # Java class names have PascalCase segments; DNS hostnames in DEX literals are lowercase
    if any(ch.isupper() for ch in s):
        return False
    if any(s.startswith(root) for root in _JAVA_PACKAGE_ROOTS):
        return False
    if any(s.endswith(ext) for ext in _FILE_EXT_SUFFIXES):
        return False
    if not _DOMAIN_CANDIDATE_RE.match(s):
        return False
    if s.startswith(("com.", "org.", "net.", "io.", "me.", "co.", "dev.", "app.")):
        return False
    labels = s.split(".")
    if len(labels) < 2:
        return False
    # Require >=1 ASCII alphabetic letter in the registrable second-level domain label
    # immediately left of the TLD (e.g. "zijieapi.com" valid, "4.2.4.cn" rejected).
    sld = labels[-2]
    return any("a" <= ch <= "z" for ch in sld)


def classify_ioc(value: str) -> IocFinding | None:
    """Return a rich :class:`IocFinding` for ``value``, or ``None`` if benign/plain."""
    if not value or len(value) < 3:
        return None

    # Fast-skip Dalvik method prototype descriptors like "(Landroid/view/View;I)V"
    if value[0] == "(" and ")" in value and "://" not in value and "=" not in value:
        return None

    scan_text = value if len(value) <= _MAX_SCAN_WINDOW else value[:_MAX_SCAN_WINDOW]
    if _FAST_IOC_TRIGGER_RE.search(scan_text) is None:
        return None
    low_scan = scan_text.lower()

    # 1. Secrets / credentials / private keys / JWTs
    secret_hit = _match_secret(value, scan_text, low_scan)
    if secret_hit is not None:
        disp, sub, sev, conf = secret_hit
        return IocFinding(
            value=disp,
            category="secret",
            extended_category="secret",
            subcategory=sub,
            severity=sev,
            confidence=conf,
            matched_value=disp,
        )

    # 2. URLs (with host validation, benign XML/Android/W3C schema suppression, and clean URL extraction)
    if "://" in scan_text:
        best_url: tuple[int, str, str, str, float] | None = None
        for um in URL_RE.finditer(scan_text):
            validated = _clean_and_validate_url(um.group(0))
            if validated is None:
                continue
            clean_url, host_l = validated
            if _is_benign_url(clean_url):
                continue
            low_u = clean_url.lower()
            is_cleartext = low_u.startswith(("http://", "ws://", "ftp://"))
            if _is_url_c2_like(clean_url, host_l):
                rank, sub, sev, conf = 3, "suspicious_endpoint", "high", 0.92
            elif is_cleartext:
                rank, sub, sev, conf = 2, "cleartext_url", "medium", 0.85
            else:
                rank, sub, sev, conf = 1, "https_endpoint", "low", 0.80
            if best_url is None or rank > best_url[0]:
                best_url = (rank, clean_url, sub, sev, conf)
                if rank == 3:
                    break

        if best_url is not None:
            _rank, clean_url, sub, sev, conf = best_url
            # Always emit the clean extracted URL rather than surrounding prose/HTML/custom-scheme blobs
            disp_url = clean_url[:240]
            return IocFinding(
                value=disp_url,
                category="url",
                extended_category="url",
                subcategory=sub,
                severity=sev,
                confidence=conf,
                matched_value=disp_url,
            )

    # 3. Anti-analysis / root / Frida / Xposed / /proc probes
    if (
        "/su" in low_scan
        or "frida" in low_scan
        or "gum-js" in low_scan
        or "linjector" in low_scan
        or "27042" in low_scan
        or "/proc/self" in low_scan
        or "tracerpid" in low_scan
        or "xposed" in low_scan
        or "lsposed" in low_scan
        or "magisk" in low_scan
        or "zygisk" in low_scan
        or "shamiko" in low_scan
        or "debuggable" in low_scan
        or "qemu" in low_scan
        or "generic_x86" in low_scan
    ):
        am = ANTI_ANALYSIS_RE.search(scan_text)
        if am is not None:
            tok = am.group(0)
            low_tok = tok.lower()
            if "frida" in low_tok or "gum-js-loop" in low_tok or "27042" in low_tok or "linjector" in low_tok:
                sub = "anti_frida"
            elif "xposed" in low_tok or "lsposed" in low_tok:
                sub = "anti_xposed"
            elif "/su" in low_tok or "magisk" in low_tok or "zygisk" in low_tok or "shamiko" in low_tok:
                sub = "root_detection"
            elif "/proc/self" in low_tok or "tracerpid" in low_tok:
                sub = "anti_debug_proc"
            else:
                sub = "emulator_or_debug_check"
            disp = tok if _is_noisy_wrapper(value) else value.strip()
            return IocFinding(
                value=disp[:240],
                category="anti_analysis",
                extended_category="anti_analysis",
                subcategory=sub,
                severity="high",
                confidence=0.90,
                matched_value=tok,
            )

    # 4. IPv4 addresses (excluding ASN.1 OIDs, SDK versions, loopback/0.x/255.x)
    if "." in scan_text and any(d in scan_text for d in "0123456789"):
        ip_hit = _extract_valid_ip_endpoint(value, scan_text)
        if ip_hit is not None:
            disp_ip, is_private = ip_hit
            return IocFinding(
                value=disp_ip,
                category="ip",
                extended_category="ip",
                subcategory="private_or_loopback_ip" if is_private else "public_ipv4",
                severity="medium" if is_private else "high",
                confidence=0.88 if is_private else 0.94,
                matched_value=disp_ip,
            )

    # 5. Extended threat-intel signals (mapped to "plain" in legacy 5-bucket contract)
    if (
        "ecb" in low_scan
        or "cbc" in low_scan
        or "des/" in low_scan
        or "rc4" in low_scan
        or "arc4" in low_scan
        or "arcfour" in low_scan
        or "sha1prng" in low_scan
        or "ivparameterspec" in low_scan
    ):
        wm = WEAK_CRYPTO_RE.search(scan_text)
        if wm is not None:
            tok = wm.group(0)
            up = tok.upper()
            sub = "aes_ecb" if "AES/ECB" in up else ("sha1prng" if "SHA1PRNG" in up else "weak_cipher")
            disp = tok if _is_noisy_wrapper(value) else value.strip()
            return IocFinding(
                value=disp[:240],
                category="plain",
                extended_category="weak_crypto",
                subcategory=sub,
                severity="medium",
                confidence=0.92,
                matched_value=tok,
            )

    if (
        "classloader" in low_scan
        or "dexfile" in low_scan
        or "defineclass" in low_scan
        or "system.load" in low_scan
        or "runtime.getruntime" in low_scan
    ):
        dm = DYNAMIC_LOAD_RE.search(scan_text)
        if dm is not None:
            tok = dm.group(0)
            disp = tok if _is_noisy_wrapper(value) else value.strip()
            return IocFinding(
                value=disp[:240],
                category="plain",
                extended_category="dynamic_loading",
                subcategory="dex_or_native_loader",
                severity="medium",
                confidence=0.88,
                matched_value=tok,
            )

    if "." in value and ":" not in value and len(value) <= 255 and _is_likely_domain(value):
        clean_dom = value.strip()
        low = clean_dom.lower()
        high_risk = any(low.endswith(t) for t in _HIGH_RISK_TLDS) or any(
            low == h.lstrip(".") or low.endswith("." + h.lstrip("."))
            for h in _SUSPICIOUS_HOST_SUFFIXES
        )
        return IocFinding(
            value=clean_dom,
            category="plain",
            extended_category="domain",
            subcategory="suspicious_domain" if high_risk else "fqdn",
            severity="high" if high_risk else "low",
            confidence=0.90 if high_risk else 0.75,
            matched_value=clean_dom,
        )

    return None


def categorize_string(value: str, *, extended: bool = False) -> str:
    """Classify a DEX string literal into an IOC category.

    By default (``extended=False``), returns one of the 5 canonical categories
    (``"secret"``, ``"url"``, ``"anti_analysis"``, ``"ip"``, ``"plain"``) with
    benign XML/W3C/Android schema URLs, SDK versions, and ASN.1 OIDs suppressed to ``"plain"``.
    When ``extended=True``, also surfaces ``"weak_crypto"``, ``"dynamic_loading"``,
    and ``"domain"``.
    """
    finding = classify_ioc(value)
    if finding is None:
        return "plain"
    return finding.extended_category if extended else finding.category


__all__ = [
    "ANTI_ANALYSIS_RE",
    "DOMAIN_RE",
    "DYNAMIC_LOAD_RE",
    "IP_RE",
    "IocFinding",
    "SECRET_RE",
    "URL_RE",
    "WEAK_CRYPTO_RE",
    "categorize_string",
    "classify_ioc",
    "is_benign_schema_url",
]
