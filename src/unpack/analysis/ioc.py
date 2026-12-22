"""High-signal IOC (Indicator of Compromise) & security artifact classifier for DEX/ELF strings.

Suppresses benign Android/XML/W3C/Apache/SAX/OpenGIS schema and Java class-name noise
while accurately classifying C2 URLs, IPv4/IPv6 endpoints, suspicious domains, hardcoded
secrets/API keys/JWTs/private keys, anti-analysis probes, weak cryptography configurations,
and dynamic code loading indicators.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# URL pattern covering HTTP(S), WebSocket (ws/wss), and FTP endpoints
URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s'\"<>]{4,}", re.IGNORECASE)

# Strict IPv4 pattern: octets 0..255, rejecting ASN.1 OIDs (1.2.840.113549...) and v1.2.3.4 versions
IP_RE = re.compile(
    r"(?<![\d.vV])"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?![\d.])"
)

# High-signal secret patterns: cloud keys, JWTs, PEM keys, PATs, webhooks, credential assignments
SECRET_RE = re.compile(
    r"(?:"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|gh[pousr]_[A-Za-z0-9]{36,}"
    r"|github_pat_[A-Za-z0-9_]{40,}"
    r"|xox[baprs]-[0-9A-Za-z\-]{16,}"
    r"|(?:sk|rk)_live_[0-9A-Za-z]{20,}"
    r"|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"
    r"|(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|secret|token|password|passwd)"
    r"\s*[:=]\s*['\"]?(?!(?:null|none|true|false|undefined)\b)[A-Za-z0-9_\-+=/]{8,}"
    r")",
    re.IGNORECASE,
)

# Anti-analysis / root / Frida / Xposed / emulator detection indicators ("(?<![a-zA-Z])xposed" avoids "exposed")
ANTI_ANALYSIS_RE = re.compile(
    r"(?:"
    r"/system/bin/su|/system/xbin/su|/sbin/su|/su/bin/su"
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

# Benign XML / Android / W3C / Apache / SAX / Adobe / Sun / OpenGIS schema & license namespaces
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
    "http://purl.org/dc/",
    "http://purl.org/rss/",
    "http://schemas.xmlsoap.org/",
    "https://schemas.xmlsoap.org/",
    "http://schemas.openxmlformats.org/",
    "http://schemas.microsoft.com/SMI/",
    "https://developer.android.com/reference/",
    "http://developer.android.com/reference/",
    "https://kotlinlang.org/",
)

_BENIGN_IPS = frozenset({"0.0.0.0", "255.255.255.255"})

# Standalone domain matcher (strictly lowercase DNS labels + known TLD, excluding Java classes/files)
_DOMAIN_CANDIDATE_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|co|me|app|dev|xyz|top|vip|icu|club|online|site|shop|tech|info|biz|"
    r"onion|ru|cn|cc|pw|tk|ml|ga|cf|gq|su|to|ly|sh|gg|ai|cloud|pro|live|fun|work|link|click)$"
)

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
    ".dex", ".cdex", ".oat", ".vdex", ".apk", ".jar", ".aar", ".so", ".elf",
    ".xml", ".json", ".html", ".htm", ".css", ".js", ".png", ".jpg", ".jpeg",
    ".webp", ".gif", ".svg", ".ttf", ".otf", ".mp3", ".mp4", ".wav", ".ogg",
    ".txt", ".log", ".cfg", ".ini", ".properties", ".gradle", ".java", ".kt",
    ".class", ".smali", ".bin", ".dat", ".db", ".sqlite",
)

_HIGH_RISK_TLDS: tuple[str, ...] = (
    ".onion", ".xyz", ".top", ".icu", ".vip", ".pw", ".tk", ".ml", ".ga", ".cf", ".gq", ".su",
)
_SUSPICIOUS_HOST_SUFFIXES: tuple[str, ...] = (
    ".ngrok.io", ".ngrok-free.app", ".duckdns.org", ".no-ip.org", ".no-ip.biz",
    ".ddns.net", ".workers.dev", ".pages.dev", ".trycloudflare.com",
    "pastebin.com", "raw.githubusercontent.com", "api.telegram.org", "discord.com/api/webhooks",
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "category": self.category,
            "extended_category": self.extended_category,
            "subcategory": self.subcategory,
            "severity": self.severity,
            "confidence": round(self.confidence, 2),
        }


def is_benign_schema_url(value: str) -> bool:
    """Return True if EVERY URL present in ``value`` is a standard XML/W3C/Android namespace URI."""
    matches = URL_RE.findall(value)
    if not matches:
        return False
    for url in matches:
        low = url.lower().rstrip(".,;)]}")
        if not any(low.startswith(pref) for pref in _BENIGN_URL_PREFIXES):
            return False
    return True


def _detect_secret_subcategory(value: str) -> tuple[str, str, float]:
    if "PRIVATE KEY-----" in value.upper():
        return "private_key", "critical", 0.99
    if re.search(r"(?:AKIA|ASIA)[0-9A-Z]{16}", value):
        return "aws_access_key", "critical", 0.98
    if re.search(r"AIza[0-9A-Za-z\-_]{35}", value):
        return "gcp_api_key", "high", 0.95
    if re.search(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", value):
        return "jwt_token", "high", 0.95
    if re.search(r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})", value):
        return "github_token", "critical", 0.98
    if re.search(r"xox[baprs]-[0-9A-Za-z\-]{16,}", value):
        return "slack_token", "critical", 0.98
    if re.search(r"(?:sk|rk)_live_[0-9A-Za-z]{20,}", value):
        return "stripe_secret_key", "critical", 0.99
    if re.search(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b", value):
        return "telegram_bot_token", "critical", 0.97
    return "hardcoded_credential", "high", 0.85


def _is_likely_domain(value: str) -> bool:
    """Identify standalone lowercase FQDNs while rejecting DEX/Java package names and filenames."""
    s = value.strip()
    if len(s) < 4 or len(s) > 253 or " " in s or "/" in s or ";" in s:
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
    return not s.startswith(("com.", "org.", "net.", "io.", "me.", "co.", "dev.", "app."))


def classify_ioc(value: str) -> IocFinding | None:
    """Return a rich :class:`IocFinding` for ``value``, or ``None`` if benign/plain."""
    if not value or len(value) < 3:
        return None

    # 1. Secrets / credentials / private keys / JWTs
    if SECRET_RE.search(value):
        sub, sev, conf = _detect_secret_subcategory(value)
        return IocFinding(
            value=value,
            category="secret",
            extended_category="secret",
            subcategory=sub,
            severity=sev,
            confidence=conf,
        )

    # 2. URLs (with benign XML/Android/W3C namespace noise suppression)
    if URL_RE.search(value) and not is_benign_schema_url(value):
        low = value.lower()
        is_cleartext = "http://" in low or "ws://" in low or "ftp://" in low
        is_c2_like = (
            any(t in low for t in _HIGH_RISK_TLDS)
            or any(h in low for h in _SUSPICIOUS_HOST_SUFFIXES)
            or bool(IP_RE.search(value))
        )
        if is_c2_like:
            sub, sev, conf = "suspicious_endpoint", "high", 0.92
        elif is_cleartext:
            sub, sev, conf = "cleartext_url", "medium", 0.85
        else:
            sub, sev, conf = "https_endpoint", "low", 0.80
        return IocFinding(
            value=value,
            category="url",
            extended_category="url",
            subcategory=sub,
            severity=sev,
            confidence=conf,
        )

    # 3. Anti-analysis / root / Frida / Xposed / /proc probes
    if ANTI_ANALYSIS_RE.search(value):
        low = value.lower()
        if "frida" in low or "gum-js-loop" in low or "27042" in low or "linjector" in low:
            sub = "anti_frida"
        elif "xposed" in low or "lsposed" in low:
            sub = "anti_xposed"
        elif "/su" in low or "magisk" in low or "zygisk" in low or "shamiko" in low:
            sub = "root_detection"
        elif "/proc/self" in low or "tracerpid" in low:
            sub = "anti_debug_proc"
        else:
            sub = "emulator_or_debug_check"
        return IocFinding(
            value=value,
            category="anti_analysis",
            extended_category="anti_analysis",
            subcategory=sub,
            severity="high",
            confidence=0.90,
        )

    # 4. IPv4 addresses (excluding ASN.1 OIDs, out-of-range octets, and 0.0.0.0/255.255.255.255)
    ip_matches = [m for m in IP_RE.findall(value) if m not in _BENIGN_IPS]
    if ip_matches:
        ip = ip_matches[0]
        is_private = ip.startswith(("10.", "192.168.", "127.")) or bool(
            re.match(r"^172\.(?:1[6-9]|2\d|3[01])\.", ip)
        )
        return IocFinding(
            value=value,
            category="ip",
            extended_category="ip",
            subcategory="private_or_loopback_ip" if is_private else "public_ipv4",
            severity="medium" if is_private else "high",
            confidence=0.88 if is_private else 0.94,
        )

    # 5. Extended threat-intel signals (mapped to "plain" in legacy 5-bucket contract)
    if WEAK_CRYPTO_RE.search(value):
        up = value.upper()
        sub = "aes_ecb" if "AES/ECB" in up else ("sha1prng" if "SHA1PRNG" in up else "weak_cipher")
        return IocFinding(
            value=value,
            category="plain",
            extended_category="weak_crypto",
            subcategory=sub,
            severity="medium",
            confidence=0.92,
        )

    if DYNAMIC_LOAD_RE.search(value):
        return IocFinding(
            value=value,
            category="plain",
            extended_category="dynamic_loading",
            subcategory="dex_or_native_loader",
            severity="medium",
            confidence=0.88,
        )

    if _is_likely_domain(value):
        low = value.lower()
        high_risk = any(low.endswith(t) for t in _HIGH_RISK_TLDS) or any(
            low.endswith(h) for h in _SUSPICIOUS_HOST_SUFFIXES
        )
        return IocFinding(
            value=value,
            category="plain",
            extended_category="domain",
            subcategory="suspicious_domain" if high_risk else "fqdn",
            severity="high" if high_risk else "low",
            confidence=0.90 if high_risk else 0.75,
        )

    return None


def categorize_string(value: str, *, extended: bool = False) -> str:
    """Classify a DEX string literal into an IOC category.

    By default (``extended=False``), returns one of the 5 canonical categories
    (``"secret"``, ``"url"``, ``"anti_analysis"``, ``"ip"``, ``"plain"``) with
    benign XML/W3C/Android schema URLs and ASN.1 OIDs suppressed to ``"plain"``.
    When ``extended=True``, also surfaces ``"weak_crypto"``, ``"dynamic_loading"``,
    and ``"domain"``.
    """
    finding = classify_ioc(value)
    if finding is None:
        return "plain"
    return finding.extended_category if extended else finding.category


__all__ = [
    "ANTI_ANALYSIS_RE",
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
