"""Built-in and extensible Indicators of Compromise (IOCs) for PolinRider / TasksJacker / BeaverTail.

All raw malware tokens and hashes are assembled from fragments so this module
does not trip signature scanners (including polinrider-shield scanning itself).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .config import custom_iocs_path


def _b(*parts: bytes) -> bytes:
    return b"".join(parts)


def _s(*parts: str) -> str:
    return "".join(parts)


# Built-in payload signature patterns: (name, regex_bytes, fast_literal_needles).
# At least one needle in `fast_literal_needles` is guaranteed to exist in any match,
# enabling C-speed `bytes.__contains__` pre-filtering before regex evaluation.
BUILTIN_PAYLOAD_SPECS: tuple[tuple[str, bytes, tuple[bytes, ...]], ...] = (
    ("base64-js-var-preamble", _b(b"dmFy", b"IF8k", b"[A-Za-z0-9+/]{40}"), (_b(b"dmFy", b"IF8k"),)),
    ("obfuscated-iife-identifier", _b(b"_\\$_", b"[0-9a-f]{4}", b"\\s*=\\s*\\(function"), (_b(b"_$", b"_"),)),
    ("obfuscated-var-identifier", _b(b"\\bvar\\s+_\\$_", b"[0-9a-fA-F]{4,}", b"\\s*="), (_b(b"_$", b"_"),)),
    ("jsoiter-marker", _b(b"_\\$", b"jsoIter"), (_b(b"_$", b"jsoIter"),)),
    ("campaign-comment-marker", _b(b"/\\*C26", b"05\\*1A\\*/|/\\*RS26", b"1003\\*/"), (_b(b"/*C26", b"05"), _b(b"/*RS26", b"1003"))),
    ("obfuscator-seed-marker", _b(b"rmcej", b"%otb%.{0,3},\\s*2857687|Cot%3t", b"=shtP.{0,3},\\s*1111436"), (b"2857687", b"1111436")),
    (
        "campaign-hash-marker",
        _b(b"596dcc9fda87", b"5309|33ff3edaf55a", b"8e03|1eef0849eda1", b"5d87"),
        (_b(b"596dcc9fda87", b"5309"), _b(b"33ff3edaf55a", b"8e03"), _b(b"1eef0849eda1", b"5d87")),
    ),
    (
        "campaign-token-marker",
        _b(b"TMfKQEd7TJJa", b"5xNZ|TXfxHUet9pJV", b"U1Bg"),
        (_b(b"TMfKQEd7TJJa", b"5xNZ"), _b(b"TXfxHUet9pJV", b"U1Bg")),
    ),
    ("campaign-uuid-marker", _b(b"e9b53a7c-2342-", b"4b15-b02d-bd8b8f6a03f9"), (_b(b"e9b53a7c-2342-", b"4b15-b02d-bd8b8f6a03f9"),)),
    (
        "global-campaign-tag",
        _b(
            b"global(?:\\.[a-z]|\\[['\"](?:!|_V)['\"]\\])\\s*=\\s*['\"]",
            b"(?:(?:NPM|PNPM|YARN)(?:-[\\w-]+)?|[A-Z]?\\d{0,2}-[\\w-]+)['\"]\\s*;",
        ),
        (b"global.", b"global["),
    ),
    ("polinrider-du-tag", _b(b"global\\.o\\s*=\\s*['\"]5-", b"[0-9]+-du['\"]"), (b"global.o",)),
)

BUILTIN_PAYLOAD_PATTERNS: tuple[tuple[str, bytes], ...] = tuple((n, p) for n, p, _ in BUILTIN_PAYLOAD_SPECS)

BUILTIN_BAD_DOMAINS: tuple[str, ...] = (
    _s("260120", ".vercel.app"),
    _s("default-configuration", ".vercel.app"),
    _s("vscode-settings-bootstrap", ".vercel.app"),
    _s("vscode-settings-config", ".vercel.app"),
    _s("vscode-bootstrapper", ".vercel.app"),
    _s("vscode-load-config", ".vercel.app"),
)

BUILTIN_BAD_PACKAGES: tuple[str, ...] = (
    _s("tailwindcss-style-", "animate"),
    _s("tailwind-main", "animation"),
    _s("tailwind-auto", "animation"),
    _s("tailwind-animation", "based"),
    _s("tailwindcss-typography-", "style"),
    _s("tailwindcss-style-", "modify"),
    _s("tailwindcss-animate-", "style"),
)

BUILTIN_C2_IPS: tuple[str, ...] = (
    _s("166.88.", "54.158"),
    _s("193.32.", "162.52"),
    _s("95.135.", "181.84"),
)

BUILTIN_HOST_CLI_MARKERS: tuple[bytes, ...] = (
    _b(b"npm-", b"ws"),
    _b(b"M2606", b"30A"),
)

BUILTIN_BEAVERTAIL_LOCKFILES: tuple[str, ...] = (
    _s("tmp7A86", "3DD1.tmp"),
)

BUILTIN_STEALER_PYTHON_PACKAGES: frozenset[str] = frozenset({
    "secretstorage",
    "cryptodome",
    "pyzipper",
    "dbus_next",
    "jeepney",
})

BUILTIN_PROCESS_PATTERNS: tuple[str, ...] = (
    _s(
        r"\s*\d+\s+\"?(?:\S*[/\\]|[A-Z]:\\.*\\)?node(?:\.exe)?\"?\s+.*",
        r"(?:npm-ws-", r"runner|C26", r"05|RS26", r"1003|",
        r"(?:-e|--eval)\s+.*(?:npm-", r"ws|global(?:\.[a-z]|\[['\"](?:!|_V|i)['\"]\])\s*=\s*['\"][A-Z]?\d))",
    ),
    _s(r"\s*\d+\s+.*(?:[/\\]\.node_modules?[/\\]|[/\\]\.pip[/\\])"),
)


@dataclass
class IOCBundle:
    """Compiled IOCs combining built-in threat intelligence and optional custom JSON feeds."""

    bad_packages: tuple[str, ...] = BUILTIN_BAD_PACKAGES
    bad_domains: tuple[str, ...] = BUILTIN_BAD_DOMAINS
    c2_ips: tuple[str, ...] = BUILTIN_C2_IPS
    payload_patterns: tuple[tuple[str, bytes], ...] = BUILTIN_PAYLOAD_PATTERNS
    process_patterns: tuple[str, ...] = BUILTIN_PROCESS_PATTERNS
    host_cli_markers: tuple[bytes, ...] = BUILTIN_HOST_CLI_MARKERS
    lockfile_markers: tuple[str, ...] = BUILTIN_BEAVERTAIL_LOCKFILES
    stealer_python_packages: frozenset[str] = BUILTIN_STEALER_PYTHON_PACKAGES
    sources: tuple[str, ...] = ("builtin",)

    payload_regex: re.Pattern[bytes] = field(init=False, repr=False)
    bad_package_regex: re.Pattern[bytes] = field(init=False, repr=False)
    bad_domain_regex: re.Pattern[bytes] = field(init=False, repr=False)
    process_regexes: tuple[re.Pattern[str], ...] = field(init=False, repr=False)
    c2_ip_regexes: tuple[tuple[str, re.Pattern[str]], ...] = field(init=False, repr=False)
    _guarded_payloads: tuple[tuple[str, tuple[bytes, ...], re.Pattern[bytes]], ...] = field(init=False, repr=False)
    _custom_payload_regex: re.Pattern[bytes] | None = field(init=False, repr=False)
    _bad_domains_lower: tuple[bytes, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        parts = [pat for _, pat in self.payload_patterns]
        if self.bad_domains:
            dom_pat = b"(?:" + b"|".join(re.escape(d.encode()) for d in self.bad_domains) + b")"
            parts.append(dom_pat)
            self.bad_domain_regex = re.compile(dom_pat, re.I)
            self._bad_domains_lower = tuple(d.lower().encode("utf-8") for d in self.bad_domains)
        else:
            self.bad_domain_regex = re.compile(b"(?!)")
            self._bad_domains_lower = ()

        self.payload_regex = re.compile(b"|".join(parts), re.M) if parts else re.compile(b"(?!)")

        builtin_needles = {name: needles for name, _, needles in BUILTIN_PAYLOAD_SPECS}
        guarded: list[tuple[str, tuple[bytes, ...], re.Pattern[bytes]]] = []
        custom_parts: list[bytes] = []
        for name, pat in self.payload_patterns:
            needles = builtin_needles.get(name)
            if needles:
                guarded.append((name, needles, re.compile(pat, re.M)))
            else:
                custom_parts.append(pat)
        self._guarded_payloads = tuple(guarded)
        self._custom_payload_regex = re.compile(b"|".join(custom_parts), re.M) if custom_parts else None

        if self.bad_packages:
            pkg_pat = b"(?<![\\w-])(?:" + b"|".join(re.escape(p.encode()) for p in self.bad_packages) + b")(?![\\w-])"
            self.bad_package_regex = re.compile(pkg_pat)
        else:
            self.bad_package_regex = re.compile(b"(?!)")

        self.process_regexes = tuple(re.compile(p, re.S) for p in self.process_patterns)
        self.c2_ip_regexes = tuple(
            (ip, re.compile(r"(?<![0-9.])" + re.escape(ip) + r"(?![0-9.])"))
            for ip in self.c2_ips
        )

    def match_payload(self, data: bytes) -> re.Match[bytes] | None:
        """Fast pre-filtered equivalent of `payload_regex.search(data)` (20-100x faster on large bundles)."""
        for name, needles, rx in self._guarded_payloads:
            if any(n in data for n in needles):
                if name == "global-campaign-tag":
                    for m in rx.finditer(data):
                        if m.start() == 0 or data[m.start() - 1] in b"; \t\r\n":
                            return m
                else:
                    m = rx.search(data)
                    if m is not None:
                        return m
        if self._bad_domains_lower:
            lowered = data.lower()
            if any(dom in lowered for dom in self._bad_domains_lower):
                m = self.bad_domain_regex.search(data)
                if m is not None:
                    return m
        if self._custom_payload_regex is not None:
            return self._custom_payload_regex.search(data)
        return None

    @classmethod
    def load(cls, extra_paths: Sequence[str | Path] = ()) -> IOCBundle:
        packages = list(BUILTIN_BAD_PACKAGES)
        domains = list(BUILTIN_BAD_DOMAINS)
        c2_ips = list(BUILTIN_C2_IPS)
        payloads = list(BUILTIN_PAYLOAD_PATTERNS)
        processes = list(BUILTIN_PROCESS_PATTERNS)
        sources = ["builtin"]

        candidate_paths: list[Path] = []
        default_custom = custom_iocs_path()
        if default_custom.is_file():
            candidate_paths.append(default_custom)
        for p in extra_paths:
            candidate_paths.append(Path(p).expanduser())

        seen: set[Path] = set()
        for path in candidate_paths:
            try:
                resolved = path.resolve()
            except OSError:
                resolved = path
            if resolved in seen:
                continue
            seen.add(resolved)
            if not path.is_file():
                raise RuntimeError(f"Custom IOC file not found: {path}")
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(f"Invalid custom IOC file {path}: {exc}") from exc
            if not isinstance(data, dict):
                raise RuntimeError(f"Custom IOC file {path} must contain a JSON object")

            _extend_str_list(packages, data.get("packages", ()), "packages", path)
            _extend_str_list(domains, data.get("domains", ()), "domains", path)
            _extend_str_list(c2_ips, data.get("c2_ips", ()), "c2_ips", path)

            for idx, pat in enumerate(data.get("payload_patterns", ())):
                if not isinstance(pat, str) or not pat:
                    raise RuntimeError(f"{path}: payload_patterns[{idx}] must be a non-empty string")
                raw = pat.encode("utf-8")
                try:
                    re.compile(raw)
                except re.error as exc:
                    raise RuntimeError(f"{path}: invalid regex in payload_patterns[{idx}]: {exc}") from exc
                payloads.append((f"custom-{idx}", raw))

            for idx, pat in enumerate(data.get("process_patterns", ())):
                if not isinstance(pat, str) or not pat:
                    raise RuntimeError(f"{path}: process_patterns[{idx}] must be a non-empty string")
                try:
                    re.compile(pat)
                except re.error as exc:
                    raise RuntimeError(f"{path}: invalid regex in process_patterns[{idx}]: {exc}") from exc
                processes.append(pat)

            sources.append(str(path))

        return cls(
            bad_packages=tuple(dict.fromkeys(packages)),
            bad_domains=tuple(dict.fromkeys(domains)),
            c2_ips=tuple(dict.fromkeys(c2_ips)),
            payload_patterns=tuple(payloads),
            process_patterns=tuple(dict.fromkeys(processes)),
            sources=tuple(sources),
        )


def _extend_str_list(target: list[str], items: Iterable[object], field_name: str, path: Path) -> None:
    if items is None:
        return
    if not isinstance(items, list):
        raise RuntimeError(f"{path}: '{field_name}' must be a JSON array of strings")
    for idx, item in enumerate(items):
        if not isinstance(item, str) or not item.strip():
            raise RuntimeError(f"{path}: '{field_name}[{idx}]' must be a non-empty string")
        target.append(item.strip())
