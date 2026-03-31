from __future__ import annotations

import argparse
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit


OSC_RE = re.compile(r"\x1b\][^\x07]*(?:\x07|\x1b\\)")
ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
URL_RE = re.compile(r"https?://[^\s)]+")
NMAP_SERVICE_RE = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)(?:\s+(.+))?$")
DIRSEARCH_RE = re.compile(
    r"^\[(?P<time>\d{2}:\d{2}:\d{2})\]\s+"
    r"(?P<status>\d{3})\s+-\s+(?P<size>.+?)\s+-\s+(?P<url>https?://\S+)$"
)
NUCLEI_RE = re.compile(
    r"^\[(?P<template>[^\]]+)\]\s+\[(?P<protocol>[^\]]+)\]\s+\[(?P<severity>[^\]]+)\]\s+"
    r"(?P<target>\S+)(?:\s+\[(?P<extra>.+)\])?$"
)
ZAP_ALERT_RE = re.compile(
    r"^(?P<kind>WARN|FAIL)-NEW:\s+(?P<title>.+?)\s+\[(?P<id>\d+)\]\s+x\s+(?P<count>\d+)$"
)


@dataclass
class SourceRef:
    tool: str
    file_name: str
    line_number: int
    snippet: str


@dataclass
class Finding:
    asset: str
    location: str
    title: str
    category: str
    subject: str
    summary: str
    why_it_matters: str
    remediation: str
    confidence: float
    sources: list[SourceRef] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    raw_severities: set[str] = field(default_factory=set)
    attributes: dict[str, object] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_label: str = ""
    status: str = ""

    def merge(self, other: "Finding") -> None:
        self.confidence = max(self.confidence, other.confidence)
        self.summary = choose_longer(self.summary, other.summary)
        self.why_it_matters = choose_longer(self.why_it_matters, other.why_it_matters)
        self.remediation = choose_longer(self.remediation, other.remediation)
        self.location = choose_location(self.location, other.location)
        self.sources.extend(other.sources)
        self.evidence = dedupe_ordered(self.evidence + other.evidence)
        self.raw_severities |= other.raw_severities
        self.attributes = merge_attributes(self.attributes, other.attributes)


@dataclass
class AssetRecord:
    asset: str
    urls: set[str] = field(default_factory=set)
    titles: set[str] = field(default_factory=set)
    services: set[str] = field(default_factory=set)
    technologies: set[str] = field(default_factory=set)
    notable_paths: set[str] = field(default_factory=set)
    notes: set[str] = field(default_factory=set)


@dataclass
class ParseResult:
    findings: list[Finding] = field(default_factory=list)
    inventory: dict[str, AssetRecord] = field(default_factory=dict)
    suppressed: list[str] = field(default_factory=list)

    def asset(self, asset_name: str) -> AssetRecord:
        if asset_name not in self.inventory:
            self.inventory[asset_name] = AssetRecord(asset=asset_name)
        return self.inventory[asset_name]


def choose_longer(left: str, right: str) -> str:
    return right if len(right) > len(left) else left


def choose_location(left: str, right: str) -> str:
    if not left:
        return right
    if not right:
        return left
    if left == right:
        return left
    if "multiple" in left.lower():
        return left
    if "multiple" in right.lower():
        return right
    return left


def merge_attributes(left: dict[str, object], right: dict[str, object]) -> dict[str, object]:
    merged = dict(left)
    for key, value in right.items():
        if key not in merged:
            merged[key] = value
            continue
        current = merged[key]
        if isinstance(current, set) and isinstance(value, set):
            merged[key] = current | value
        elif isinstance(current, list) and isinstance(value, list):
            merged[key] = dedupe_ordered(current + value)
        elif isinstance(current, int) and isinstance(value, int):
            merged[key] = max(current, value)
        elif isinstance(current, float) and isinstance(value, float):
            merged[key] = max(current, value)
        elif not current and value:
            merged[key] = value
    return merged


def dedupe_ordered(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if not value:
            continue
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def strip_ansi(text: str) -> str:
    text = OSC_RE.sub("", text)
    text = ANSI_RE.sub("", text)
    return text.replace("\r", "")


def clean_text(text: str) -> str:
    text = strip_ansi(text)
    return text.replace("\x00", "")


def read_clean_lines(path: Path) -> list[tuple[int, str]]:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    cleaned = clean_text(raw)
    return [(index, line.rstrip()) for index, line in enumerate(cleaned.splitlines(), start=1)]


def asset_from_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme and parsed.netloc:
        return parsed.netloc.lower()
    return url.strip().lower()


def normalize_path(url_or_path: str) -> str:
    if "://" in url_or_path:
        parsed = urlsplit(url_or_path)
        path = parsed.path or "/"
    else:
        path = url_or_path or "/"
    lowered = path.strip()
    if not lowered.startswith("/"):
        lowered = f"/{lowered}"
    return lowered.lower()


def location_from_url(url: str) -> str:
    parsed = urlsplit(url)
    location = parsed.path or "/"
    if parsed.query:
        location = f"{location}?{parsed.query}"
    return location


def extract_first_url(text: str) -> str:
    match = URL_RE.search(text)
    return match.group(0) if match else ""


def title_for_header(header_name: str) -> str:
    titles = {
        "x-frame-options": "Missing X-Frame-Options header",
        "x-content-type-options": "Missing X-Content-Type-Options header",
        "content-security-policy": "Missing Content-Security-Policy header",
        "permissions-policy": "Missing Permissions-Policy header",
        "referrer-policy": "Missing Referrer-Policy header",
        "content-type": "Missing Content-Type header",
    }
    return titles.get(header_name, f"Missing {header_name} header")


def why_for_category(category: str, subject: str = "") -> str:
    reasons = {
        "sql_injection": "Attackers can manipulate database queries, extract data, and potentially pivot deeper into the application.",
        "missing_security_header": "Missing browser-facing security headers weakens baseline protections against common client-side attack paths.",
        "weak_http_method": "Unnecessary HTTP verbs can widen the attack surface and enable actions that should not be exposed publicly.",
        "technology_disclosure": "Technology and framework leaks help attackers tailor exploits and fingerprint the application stack.",
        "file_exposure": "Publicly reachable source or build artifacts can expose internal logic, routes, dependencies, and deployment details.",
        "metadata_exposure": "Operational metadata can reveal project structure and aid follow-on reconnaissance.",
        "public_metadata": "Public metadata files can disclose crawl paths or internal references that are useful during enumeration.",
        "backup_artifact_candidate": "Backup-like artifacts in the web root may expose historic code or sensitive data if any are truly downloadable.",
        "protected_metadata": "Version-control metadata should not be web-accessible, even when direct reads are blocked.",
        "cors_misconfiguration": "Permissive cross-origin policy can allow untrusted origins to interact with application responses.",
        "cacheable_content": "Unexpectedly cacheable content can expose sensitive or stale responses through shared caches.",
        "csp_gap": "A partially defined CSP is weaker than intended and may leave browser fallback behavior open in unsafe ways.",
        "dev_environment": "Development endpoints and tooling are not intended for production exposure and often reveal extra internals.",
    }
    return reasons.get(category, f"This issue can increase exposure around {subject or category}.")


def remediation_for(category: str, subject: str = "") -> str:
    remediations = {
        "sql_injection": "Use parameterized queries everywhere, validate server-side inputs, and store passwords as strong salted hashes instead of plaintext.",
        "missing_security_header": f"Add the {subject} header at the application or reverse-proxy layer and verify it is present on all relevant responses.".strip(),
        "weak_http_method": "Disable unnecessary HTTP methods such as TRACE, PUT, and DELETE on public routes unless they are explicitly required and protected.",
        "technology_disclosure": "Suppress identifying response headers and avoid exposing framework details in production error responses.",
        "file_exposure": "Remove these files from the deployed web root or block direct access to them through the web server or application routing layer.",
        "metadata_exposure": "Keep repository metadata and developer-only support files out of the published web root.",
        "public_metadata": "Review the file contents and keep only intentionally public entries that do not disclose sensitive paths or operational detail.",
        "backup_artifact_candidate": "Search the deployment artifact and web root for backup or certificate leftovers and remove any that should never be public.",
        "protected_metadata": "Move VCS metadata outside the served directory and return 404 for those paths where possible.",
        "cors_misconfiguration": "Restrict allowed origins to trusted domains and review whether credentials, non-simple methods, or sensitive responses are exposed cross-origin.",
        "cacheable_content": "Mark dynamic or user-specific responses with explicit no-store or no-cache headers when they should not be cached.",
        "csp_gap": "Define explicit fallback CSP directives or strengthen the policy so browser behavior does not fall back to permissive defaults.",
        "dev_environment": "Do not expose development servers or hot-reload tooling outside trusted development environments.",
    }
    return remediations.get(category, "Review the exposed behavior, confirm business need, and reduce exposure where it is not required.")


def add_asset_url(result: ParseResult, url: str) -> None:
    asset = asset_from_url(url)
    record = result.asset(asset)
    record.urls.add(url)
    record.notable_paths.add(location_from_url(url))


def propose_finding(
    result: ParseResult,
    *,
    tool: str,
    file_name: str,
    line_number: int,
    line: str,
    asset: str,
    location: str,
    title: str,
    category: str,
    subject: str,
    summary: str,
    confidence: float,
    severity: str | None = None,
    evidence: list[str] | None = None,
    attributes: dict[str, object] | None = None,
) -> None:
    finding = Finding(
        asset=asset.lower(),
        location=location,
        title=title,
        category=category,
        subject=subject.lower(),
        summary=summary,
        why_it_matters=why_for_category(category, subject),
        remediation=remediation_for(category, subject),
        confidence=confidence,
        sources=[SourceRef(tool=tool, file_name=file_name, line_number=line_number, snippet=line.strip())],
        evidence=evidence or [line.strip()],
        raw_severities={severity.lower()} if severity else set(),
        attributes=attributes or {},
    )
    result.findings.append(finding)

def parse_nmap(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    host = ""
    current_asset = ""
    ignored_fingerprint = 0

    for line_number, line in lines:
        if not line:
            continue
        if "submit.cgi?new-service" in line or line.startswith("SF-Port"):
            ignored_fingerprint += 1
            continue

        host_match = re.search(r"Nmap scan report for (\S+)", line)
        if host_match:
            host = host_match.group(1)
            continue

        service_match = NMAP_SERVICE_RE.match(line)
        if service_match and host:
            port, service, details = service_match.groups()
            current_asset = f"{host}:{port}"
            record = result.asset(current_asset)
            record.services.add(service)
            if details:
                record.notes.add(details.strip())
                if "express" in details.lower():
                    record.technologies.add("Express")
            continue

        if line.startswith("|_http-title:") and current_asset:
            title = line.split(":", 1)[1].strip()
            if title:
                result.asset(current_asset).titles.add(title)
            continue

        if "Supported Methods:" in line and current_asset:
            methods = line.split(":", 1)[1].strip()
            result.asset(current_asset).notes.add(f"Supported methods: {methods}")
            continue

        risky_methods = re.search(r"Potentially risky methods:\s*(.+)$", line)
        if risky_methods and current_asset:
            for method in risky_methods.group(1).split():
                propose_finding(
                    result,
                    tool="nmap",
                    file_name=path.name,
                    line_number=line_number,
                    line=line,
                    asset=current_asset,
                    location="/",
                    title=f"{method} method exposed",
                    category="weak_http_method",
                    subject=method,
                    summary=f"Nmap reported the potentially risky HTTP method {method} on {current_asset}.",
                    confidence=0.65,
                )
            continue

        if "X-Powered-By:" in line and current_asset:
            header_value = line.split(":", 1)[1].strip()
            result.asset(current_asset).technologies.add(header_value)
            propose_finding(
                result,
                tool="nmap",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=current_asset,
                location="/",
                title='Server leaks framework via "X-Powered-By"',
                category="technology_disclosure",
                subject="x-powered-by",
                summary=f'The response on {current_asset} discloses framework information through the "X-Powered-By" header.',
                confidence=0.8,
            )
            continue

        if "Access-Control-Allow-Origin: *" in line and current_asset:
            propose_finding(
                result,
                tool="nmap",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=current_asset,
                location="/",
                title="Wildcard CORS policy observed",
                category="cors_misconfiguration",
                subject="access-control-allow-origin:*",
                summary=f"{current_asset} returned Access-Control-Allow-Origin: * in the HTTP response headers.",
                confidence=0.7,
            )
            continue

        content_header = re.search(r"X-Content-Type-Options:\s*nosniff", line, re.IGNORECASE)
        if content_header and current_asset:
            result.asset(current_asset).notes.add("X-Content-Type-Options: nosniff present")

    if ignored_fingerprint:
        result.suppressed.append(f"nmap: suppressed {ignored_fingerprint} service fingerprint lines from {path.name}.")


def parse_nikto(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    current_url = ""
    backup_candidates: dict[str, list[str]] = defaultdict(list)

    for line_number, line in lines:
        section_match = re.match(r"--- Nikto Results for (https?://\S+) ---", line)
        if section_match:
            current_url = section_match.group(1)
            add_asset_url(result, current_url)
            continue

        if not current_url or not line.startswith("+"):
            continue

        asset = asset_from_url(current_url)
        content = line.lstrip("+ ").strip()
        if not content:
            continue

        if content.startswith("Target ") or content.startswith("Start Time") or content.startswith("Server:"):
            continue

        if "anti-clickjacking X-Frame-Options header is not present" in content:
            propose_finding(
                result,
                tool="nikto",
                file_name=path.name,
                line_number=line_number,
                line=content,
                asset=asset,
                location="/",
                title=title_for_header("x-frame-options"),
                category="missing_security_header",
                subject="x-frame-options",
                summary=f"Nikto reported that {asset} does not return the X-Frame-Options header.",
                confidence=0.82,
            )
            continue

        if "X-Content-Type-Options header is not set" in content:
            propose_finding(
                result,
                tool="nikto",
                file_name=path.name,
                line_number=line_number,
                line=content,
                asset=asset,
                location="/",
                title=title_for_header("x-content-type-options"),
                category="missing_security_header",
                subject="x-content-type-options",
                summary=f"Nikto reported that {asset} does not return the X-Content-Type-Options header.",
                confidence=0.82,
            )
            continue

        if "/robots.txt:" in content:
            propose_finding(
                result,
                tool="nikto",
                file_name=path.name,
                line_number=line_number,
                line=content,
                asset=asset,
                location="/robots.txt",
                title="robots.txt is publicly reachable",
                category="public_metadata",
                subject="/robots.txt",
                summary=f"{asset} exposes robots.txt and Nikto noted that it contains entries worth manual review.",
                confidence=0.9,
            )
            continue

        if "Retrieved x-powered-by header" in content:
            propose_finding(
                result,
                tool="nikto",
                file_name=path.name,
                line_number=line_number,
                line=content,
                asset=asset,
                location="/",
                title='Server leaks framework via "X-Powered-By"',
                category="technology_disclosure",
                subject="x-powered-by",
                summary=f"Nikto observed an X-Powered-By header on {asset}.",
                confidence=0.8,
            )
            continue

        exposure_match = re.match(r"(?P<path>/[^:]+): (?P<message>.+)$", content)
        if not exposure_match:
            continue

        found_path = exposure_match.group("path")
        message = exposure_match.group("message")
        normalized = normalize_path(found_path)

        if "Potentially interesting backup/cert file found" in message:
            backup_candidates[asset].append(normalized)
            continue

        if "Node.js package file found" in message:
            propose_finding(
                result,
                tool="nikto",
                file_name=path.name,
                line_number=line_number,
                line=content,
                asset=asset,
                location=normalized,
                title=f"Publicly exposed file: {normalized}",
                category="file_exposure",
                subject=normalized,
                summary=f"Nikto identified {normalized} as a publicly reachable package artifact on {asset}.",
                confidence=0.72,
                attributes={"path": normalized, "http_status": 200},
            )
            continue

        if ".gitignore file found" in message:
            propose_finding(
                result,
                tool="nikto",
                file_name=path.name,
                line_number=line_number,
                line=content,
                asset=asset,
                location=normalized,
                title=f"Publicly exposed metadata file: {normalized}",
                category="metadata_exposure",
                subject=normalized,
                summary=f"{asset} exposes the repository metadata file {normalized}.",
                confidence=0.72,
                attributes={"path": normalized, "http_status": 200},
            )
            continue

        if "Readme Found" in message:
            propose_finding(
                result,
                tool="nikto",
                file_name=path.name,
                line_number=line_number,
                line=content,
                asset=asset,
                location=normalized,
                title=f"Publicly exposed metadata file: {normalized}",
                category="metadata_exposure",
                subject=normalized,
                summary=f"{asset} exposes the documentation file {normalized}.",
                confidence=0.7,
                attributes={"path": normalized, "http_status": 200},
            )

    for asset, paths in backup_candidates.items():
        sample_paths = ", ".join(sorted(set(paths))[:5])
        propose_finding(
            result,
            tool="nikto",
            file_name=path.name,
            line_number=0,
            line=f"{len(paths)} backup-like file candidates",
            asset=asset,
            location="Multiple paths",
            title="Potential backup or certificate artifacts discovered",
            category="backup_artifact_candidate",
            subject="backup-artifact-spray",
            summary=f"Nikto reported {len(paths)} backup-like file names under {asset}; this should be treated as a low-confidence candidate until any file is confirmed downloadable.",
            confidence=0.28,
            evidence=[f"Examples: {sample_paths}"] if sample_paths else [],
            attributes={"count": len(paths), "paths": sorted(set(paths))[:20]},
        )

def parse_zap(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    pending_alert: dict[str, object] | None = None
    pass_count = 0

    def flush_alert() -> None:
        nonlocal pending_alert
        if not pending_alert:
            return

        title = str(pending_alert["title"])
        entries = [u for u in pending_alert.get("urls", []) if isinstance(u, str)]
        grouped: dict[tuple[str, str], list[str]] = defaultdict(list)

        for entry in entries:
            url = extract_first_url(entry)
            if not url:
                continue
            grouped[(asset_from_url(url), location_from_url(url))].append(entry.strip())

        for (asset, location), grouped_urls in grouped.items():
            if title == "Missing Anti-clickjacking Header":
                propose_finding(
                    result,
                    tool="zap",
                    file_name=path.name,
                    line_number=int(pending_alert["line_number"]),
                    line=title,
                    asset=asset,
                    location=location if len(grouped_urls) == 1 else "Multiple paths",
                    title=title_for_header("x-frame-options"),
                    category="missing_security_header",
                    subject="x-frame-options",
                    summary=f"ZAP flagged the X-Frame-Options header as missing on {asset}.",
                    confidence=0.8,
                    evidence=grouped_urls,
                )
            elif title == "X-Content-Type-Options Header Missing":
                propose_finding(
                    result,
                    tool="zap",
                    file_name=path.name,
                    line_number=int(pending_alert["line_number"]),
                    line=title,
                    asset=asset,
                    location=location if len(grouped_urls) == 1 else "Multiple paths",
                    title=title_for_header("x-content-type-options"),
                    category="missing_security_header",
                    subject="x-content-type-options",
                    summary=f"ZAP flagged the X-Content-Type-Options header as missing on {asset}.",
                    confidence=0.8,
                    evidence=grouped_urls,
                )
            elif title == "Content Security Policy (CSP) Header Not Set":
                propose_finding(
                    result,
                    tool="zap",
                    file_name=path.name,
                    line_number=int(pending_alert["line_number"]),
                    line=title,
                    asset=asset,
                    location=location if len(grouped_urls) == 1 else "Multiple paths",
                    title=title_for_header("content-security-policy"),
                    category="missing_security_header",
                    subject="content-security-policy",
                    summary=f"ZAP reported that CSP is not set on {asset}.",
                    confidence=0.78,
                    evidence=grouped_urls,
                )
            elif title == "Permissions Policy Header Not Set":
                propose_finding(
                    result,
                    tool="zap",
                    file_name=path.name,
                    line_number=int(pending_alert["line_number"]),
                    line=title,
                    asset=asset,
                    location=location if len(grouped_urls) == 1 else "Multiple paths",
                    title=title_for_header("permissions-policy"),
                    category="missing_security_header",
                    subject="permissions-policy",
                    summary=f"ZAP reported that Permissions-Policy is missing on {asset}.",
                    confidence=0.74,
                    evidence=grouped_urls,
                )
            elif title == 'Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s)':
                propose_finding(
                    result,
                    tool="zap",
                    file_name=path.name,
                    line_number=int(pending_alert["line_number"]),
                    line=title,
                    asset=asset,
                    location=location if len(grouped_urls) == 1 else "Multiple paths",
                    title='Server leaks framework via "X-Powered-By"',
                    category="technology_disclosure",
                    subject="x-powered-by",
                    summary=f'ZAP observed "X-Powered-By" header disclosure on {asset}.',
                    confidence=0.82,
                    evidence=grouped_urls,
                )
            elif title == "Cross-Domain Misconfiguration":
                propose_finding(
                    result,
                    tool="zap",
                    file_name=path.name,
                    line_number=int(pending_alert["line_number"]),
                    line=title,
                    asset=asset,
                    location=location if len(grouped_urls) == 1 else "Multiple paths",
                    title="Wildcard CORS policy observed",
                    category="cors_misconfiguration",
                    subject="access-control-allow-origin:*",
                    summary=f"ZAP reported cross-domain policy weaknesses on {asset}.",
                    confidence=0.8,
                    evidence=grouped_urls,
                )
            elif title == "Storable and Cacheable Content":
                propose_finding(
                    result,
                    tool="zap",
                    file_name=path.name,
                    line_number=int(pending_alert["line_number"]),
                    line=title,
                    asset=asset,
                    location=location,
                    title="Cacheable content warning",
                    category="cacheable_content",
                    subject="cacheable-response",
                    summary=f"ZAP flagged cacheable content behavior on {asset}.",
                    confidence=0.58,
                    evidence=grouped_urls,
                )
            elif title == "CSP: Failure to Define Directive with No Fallback":
                propose_finding(
                    result,
                    tool="zap",
                    file_name=path.name,
                    line_number=int(pending_alert["line_number"]),
                    line=title,
                    asset=asset,
                    location=location if len(grouped_urls) == 1 else "Multiple paths",
                    title="CSP fallback directives are incomplete",
                    category="csp_gap",
                    subject="csp-no-fallback",
                    summary=f"ZAP reported CSP fallback gaps on {asset}.",
                    confidence=0.72,
                    evidence=grouped_urls,
                )
            else:
                result.suppressed.append(f"zap: suppressed unsupported alert '{title}' from {path.name}.")

        pending_alert = None

    for line_number, line in lines:
        if line.startswith("PASS:"):
            pass_count += 1
            continue

        alert_match = ZAP_ALERT_RE.match(line)
        if alert_match:
            flush_alert()
            pending_alert = {
                "title": alert_match.group("title"),
                "line_number": line_number,
                "urls": [],
            }
            continue

        if pending_alert and line.strip().startswith("http"):
            pending_alert["urls"].append(line.strip())
            continue

        if pending_alert and line and not line.startswith(" "):
            flush_alert()

    flush_alert()
    if pass_count:
        result.suppressed.append(f"zap: suppressed {pass_count} PASS-only checks from {path.name}.")


def parse_nuclei(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    info_lines = 0
    noise_lines = 0

    for line_number, line in lines:
        if not line:
            continue
        if line.startswith("[INF]") or line.startswith("[WRN]") or line.startswith("[ERR]"):
            noise_lines += 1
            continue

        match = NUCLEI_RE.match(line)
        if not match:
            continue

        template = match.group("template").lower()
        severity = match.group("severity").lower()
        target = match.group("target")
        extra = match.group("extra") or ""

        if severity == "info":
            info_lines += 1

        if template in {"mysql-info", "mysql-detect"}:
            record = result.asset(target.lower())
            record.services.add("mysql")
            record.technologies.add("MySQL")
            if extra:
                record.notes.add(extra)
            continue

        if template == "node-express-dev-env":
            asset = asset_from_url(target)
            add_asset_url(result, target)
            propose_finding(
                result,
                tool="nuclei",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location=location_from_url(target),
                title="Development environment indicators exposed",
                category="dev_environment",
                subject="node-express-dev-env",
                summary=f"Nuclei matched a Node/Express development environment signature on {asset}.",
                confidence=0.78,
                severity=severity,
            )
            continue

        if template.startswith("http-missing-security-headers:"):
            header_name = template.split(":", 1)[1]
            curated_headers = {
                "x-frame-options",
                "x-content-type-options",
                "content-security-policy",
                "permissions-policy",
                "referrer-policy",
                "missing-content-type",
            }
            if header_name not in curated_headers:
                noise_lines += 1
                continue
            normalized_header = "content-type" if header_name == "missing-content-type" else header_name
            asset = asset_from_url(target)
            add_asset_url(result, target)
            propose_finding(
                result,
                tool="nuclei",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location=location_from_url(target),
                title=title_for_header(normalized_header),
                category="missing_security_header",
                subject=normalized_header,
                summary=f"Nuclei reported that {normalized_header} is missing on {asset}.",
                confidence=0.78,
                severity=severity,
            )
            continue

        if template == "package-json":
            asset = asset_from_url(target)
            add_asset_url(result, target)
            normalized = normalize_path(target)
            propose_finding(
                result,
                tool="nuclei",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location=location_from_url(target),
                title=f"Publicly exposed file: {normalized}",
                category="file_exposure",
                subject=normalized,
                summary=f"Nuclei discovered the publicly reachable file {normalized} on {asset}.",
                confidence=0.88,
                severity=severity,
                attributes={"path": normalized, "http_status": 200},
            )
            continue

        if template == "readme-md":
            asset = asset_from_url(target)
            add_asset_url(result, target)
            normalized = normalize_path(target)
            propose_finding(
                result,
                tool="nuclei",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location=location_from_url(target),
                title=f"Publicly exposed metadata file: {normalized}",
                category="metadata_exposure",
                subject=normalized,
                summary=f"Nuclei discovered the publicly reachable documentation file {normalized} on {asset}.",
                confidence=0.86,
                severity=severity,
                attributes={"path": normalized, "http_status": 200},
            )
            continue

        if template in {"robots-txt", "robots-txt-endpoint"}:
            asset = asset_from_url(target)
            add_asset_url(result, target)
            propose_finding(
                result,
                tool="nuclei",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location="/robots.txt",
                title="robots.txt is publicly reachable",
                category="public_metadata",
                subject="/robots.txt",
                summary=f"Nuclei detected a public robots.txt file on {asset}.",
                confidence=0.9,
                severity=severity,
            )
            continue

        if template.startswith("tech-detect:"):
            tech = template.split(":", 1)[1].replace("-", " ").title()
            asset = asset_from_url(target)
            add_asset_url(result, target)
            result.asset(asset).technologies.add(tech)
            continue

        noise_lines += 1

    if noise_lines:
        result.suppressed.append(f"nuclei: suppressed {noise_lines} noisy or unsupported lines from {path.name}.")
    if info_lines:
        result.suppressed.append(f"nuclei: reviewed {info_lines} informational lines while keeping only supported detections from {path.name}.")

def extract_sqlmap_host(line: str) -> str:
    match = re.search(r"output/([^/]+)/", line)
    if match:
        return match.group(1)
    return ""


def redact_table_rows(rows: list[str]) -> str:
    for row in rows:
        stripped = row.strip().lower()
        if stripped.startswith("|") and "username" in stripped and "password" in stripped:
            return "Credential rows were dumped, but usernames and passwords are redacted in this report."
    return "Credential values were dumped, but the final report redacts the row contents."


def parse_sqlmap(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    parameter = ""
    injection_type = ""
    title = ""
    dbms = ""
    web_tech = ""
    current_db = ""
    table_name = ""
    entries = 0
    host = ""
    dumped_rows: list[str] = []

    for _, line in lines:
        if not host:
            host = extract_sqlmap_host(line)

        parameter_match = re.match(r"Parameter:\s+(.+)$", line)
        if parameter_match:
            parameter = parameter_match.group(1).strip()
            continue

        injection_match = re.match(r"Type:\s+(.+)$", line)
        if injection_match:
            injection_type = injection_match.group(1).strip()
            continue

        title_match = re.match(r"Title:\s+(.+)$", line)
        if title_match:
            title = title_match.group(1).strip()
            continue

        if line.startswith("Payload:"):
            continue

        if line.startswith("web application technology:"):
            web_tech = line.split(":", 1)[1].strip()
            continue

        if line.startswith("back-end DBMS:"):
            dbms = line.split(":", 1)[1].strip()
            continue

        current_db_match = re.search(r"resumed:\s+([A-Za-z0-9_]+)$", line)
        if current_db_match and not current_db:
            current_db = current_db_match.group(1)
            continue

        table_match = re.search(r"for table '([^']+)' in database '([^']+)'", line)
        if table_match:
            table_name = table_match.group(1)
            if not current_db:
                current_db = table_match.group(2)
            continue

        entry_match = re.match(r"\[(\d+) entries\]", line.strip())
        if entry_match:
            entries = int(entry_match.group(1))
            continue

        if line.startswith("|") and not set(line.strip()) <= {"|", "-", "+"}:
            dumped_rows.append(line.strip())

    if not parameter and not title:
        result.suppressed.append(f"sqlmap: no resumable injection details were extracted from {path.name}.")
        return

    asset = host.lower() if host else "unknown-web-target"
    evidence = []
    if parameter:
        evidence.append(f"Parameter: {parameter}")
    if injection_type:
        evidence.append(f"Technique: {injection_type}")
    if title:
        evidence.append(f"Payload family: {title}")
    if web_tech:
        evidence.append(f"Web technology: {web_tech}")
    if dbms:
        evidence.append(f"DBMS: {dbms}")
    if current_db and table_name:
        evidence.append(f"Database/Table: {current_db}.{table_name}")
    if entries:
        evidence.append(f"Rows returned: {entries}")
    evidence.append(redact_table_rows(dumped_rows))

    summary_bits = []
    if parameter:
        summary_bits.append(f"parameter {parameter}")
    if current_db and table_name and entries:
        summary_bits.append(f"{entries} row(s) from {current_db}.{table_name}")
    summary_tail = " and ".join(summary_bits) if summary_bits else "database content"
    summary = f"sqlmap reported a confirmed injection issue on {summary_tail}."

    propose_finding(
        result,
        tool="sqlmap",
        file_name=path.name,
        line_number=1,
        line=title or "sqlmap resumed injection point",
        asset=asset,
        location=parameter or "POST body parameter",
        title="Confirmed SQL injection with data extraction",
        category="sql_injection",
        subject=parameter or "sql-injection",
        summary=summary,
        confidence=0.99,
        severity="critical",
        evidence=evidence,
        attributes={
            "dbms": dbms,
            "web_technology": web_tech,
            "database": current_db,
            "table": table_name,
            "row_count": entries,
        },
    )


def is_dirsearch_noise(path_name: str) -> bool:
    return bool(re.match(r"^/\.(?:flac|gif|ico|jpe?g|mp3|pdf|png|txt)$", path_name))


def parse_dirsearch(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    git_hits: dict[str, list[str]] = defaultdict(list)
    noise_hits = 0

    for line_number, line in lines:
        match = DIRSEARCH_RE.match(line)
        if not match:
            continue

        status = int(match.group("status"))
        url = match.group("url")
        asset = asset_from_url(url)
        path_name = normalize_path(url)

        if status == 404:
            continue

        if is_dirsearch_noise(path_name) or "%c0%ae" in path_name or "%ff" in path_name:
            noise_hits += 1
            continue

        if path_name.startswith("/.git"):
            git_hits[asset].append(path_name)
            continue

        add_asset_url(result, url)
        record = result.asset(asset)
        record.notable_paths.add(path_name)

        if path_name == "/robots.txt":
            propose_finding(
                result,
                tool="dirsearch",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location=path_name,
                title="robots.txt is publicly reachable",
                category="public_metadata",
                subject="/robots.txt",
                summary=f"dirsearch confirmed that {path_name} is reachable on {asset}.",
                confidence=0.95,
                attributes={"http_status": status, "path": path_name},
            )
            continue

        if status == 200 and (
            path_name in {"/package.json", "/package-lock.json", "/tsconfig.json"}
            or path_name.startswith("/src/")
        ):
            propose_finding(
                result,
                tool="dirsearch",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location=path_name,
                title=f"Publicly exposed file: {path_name}",
                category="file_exposure",
                subject=path_name,
                summary=f"dirsearch confirmed that {path_name} is directly reachable on {asset}.",
                confidence=0.93,
                attributes={"http_status": status, "path": path_name},
            )
            continue

        if status == 200 and path_name in {"/readme.md", "/.gitignore"}:
            propose_finding(
                result,
                tool="dirsearch",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location=path_name,
                title=f"Publicly exposed metadata file: {path_name}",
                category="metadata_exposure",
                subject=path_name,
                summary=f"dirsearch confirmed that {path_name} is directly reachable on {asset}.",
                confidence=0.92,
                attributes={"http_status": status, "path": path_name},
            )
            continue

    for asset, paths in git_hits.items():
        sample = ", ".join(sorted(set(paths))[:5])
        propose_finding(
            result,
            tool="dirsearch",
            file_name=path.name,
            line_number=1,
            line=sample or ".git metadata paths returned 403",
            asset=asset,
            location="Multiple .git paths",
            title="Repository metadata paths are web-accessible but blocked",
            category="protected_metadata",
            subject=".git",
            summary=f"dirsearch found {len(paths)} .git-related paths on {asset} returning 403, which suggests repository metadata is inside the served tree even though direct reads were blocked.",
            confidence=0.76,
            evidence=[sample] if sample else [],
            attributes={"http_status": 403, "paths": sorted(set(paths))[:20]},
        )

    if noise_hits:
        result.suppressed.append(f"dirsearch: suppressed {noise_hits} likely SPA fallback or fuzzing-noise hits from {path.name}.")


def parse_wapiti(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    current_url = ""
    skipped_requests = 0

    for line_number, line in lines:
        section_match = re.match(r"--- Wapiti Results for (https?://\S+) ---", line)
        if section_match:
            current_url = section_match.group(1)
            add_asset_url(result, current_url)
            continue

        if "requests were skipped due to network issues" in line:
            skipped_requests += 1
            continue

        if "[!] TRACE method is allowed on the server" in line and current_url:
            asset = asset_from_url(current_url)
            propose_finding(
                result,
                tool="wapiti",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=asset,
                location=location_from_url(current_url),
                title="TRACE method exposed",
                category="weak_http_method",
                subject="trace",
                summary=f"Wapiti confirmed that TRACE is allowed on {asset}.",
                confidence=0.9,
            )
            continue

        method_match = re.match(
            r"Method (?P<method>\w+) returned(?: (?P<status>\d{3}) server code)? .* on (?P<url>https?://\S+)",
            line,
        )
        if not method_match:
            continue

        method = method_match.group("method").upper()
        status = method_match.group("status") or ""
        url = method_match.group("url")
        asset = asset_from_url(url)
        location = location_from_url(url)

        if method not in {"TRACE", "PUT", "DELETE"}:
            continue
        if status == "404":
            continue

        propose_finding(
            result,
            tool="wapiti",
            file_name=path.name,
            line_number=line_number,
            line=line,
            asset=asset,
            location=location,
            title=f"{method} method exposed",
            category="weak_http_method",
            subject=method.lower(),
            summary=f"Wapiti observed the HTTP method {method} behaving differently from a normal GET response on {asset}.",
            confidence=0.8 if method == "TRACE" else 0.68,
        )

    if skipped_requests:
        result.suppressed.append(f"wapiti: noted {skipped_requests} skipped-request lines in {path.name}.")


def parse_whatweb(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    current_url = ""
    current_asset = ""

    for line_number, line in lines:
        match = re.match(r"WhatWeb report for (https?://\S+)", line)
        if match:
            current_url = match.group(1)
            current_asset = asset_from_url(current_url)
            add_asset_url(result, current_url)
            continue

        if not current_asset:
            continue

        if line.startswith("Title"):
            title = line.split(":", 1)[1].strip()
            if title:
                result.asset(current_asset).titles.add(title)
            continue

        if line.startswith("Summary"):
            summary = line.split(":", 1)[1].strip()
            result.asset(current_asset).notes.add(summary)
            if "X-Powered-By" in summary:
                propose_finding(
                    result,
                    tool="whatweb",
                    file_name=path.name,
                    line_number=line_number,
                    line=line,
                    asset=current_asset,
                    location="/",
                    title='Server leaks framework via "X-Powered-By"',
                    category="technology_disclosure",
                    subject="x-powered-by",
                    summary=f"WhatWeb observed X-Powered-By disclosure in the response summary for {current_asset}.",
                    confidence=0.78,
                )
            continue

        if line.strip().startswith("X-Powered-By:"):
            value = line.split(":", 1)[1].strip()
            result.asset(current_asset).technologies.add(value)
            continue

        if line.strip().startswith("Access-Control-Allow-Origin: *"):
            propose_finding(
                result,
                tool="whatweb",
                file_name=path.name,
                line_number=line_number,
                line=line,
                asset=current_asset,
                location="/",
                title="Wildcard CORS policy observed",
                category="cors_misconfiguration",
                subject="access-control-allow-origin:*",
                summary=f"WhatWeb captured Access-Control-Allow-Origin: * on {current_asset}.",
                confidence=0.7,
            )


def parse_arachni(path: Path, result: ParseResult) -> None:
    lines = read_clean_lines(path)
    current_url = ""
    current_asset = ""
    zero_issue_count = 0
    retry_noise = 0

    for _, line in lines:
        section_match = re.match(r"--- Arachni Results for (https?://\S+) ---", line)
        if section_match:
            current_url = section_match.group(1)
            current_asset = asset_from_url(current_url)
            add_asset_url(result, current_url)
            continue

        if "0 issues were detected." in line:
            zero_issue_count += 1
            continue

        if "Retrying for:" in line:
            retry_noise += 1
            continue

        if not current_url:
            continue

        url = extract_first_url(line)
        if not url:
            continue
        if asset_from_url(url) != current_asset:
            continue
        add_asset_url(result, url)

    if zero_issue_count:
        result.suppressed.append(f"arachni: suppressed {zero_issue_count} zero-issue summary blocks from {path.name}.")
    if retry_noise:
        result.suppressed.append(f"arachni: suppressed {retry_noise} crawl-noise lines from {path.name}.")


def parse_report_folder(input_dir: Path) -> ParseResult:
    result = ParseResult()
    parsers = {
        "nmap.txt": parse_nmap,
        "nikto.txt": parse_nikto,
        "zap.txt": parse_zap,
        "nuclei.txt": parse_nuclei,
        "sqlmap.txt": parse_sqlmap,
        "dirsearch.txt": parse_dirsearch,
        "wapiti.txt": parse_wapiti,
        "whatweb.txt": parse_whatweb,
        "arachni.txt": parse_arachni,
    }

    for report_name, parser in parsers.items():
        report_path = input_dir / report_name
        if report_path.exists():
            parser(report_path, result)
        else:
            result.suppressed.append(f"missing input: {report_name} was not found in {input_dir}.")

    merged = merge_findings(result.findings)
    score_findings(merged)
    result.findings = sorted(merged, key=lambda finding: (-finding.risk_score, finding.asset, finding.title))
    return result


def merge_findings(findings: list[Finding]) -> list[Finding]:
    merged: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        key = (finding.asset, finding.category, finding.subject)
        if key not in merged:
            merged[key] = finding
            continue
        merged[key].merge(finding)
    return list(merged.values())


def label_for_score(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score >= 1.0:
        return "Low"
    return "Info"


def status_for_confidence(confidence: float) -> str:
    if confidence >= 0.9:
        return "Confirmed"
    if confidence >= 0.75:
        return "Likely"
    if confidence >= 0.55:
        return "Needs review"
    return "Candidate"


def score_findings(findings: list[Finding]) -> None:
    for finding in findings:
        path_name = str(finding.attributes.get("path", finding.subject))
        severity_floor = max((severity_score(label) for label in finding.raw_severities), default=0.0)
        tool_count = len({source.tool for source in finding.sources})

        score = severity_floor
        if finding.category == "sql_injection":
            row_count = int(finding.attributes.get("row_count", 0) or 0)
            score = 9.8 if row_count else 9.4
        elif finding.category == "file_exposure":
            if path_name.endswith(("package.json", "package-lock.json", "tsconfig.json")) or path_name.startswith("/src/"):
                score = 8.2
            else:
                score = 7.4
        elif finding.category == "metadata_exposure":
            score = 5.2 if path_name.endswith(".gitignore") else 4.6
        elif finding.category == "protected_metadata":
            score = 2.8
        elif finding.category == "backup_artifact_candidate":
            score = 2.0
        elif finding.category == "weak_http_method":
            method = finding.subject.upper()
            score = 6.6 if method == "TRACE" else 5.8
        elif finding.category == "missing_security_header":
            header = finding.subject
            if header in {"x-frame-options", "content-security-policy"}:
                score = 5.8
            elif header in {"x-content-type-options", "permissions-policy"}:
                score = 5.2
            elif header == "content-type":
                score = 4.4
            else:
                score = 4.1
        elif finding.category == "technology_disclosure":
            score = 1.6
        elif finding.category == "public_metadata":
            score = 0.9
        elif finding.category == "cors_misconfiguration":
            score = 6.2
        elif finding.category == "cacheable_content":
            score = 2.2
        elif finding.category == "csp_gap":
            score = 4.7
        elif finding.category == "dev_environment":
            score = 6.7

        if tool_count > 1 and finding.category not in {"backup_artifact_candidate", "sql_injection"}:
            score = min(9.9, score + 0.2)
            finding.confidence = min(0.99, finding.confidence + 0.05)

        if finding.category == "backup_artifact_candidate":
            finding.confidence = min(finding.confidence, 0.35)

        finding.risk_score = round(score, 1)
        finding.risk_label = label_for_score(finding.risk_score)
        finding.status = status_for_confidence(finding.confidence)


def severity_score(label: str) -> float:
    mapping = {
        "critical": 9.5,
        "high": 8.0,
        "medium": 5.5,
        "low": 2.5,
        "info": 0.5,
    }
    return mapping.get(label.lower(), 0.0)


def escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def top_findings(findings: list[Finding], count: int = 3) -> list[Finding]:
    meaningful = [finding for finding in findings if finding.risk_score >= 1.0]
    return meaningful[:count]


def curate_notable_paths(paths: set[str]) -> list[str]:
    curated: dict[str, str] = {}
    for original in paths:
        lowered = original.lower()
        if lowered.startswith("/node_modules/"):
            continue
        if lowered.startswith("/assets/"):
            continue
        if lowered.startswith("/@vite") or lowered.startswith("/@react-refresh"):
            continue
        if lowered.startswith("/tel:"):
            continue
        if "?import" in lowered:
            continue
        if lowered in {'/"', "/'"}:
            continue
        if lowered.endswith((".webp", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".mp3", ".pdf")):
            continue
        curated.setdefault(lowered, lowered)

    preferred_order = [
        "/",
        "/login",
        "/contact",
        "/menu",
        "/reservations",
        "/blog",
        "/robots.txt",
        "/package.json",
        "/package-lock.json",
        "/readme.md",
        "/.gitignore",
        "/src/app.js",
        "/src/main.tsx",
        "/tsconfig.json",
        "/components",
    ]
    ordered = [path for path in preferred_order if path in curated]
    remaining = sorted(path for path in curated if path not in ordered)
    return ordered + remaining


def render_inventory(inventory: dict[str, AssetRecord]) -> str:
    lines = ["## Asset Inventory", ""]
    for asset_name in sorted(inventory):
        asset = inventory[asset_name]
        lines.append(f"### {asset.asset}")
        services = ", ".join(sorted(asset.services)) or "None captured"
        technologies = ", ".join(sorted(asset.technologies)) or "None captured"
        titles = ", ".join(sorted(asset.titles)) or "None captured"
        notable = ", ".join(curate_notable_paths(asset.notable_paths)[:12]) or "None captured"
        notes = "; ".join(sorted(asset.notes)[:6]) or "None captured"
        lines.append(f"- Services: {services}")
        lines.append(f"- Technologies: {technologies}")
        lines.append(f"- Titles: {titles}")
        lines.append(f"- Notable paths: {notable}")
        lines.append(f"- Notes: {notes}")
        lines.append("")
    return "\n".join(lines)


def render_findings_table(findings: list[Finding]) -> str:
    main_findings = [finding for finding in findings if finding.risk_score >= 1.0]
    lines = [
        "## Deduplicated Findings",
        "",
        "| Risk | Title | Asset | Confidence | Reported By | Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for finding in main_findings:
        tools = ", ".join(sorted({source.tool for source in finding.sources}))
        lines.append(
            "| "
            f"{finding.risk_label} ({finding.risk_score:.1f}) | "
            f"{escape_cell(finding.title)} | "
            f"{escape_cell(finding.asset)} | "
            f"{finding.confidence:.2f} | "
            f"{escape_cell(tools)} | "
            f"{escape_cell(finding.status)} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_finding_detail(index: int, finding: Finding) -> str:
    tools = ", ".join(sorted({source.tool for source in finding.sources}))
    evidence_lines = finding.evidence[:8]
    source_lines = [
        f"- `{source.tool}`: {source.file_name}:{source.line_number} - {source.snippet}"
        for source in finding.sources[:8]
    ]
    detail_lines = [
        f"### {index}. {finding.title}",
        "",
        f"- Risk: {finding.risk_label} ({finding.risk_score:.1f})",
        f"- Asset: {finding.asset}",
        f"- Location: {finding.location}",
        f"- Confidence: {finding.confidence:.2f}",
        f"- Reported by: {tools}",
        f"- Status: {finding.status}",
        "",
        f"**Summary**  \n{finding.summary}",
        "",
        f"**Why It Matters**  \n{finding.why_it_matters}",
        "",
        f"**Remediation**  \n{finding.remediation}",
        "",
        "**Evidence**",
    ]
    detail_lines.extend(f"- {item}" for item in evidence_lines or ["No evidence captured"])
    detail_lines.append("")
    detail_lines.append("**Source References**")
    detail_lines.extend(source_lines or ["- None captured"])
    detail_lines.append("")
    return "\n".join(detail_lines)


def render_info_appendix(findings: list[Finding]) -> str:
    info_findings = [finding for finding in findings if finding.risk_score < 1.0]
    lines = ["## Appendix A: Informational Detections", ""]
    if not info_findings:
        lines.append("- No informational-only detections were kept outside the main findings table.")
        lines.append("")
        return "\n".join(lines)

    for finding in info_findings:
        tools = ", ".join(sorted({source.tool for source in finding.sources}))
        lines.append(
            f"- {finding.title} on {finding.asset} ({finding.risk_label} {finding.risk_score:.1f}, {tools}): {finding.summary}"
        )
    lines.append("")
    return "\n".join(lines)


def render_suppressed_appendix(suppressed: list[str]) -> str:
    lines = ["## Appendix B: Suppressed Noise", ""]
    if not suppressed:
        lines.append("- No suppressed items were recorded.")
        lines.append("")
        return "\n".join(lines)

    for item in dedupe_ordered(suppressed):
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


def render_markdown(result: ParseResult, input_dir: Path) -> str:
    counts = Counter(finding.risk_label for finding in result.findings if finding.risk_score >= 1.0)
    top = top_findings(result.findings)
    assets = ", ".join(sorted(result.inventory))
    summary_lines = [
        "# Consolidated Web Scan Report",
        "",
        "## Executive Summary",
        "",
        f"- Scan folder: `{input_dir}`",
        f"- Assets covered: {assets or 'None detected'}",
        f"- Total deduplicated findings in main table: {sum(counts.values())}",
        (
            "- Severity distribution: "
            f"Critical {counts.get('Critical', 0)}, High {counts.get('High', 0)}, "
            f"Medium {counts.get('Medium', 0)}, Low {counts.get('Low', 0)}"
        ),
        "- Top 3 issues:",
    ]
    if top:
        for finding in top:
            summary_lines.append(
                f"  - {finding.title} on {finding.asset} ({finding.risk_label} {finding.risk_score:.1f})"
            )
    else:
        summary_lines.append("  - No findings above informational severity were generated.")
    summary_lines.append("")

    sections = [
        "\n".join(summary_lines),
        render_inventory(result.inventory),
        render_findings_table(result.findings),
        "## Detailed Findings\n",
    ]

    main_findings = [finding for finding in result.findings if finding.risk_score >= 1.0]
    if not main_findings:
        sections.append("No findings above informational severity were produced.\n")
    else:
        sections.extend(render_finding_detail(index, finding) for index, finding in enumerate(main_findings, start=1))

    sections.append(render_info_appendix(result.findings))
    sections.append(render_suppressed_appendix(result.suppressed))
    return "\n".join(sections).strip() + "\n"


def build_report(input_dir: Path) -> tuple[ParseResult, str]:
    result = parse_report_folder(input_dir)
    markdown = render_markdown(result, input_dir)
    return result, markdown


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a consolidated human-readable report from raw web scan outputs.")
    parser.add_argument("--input-dir", required=True, help="Folder containing the raw text scan reports.")
    parser.add_argument("--output", required=True, help="Path for the generated Markdown report.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    input_dir = Path(args.input_dir).expanduser()
    output_path = Path(args.output).expanduser()

    if not input_dir.exists():
        raise SystemExit(f"Input folder does not exist: {input_dir}")

    _, markdown = build_report(input_dir)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(markdown, encoding="utf-8")
    print(f"Wrote consolidated report to {output_path}")


if __name__ == "__main__":
    main()
