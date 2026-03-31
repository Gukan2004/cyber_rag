from __future__ import annotations

import argparse
import json
import logging
import re
from pathlib import Path
from typing import Any

from neo4j import Driver, GraphDatabase

URI = "bolt://localhost:7687"
USERNAME = "neo4j"
PASSWORD = "12345678"

LOGGER = logging.getLogger("neo4j_attack_path_automation")
SCRIPT_JSON_RE = re.compile(
    r'<script id="report-data" type="application/json">(?P<payload>.*?)</script>',
    re.S,
)
HOST_PORT_RE = re.compile(r"^(?P<host>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d+))?$")


def connect(uri: str = URI, username: str = USERNAME, password: str = PASSWORD) -> Driver:
    driver = GraphDatabase.driver(uri, auth=(username, password))
    driver.verify_connectivity()
    return driver


def load_scan_data(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    if isinstance(source, dict):
        return source

    path = Path(source)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")

    suffix = path.suffix.lower()
    if suffix == ".json":
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    if suffix in {".html", ".htm"}:
        return load_scan_data_from_html(path)
    if suffix in {".md", ".markdown"}:
        return load_scan_data_from_markdown(path)

    raise ValueError(f"Unsupported input format: {path}")


def load_scan_data_from_html(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    match = SCRIPT_JSON_RE.search(text)
    if not match:
        raise ValueError(
            "HTML input is only supported for the generated dashboard format with embedded report-data JSON."
        )

    payload = json.loads(match.group("payload"))
    return report_payload_to_scan_data(payload)


def load_scan_data_from_markdown(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    inventory = parse_markdown_inventory(text)
    findings = parse_markdown_findings(text)
    return report_payload_to_scan_data({"assets": inventory, "findings": findings})


def parse_markdown_inventory(text: str) -> list[dict[str, Any]]:
    section = extract_markdown_section(text, "## Asset Inventory", "## Deduplicated Findings")
    if not section:
        return []

    assets: list[dict[str, Any]] = []
    for match in re.finditer(r"^### (?P<asset>.+?)\n(?P<body>.*?)(?=^### |\Z)", section, re.M | re.S):
        asset_name = match.group("asset").strip()
        body = match.group("body")
        services = split_csv_line(find_markdown_scalar(body, "Services"))
        technologies = split_csv_line(find_markdown_scalar(body, "Technologies"))
        titles = split_csv_line(find_markdown_scalar(body, "Titles"))
        notable_paths = split_csv_line(find_markdown_scalar(body, "Notable paths"))
        notes = split_csv_line(find_markdown_scalar(body, "Notes"), delimiter=";")
        assets.append(
            {
                "asset": asset_name,
                "services": services,
                "technologies": technologies,
                "titles": titles,
                "notable_paths": notable_paths,
                "notes": notes,
            }
        )
    return assets


def parse_markdown_findings(text: str) -> list[dict[str, Any]]:
    section = extract_markdown_section(text, "## Detailed Findings", "## Appendix A:")
    if not section:
        return []

    findings: list[dict[str, Any]] = []
    pattern = re.compile(r"^### \d+\. (?P<title>.+?)\n(?P<body>.*?)(?=^### \d+\. |\Z)", re.M | re.S)
    for match in pattern.finditer(section):
        title = match.group("title").strip()
        body = match.group("body")
        risk_line = find_markdown_scalar(body, "Risk")
        risk_label, risk_score = parse_risk_line(risk_line)
        findings.append(
            {
                "title": title,
                "asset": find_markdown_scalar(body, "Asset"),
                "location": find_markdown_scalar(body, "Location"),
                "risk_label": risk_label,
                "risk_score": risk_score,
                "confidence": safe_float(find_markdown_scalar(body, "Confidence")),
                "status": find_markdown_scalar(body, "Status"),
                "summary": find_named_text_block(body, "Summary"),
                "why_it_matters": find_named_text_block(body, "Why It Matters"),
                "remediation": find_named_text_block(body, "Remediation"),
                "reported_by": split_csv_line(find_markdown_scalar(body, "Reported by")),
                "evidence": find_named_list_block(body, "Evidence"),
                "sources": parse_source_references(find_named_list_block(body, "Source References")),
            }
        )
    return findings


def extract_markdown_section(text: str, start_heading: str, end_heading: str) -> str:
    pattern = re.compile(re.escape(start_heading) + r"\n(?P<body>.*?)(?:\n" + re.escape(end_heading) + r"|\Z)", re.S)
    match = pattern.search(text)
    return match.group("body").strip() if match else ""


def find_markdown_scalar(body: str, field_name: str) -> str:
    pattern = re.compile(rf"^- {re.escape(field_name)}: (?P<value>.+)$", re.M)
    match = pattern.search(body)
    return match.group("value").strip() if match else ""


def find_named_text_block(body: str, block_name: str) -> str:
    pattern = re.compile(rf"\*\*{re.escape(block_name)}\*\*\s*\n(?P<value>.*?)(?=\n\*\*|\Z)", re.S)
    match = pattern.search(body)
    return " ".join(line.strip() for line in match.group("value").splitlines() if line.strip()) if match else ""


def find_named_list_block(body: str, block_name: str) -> list[str]:
    pattern = re.compile(rf"\*\*{re.escape(block_name)}\*\*\s*\n(?P<value>.*?)(?=\n\*\*|\Z)", re.S)
    match = pattern.search(body)
    if not match:
        return []
    values: list[str] = []
    for line in match.group("value").splitlines():
        stripped = line.strip()
        if stripped.startswith("- "):
            values.append(stripped[2:].strip())
    return values

def parse_source_references(lines: list[str]) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    pattern = re.compile(r"`(?P<tool>[^`]+)`:\s+(?P<file>[^:]+):(?P<line>\d+)\s+-\s+(?P<snippet>.+)")
    for line in lines:
        match = pattern.match(line)
        if not match:
            continue
        sources.append(
            {
                "tool": match.group("tool"),
                "file_name": match.group("file"),
                "line_number": int(match.group("line")),
                "snippet": match.group("snippet"),
            }
        )
    return sources


def parse_risk_line(value: str) -> tuple[str, float]:
    match = re.match(r"(?P<label>\w+)\s+\((?P<score>[\d.]+)\)", value)
    if not match:
        return value or "Unknown", 0.0
    return match.group("label"), float(match.group("score"))


def split_csv_line(value: str, delimiter: str = ",") -> list[str]:
    if not value or value == "None captured":
        return []
    return [item.strip() for item in value.split(delimiter) if item.strip()]


def safe_float(value: str) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def report_payload_to_scan_data(payload: dict[str, Any]) -> dict[str, Any]:
    assets = payload.get("assets", [])
    findings = payload.get("findings", [])
    service_index = build_service_index(assets)
    hosts: dict[str, dict[str, Any]] = {}

    for host_ip, services in service_index.items():
        host_entry = hosts.setdefault(host_ip, {"ip": host_ip, "services": []})
        for port, meta in sorted(services.items()):
            host_entry["services"].append(
                {
                    "port": port,
                    "name": meta.get("name", "unknown"),
                    "vulnerabilities": [],
                }
            )

    for finding in findings:
        resolved = resolve_service_for_finding(finding, service_index)
        if resolved is None:
            LOGGER.warning("Skipping finding with unresolved service context: %s", finding.get("title"))
            continue

        host_ip, port, service_name = resolved
        host_entry = hosts.setdefault(host_ip, {"ip": host_ip, "services": []})
        service_entry = get_or_create_service(host_entry, port, service_name)
        vulnerability = {
            "name": str(finding.get("title", "")).strip(),
            "severity": str(finding.get("risk_label") or finding.get("severity") or "Unknown").strip(),
            "associated_port": port,
        }
        add_vulnerability_if_missing(service_entry, vulnerability)

    return {"hosts": list(hosts.values())}


def build_service_index(assets: list[dict[str, Any]]) -> dict[str, dict[int, dict[str, Any]]]:
    service_index: dict[str, dict[int, dict[str, Any]]] = {}
    for asset in assets:
        asset_name = str(asset.get("asset", "")).strip()
        host_ip, port = split_host_port(asset_name)
        if host_ip is None or port is None:
            continue
        service_name = first_or_default(asset.get("services", []), "unknown")
        title = first_or_default(asset.get("titles", []), "")
        service_index.setdefault(host_ip, {})[port] = {
            "name": service_name,
            "title": title,
            "technologies": list(asset.get("technologies", [])),
        }
    return service_index


def split_host_port(asset_value: str) -> tuple[str | None, int | None]:
    match = HOST_PORT_RE.match(asset_value.strip())
    if not match:
        return None, None
    host = match.group("host")
    raw_port = match.group("port")
    return host, int(raw_port) if raw_port else None


def first_or_default(values: list[Any], default: str) -> str:
    return str(values[0]).strip() if values else default


def get_or_create_service(host_entry: dict[str, Any], port: int, service_name: str) -> dict[str, Any]:
    for service in host_entry["services"]:
        if int(service["port"]) == port:
            if service.get("name") in {None, "", "unknown"}:
                service["name"] = service_name
            return service
    service = {"port": port, "name": service_name, "vulnerabilities": []}
    host_entry["services"].append(service)
    return service


def add_vulnerability_if_missing(service_entry: dict[str, Any], vulnerability: dict[str, Any]) -> None:
    fingerprint = (
        vulnerability["name"].strip().lower(),
        vulnerability["severity"].strip().lower(),
        int(vulnerability["associated_port"]),
    )
    existing = {
        (
            str(item.get("name", "")).strip().lower(),
            str(item.get("severity", "")).strip().lower(),
            int(item.get("associated_port", 0)),
        )
        for item in service_entry["vulnerabilities"]
    }
    if fingerprint not in existing:
        service_entry["vulnerabilities"].append(vulnerability)


def resolve_service_for_finding(
    finding: dict[str, Any],
    service_index: dict[str, dict[int, dict[str, Any]]],
) -> tuple[str, int, str] | None:
    asset_value = str(finding.get("asset", "")).strip()
    host_ip, direct_port = split_host_port(asset_value)
    if host_ip and direct_port is not None:
        service_name = service_index.get(host_ip, {}).get(direct_port, {}).get("name", "unknown")
        return host_ip, direct_port, service_name

    if host_ip is None:
        host_match = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", asset_value)
        host_ip = host_match.group(0) if host_match else None
    if host_ip is None:
        return None

    candidates = service_index.get(host_ip, {})
    if not candidates:
        return None
    if len(candidates) == 1:
        port, meta = next(iter(candidates.items()))
        return host_ip, port, meta.get("name", "unknown")

    title = str(finding.get("title", "")).lower()
    summary = str(finding.get("summary", "")).lower()
    tools = {str(tool).lower() for tool in finding.get("reported_by", [])}
    best_choice: tuple[int, int, dict[str, Any]] | None = None

    for port, meta in candidates.items():
        score = 0
        service_name = str(meta.get("name", "")).lower()
        inventory_title = str(meta.get("title", "")).lower()
        if "http" in service_name:
            score += 3
        if inventory_title and inventory_title != "error":
            score += 3
        if inventory_title == "error":
            score -= 3
        if "sql injection" in title or "sqlmap" in tools:
            if "http" in service_name:
                score += 2
            if inventory_title and inventory_title != "error":
                score += 2
        if "mysql" in service_name:
            score -= 4
        if "publicly exposed" in title and port == 8080:
            score += 1
        if "method exposed" in title and "http" in service_name:
            score += 1
        if any(tool in tools for tool in {"zap", "wapiti", "nikto", "dirsearch", "nmap", "sqlmap", "nuclei", "whatweb"}) and "http" in service_name:
            score += 1
        choice = (score, port, meta)
        if best_choice is None or choice[0] > best_choice[0]:
            best_choice = choice

    if best_choice is None:
        return None
    _, port, meta = best_choice
    return host_ip, port, meta.get("name", "unknown")

def normalize_scan_data(scan_data: dict[str, Any]) -> list[dict[str, Any]]:
    hosts_input = scan_data.get("hosts")
    if hosts_input is None:
        hosts_input = [scan_data]
    if not isinstance(hosts_input, list):
        raise ValueError("Expected a host object or a JSON object with a 'hosts' list.")

    normalized_hosts: list[dict[str, Any]] = []
    for host in hosts_input:
        host_ip = str(host.get("ip") or host.get("host_ip") or "").strip()
        if not host_ip:
            raise ValueError(f"Host is missing IP address: {host}")

        service_map: dict[int, dict[str, Any]] = {}
        seen: dict[int, set[tuple[str, str]]] = {}

        for service in host.get("services", []):
            if "port" not in service:
                raise ValueError(f"Service is missing a port: {service}")
            port = int(service["port"])
            name = str(service.get("name", "unknown")).strip() or "unknown"
            service_map.setdefault(port, {"port": port, "name": name, "vulnerabilities": []})
            service_map[port]["name"] = name
            seen.setdefault(port, set())

            for vulnerability in service.get("vulnerabilities", []):
                normalized = normalize_vulnerability(vulnerability, default_port=port)
                fingerprint = (normalized["name"].lower(), normalized["severity"].lower())
                if fingerprint not in seen[port]:
                    service_map[port]["vulnerabilities"].append(normalized)
                    seen[port].add(fingerprint)

        for vulnerability in host.get("vulnerabilities", []):
            normalized = normalize_vulnerability(vulnerability)
            port = normalized["associated_port"]
            service_map.setdefault(
                port,
                {
                    "port": port,
                    "name": str(vulnerability.get("service_name", "unknown")).strip() or "unknown",
                    "vulnerabilities": [],
                },
            )
            seen.setdefault(port, set())
            fingerprint = (normalized["name"].lower(), normalized["severity"].lower())
            if fingerprint not in seen[port]:
                service_map[port]["vulnerabilities"].append(normalized)
                seen[port].add(fingerprint)

        normalized_hosts.append({"ip": host_ip, "services": sorted(service_map.values(), key=lambda item: item["port"])})
    return normalized_hosts


def normalize_vulnerability(vulnerability: dict[str, Any], default_port: int | None = None) -> dict[str, Any]:
    name = str(vulnerability.get("name", "")).strip()
    if not name:
        raise ValueError(f"Vulnerability is missing a name: {vulnerability}")
    severity = str(vulnerability.get("severity", "Unknown")).strip() or "Unknown"
    raw_port = vulnerability.get("associated_port", vulnerability.get("port", default_port))
    if raw_port is None:
        raise ValueError(f"Vulnerability is missing associated port: {vulnerability}")
    try:
        associated_port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid associated port in vulnerability: {vulnerability}") from exc
    return {"name": name, "severity": severity, "associated_port": associated_port}


def infer_data_targets(vulnerability_name: str) -> list[str]:
    lowered = vulnerability_name.lower()
    targets: list[str] = []
    if "sql injection" in lowered:
        targets.append("User Credentials")
    if any(token in lowered for token in {"publicly exposed", "exposed file", "metadata file", "repository metadata", "development environment"}):
        targets.append("Source Code")
    if "http methods" in lowered or "method exposed" in lowered:
        targets.append("Unauthorized Access")
    return targets


def ensure_constraints(tx) -> None:
    tx.run("CREATE CONSTRAINT host_ip_unique IF NOT EXISTS FOR (h:Host) REQUIRE h.ip IS UNIQUE")
    tx.run("CREATE CONSTRAINT service_key_unique IF NOT EXISTS FOR (s:Service) REQUIRE s.key IS UNIQUE")
    tx.run("CREATE CONSTRAINT vulnerability_key_unique IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.key IS UNIQUE")
    tx.run("CREATE CONSTRAINT data_name_unique IF NOT EXISTS FOR (d:Data) REQUIRE d.name IS UNIQUE")


def sync_data_targets(tx, vulnerability_key: str, targets: list[str]) -> None:
    tx.run(
        """
        MATCH (v:Vulnerability {key: $vulnerability_key})-[r:LEADS_TO]->(d:Data)
        WHERE NOT d.name IN $targets
        DELETE r
        """,
        vulnerability_key=vulnerability_key,
        targets=targets,
    )
    for data_name in targets:
        tx.run(
            """
            MERGE (v:Vulnerability {key: $vulnerability_key})
            MERGE (d:Data {name: $data_name})
            MERGE (v)-[:LEADS_TO]->(d)
            """,
            vulnerability_key=vulnerability_key,
            data_name=data_name,
        )


def merge_host_graph(tx, host: dict[str, Any]) -> None:
    host_ip = host["ip"]
    tx.run("MERGE (:Host {ip: $host_ip})", host_ip=host_ip)

    for service in host["services"]:
        port = int(service["port"])
        service_name = str(service["name"]).strip() or "unknown"
        service_key = f"{host_ip}:{port}"
        tx.run(
            """
            MERGE (h:Host {ip: $host_ip})
            MERGE (s:Service {key: $service_key})
            ON CREATE SET s.host_ip = $host_ip, s.port = $port, s.name = $service_name
            ON MATCH SET s.host_ip = $host_ip, s.port = $port, s.name = $service_name
            MERGE (h)-[:RUNS]->(s)
            """,
            host_ip=host_ip,
            service_key=service_key,
            port=port,
            service_name=service_name,
        )

        for vulnerability in service["vulnerabilities"]:
            vulnerability_name = vulnerability["name"]
            severity = vulnerability["severity"]
            associated_port = int(vulnerability["associated_port"])
            vulnerability_key = f"{host_ip}:{associated_port}:{vulnerability_name.lower()}"
            tx.run(
                """
                MERGE (s:Service {key: $service_key})
                MERGE (v:Vulnerability {key: $vulnerability_key})
                ON CREATE SET v.host_ip = $host_ip, v.port = $associated_port, v.name = $vulnerability_name, v.severity = $severity
                ON MATCH SET v.host_ip = $host_ip, v.port = $associated_port, v.name = $vulnerability_name, v.severity = $severity
                MERGE (s)-[:HAS_VULN]->(v)
                """,
                service_key=service_key,
                vulnerability_key=vulnerability_key,
                host_ip=host_ip,
                associated_port=associated_port,
                vulnerability_name=vulnerability_name,
                severity=severity,
            )
            sync_data_targets(tx, vulnerability_key, infer_data_targets(vulnerability_name))


def build_graph(driver: Driver, scan_data: dict[str, Any] | str | Path) -> None:
    data = load_scan_data(scan_data)
    normalized_hosts = normalize_scan_data(data)
    with driver.session() as session:
        session.execute_write(ensure_constraints)
        for host in normalized_hosts:
            session.execute_write(merge_host_graph, host)

def query_attack_paths_tx(tx, host_ip: str | None = None) -> list[dict[str, Any]]:
    query = """
    MATCH (h:Host)-[:RUNS]->(s:Service)-[:HAS_VULN]->(v:Vulnerability)-[:LEADS_TO]->(d:Data)
    WHERE $host_ip IS NULL OR h.ip = $host_ip
    RETURN
        h.ip AS host_ip,
        s.port AS port,
        s.name AS service_name,
        v.name AS vulnerability_name,
        v.severity AS severity,
        d.name AS data_name
    ORDER BY h.ip, s.port, s.name, v.name, d.name
    """
    result = tx.run(query, host_ip=host_ip)
    return [record.data() for record in result]


def query_attack_paths(driver: Driver, host_ip: str | None = None) -> list[dict[str, Any]]:
    with driver.session() as session:
        return session.execute_read(query_attack_paths_tx, host_ip)


def print_attack_paths(paths: list[dict[str, Any]]) -> None:
    if not paths:
        print("No attack paths found.")
        return

    current_host = None
    print("Attack Paths")
    print("=" * 88)
    for path in paths:
        host_ip = path["host_ip"]
        service_label = f"{path['service_name']}:{path['port']}"
        vulnerability_label = f"{path['vulnerability_name']} ({path['severity']})"
        data_label = path["data_name"]
        if host_ip != current_host:
            current_host = host_ip
            print(f"\nHost: {host_ip}")
            print("-" * 88)
        print(f"{service_label} -> {vulnerability_label} -> {data_label}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Automatically build a Neo4j attack graph from JSON, combined Markdown, or generated HTML dashboard reports."
    )
    parser.add_argument("--input", required=True, help="Path to a JSON, Markdown, or HTML report input.")
    parser.add_argument("--host-ip", help="Optional host IP filter when querying attack paths.")
    return parser.parse_args()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s - %(message)s")
    args = parse_args()
    driver: Driver | None = None

    try:
        scan_data = load_scan_data(args.input)
        driver = connect()
        build_graph(driver, scan_data)
        LOGGER.info("Attack graph build completed successfully.")
        paths = query_attack_paths(driver, args.host_ip)
        print_attack_paths(paths)
    except Exception as exc:
        LOGGER.exception("Failed to build or query the Neo4j attack graph: %s", exc)
        raise
    finally:
        if driver is not None:
            driver.close()


if __name__ == "__main__":
    main()
