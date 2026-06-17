from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import subprocess
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from .core.config import Settings
from .db import ScanRepository
from .reporting import calculate_risk_score
from .schemas import VulnerabilityFinding

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017]
HIGH_RISK_PORTS = {21, 22, 23, 25, 3389, 445, 3306, 5432, 6379, 27017}
EXPECTED_HEADERS = {
    "strict-transport-security": "HTTP Strict Transport Security",
    "content-security-policy": "Content Security Policy",
    "x-frame-options": "Clickjacking protection",
    "x-content-type-options": "MIME sniffing protection",
    "referrer-policy": "Referrer policy",
    "permissions-policy": "Permissions policy",
}


class ScanError(RuntimeError):
    pass


def sanitize_target_url(target_url: str) -> str:
    parsed = urlparse(str(target_url).strip())
    if parsed.scheme not in {"http", "https"}:
        raise ScanError("Only http and https URLs are supported")
    if not parsed.netloc:
        raise ScanError("Target URL must include a valid host")
    hostname = parsed.hostname or ""
    if not hostname:
        raise ScanError("Target URL must include a hostname")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        # IP targets are allowed but still normalized through urlparse.
        pass
    return urlunparse(parsed)


async def safe_request(client: httpx.AsyncClient, method: str, url: str, **kwargs) -> httpx.Response | None:
    try:
        return await client.request(method, url, **kwargs)
    except Exception:
        return None


async def check_open_ports(host: str, settings: Settings) -> list[VulnerabilityFinding]:
    def scan_socket_ports() -> list[int]:
        open_ports: list[int] = []
        for port in COMMON_PORTS:
            try:
                with socket.create_connection((host, port), timeout=1.25):
                    open_ports.append(port)
            except OSError:
                continue
        return open_ports

    open_ports = await asyncio.to_thread(scan_socket_ports)

    if settings.nmap_enabled:
        try:
            completed = await asyncio.to_thread(
                subprocess.run,
                ["nmap", "-Pn", "-sV", "-p", ",".join(str(port) for port in COMMON_PORTS), host],
                check=True,
                capture_output=True,
                text=True,
                timeout=35,
            )
            if completed.stdout:
                open_ports.extend(_extract_ports_from_nmap(completed.stdout))
        except Exception:
            pass

    open_ports = sorted(set(open_ports))
    if not open_ports:
        return []

    severity = "high" if any(port in HIGH_RISK_PORTS for port in open_ports) else "medium"
    return [
        VulnerabilityFinding(
            name="Open Ports Detected",
            description=f"The target exposes the following ports: {', '.join(str(port) for port in open_ports)}.",
            severity=severity,
            affected_url=host,
            recommended_fix="Disable unnecessary services, close unused ports, and restrict network exposure with firewall rules.",
            evidence=", ".join(str(port) for port in open_ports),
        )
    ]


def _extract_ports_from_nmap(output: str) -> list[int]:
    ports: list[int] = []
    for line in output.splitlines():
        if "/tcp" not in line or "open" not in line:
            continue
        try:
            ports.append(int(line.split("/", 1)[0].strip()))
        except ValueError:
            continue
    return ports


async def check_ssl_tls(url: str, host: str, settings: Settings) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []

    if url.startswith("https://"):
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=4) as raw_socket:
                with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                    certificate = tls_socket.getpeercert()
                    not_after = certificate.get("notAfter")
                    tls_version = tls_socket.version() or "unknown"
                    if tls_version in {"TLSv1", "TLSv1.1"}:
                        findings.append(
                            VulnerabilityFinding(
                                name="Weak TLS Version",
                                description=f"The server negotiates {tls_version}, which is below modern security expectations.",
                                severity="critical",
                                affected_url=url,
                                recommended_fix="Disable legacy TLS versions and enforce TLS 1.2 or TLS 1.3.",
                                evidence=tls_version,
                            )
                        )

                    if not_after:
                        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (expires - datetime.now(timezone.utc)).days
                        if days_left < 0:
                            findings.append(
                                VulnerabilityFinding(
                                    name="Expired TLS Certificate",
                                    description="The TLS certificate has expired.",
                                    severity="critical",
                                    affected_url=url,
                                    recommended_fix="Renew the certificate and ensure automated certificate rotation is enabled.",
                                    evidence=not_after,
                                )
                            )
                        elif days_left <= 30:
                            findings.append(
                                VulnerabilityFinding(
                                    name="TLS Certificate Near Expiration",
                                    description=f"The TLS certificate expires in {days_left} day(s).",
                                    severity="medium",
                                    affected_url=url,
                                    recommended_fix="Renew the certificate before it expires.",
                                    evidence=not_after,
                                )
                            )
        except Exception:
            findings.append(
                VulnerabilityFinding(
                    name="TLS Handshake Failure",
                    description="The server could not complete a secure TLS handshake.",
                    severity="critical",
                    affected_url=url,
                    recommended_fix="Verify the TLS configuration, certificate chain, and supported cipher suites.",
                )
            )

    if settings.ssllabs_enabled and host:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await safe_request(
                    client,
                    "GET",
                    "https://api.ssllabs.com/api/v3/analyze",
                    params={"host": host, "all": "done", "ignoreMismatch": "on", "publish": "off"},
                )
                if response and response.status_code == 200:
                    data = response.json()
                    if data.get("status") == "READY":
                        endpoints = data.get("endpoints", [])
                        grades = {endpoint.get("grade") for endpoint in endpoints if endpoint.get("grade")}
                        if "F" in grades or "T" in grades:
                            findings.append(
                                VulnerabilityFinding(
                                    name="Poor SSL Labs Grade",
                                    description="SSL Labs reported a failing or trust-compromised TLS configuration.",
                                    severity="high",
                                    affected_url=url,
                                    recommended_fix="Review ciphers, certificates, and protocol support until the SSL Labs grade is acceptable.",
                                    evidence=str(sorted(grades)),
                                )
                            )
                        elif "B" in grades or "C" in grades:
                            findings.append(
                                VulnerabilityFinding(
                                    name="TLS Configuration Needs Hardening",
                                    description="SSL Labs indicates the TLS configuration can be improved.",
                                    severity="medium",
                                    affected_url=url,
                                    recommended_fix="Upgrade the TLS configuration, remove deprecated ciphers, and enable HSTS.",
                                    evidence=str(sorted(grades)),
                                )
                            )
        except Exception:
            pass

    return findings


async def check_missing_security_headers(url: str) -> list[VulnerabilityFinding]:
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        response = await safe_request(client, "GET", url)
        if not response:
            return []
        missing = [label for header, label in EXPECTED_HEADERS.items() if header not in response.headers]
        if not missing:
            return []
        return [
            VulnerabilityFinding(
                name="Missing Security Headers",
                description=f"The response is missing: {', '.join(missing)}.",
                severity="medium",
                affected_url=url,
                recommended_fix="Add the missing headers at the application or reverse-proxy layer.",
                evidence=", ".join(missing),
            )
        ]


async def check_clickjacking(url: str) -> list[VulnerabilityFinding]:
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        response = await safe_request(client, "GET", url)
        if not response:
            return []
        xfo = response.headers.get("x-frame-options", "")
        csp = response.headers.get("content-security-policy", "")
        protected = False
        if xfo and xfo.upper() in {"DENY", "SAMEORIGIN"}:
            protected = True
        if "frame-ancestors" in csp:
            protected = True
        if protected:
            return []
        return [
            VulnerabilityFinding(
                name="Clickjacking Protection Missing",
                description="The page does not send X-Frame-Options or a frame-ancestors CSP directive.",
                severity="medium",
                affected_url=url,
                recommended_fix="Set X-Frame-Options to DENY or SAMEORIGIN, or add a restrictive frame-ancestors policy.",
            )
        ]


async def check_directory_listing(url: str) -> list[VulnerabilityFinding]:
    candidate_paths = ["/assets/", "/uploads/", "/backup/", "/files/", "/.git/"]
    findings: list[VulnerabilityFinding] = []
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
        for path in candidate_paths:
            candidate_url = urljoin(url, path)
            response = await safe_request(client, "GET", candidate_url)
            if not response or response.status_code >= 500:
                continue
            body = response.text[:4000].lower()
            if "index of /" in body or "directory listing" in body or "parent directory" in body:
                findings.append(
                    VulnerabilityFinding(
                        name="Directory Listing Exposure",
                        description=f"Directory browsing appears to be enabled at {candidate_url}.",
                        severity="high" if ".git" in path else "medium",
                        affected_url=candidate_url,
                        recommended_fix="Disable directory indexing and ensure sensitive folders are not served directly.",
                        evidence=path,
                    )
                )
    return findings


async def check_reflected_xss(url: str) -> list[VulnerabilityFinding]:
    parsed = urlparse(url)
    marker = "vulnwatch_xss_probe"
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if not query_pairs:
        query_pairs = [("q", marker)]
    else:
        query_pairs = [(key, value or marker) for key, value in query_pairs]
    probe_url = urlunparse(parsed._replace(query=urlencode(query_pairs, doseq=True)))
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        response = await safe_request(client, "GET", probe_url)
        if not response:
            return []
        body = response.text[:10000]
        if marker in body:
            return [
                VulnerabilityFinding(
                    name="Potential Reflected XSS",
                    description="The probe string was reflected in the HTML response.",
                    severity="medium",
                    affected_url=probe_url,
                    recommended_fix="Encode user-controlled input before rendering it into the page.",
                    evidence=marker,
                )
            ]
    return []


async def check_sql_injection(url: str) -> list[VulnerabilityFinding]:
    parsed = urlparse(url)
    marker = "'"
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if not query_pairs:
        query_pairs = [("id", marker)]
    else:
        query_pairs = [(key, value or marker) for key, value in query_pairs]
    probe_url = urlunparse(parsed._replace(query=urlencode(query_pairs, doseq=True)))
    error_signatures = [
        "sql syntax",
        "mysql",
        "syntax error",
        "odbc",
        "postgresql",
        "sqlite",
        "unclosed quotation mark",
        "native client",
    ]
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        response = await safe_request(client, "GET", probe_url)
        if not response:
            return []
        body = response.text.lower()
        if any(signature in body for signature in error_signatures):
            return [
                VulnerabilityFinding(
                    name="Potential SQL Injection Indicator",
                    description="The probe triggered a database-related error message.",
                    severity="high",
                    affected_url=probe_url,
                    recommended_fix="Use parameterized queries and validate all input server-side.",
                    evidence="; ".join(signature for signature in error_signatures if signature in body),
                )
            ]
    return []


async def check_server_information(url: str) -> list[VulnerabilityFinding]:
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        response = await safe_request(client, "GET", url)
        if not response:
            return []
        hints = []
        for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
            value = response.headers.get(header)
            if value:
                hints.append(f"{header}: {value}")
        if not hints:
            return []
        return [
            VulnerabilityFinding(
                name="Server Information Disclosure",
                description="The response exposes server fingerprinting headers.",
                severity="low",
                affected_url=url,
                recommended_fix="Remove or minimize server fingerprinting headers where possible.",
                evidence="; ".join(hints),
            )
        ]


async def run_full_scan(url: str, settings: Settings) -> list[VulnerabilityFinding]:
    normalized_url = sanitize_target_url(url)
    parsed = urlparse(normalized_url)
    host = parsed.hostname or ""

    findings: list[VulnerabilityFinding] = []
    findings.extend(await check_open_ports(host, settings))
    findings.extend(await check_ssl_tls(normalized_url, host, settings))
    findings.extend(await check_missing_security_headers(normalized_url))
    findings.extend(await check_clickjacking(normalized_url))
    findings.extend(await check_directory_listing(normalized_url))
    findings.extend(await check_reflected_xss(normalized_url))
    findings.extend(await check_sql_injection(normalized_url))
    findings.extend(await check_server_information(normalized_url))

    return findings


async def execute_scan(scan_id: str, target_url: str, user_id: str, repo: ScanRepository, settings: Settings) -> None:
    await repo.update(scan_id, {"status": "running", "progress": 5})
    try:
        await repo.update(scan_id, {"progress": 15})
        findings = await run_full_scan(target_url, settings)
        score, raw_points, label = calculate_risk_score(findings)
        await repo.update(
            scan_id,
            {
                "status": "completed",
                "progress": 100,
                "risk_score": score,
                "risk_label": label,
                "vulnerabilities": [finding.model_dump(mode="json") for finding in findings],
                "raw_points": raw_points,
            },
        )
    except Exception as exc:
        await repo.update(
            scan_id,
            {
                "status": "failed",
                "progress": 100,
                "risk_score": 0,
                "risk_label": "Secure",
                "vulnerabilities": [
                    VulnerabilityFinding(
                        name="Scan Execution Error",
                        description="The scan process failed before completion.",
                        severity="low",
                        affected_url=target_url,
                        recommended_fix="Review the target URL and the application logs.",
                        evidence=str(exc),
                    ).model_dump(mode="json")
                ],
            },
        )
