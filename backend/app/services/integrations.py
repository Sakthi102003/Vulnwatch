from __future__ import annotations

import asyncio
import socket
import ssl
import subprocess
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from app.core.config import Settings
from app.schemas import Severity, VulnerabilityFinding

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 8080, 8443, 3306, 5432, 6379, 27017, 3389]
HEADER_FINDINGS = {
    "strict-transport-security": ("Missing HSTS Header", Severity.medium, "Add Strict-Transport-Security to enforce HTTPS.", "Configure HSTS with a safe max-age and includeSubDomains where appropriate."),
    "content-security-policy": ("Missing Content Security Policy", Severity.medium, "Add a CSP to reduce script injection impact.", "Define a restrictive Content-Security-Policy header.",),
    "x-content-type-options": ("Missing X-Content-Type-Options", Severity.low, "Prevent MIME sniffing by setting X-Content-Type-Options.", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Missing Referrer-Policy", Severity.low, "Limit referrer leakage with a Referrer-Policy header.", "Set a privacy-conscious Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("Missing Permissions-Policy", Severity.low, "Control access to browser features with Permissions-Policy.", "Define only the browser features your application requires."),
}


async def _is_port_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        connection = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        reader, writer = connection
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def check_open_ports(host: str, target_url: str) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    for port in COMMON_PORTS:
        if await _is_port_open(host, port):
            if port in {80, 443}:
                continue
            if port in {22, 23, 25, 3306, 5432, 6379, 27017, 3389, 445}:
                severity = Severity.high if port not in {23, 3389} else Severity.critical
            else:
                severity = Severity.medium
            findings.append(
                VulnerabilityFinding(
                    name=f"Unexpected Open Port: {port}",
                    description=f"The host exposes port {port}, which may broaden the attack surface.",
                    severity=severity,
                    affected_url=f"{host}:{port}",
                    recommended_fix="Close unnecessary services, restrict network access, or place the service behind a firewall.",
                    metadata={"port": port},
                )
            )
    return findings


async def check_tls_configuration(target_url: str, host: str, settings: Settings) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    parsed = urlparse(target_url)
    if parsed.scheme != "https":
        findings.append(
            VulnerabilityFinding(
                name="HTTPS Not Enabled",
                description="The target is not using HTTPS, which leaves traffic exposed in transit.",
                severity=Severity.medium,
                affected_url=target_url,
                recommended_fix="Redirect all traffic to HTTPS and install a valid TLS certificate.",
            )
        )
        return findings

    if settings.ssllabs_enabled:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.get(
                    "https://api.ssllabs.com/api/v3/analyze",
                    params={"host": host, "all": "done", "fromCache": "on", "ignoreMismatch": "on"},
                )
                if response.status_code == 200:
                    payload = response.json()
                    status = payload.get("status")
                    if status == "READY":
                        endpoint_details = payload.get("endpoints", [])
                        if endpoint_details:
                            grade = endpoint_details[0].get("grade", "A")
                            if grade in {"C", "D", "E", "F"}:
                                findings.append(
                                    VulnerabilityFinding(
                                        name="Weak SSL Labs Grade",
                                        description=f"SSL Labs reported a grade of {grade}, indicating a weak TLS posture.",
                                        severity=Severity.high if grade in {"C", "D"} else Severity.critical,
                                        affected_url=target_url,
                                        recommended_fix="Disable legacy protocols and weak ciphers, then retest with SSL Labs.",
                                        metadata={"grade": grade},
                                    )
                                )
        except Exception:
            pass

    try:
        context = ssl.create_default_context()
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, 443, ssl=context, server_hostname=host), timeout=5.0)
        ssl_object = writer.get_extra_info("ssl_object")
        certificate = ssl_object.getpeercert() if ssl_object else None
        tls_version = ssl_object.version() if ssl_object else "unknown"
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        if tls_version in {"TLSv1", "TLSv1.1"}:
            findings.append(
                VulnerabilityFinding(
                    name="Legacy TLS Protocol Supported",
                    description=f"The server negotiated {tls_version}, which is considered obsolete.",
                    severity=Severity.high,
                    affected_url=target_url,
                    recommended_fix="Disable TLS 1.0 and TLS 1.1 and allow only modern TLS versions.",
                    metadata={"tls_version": tls_version},
                )
            )

        if certificate:
            not_after = certificate.get("notAfter")
            if not_after:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_remaining = (expiry - datetime.now(timezone.utc)).days
                if days_remaining < 0:
                    severity = Severity.critical
                    description = "The TLS certificate has expired."
                elif days_remaining <= 30:
                    severity = Severity.medium
                    description = f"The TLS certificate expires in {days_remaining} days."
                else:
                    severity = None
                    description = ""
                if severity:
                    findings.append(
                        VulnerabilityFinding(
                            name="TLS Certificate Expiry Risk",
                            description=description,
                            severity=severity,
                            affected_url=target_url,
                            recommended_fix="Renew the certificate and configure automated renewal before expiration.",
                            metadata={"days_remaining": days_remaining},
                        )
                    )
    except Exception:
        findings.append(
            VulnerabilityFinding(
                name="TLS Handshake Failure",
                description="The scanner could not complete a TLS handshake with the host.",
                severity=Severity.high,
                affected_url=target_url,
                recommended_fix="Verify the certificate chain, supported protocols, and HTTPS listener configuration.",
            )
        )

    return findings


async def check_security_headers(target_url: str) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            response = await client.get(target_url)
            headers = {key.lower(): value for key, value in response.headers.items()}
            for header_name, (title, severity, description, fix) in HEADER_FINDINGS.items():
                if header_name not in headers:
                    findings.append(
                        VulnerabilityFinding(
                            name=title,
                            description=description,
                            severity=severity,
                            affected_url=str(response.url),
                            recommended_fix=fix,
                            metadata={"missing_header": header_name},
                        )
                    )
    except Exception:
        findings.append(
            VulnerabilityFinding(
                name="Security Header Check Failed",
                description="The scanner could not inspect HTTP security headers for the target.",
                severity=Severity.low,
                affected_url=target_url,
                recommended_fix="Confirm the target is reachable over HTTP or HTTPS and retry the scan.",
            )
        )
    return findings


async def check_clickjacking_protection(target_url: str) -> list[VulnerabilityFinding]:
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            response = await client.get(target_url)
            headers = {key.lower(): value for key, value in response.headers.items()}
            csp = headers.get("content-security-policy", "")
            frame_ancestors = "frame-ancestors" in csp
            x_frame = headers.get("x-frame-options", "")
            if not frame_ancestors and x_frame.upper() not in {"DENY", "SAMEORIGIN"}:
                return [
                    VulnerabilityFinding(
                        name="Clickjacking Protection Missing",
                        description="The target does not appear to send X-Frame-Options or a CSP frame-ancestors policy.",
                        severity=Severity.medium,
                        affected_url=str(response.url),
                        recommended_fix="Set X-Frame-Options to DENY or SAMEORIGIN, or add a strict frame-ancestors CSP directive.",
                    )
                ]
    except Exception:
        return []
    return []


async def check_directory_listing(target_url: str) -> list[VulnerabilityFinding]:
    candidate_paths = ["/", "/assets/", "/static/", "/uploads/", "/backup/", "/.git/"]
    findings: list[VulnerabilityFinding] = []
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            for path in candidate_paths:
                parsed = urlparse(target_url)
                probe_url = urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))
                response = await client.get(probe_url)
                body = response.text.lower()
                if "index of /" in body or "directory listing for" in body or "parent directory" in body:
                    severity = Severity.critical if path == "/.git/" else Severity.medium
                    findings.append(
                        VulnerabilityFinding(
                            name="Directory Listing Exposure",
                            description=f"The path {path} appears to allow directory listing.",
                            severity=severity,
                            affected_url=str(response.url),
                            recommended_fix="Disable directory indexing and restrict direct access to internal directories.",
                            metadata={"path": path},
                        )
                    )
    except Exception:
        pass
    return findings


async def check_reflected_xss(target_url: str) -> list[VulnerabilityFinding]:
    marker = "vulnwatch_xss_marker_7f3c"
    parsed = urlparse(target_url)
    query_params = parse_qsl(parsed.query, keep_blank_values=True)
    probe_query = urlencode(query_params + [("vulnwatch_probe", marker)])
    probe_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.params, probe_query, parsed.fragment))

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            response = await client.get(probe_url)
            if marker in response.text:
                return [
                    VulnerabilityFinding(
                        name="Potential Reflected XSS",
                        description="A controlled marker was reflected in the response body without escaping.",
                        severity=Severity.high,
                        affected_url=str(response.url),
                        recommended_fix="HTML-escape untrusted input, use context-aware encoding, and validate all query parameters.",
                        evidence=marker,
                    )
                ]
    except Exception:
        pass
    return []


async def check_sql_injection(target_url: str) -> list[VulnerabilityFinding]:
    parsed = urlparse(target_url)
    probe_query = urlencode(parse_qsl(parsed.query, keep_blank_values=True) + [("vulnwatch_sqli_probe", "'")])
    probe_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.params, probe_query, parsed.fragment))
    error_signatures = [
        "sql syntax",
        "mysql",
        "syntax error",
        "sqlite",
        "postgresql",
        "odbc",
        "unclosed quotation mark",
        "jdbc",
    ]

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            response = await client.get(probe_url)
            body = response.text.lower()
            if any(signature in body for signature in error_signatures):
                return [
                    VulnerabilityFinding(
                        name="Potential SQL Injection Indicator",
                        description="The probe triggered a database-style error message that may indicate injectable input handling.",
                        severity=Severity.high,
                        affected_url=str(response.url),
                        recommended_fix="Use parameterized queries, ORM safeguards, and strict server-side validation.",
                        evidence="Database error signature detected in response body.",
                    )
                ]
    except Exception:
        pass
    return []


async def check_server_information_disclosure(target_url: str) -> list[VulnerabilityFinding]:
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            response = await client.get(target_url)
            headers = {key.lower(): value for key, value in response.headers.items()}
            disclosures = []
            for header_name in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
                header_value = headers.get(header_name)
                if header_value:
                    disclosures.append(f"{header_name}: {header_value}")
            if disclosures:
                return [
                    VulnerabilityFinding(
                        name="Server Information Disclosure",
                        description="The response headers reveal implementation details that can aid reconnaissance.",
                        severity=Severity.low,
                        affected_url=str(response.url),
                        recommended_fix="Suppress unnecessary server banners and version headers in production.",
                        evidence="; ".join(disclosures),
                    )
                ]
    except Exception:
        pass
    return []


async def run_nmap_integration(host: str, target_url: str, settings: Settings) -> list[VulnerabilityFinding]:
    if not settings.nmap_enabled:
        return []

    try:
        process = await asyncio.create_subprocess_exec(
            "nmap",
            "-Pn",
            "-sV",
            "-p",
            "21,22,23,25,53,80,110,143,443,445,465,587,8080,8443,3306,5432,6379,27017,3389",
            host,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await process.communicate()
        output = stdout.decode(errors="ignore")
        findings: list[VulnerabilityFinding] = []
        for line in output.splitlines():
            if "/tcp" in line and "open" in line:
                try:
                    port_token = line.split("/tcp", 1)[0].strip().split()[-1]
                    port = int(port_token)
                except Exception:
                    continue
                findings.append(
                    VulnerabilityFinding(
                        name=f"Nmap Open Port {port}",
                        description="Nmap confirmed an exposed TCP service.",
                        severity=Severity.medium if port in {8080, 8443, 587} else Severity.high,
                        affected_url=f"{host}:{port}",
                        recommended_fix="Close unneeded services or restrict the service to trusted networks.",
                        metadata={"port": port, "source": "nmap"},
                    )
                )
        return findings
    except Exception:
        return []


async def run_owasp_zap_integration(target_url: str, settings: Settings) -> list[VulnerabilityFinding]:
    if not settings.zap_enabled or not settings.zap_api_url:
        return []

    findings: list[VulnerabilityFinding] = []
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            params = {"apikey": settings.zap_api_key or "", "url": target_url, "recurse": "true"}
            await client.get(f"{settings.zap_api_url.rstrip('/')}/JSON/spider/action/scan/", params=params)
            await client.get(f"{settings.zap_api_url.rstrip('/')}/JSON/ascan/action/scan/", params=params)
            alerts = await client.get(f"{settings.zap_api_url.rstrip('/')}/JSON/core/view/alerts/", params=params)
            if alerts.status_code == 200:
                payload = alerts.json()
                for alert in payload.get("alerts", [])[:10]:
                    risk = str(alert.get("risk", "Low")).lower()
                    severity = Severity.high if risk in {"high", "medium"} else Severity.low
                    findings.append(
                        VulnerabilityFinding(
                            name=f"OWASP ZAP: {alert.get('alert', 'Finding')}",
                            description=alert.get("desc") or "OWASP ZAP reported a security alert.",
                            severity=severity,
                            affected_url=target_url,
                            recommended_fix=alert.get("solution") or "Review the alert details in OWASP ZAP and remediate the issue.",
                            metadata={"risk": risk, "confidence": alert.get("confidence")},
                        )
                    )
    except Exception:
        pass
    return findings
