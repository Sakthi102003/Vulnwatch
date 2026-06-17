from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

from app.core.config import Settings, get_settings
from app.db.repositories import ScanRepository
from app.schemas import Severity, VulnerabilityFinding
from app.services.integrations import (
    check_clickjacking_protection,
    check_directory_listing,
    check_open_ports,
    check_reflected_xss,
    check_security_headers,
    check_server_information_disclosure,
    check_sql_injection,
    check_tls_configuration,
    run_nmap_integration,
    run_owasp_zap_integration,
)

SEVERITY_POINTS = {
    Severity.critical: 10,
    Severity.high: 7,
    Severity.medium: 4,
    Severity.low: 1,
}

RISK_LEVELS = (
    (0, 19, "Secure"),
    (20, 49, "Moderate Risk"),
    (50, 79, "High Risk"),
    (80, 100, "Critical Risk"),
)


def sanitize_target_url(target_url: str) -> tuple[str, str]:
    candidate = target_url.strip()
    if not candidate:
        raise ValueError("Target URL is required")
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Please provide a valid HTTP or HTTPS URL")
    normalized_path = parsed.path or "/"
    normalized_url = urlunparse((parsed.scheme, parsed.netloc, normalized_path, parsed.params, parsed.query, parsed.fragment))
    return normalized_url, parsed.hostname or parsed.netloc


def calculate_risk_score(findings: list[VulnerabilityFinding]) -> tuple[int, str]:
    raw_points = sum(SEVERITY_POINTS[finding.severity] for finding in findings)
    score = min(100, raw_points * 5)
    label = "Secure"
    for minimum, maximum, category in RISK_LEVELS:
        if minimum <= score <= maximum:
            label = category
            break
    return score, label


async def _run_scan_checks(target_url: str, host: str, settings: Settings) -> list[VulnerabilityFinding]:
    checks = [
        lambda: run_nmap_integration(host, target_url, settings),
        lambda: check_open_ports(host, target_url),
        lambda: check_tls_configuration(target_url, host, settings),
        lambda: check_security_headers(target_url),
        lambda: check_clickjacking_protection(target_url),
        lambda: check_directory_listing(target_url),
        lambda: check_reflected_xss(target_url),
        lambda: check_sql_injection(target_url),
        lambda: check_server_information_disclosure(target_url),
        lambda: run_owasp_zap_integration(target_url, settings),
    ]

    findings: list[VulnerabilityFinding] = []
    for check in checks:
        try:
            result = await check()
            findings.extend(result)
        except Exception:
            continue
    return findings[: settings.max_scan_findings]


async def perform_scan(scan_id: str, target_url: str, database) -> None:
    settings = get_settings()
    repository = ScanRepository(database)
    try:
        await repository.update_scan(scan_id, {"status": "running", "progress": 10})
        normalized_url, host = sanitize_target_url(target_url)
        await repository.update_scan(scan_id, {"target_url": normalized_url})

        findings = await _run_scan_checks(normalized_url, host, settings)
        risk_score, risk_label = calculate_risk_score(findings)

        await repository.update_scan(
            scan_id,
            {
                "status": "completed",
                "progress": 100,
                "risk_score": risk_score,
                "risk_label": risk_label,
                "vulnerabilities": [finding.model_dump(mode="json") for finding in findings],
                "completed_at": datetime.now(timezone.utc),
            },
        )
    except Exception as exc:
        await repository.update_scan(
            scan_id,
            {
                "status": "failed",
                "progress": 100,
                "risk_label": "Critical Risk",
                "error": str(exc),
            },
        )
