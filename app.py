import ipaddress
import os
import socket
import ssl
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = "secret123"

COMMON_SUBDOMAINS = [
    "www",
    "mail",
    "api",
    "dev",
    "staging",
    "test",
]

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    8080: "HTTP-Alt",
}

PORT_INTELLIGENCE = {
    21: {
        "severity": "High",
        "vulnerability": "Plaintext FTP exposure and weak credential risk",
        "attack": "Credential sniffing, brute-force login attempts, and unauthorized file transfer.",
        "recommendation": "Disable public FTP where possible or replace it with SFTP/FTPS and strong authentication.",
    },
    22: {
        "severity": "High",
        "vulnerability": "SSH exposure to internet-based brute force",
        "attack": "Password spraying, credential stuffing, and lateral movement after key compromise.",
        "recommendation": "Allowlist source IPs, disable password auth, and enforce key-based access.",
    },
    25: {
        "severity": "High",
        "vulnerability": "SMTP relay abuse or phishing infrastructure misuse",
        "attack": "Spam relay, spoofing support, and mailbox targeting through weak mail controls.",
        "recommendation": "Restrict relay behavior, enforce SPF/DKIM/DMARC, and expose mail only when required.",
    },
    53: {
        "severity": "Medium",
        "vulnerability": "DNS recursion or zone enumeration exposure",
        "attack": "Amplification misuse, internal record disclosure, and reconnaissance through DNS responses.",
        "recommendation": "Disable open recursion and restrict zone transfers to trusted resolvers.",
    },
    80: {
        "severity": "Medium",
        "vulnerability": "Unencrypted web service exposure",
        "attack": "Content tampering, session theft over plaintext, and easier web enumeration.",
        "recommendation": "Redirect traffic to HTTPS and limit sensitive functionality over port 80.",
    },
    110: {
        "severity": "Medium",
        "vulnerability": "POP3 plaintext credential exposure",
        "attack": "Mailbox credential theft and interception on insecure networks.",
        "recommendation": "Disable POP3 where possible or require encrypted variants only.",
    },
    143: {
        "severity": "Medium",
        "vulnerability": "IMAP exposure without strict transport protection",
        "attack": "Mailbox access abuse and credential interception when encryption is weak.",
        "recommendation": "Use IMAPS/TLS enforcement and restrict internet exposure.",
    },
    443: {
        "severity": "Low",
        "vulnerability": "HTTPS service may still expose outdated web components",
        "attack": "Web exploitation through vulnerable apps, weak TLS configs, or exposed admin panels.",
        "recommendation": "Keep web stack patched and audit TLS, headers, and application authentication.",
    },
    3306: {
        "severity": "High",
        "vulnerability": "MySQL public exposure",
        "attack": "Database brute force, data theft, and direct exploitation of weak database credentials.",
        "recommendation": "Never expose MySQL publicly unless strictly required; prefer private network access.",
    },
    8080: {
        "severity": "Medium",
        "vulnerability": "Alternate web port often used by admin or test services",
        "attack": "Admin console discovery, default credential abuse, and vulnerable dev-service exposure.",
        "recommendation": "Move internal services off public internet and harden any required admin panels.",
    },
}

DEFAULT_ASSET_BLUEPRINTS = [
    ("api.example.com", "Subdomain", "93.184.216.34", "Medium", "2 minutes ago"),
    ("mail.example.com", "Mail Gateway", "93.184.216.35", "Low", "8 minutes ago"),
    ("portal.example.com", "Web App", "93.184.216.36", "High", "12 minutes ago"),
    ("cdn.example.com", "Edge Node", "93.184.216.37", "Low", "15 minutes ago"),
    ("auth.example.com", "Auth Portal", "93.184.216.38", "High", "18 minutes ago"),
    ("vpn.example.com", "Remote Access", "93.184.216.39", "High", "21 minutes ago"),
    ("admin.example.com", "Admin Console", "93.184.216.40", "High", "25 minutes ago"),
    ("status.example.com", "Status Page", "93.184.216.41", "Low", "28 minutes ago"),
    ("shop.example.com", "E-Commerce", "93.184.216.42", "Medium", "31 minutes ago"),
    ("payments.example.com", "Payment API", "93.184.216.43", "High", "34 minutes ago"),
    ("staging.example.com", "Staging Host", "93.184.216.44", "Medium", "38 minutes ago"),
    ("dev.example.com", "Development Host", "93.184.216.45", "Medium", "41 minutes ago"),
    ("test.example.com", "Test Host", "93.184.216.46", "Low", "45 minutes ago"),
    ("crm.example.com", "Business App", "93.184.216.47", "Medium", "49 minutes ago"),
    ("hr.example.com", "Internal Portal", "93.184.216.48", "Medium", "53 minutes ago"),
    ("git.example.com", "Code Platform", "93.184.216.49", "High", "56 minutes ago"),
    ("wiki.example.com", "Knowledge Base", "93.184.216.50", "Low", "1 hour ago"),
    ("db-gateway.example.com", "Database Gateway", "93.184.216.51", "High", "1 hour ago"),
    ("smtp.example.com", "Mail Relay", "93.184.216.52", "Medium", "1 hour ago"),
    ("dns1.example.com", "DNS Server", "93.184.216.53", "Medium", "1 hour ago"),
    ("backup.example.com", "Backup Host", "93.184.216.54", "Low", "1 hour ago"),
    ("monitor.example.com", "Monitoring Node", "93.184.216.55", "Low", "1 hour ago"),
    ("files.example.com", "File Service", "93.184.216.56", "Medium", "1 hour ago"),
    ("legacy.example.com", "Legacy App", "93.184.216.57", "High", "1 hour ago"),
]


def default_port_result(port, service, severity, vulnerability, attack, recommendation):
    return {
        "port": port,
        "service": service,
        "severity": severity,
        "exposure": "Internet-reachable on baseline exposure review.",
        "vulnerability": vulnerability,
        "attack": attack,
        "recommendation": recommendation,
    }


DEFAULT_PORT_RESULTS = [
    default_port_result(21, "FTP", "High", "Plaintext FTP exposure and weak credential risk", "Credential sniffing and unauthorized file transfer through exposed FTP.", "Disable public FTP or replace it with SFTP/FTPS and strong authentication."),
    default_port_result(22, "SSH", "High", "SSH administrative access is exposed to the internet", "Password spraying and brute-force attempts against management access.", "Restrict SSH with IP allowlists and enforce key-based authentication."),
    default_port_result(25, "SMTP", "High", "SMTP service could support relay misuse or phishing operations", "Spam relay abuse and mailbox targeting through weak mail controls.", "Restrict relay behavior and validate SPF, DKIM, and DMARC posture."),
    default_port_result(53, "DNS", "Medium", "DNS service may allow recursive or enumerative responses", "Reconnaissance through zone transfers or open recursion misuse.", "Limit recursion and zone transfers to trusted resolvers only."),
    default_port_result(80, "HTTP", "Medium", "HTTP remains available alongside secure services", "Content tampering or downgrade attempts against plaintext traffic.", "Redirect HTTP to HTTPS and remove sensitive flows from plaintext transport."),
    default_port_result(110, "POP3", "Medium", "POP3 exposure may allow insecure mailbox access", "Credential interception against legacy mail workflows.", "Disable POP3 or require encrypted mail retrieval only."),
    default_port_result(143, "IMAP", "Medium", "IMAP service is reachable without clear transport hardening", "Mailbox access abuse when transport settings are weak.", "Require encrypted mail access and review whether internet exposure is necessary."),
    default_port_result(443, "HTTPS", "Low", "HTTPS service may still expose outdated web components", "Targeted web exploitation through weak TLS or stale application components.", "Patch the web stack and validate TLS, headers, and authentication flows."),
    default_port_result(3306, "MySQL", "High", "Database listener is publicly reachable", "Database brute-force attempts and direct data access abuse.", "Move MySQL behind private networking and block direct internet access."),
    default_port_result(8080, "HTTP-Alt", "Medium", "Alternate web port suggests test or admin service exposure", "Admin console discovery or default credential abuse.", "Move internal admin services off the public internet and harden any required panels."),
    default_port_result(3389, "RDP", "High", "Remote desktop service is internet reachable", "Credential attacks and direct remote workstation compromise.", "Restrict RDP behind VPN or allowlists and require MFA."),
    default_port_result(5900, "VNC", "High", "VNC remote control service is exposed", "Desktop takeover via weak or reused credentials.", "Disable public VNC access and tunnel it through trusted management paths."),
    default_port_result(6379, "Redis", "High", "Redis service appears reachable from the internet", "Unauthorized cache access and data manipulation.", "Bind Redis to private interfaces and require authentication."),
    default_port_result(8443, "HTTPS-Alt", "Medium", "Alternate HTTPS port may host shadow admin tooling", "Reconnaissance and exploitation of lesser-monitored web interfaces.", "Audit and consolidate alternate HTTPS services where possible."),
    default_port_result(9200, "Elasticsearch", "High", "Search cluster endpoint is exposed", "Data enumeration and direct index manipulation.", "Block public access to Elasticsearch and require authenticated private connectivity."),
    default_port_result(27017, "MongoDB", "High", "MongoDB listener is reachable from the internet", "Database enumeration and unauthorized document access.", "Restrict MongoDB to private networks and enforce authentication."),
    default_port_result(8081, "Admin Panel", "Medium", "Secondary admin interface is reachable", "Panel probing and exploitation of forgotten management paths.", "Remove or restrict the secondary admin surface from internet exposure."),
]

DEFAULT_FINDINGS = [
    {
        "id": "TRIAGE-SSH-22",
        "service": "SSH on port 22",
        "severity": "High",
        "vulnerability": "Administrative remote access is externally reachable.",
        "attack": "Brute-force login attempts, credential stuffing, or key misuse against management access.",
        "recommendation": "Limit access with IP allowlists and review key-only authentication.",
    },
    {
        "id": "TRIAGE-MYSQL-3306",
        "service": "MySQL on port 3306",
        "severity": "High",
        "vulnerability": "Database service is publicly exposed.",
        "attack": "Direct database brute-force attempts or unauthorized access to stored records.",
        "recommendation": "Move database access behind private networking and block public ingress.",
    },
    {
        "id": "TRIAGE-RDP-3389",
        "service": "RDP on port 3389",
        "severity": "High",
        "vulnerability": "Remote desktop management path is internet reachable.",
        "attack": "Credential attacks or direct workstation compromise through exposed remote access.",
        "recommendation": "Restrict RDP behind VPN or strict allowlists and require MFA.",
    },
    {
        "id": "TRIAGE-HTTP-80",
        "service": "HTTP on port 80",
        "severity": "Medium",
        "vulnerability": "Cleartext browsing path is still available to users and scanners.",
        "attack": "Session downgrade, passive interception, and easier web content manipulation.",
        "recommendation": "Move traffic to HTTPS and validate whether public exposure is needed.",
    },
    {
        "id": "TRIAGE-DNS-53",
        "service": "DNS on port 53",
        "severity": "Medium",
        "vulnerability": "Resolver behavior may reveal more information than intended.",
        "attack": "Reconnaissance through recursion misuse or overly broad DNS responses.",
        "recommendation": "Limit recursion and verify that zone transfer is restricted.",
    },
    {
        "id": "TRIAGE-HTTPALT-8080",
        "service": "HTTP-Alt on port 8080",
        "severity": "Medium",
        "vulnerability": "Alternate web service may expose staging or admin content.",
        "attack": "Discovery of admin panels, test endpoints, or outdated web applications.",
        "recommendation": "Review alternate web ports and remove unnecessary public exposure.",
    },
    {
        "id": "TRIAGE-HTTPS-443",
        "service": "HTTPS on port 443",
        "severity": "Low",
        "vulnerability": "Secure web service still needs routine TLS and application hardening.",
        "attack": "Targeted application-layer exploitation if components are outdated.",
        "recommendation": "Keep TLS settings current and maintain patch cadence for internet-facing apps.",
    },
    {
        "id": "TRIAGE-STATUS",
        "service": "Status and monitoring endpoints",
        "severity": "Low",
        "vulnerability": "Low-risk support endpoints increase discoverable footprint.",
        "attack": "Reconnaissance into tooling, provider stack, or internal naming conventions.",
        "recommendation": "Review whether support endpoints need to remain public.",
    },
    {
        "id": "TRIAGE-HSTS",
        "service": "Missing HSTS policy",
        "severity": "Low",
        "vulnerability": "Browser clients may not be forced onto HTTPS on repeat visits.",
        "attack": "Protocol downgrade opportunities remain if HTTP is still accepted.",
        "recommendation": "Add HSTS headers once HTTPS is fully enforced across the target.",
    },
]


def default_assets():
    return [
        {
            "name": name,
            "type": asset_type,
            "ip": ip,
            "risk": risk,
            "last_scanned": last_scanned,
        }
        for name, asset_type, ip, risk, last_scanned in DEFAULT_ASSET_BLUEPRINTS
    ]


def default_port_scan_data():
    recommendations = dedupe_keep_order([item["recommendation"] for item in DEFAULT_PORT_RESULTS])
    return {
        "target": "corp-edge.example.com",
        "resolved_ip": "93.184.216.34",
        "result": list(DEFAULT_PORT_RESULTS),
        "message": None,
        "summary": {
            "open_port_count": len(DEFAULT_PORT_RESULTS),
            "severity": build_severity_snapshot(DEFAULT_PORT_RESULTS),
            "highest_severity": calculate_port_risk(DEFAULT_PORT_RESULTS),
            "internet_exposed_services": [item["service"] for item in DEFAULT_PORT_RESULTS],
        },
        "attack_surface": [
            f"{item['service']} on port {item['port']} is reachable and should be reviewed for hardening."
            for item in DEFAULT_PORT_RESULTS
        ],
        "recommendations": recommendations,
        "risk": calculate_port_risk(DEFAULT_PORT_RESULTS),
    }


def default_report_data():
    domain_scan = {
        "domain": "example.com",
        "ip": "93.184.216.34",
        "subdomains": [
            {"host": "api.example.com", "ip": "93.184.216.34", "matches_primary": True},
            {"host": "mail.example.com", "ip": "93.184.216.35", "matches_primary": False},
            {"host": "portal.example.com", "ip": "93.184.216.36", "matches_primary": False},
            {"host": "auth.example.com", "ip": "93.184.216.38", "matches_primary": False},
        ],
        "scan_steps": [
            "Resolved primary domain to an IP address.",
            "Checked common subdomains against the public DNS footprint.",
            "Reviewed HTTPS certificate posture on the edge service.",
        ],
        "certificate": {
            "available": True,
            "subject": "CN=example.com",
            "issuer": "DigiCert TLS RSA SHA256 2020 CA1",
            "valid_from": "2026-01-10",
            "valid_to": "2027-01-09",
            "serial_number": "04A9D92C11FF",
        },
        "certificate_health": {
            "status": "Healthy",
            "summary": "TLS certificate is present and currently valid for the public hostname.",
        },
        "dns_profile": {
            "total_subdomains": 4,
            "matches_primary_count": 1,
            "external_surface": "Expanded",
        },
        "observations": [
            "4 common subdomains resolved, increasing the visible external footprint.",
            "TLS certificate is present and currently valid for the public hostname.",
        ],
        "recommendations": [
            "Review whether each discovered subdomain is still required and externally exposed.",
            "Keep TLS ciphers, certificate renewals, and web headers under continuous review.",
        ],
        "risk": "Medium",
    }
    ip_scan = {
        "target": "93.184.216.34",
        "ip": "93.184.216.34",
        "hostname": "corp-edge.example.com",
        "aliases": ["api.example.com", "portal.example.com"],
        "network_profile": {"scope": "Public", "version": "IPv4"},
        "observations": [
            "Resolved IP is classified as public and internet reachable.",
            "Reverse DNS indicates a shared edge hostname.",
        ],
        "recommendations": [
            "Confirm public-facing services on this IP are intended and monitored.",
        ],
        "risk": "Medium",
    }
    port_scan = default_port_scan_data()
    vulnerability_scan = {
        "target": "corp-edge.example.com",
        "ip": "93.184.216.34",
        "summary": "Baseline assessment found 9 finding(s) across transport security and exposed services.",
        "risk": "High",
        "open_port_count": len(DEFAULT_PORT_RESULTS),
        "findings": [
            {
                "id": item["id"],
                "title": item["service"],
                "category": "Baseline Exposure",
                "severity": item["severity"],
                "evidence": item["vulnerability"],
                "impact": item["attack"],
                "recommendation": item["recommendation"],
            }
            for item in DEFAULT_FINDINGS
        ],
        "next_actions": [
            "Prioritize internet-exposed admin and database services for immediate restriction.",
            "Review plaintext or alternate web ports and enforce HTTPS everywhere.",
        ],
    }
    auth_scan = {
        "target": "corp-edge.example.com",
        "ip": "93.184.216.34",
        "summary": "Authentication posture review highlights exposed remote access and admin paths.",
        "risk": "High",
        "findings": [
            {
                "id": "AUTH-SSH-22",
                "title": "SSH is reachable from the internet",
                "category": "Administrative Access",
                "severity": "High",
                "evidence": "SSH is exposed on the public edge.",
                "impact": "Remote access brute force and credential misuse remain in scope.",
                "recommendation": "Restrict SSH to trusted sources and enforce key-only authentication.",
            }
        ],
        "next_actions": [
            "Confirm MFA or compensating controls around all remote administrative paths.",
        ],
        "auth_signals": {
            "ssh_exposed": True,
            "ftp_exposed": True,
            "https_available": True,
            "database_exposed": True,
        },
    }
    alert_scan = {
        "target": "corp-edge.example.com",
        "ip": "93.184.216.34",
        "summary": "Alert-readiness review shows partial coverage across sensitive internet-facing services.",
        "risk": "Medium",
        "coverage_score": 78,
        "findings": [
            {
                "id": "ALERT-COVERAGE",
                "title": "Critical edge services need tighter alert coverage",
                "category": "Monitoring",
                "severity": "Medium",
                "evidence": "Not every high-risk public service appears tied to dedicated alerting.",
                "impact": "Important exposure changes may be missed or detected late.",
                "recommendation": "Tie high-risk exposed services to ownership and alert thresholds.",
            }
        ],
        "next_actions": [
            "Ensure database, remote access, and alternate web ports have dedicated alert rules.",
        ],
        "observability_signals": {
            "subdomains_seen": 4,
            "open_services_seen": len(DEFAULT_PORT_RESULTS),
            "sensitive_services_seen": [22, 25, 3306, 3389],
        },
    }

    return {
        "target_asset": "corp-edge.example.com (93.184.216.34)",
        "findings": list(DEFAULT_FINDINGS),
        "summary": {
            "total_ports_scanned": len(DEFAULT_PORT_RESULTS),
            "open_ports": len(DEFAULT_PORT_RESULTS),
            "critical": 0,
            "high": 3,
            "medium": 3,
            "low": 3,
            "closed_ports": 0,
            "vulnerability_findings": len(vulnerability_scan["findings"]),
            "auth_findings": len(auth_scan["findings"]),
            "alert_findings": len(alert_scan["findings"]),
            "subdomains_found": len(domain_scan["subdomains"]),
        },
        "domain_scan": domain_scan,
        "ip_scan": ip_scan,
        "port_scan": port_scan,
        "vulnerability_scan": vulnerability_scan,
        "auth_scan": auth_scan,
        "alert_scan": alert_scan,
        "top_recommendations": dedupe_keep_order(
            [item["recommendation"] for item in DEFAULT_FINDINGS]
            + port_scan["recommendations"]
            + vulnerability_scan["next_actions"]
            + auth_scan["next_actions"]
            + alert_scan["next_actions"]
        )[:5],
        "risk": "78 / 100",
    }


def normalize_target(target):
    cleaned = (target or "").strip()
    if not cleaned:
        return ""

    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    return parsed.netloc.lower().strip()


def resolve_domain_details(target):
    domain = normalize_target(target)
    if not domain:
        raise ValueError("Please enter a valid domain.")

    try:
        ip_address = socket.gethostbyname(domain)
    except socket.gaierror as exc:
        raise ValueError("Domain could not be resolved.") from exc

    discovered = []
    for prefix in COMMON_SUBDOMAINS:
        hostname = f"{prefix}.{domain}"
        try:
            sub_ip = socket.gethostbyname(hostname)
            discovered.append({
                "host": hostname,
                "ip": sub_ip,
                "matches_primary": sub_ip == ip_address,
            })
        except socket.gaierror:
            continue

    certificate = inspect_tls_certificate(domain)
    certificate_health = describe_certificate_health(certificate)
    subdomain_count = len(discovered)

    observations = []
    recommendations = []

    if subdomain_count:
        observations.append(
            f"{subdomain_count} common subdomain(s) resolved, increasing the visible external footprint."
        )
        recommendations.append("Review whether each discovered subdomain is still required and externally exposed.")
    else:
        observations.append("No common subdomains resolved from the quick discovery wordlist.")

    if certificate.get("available"):
        observations.append(certificate_health["summary"])
        if certificate_health["status"] in {"Expired", "Expiring Soon"}:
            recommendations.append("Rotate or renew the TLS certificate before service trust degrades.")
        else:
            recommendations.append("Keep TLS ciphers, certificate renewals, and web headers under continuous review.")
    else:
        observations.append("HTTPS/TLS service did not return a usable certificate on port 443.")
        recommendations.append("Enable HTTPS on public services and deploy a valid certificate chain.")

    scan_steps = [
        "Resolved primary domain to an IP address.",
        "Checked common subdomains: www, mail, api, dev, staging, test.",
        "Inspected HTTPS/TLS certificate on port 443.",
    ]

    return {
        "domain": domain,
        "ip": ip_address,
        "subdomains": discovered,
        "scan_steps": scan_steps,
        "certificate": certificate,
        "certificate_health": certificate_health,
        "dns_profile": {
            "total_subdomains": subdomain_count,
            "matches_primary_count": sum(1 for item in discovered if item["matches_primary"]),
            "external_surface": "Expanded" if subdomain_count else "Focused",
        },
        "observations": observations,
        "recommendations": dedupe_keep_order(recommendations),
        "risk": calculate_domain_risk(discovered, certificate),
    }


def inspect_tls_certificate(domain):
    try:
        pem_certificate = ssl.get_server_certificate((domain, 443))
    except (socket.timeout, socket.gaierror, ssl.SSLError, OSError):
        return {
            "available": False,
            "issuer": "Certificate not available",
            "subject": "HTTPS certificate could not be fetched",
            "valid_from": "N/A",
            "valid_to": "N/A",
            "serial_number": "N/A",
            "san": [],
        }

    cert_path = None
    try:
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem", encoding="utf-8") as temp_cert:
            temp_cert.write(pem_certificate)
            cert_path = temp_cert.name

        cert = ssl._ssl._test_decode_cert(cert_path)
    except (ssl.SSLError, OSError, ValueError):
        return {
            "available": False,
            "issuer": "Certificate could not be decoded",
            "subject": "HTTPS certificate fetch succeeded but parsing failed",
            "valid_from": "N/A",
            "valid_to": "N/A",
            "serial_number": "N/A",
            "san": [],
        }
    finally:
        if cert_path and os.path.exists(cert_path):
            os.unlink(cert_path)

    return {
        "available": True,
        "issuer": extract_cert_name(cert.get("issuer")),
        "subject": extract_cert_name(cert.get("subject")),
        "valid_from": cert.get("notBefore", "Unknown"),
        "valid_to": cert.get("notAfter", "Unknown"),
        "serial_number": cert.get("serialNumber", "Unknown"),
        "san": [entry[1] for entry in cert.get("subjectAltName", []) if len(entry) > 1],
    }


def extract_cert_name(name_parts):
    flat_parts = []
    for group in name_parts or []:
        for key, value in group:
            flat_parts.append(f"{key}={value}")
    return ", ".join(flat_parts) if flat_parts else "Unknown"


def parse_certificate_date(value):
    if not value or value in {"N/A", "Unknown"}:
        return None

    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y%m%d%H%M%SZ"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def describe_certificate_health(certificate):
    if not certificate.get("available"):
        return {
            "status": "Unavailable",
            "days_remaining": None,
            "summary": "TLS certificate could not be collected from port 443.",
        }

    expiry = parse_certificate_date(certificate.get("valid_to"))
    if not expiry:
        return {
            "status": "Unknown",
            "days_remaining": None,
            "summary": "TLS certificate was seen, but expiry could not be parsed.",
        }

    days_remaining = (expiry - datetime.now(timezone.utc)).days
    if days_remaining < 0:
        status = "Expired"
    elif days_remaining <= 30:
        status = "Expiring Soon"
    else:
        status = "Healthy"

    return {
        "status": status,
        "days_remaining": days_remaining,
        "summary": f"Certificate status is {status.lower()} with {days_remaining} days remaining.",
    }


def classify_ip_address(ip_value):
    try:
        parsed = ipaddress.ip_address(ip_value)
    except ValueError:
        return {
            "version": "Unknown",
            "scope": "Unknown",
            "is_private": False,
            "is_global": False,
            "is_loopback": False,
        }

    if parsed.is_loopback:
        scope = "Loopback"
    elif parsed.is_private:
        scope = "Private"
    elif parsed.is_multicast:
        scope = "Multicast"
    elif parsed.is_global:
        scope = "Public"
    else:
        scope = "Reserved"

    return {
        "version": f"IPv{parsed.version}",
        "scope": scope,
        "is_private": parsed.is_private,
        "is_global": parsed.is_global,
        "is_loopback": parsed.is_loopback,
    }


def build_severity_snapshot(items):
    return {
        "high": sum(1 for item in items if item.get("severity") == "High"),
        "medium": sum(1 for item in items if item.get("severity") == "Medium"),
        "low": sum(1 for item in items if item.get("severity") == "Low"),
    }


def dedupe_keep_order(values):
    seen = set()
    ordered = []
    for value in values:
        if value and value not in seen:
            ordered.append(value)
            seen.add(value)
    return ordered


def summarize_structured_findings(scan):
    if not scan:
        return []

    return [
        {
            "id": item["id"],
            "service": item["title"],
            "severity": item["severity"],
            "recommendation": item["recommendation"],
            "attack": item["impact"],
            "vulnerability": item["evidence"],
        }
        for item in scan.get("findings", [])
    ]


def summarize_domain_findings(scan):
    if not scan:
        return []

    findings = []
    certificate_health = scan.get("certificate_health") or {}
    subdomains = scan.get("subdomains", [])

    if subdomains:
        findings.append({
            "id": "DOMAIN-SUBDOMAINS",
            "service": "Discovered subdomains",
            "severity": "Medium" if len(subdomains) >= 2 else "Low",
            "recommendation": "Review whether each discovered hostname still needs to stay internet-facing.",
            "attack": "Additional hosts expand reconnaissance paths and create more externally reachable entry points.",
            "vulnerability": f"{len(subdomains)} common subdomain(s) resolved during discovery.",
        })

    if certificate_health.get("status") in {"Expired", "Expiring Soon", "Unavailable", "Unknown"}:
        findings.append({
            "id": "DOMAIN-TLS",
            "service": "TLS certificate posture",
            "severity": "High" if certificate_health.get("status") in {"Expired", "Unavailable"} else "Medium",
            "recommendation": "Validate certificate deployment, expiry, and trust chain for the target domain.",
            "attack": "Users can face trust warnings and attackers gain more room for interception or downgrade attempts.",
            "vulnerability": certificate_health.get("summary", "TLS certificate posture needs review."),
        })

    return findings


def summarize_ip_findings(scan):
    if not scan:
        return []

    profile = scan.get("network_profile") or {}
    findings = []

    if profile.get("is_global"):
        findings.append({
            "id": "IP-PUBLIC",
            "service": "Public IP exposure",
            "severity": "Medium",
            "recommendation": "Monitor ingress services closely and verify that only intended ports are internet reachable.",
            "attack": "Publicly routable addresses are easier to enumerate, scan, and target continuously.",
            "vulnerability": f"Resolved IP is classified as {profile.get('scope', 'Unknown').lower()} and internet reachable.",
        })

    if scan.get("hostname") == "Reverse DNS not available":
        findings.append({
            "id": "IP-RDNS",
            "service": "Reverse DNS visibility",
            "severity": "Low",
            "recommendation": "Add PTR records where attribution and operational clarity matter.",
            "attack": "Missing reverse DNS reduces attribution context during operations and incident response.",
            "vulnerability": "Reverse DNS could not be determined for the resolved address.",
        })

    return findings


def highest_risk_level(*levels):
    order = {"Low": 1, "Medium": 2, "High": 3}
    available = [level for level in levels if level in order]
    if not available:
        return "Low"
    return max(available, key=lambda level: order[level])


def calculate_domain_risk(subdomains, certificate):
    if not certificate.get("available"):
        return "High" if len(subdomains) >= 2 else "Medium"

    certificate_health = describe_certificate_health(certificate)
    if certificate_health["status"] in {"Expired", "Expiring Soon"}:
        return "High"
    if subdomains:
        return "Medium"
    return "Low"


def resolve_ip_details(target):
    target_value = (target or "").strip()
    if not target_value:
        raise ValueError("Please enter a valid domain or IP address.")

    normalized = normalize_target(target_value)
    lookup_target = normalized or target_value

    try:
        ip_address = socket.gethostbyname(lookup_target)
    except socket.gaierror as exc:
        raise ValueError("IP mapping lookup failed.") from exc

    aliases = sorted({
        info[3]
        for info in socket.getaddrinfo(lookup_target, None)
        if info[3]
    })

    try:
        reverse_host = socket.gethostbyaddr(ip_address)[0]
    except (socket.herror, socket.gaierror):
        reverse_host = "Reverse DNS not available"

    network_profile = classify_ip_address(ip_address)
    observations = [
        f"Address type classified as {network_profile['version']} with {network_profile['scope'].lower()} scope."
    ]
    recommendations = []

    if reverse_host != "Reverse DNS not available":
        observations.append("Reverse DNS is present, which can help with attribution and infrastructure labeling.")
    else:
        observations.append("Reverse DNS is missing, which reduces context for ownership and service identification.")
        recommendations.append("Add PTR records for externally managed infrastructure where attribution matters.")

    if aliases:
        observations.append(f"{len(aliases)} alias record(s) resolved for the supplied target.")
    else:
        observations.append("No alternate aliases were returned by quick lookup.")

    if network_profile["is_private"]:
        recommendations.append("Keep private addresses behind VPN, segmentation, or zero-trust access paths.")
    elif network_profile["is_global"]:
        recommendations.append("Treat public addresses as internet-exposed and monitor ingress services closely.")

    return {
        "target": target_value,
        "ip": ip_address,
        "hostname": reverse_host,
        "aliases": aliases,
        "network_profile": network_profile,
        "observations": observations,
        "recommendations": dedupe_keep_order(recommendations),
        "risk": "Medium" if network_profile["is_global"] else "Low",
    }


def run_port_scan(target):
    normalized = normalize_target(target)
    if not normalized:
        raise ValueError("Please enter an IP or domain.")

    open_ports = []
    try:
        resolved_target = socket.gethostbyname(normalized)
    except socket.gaierror:
        resolved_target = normalized

    scan_candidates = dedupe_keep_order([resolved_target, normalized])

    for port, service in COMMON_PORTS.items():
        is_open = False
        for candidate in scan_candidates:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1.2)
                if sock.connect_ex((candidate, port)) == 0:
                    is_open = True
                    break

        if is_open:
            intel = PORT_INTELLIGENCE.get(port, {})
            open_ports.append({
                "port": port,
                "service": service,
                "status": "Open",
                "exposure": "Internet-reachable on common port baseline.",
                "severity": intel.get("severity", "Low"),
                "vulnerability": intel.get("vulnerability", "General service exposure"),
                "attack": intel.get("attack", "Service enumeration or unauthorized access if misconfigured."),
                "recommendation": intel.get("recommendation", "Review exposure and patch the service regularly."),
            })

    severity_snapshot = build_severity_snapshot(open_ports)
    attack_surface = [
        f"{item['service']} on port {item['port']} is reachable and should be reviewed for hardening."
        for item in open_ports
    ]
    recommendations = dedupe_keep_order([item["recommendation"] for item in open_ports])

    return {
        "target": normalized,
        "resolved_ip": resolved_target,
        "result": open_ports,
        "message": "No common ports responded." if not open_ports else None,
        "summary": {
            "open_port_count": len(open_ports),
            "severity": severity_snapshot,
            "highest_severity": calculate_port_risk(open_ports),
            "internet_exposed_services": [item["service"] for item in open_ports],
        },
        "attack_surface": attack_surface,
        "recommendations": recommendations,
        "risk": calculate_port_risk(open_ports),
    }


def calculate_port_risk(open_ports):
    high_risk_ports = {21, 22, 25, 3306}
    medium_risk_ports = {80, 110, 143, 8080}
    exposed_ports = {item["port"] for item in open_ports}

    if exposed_ports & high_risk_ports:
        return "High"
    if exposed_ports & medium_risk_ports:
        return "Medium"
    return "Low"


def build_report_data(include_defaults=True):
    domain_scan = session.get("last_domain_scan")
    ip_scan = session.get("last_ip_scan")
    port_scan = session.get("last_port_scan")
    vulnerability_scan = session.get("last_vulnerability_scan")
    auth_scan = session.get("last_auth_scan")
    alert_scan = session.get("last_alert_scan")

    if not any([domain_scan, ip_scan, port_scan, vulnerability_scan, auth_scan, alert_scan]):
        if include_defaults:
            return default_report_data()
        return {
            "target_asset": "No live scan data available",
            "findings": [],
            "summary": {
                "total_ports_scanned": 0,
                "open_ports": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "closed_ports": 0,
                "vulnerability_findings": 0,
                "auth_findings": 0,
                "alert_findings": 0,
                "subdomains_found": 0,
            },
            "domain_scan": None,
            "ip_scan": None,
            "port_scan": None,
            "vulnerability_scan": None,
            "auth_scan": None,
            "alert_scan": None,
            "top_recommendations": [],
            "risk": None,
        }

    if port_scan:
        target_asset = f'{port_scan["target"]} ({port_scan["resolved_ip"]})'
        open_ports = port_scan["result"]
    elif domain_scan:
        target_asset = f'{domain_scan["domain"]} ({domain_scan["ip"]})'
        open_ports = []
    elif ip_scan:
        target_asset = f'{ip_scan["target"]} ({ip_scan["ip"]})'
        open_ports = []
    elif vulnerability_scan:
        target_asset = f'{vulnerability_scan["target"]} ({vulnerability_scan["ip"]})'
        open_ports = []
    elif auth_scan:
        target_asset = f'{auth_scan["target"]} ({auth_scan["ip"]})'
        open_ports = []
    elif alert_scan:
        target_asset = f'{alert_scan["target"]} ({alert_scan["ip"]})'
        open_ports = []
    else:
        target_asset = "No scan data available"
        open_ports = []

    findings = []
    findings.extend(summarize_domain_findings(domain_scan))
    findings.extend(summarize_ip_findings(ip_scan))
    for item in open_ports:
        port = item["port"]
        service = item["service"]
        findings.append({
            "id": f"PORT-{port}",
            "service": f"{service} on port {port}",
            "severity": item.get("severity", "Low"),
            "recommendation": item.get("recommendation", "Keep this service monitored and patch regularly."),
            "attack": item.get("attack", "General service probing or unauthorized access attempts."),
            "vulnerability": item.get("vulnerability", "General service exposure"),
        })

    findings.extend(summarize_structured_findings(vulnerability_scan))
    findings.extend(summarize_structured_findings(auth_scan))
    findings.extend(summarize_structured_findings(alert_scan))

    total_ports_scanned = len(COMMON_PORTS) if port_scan else 0
    summary = {
        "total_ports_scanned": total_ports_scanned,
        "open_ports": len(open_ports),
        "critical": 0,
        "high": sum(1 for item in findings if item["severity"] == "High"),
        "medium": sum(1 for item in findings if item["severity"] == "Medium"),
        "low": sum(1 for item in findings if item["severity"] == "Low"),
        "closed_ports": max(total_ports_scanned - len(open_ports), 0),
        "vulnerability_findings": len((vulnerability_scan or {}).get("findings", [])),
        "auth_findings": len((auth_scan or {}).get("findings", [])),
        "alert_findings": len((alert_scan or {}).get("findings", [])),
        "subdomains_found": len((domain_scan or {}).get("subdomains", [])),
    }

    top_recommendations = dedupe_keep_order(
        [item["recommendation"] for item in findings]
        + (domain_scan or {}).get("recommendations", [])
        + (ip_scan or {}).get("recommendations", [])
        + (port_scan or {}).get("recommendations", [])
        + (vulnerability_scan or {}).get("next_actions", [])
        + (auth_scan or {}).get("next_actions", [])
        + (alert_scan or {}).get("next_actions", [])
    )[:5]

    risk = highest_risk_level(
        (domain_scan or {}).get("risk"),
        (ip_scan or {}).get("risk"),
        (port_scan or {}).get("risk"),
        (vulnerability_scan or {}).get("risk"),
        (auth_scan or {}).get("risk"),
        (alert_scan or {}).get("risk"),
    )

    return {
        "target_asset": target_asset,
        "findings": findings,
        "summary": summary,
        "domain_scan": domain_scan,
        "ip_scan": ip_scan,
        "port_scan": port_scan,
        "vulnerability_scan": vulnerability_scan,
        "auth_scan": auth_scan,
        "alert_scan": alert_scan,
        "top_recommendations": top_recommendations,
        "risk": risk,
    }


def build_asset_inventory(include_defaults=True):
    assets = []
    seen = set()

    def add_asset(name, asset_type, ip, risk, last_scanned):
        normalized_name = (name or "Unknown").strip()
        normalized_ip = (ip or "N/A").strip()
        key = (normalized_name.lower(), asset_type.lower(), normalized_ip)
        if key in seen:
            return
        seen.add(key)
        assets.append({
            "name": normalized_name,
            "type": asset_type,
            "ip": normalized_ip,
            "risk": risk or "Low",
            "last_scanned": last_scanned,
        })

    domain_scan = session.get("last_domain_scan") or {}
    if domain_scan:
        add_asset(
            domain_scan.get("domain"),
            "Domain",
            domain_scan.get("ip"),
            domain_scan.get("risk"),
            "Latest domain scan",
        )
        for item in domain_scan.get("subdomains", []):
            add_asset(
                item.get("host"),
                "Subdomain",
                item.get("ip"),
                "Low" if item.get("matches_primary") else domain_scan.get("risk"),
                "From domain discovery",
            )

    ip_scan = session.get("last_ip_scan") or {}
    if ip_scan:
        add_asset(
            ip_scan.get("target"),
            "IP Target",
            ip_scan.get("ip"),
            ip_scan.get("risk"),
            "Latest IP mapping",
        )

    port_scan = session.get("last_port_scan") or {}
    if port_scan:
        add_asset(
            port_scan.get("target"),
            "Service Target",
            port_scan.get("resolved_ip"),
            port_scan.get("risk"),
            "Latest port scan",
        )

    vulnerability_scan = session.get("last_vulnerability_scan") or {}
    if vulnerability_scan:
        add_asset(
            vulnerability_scan.get("target"),
            "Vulnerability Review",
            vulnerability_scan.get("ip"),
            vulnerability_scan.get("risk"),
            "Latest vulnerability review",
        )

    auth_scan = session.get("last_auth_scan") or {}
    if auth_scan:
        add_asset(
            auth_scan.get("target"),
            "Authentication Review",
            auth_scan.get("ip"),
            auth_scan.get("risk"),
            "Latest authentication review",
        )

    alert_scan = session.get("last_alert_scan") or {}
    if alert_scan:
        add_asset(
            alert_scan.get("target"),
            "Alert Review",
            alert_scan.get("ip"),
            alert_scan.get("risk"),
            "Latest alert review",
        )

    if assets:
        return assets
    return default_assets() if include_defaults else []


def risk_score_details(risk_value):
    if not risk_value:
        return {
            "score": 0,
            "display": "0 / 100",
            "label": "Awaiting Scans",
        }

    if isinstance(risk_value, str) and "/" in risk_value:
        try:
            score = int(risk_value.split("/")[0].strip())
        except ValueError:
            score = 0
    else:
        score_map = {
            "High": 82,
            "Medium": 58,
            "Low": 28,
        }
        score = score_map.get(risk_value, 0)

    if score >= 75:
        label = "Elevated"
    elif score >= 45:
        label = "Moderate"
    else:
        label = "Controlled"

    return {
        "score": score,
        "display": f"{score} / 100",
        "label": label,
    }


def build_recent_assets(assets):
    recent_assets = []
    for asset in assets[:4]:
        asset_type = (asset.get("type") or "").lower()
        if "domain" in asset_type or "subdomain" in asset_type:
            primary_action = {"label": "Inspect", "href": url_for("domain_scan_page")}
            secondary_action = {"label": "Review", "href": url_for("vulnerabilities_page")}
            subtitle = "Domain discovery target"
        elif "ip" in asset_type:
            primary_action = {"label": "Inspect", "href": url_for("ip_mapping_page")}
            secondary_action = {"label": "Scan", "href": url_for("port_scan_page")}
            subtitle = "IP mapping target"
        elif "auth" in asset_type:
            primary_action = {"label": "Auth", "href": url_for("authentication_review_page")}
            secondary_action = {"label": "Review", "href": url_for("vulnerabilities_page")}
            subtitle = "Authentication review target"
        elif "alert" in asset_type:
            primary_action = {"label": "Alerts", "href": url_for("alert_notification_page")}
            secondary_action = {"label": "Report", "href": url_for("reports_page")}
            subtitle = "Alert monitoring target"
        elif "vulnerability" in asset_type:
            primary_action = {"label": "Review", "href": url_for("vulnerabilities_page")}
            secondary_action = {"label": "Report", "href": url_for("reports_page")}
            subtitle = "Vulnerability review target"
        else:
            primary_action = {"label": "Scan", "href": url_for("port_scan_page")}
            secondary_action = {"label": "Report", "href": url_for("reports_page")}
            subtitle = "Exposure validation target"

        recent_assets.append({
            "name": asset.get("name", "Unknown"),
            "subtitle": subtitle,
            "detail": f"IP: {asset.get('ip', 'N/A')}",
            "source": asset.get("last_scanned", "N/A"),
            "type": asset.get("type", "Asset"),
            "last_scanned": asset.get("last_scanned", "N/A"),
            "risk": asset.get("risk", "Low"),
            "primary_action": primary_action,
            "secondary_action": secondary_action,
        })

    return recent_assets


def build_dashboard_metrics(include_defaults=False):
    report = build_report_data(include_defaults=include_defaults)
    assets = build_asset_inventory(include_defaults=include_defaults)
    risk = risk_score_details(report.get("risk"))
    high_risk_assets = sum(1 for asset in assets if asset.get("risk") == "High")
    open_ports = (report.get("summary") or {}).get("open_ports", 0)
    findings = report.get("findings", [])
    high_findings = sum(1 for item in findings if item.get("severity") == "High")

    return {
        "report": report,
        "assets": assets,
        "recent_assets": build_recent_assets(assets),
        "analytics": {
            "asset_count": len(assets),
            "asset_trend": f"{high_risk_assets} high risk tracked" if assets else "No live assets yet",
            "open_ports": open_ports,
            "open_ports_trend": f"{high_findings} high exposure paths" if open_ports else "Run a live port scan",
            "vulnerability_count": len(findings),
            "vulnerability_trend": f"{high_findings} high priority" if findings else "No live findings yet",
            "risk_display": risk["display"],
            "risk_label": risk["label"],
            "risk_score": risk["score"],
        },
    }


@app.route("/")
def home():
    return render_template("Homepage.html", app_name="Surface Discovery Tool")


@app.route("/start-free-workspace")
def start_free_workspace():
    if "user" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("signup"))


@app.route("/about")
def about_page():
    return render_template("about.html", app_name="Surface Discovery Tool")


@app.route("/contact")
def contact_page():
    return render_template("contact.html", app_name="Surface Discovery Tool")


@app.route("/asset-discovery")
def asset_discovery_page():
    sample_assets = build_asset_inventory()
    return render_template(
        "asset_discovery.html",
        app_name="Surface Discovery Tool",
        sample_assets=sample_assets,
    )


@app.route("/vulnerabilities")
def vulnerabilities_page():
    if "user" not in session:
        return redirect(url_for("login"))

    return render_template(
        "scan_workspace.html",
        app_name="Surface Discovery Tool",
        page_title="Vulnerability Review",
        page_eyebrow="Risk Validation",
        page_description="Run a target-specific vulnerability review so findings are generated only for the domain or IP you enter.",
        scan_url="/scan/vulnerability",
        action_label="Run Vulnerability Review",
        input_placeholder="Enter domain or IP",
        result_title="Vulnerability Findings",
        dashboard_route="dashboard",
    )


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        fullname = request.form.get("fullname", "").strip()
        email = request.form.get("email", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if password != confirm_password:
            return "Passwords do not match", 400

        # Placeholder signup flow until persistent storage is added.
        print(fullname, email, username, password)
        return redirect(url_for("login"))

    return render_template("signup.html", app_name="Surface Discovery Tool")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # Placeholder authentication until real user storage is added.
        if username == "admin" and password == "1234":
            session["user"] = username
            return redirect(url_for("dashboard"))

        return "Invalid credentials", 401

    return render_template("Login.html", app_name="Surface Discovery Tool")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    submitted_email = None

    if request.method == "POST":
        submitted_email = request.form.get("email", "").strip()

    return render_template(
        "forgot_password.html",
        app_name="Surface Discovery Tool",
        submitted_email=submitted_email,
    )


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))

    dashboard_data = build_dashboard_metrics(include_defaults=False)
    return render_template(
        "dashboard.html",
        user=session["user"],
        app_name="Surface Discovery Tool",
        analytics=dashboard_data["analytics"],
        recent_assets=dashboard_data["recent_assets"],
        report=dashboard_data["report"],
    )


@app.route("/api/dashboard-data")
def dashboard_data_api():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    dashboard_data = build_dashboard_metrics(include_defaults=False)
    return jsonify(
        analytics=dashboard_data["analytics"],
        recent_assets=dashboard_data["recent_assets"],
        report=dashboard_data["report"],
    )


@app.route("/domain-scan")
def domain_scan_page():
    if "user" not in session:
        return redirect(url_for("login"))

    return render_template(
        "scan_workspace.html",
        app_name="Surface Discovery Tool",
        page_title="Domain Scan",
        page_eyebrow="Domain Intelligence",
        page_description="Resolve domain intelligence, subdomains, and certificate posture from a dedicated scan workspace.",
        scan_url="/scan/domain",
        action_label="Run Domain Scan",
        input_placeholder="Enter domain like example.com",
        result_title="Domain Findings",
        dashboard_route="dashboard",
    )


@app.route("/ip-mapping")
def ip_mapping_page():
    if "user" not in session:
        return redirect(url_for("login"))

    return render_template(
        "scan_workspace.html",
        app_name="Surface Discovery Tool",
        page_title="IP Mapping",
        page_eyebrow="Network Context",
        page_description="Inspect reverse DNS, aliases, and address classification from a dedicated IP mapping page.",
        scan_url="/scan/ip",
        action_label="Run IP Mapping",
        input_placeholder="Enter domain or IP",
        result_title="IP Mapping Results",
        dashboard_route="dashboard",
    )


@app.route("/port-scan")
def port_scan_page():
    if "user" not in session:
        return redirect(url_for("login"))

    baseline_port_scan = session.get("last_port_scan") or default_port_scan_data()
    return render_template(
        "port_scan.html",
        app_name="Surface Discovery Tool",
        baseline_port_scan=baseline_port_scan,
    )


@app.route("/authentication-review")
def authentication_review_page():
    if "user" not in session:
        return redirect(url_for("login"))

    return render_template(
        "scan_workspace.html",
        app_name="Surface Discovery Tool",
        page_title="Authentication Review",
        page_eyebrow="Identity Review",
        page_description="Review exposed authentication paths, trust posture, and admin access risk from a dedicated page.",
        scan_url="/scan/authentication",
        action_label="Run Authentication Review",
        input_placeholder="Enter domain or IP",
        result_title="Authentication Findings",
        dashboard_route="dashboard",
    )


@app.route("/alert-notification")
def alert_notification_page():
    if "user" not in session:
        return redirect(url_for("login"))

    return render_template(
        "scan_workspace.html",
        app_name="Surface Discovery Tool",
        page_title="Alert Notification",
        page_eyebrow="Monitoring Readiness",
        page_description="Surface monitoring gaps, coverage score, and alert priorities from a dedicated review page.",
        scan_url="/scan/alerts",
        action_label="Run Alert Review",
        input_placeholder="Enter domain or IP",
        result_title="Alert Coverage Findings",
        dashboard_route="dashboard",
    )


@app.route("/result")
def result_page():
    if "user" not in session:
        return redirect(url_for("login"))

    report = build_report_data()
    domain_scan = report["domain_scan"] or {}
    port_scan = report["port_scan"] or {}
    vulnerability_scan = report["vulnerability_scan"] or {}
    auth_scan = report["auth_scan"] or {}
    alert_scan = report["alert_scan"] or {}

    return render_template(
        "result.html",
        domain=domain_scan.get("domain") or ip_or_target_from_report(report) or vulnerability_scan.get("target"),
        ip=domain_scan.get("ip") or port_scan.get("resolved_ip") or vulnerability_scan.get("ip") or auth_scan.get("ip") or alert_scan.get("ip") or "N/A",
        ports=", ".join(str(item["port"]) for item in port_scan.get("result", [])) or "None",
        services=", ".join(item["service"] for item in port_scan.get("result", [])) or "None",
        risk=report["risk"],
        domain_scan=domain_scan,
        ip_scan=report["ip_scan"],
        port_scan=port_scan,
        vulnerability_scan=report["vulnerability_scan"],
        auth_scan=report["auth_scan"],
        alert_scan=report["alert_scan"],
        report=report,
    )


def ip_or_target_from_report(report):
    ip_scan = report["ip_scan"] or {}
    port_scan = report["port_scan"] or {}
    vulnerability_scan = report["vulnerability_scan"] or {}
    auth_scan = report["auth_scan"] or {}
    alert_scan = report["alert_scan"] or {}
    return (
        ip_scan.get("target")
        or port_scan.get("target")
        or vulnerability_scan.get("target")
        or auth_scan.get("target")
        or alert_scan.get("target")
        or "N/A"
    )


@app.route("/reports")
def reports_page():
    return render_template("reports.html", report=build_report_data(), app_name="Surface Discovery Tool")


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("home"))


@app.route("/scan/domain", methods=["POST"])
def scan_domain():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    payload = request.get_json(silent=True) or request.form
    target = payload.get("target", "")

    try:
        result = resolve_domain_details(target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    session["last_domain_scan"] = result

    return jsonify(result)


@app.route("/scan/ip", methods=["POST"])
def scan_ip():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    payload = request.get_json(silent=True) or request.form
    target = payload.get("target", "")

    try:
        result = resolve_ip_details(target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    session["last_ip_scan"] = result
    return jsonify(result)


@app.route("/scan/port", methods=["POST"])
def scan_port():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    payload = request.get_json(silent=True) or request.form
    try:
        result = run_port_scan(payload.get("target", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    session["last_port_scan"] = result
    return jsonify(result)


@app.route("/scan/vulnerability", methods=["POST"])
def scan_vulnerability():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or request.form
    target = (data.get("target") or "").strip()

    if not target:
        return jsonify({"error": "No target provided"}), 400

    try:
        normalized_target = normalize_target(target)
        ip_address = socket.gethostbyname(normalized_target)
        port_scan = run_port_scan(target)
        open_ports = port_scan["result"]
        certificate = inspect_tls_certificate(normalized_target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except socket.gaierror:
        return jsonify({"error": "Target could not be resolved."}), 400

    certificate_health = describe_certificate_health(certificate)
    findings = []

    if not target.startswith(("https://", "http://")):
        findings.append({
            "id": "VF-INPUT-001",
            "title": "Target input does not declare protocol intent",
            "severity": "Low",
            "category": "Configuration Hygiene",
            "evidence": "The supplied target omitted an explicit http:// or https:// scheme.",
            "impact": "Operators may test the wrong transport path and miss HTTPS-specific issues.",
            "recommendation": "Use explicit URLs during validation so TLS behavior and redirects are reviewed consistently.",
        })

    if not any(item["port"] == 443 for item in open_ports):
        findings.append({
            "id": "VF-TLS-001",
            "title": "HTTPS exposure not detected on the standard secure port",
            "severity": "High",
            "category": "Transport Security",
            "evidence": "Quick scan did not find port 443 open on the target.",
            "impact": "Users may rely on plaintext services or inconsistent encryption paths.",
            "recommendation": "Expose HTTPS for user-facing services and redirect cleartext traffic to encrypted endpoints.",
        })
    elif certificate_health["status"] in {"Expired", "Expiring Soon", "Unavailable", "Unknown"}:
        findings.append({
            "id": "VF-TLS-002",
            "title": "TLS certificate posture needs review",
            "severity": "High" if certificate_health["status"] in {"Expired", "Unavailable"} else "Medium",
            "category": "Transport Security",
            "evidence": certificate_health["summary"],
            "impact": "Trust warnings, service interruption, and easier interception risks can follow weak certificate hygiene.",
            "recommendation": "Validate certificate chain, expiry, and deployment on all public HTTPS services.",
        })

    if any(item["port"] == 80 for item in open_ports):
        findings.append({
            "id": "VF-WEB-080",
            "title": "HTTP service exposed on port 80",
            "severity": "Medium",
            "category": "Web Exposure",
            "evidence": "Port 80 accepted a TCP connection during the quick scan.",
            "impact": "Cleartext traffic can be inspected or altered if redirects and hardening are incomplete.",
            "recommendation": "Restrict or redirect port 80 and verify that no sensitive workflows remain available over HTTP.",
        })

    for item in open_ports:
        findings.append({
            "id": f"VF-PORT-{item['port']}",
            "title": f"{item['service']} exposure on port {item['port']}",
            "severity": item["severity"],
            "category": "Service Exposure",
            "evidence": item["vulnerability"],
            "impact": item["attack"],
            "recommendation": item["recommendation"],
        })

    if not findings:
        findings.append({
            "id": "VF-BASELINE-000",
            "title": "No common exposure detected in baseline scan",
            "severity": "Low",
            "category": "Baseline",
            "evidence": "No monitored common ports responded and no immediate TLS red flags were found.",
            "impact": "This only reflects a light baseline check, not a deep vulnerability assessment.",
            "recommendation": "Extend testing with authenticated scanning, software fingerprinting, and service-specific validation.",
        })

    risk = calculate_port_risk(open_ports)
    if any(item["severity"] == "High" for item in findings):
        risk = "High"
    elif any(item["severity"] == "Medium" for item in findings):
        risk = "Medium"
    else:
        risk = "Low"

    next_actions = dedupe_keep_order([
        item["recommendation"] for item in findings
    ])[:5]

    vulnerabilities = [f"{item['title']}: {item['evidence']}" for item in findings]

    result = {
        "target": normalized_target,
        "ip": ip_address,
        "certificate_health": certificate_health,
        "open_port_count": len(open_ports),
        "attack_surface": port_scan.get("attack_surface", []),
        "summary": f"Baseline assessment found {len(findings)} finding(s) across transport security and exposed services.",
        "findings": findings,
        "next_actions": next_actions,
        "risk": risk,
        "vulnerabilities": vulnerabilities,
    }
    session["last_vulnerability_scan"] = result

    return jsonify(result)


@app.route("/scan/authentication", methods=["POST"])
def scan_authentication():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or request.form
    target = (data.get("target") or "").strip()

    if not target:
        return jsonify({"error": "No target provided"}), 400

    try:
        normalized_target = normalize_target(target)
        ip_address = socket.gethostbyname(normalized_target)
        port_scan = run_port_scan(target)
        open_ports = port_scan["result"]
        certificate = inspect_tls_certificate(normalized_target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except socket.gaierror:
        return jsonify({"error": "Target could not be resolved."}), 400

    certificate_health = describe_certificate_health(certificate)
    open_port_numbers = {item["port"] for item in open_ports}
    findings = []

    if 22 in open_port_numbers:
        findings.append({
            "id": "AUTH-SSH-001",
            "title": "Administrative SSH access is externally reachable",
            "severity": "High",
            "category": "Remote Access",
            "evidence": "Port 22 responded during the baseline scan.",
            "impact": "Password spraying, credential stuffing, and privileged account compromise become more likely.",
            "recommendation": "Restrict SSH to allowlisted administrators, disable password auth, and enforce key rotation.",
        })

    if 21 in open_port_numbers:
        findings.append({
            "id": "AUTH-FTP-001",
            "title": "Legacy FTP authentication path is exposed",
            "severity": "High",
            "category": "Credential Exposure",
            "evidence": "Port 21 is open, which usually indicates plaintext authentication.",
            "impact": "Credentials can be intercepted or reused to pivot into other systems.",
            "recommendation": "Replace FTP with SFTP/FTPS and remove plaintext authentication paths.",
        })

    if 80 in open_port_numbers and 443 not in open_port_numbers:
        findings.append({
            "id": "AUTH-WEB-001",
            "title": "Web login path may rely on plaintext transport",
            "severity": "High",
            "category": "Web Authentication",
            "evidence": "HTTP is reachable on port 80 while HTTPS was not detected on 443.",
            "impact": "User sessions and credentials may traverse insecure transport.",
            "recommendation": "Serve login and session workflows only over HTTPS and remove insecure fallback paths.",
        })

    if 443 in open_port_numbers and certificate_health["status"] in {"Expired", "Unavailable"}:
        findings.append({
            "id": "AUTH-TLS-001",
            "title": "Authentication channel trust is degraded by TLS posture",
            "severity": "Medium",
            "category": "Session Trust",
            "evidence": certificate_health["summary"],
            "impact": "Users may ignore trust warnings or abandon secure sign-in flows.",
            "recommendation": "Repair certificate deployment before relying on the service for user authentication.",
        })

    if 3306 in open_port_numbers:
        findings.append({
            "id": "AUTH-DB-001",
            "title": "Database endpoint is exposed alongside likely auth-backed services",
            "severity": "High",
            "category": "Identity Back-End",
            "evidence": "Port 3306 responded during the scan.",
            "impact": "Credential stores or identity metadata may be reachable from the internet if segmentation is weak.",
            "recommendation": "Move identity data services to private networks and restrict access to application tiers only.",
        })

    if not findings:
        findings.append({
            "id": "AUTH-BASELINE-000",
            "title": "No obvious authentication-path weakness detected in baseline scan",
            "severity": "Low",
            "category": "Baseline",
            "evidence": "No common externally exposed admin or plaintext auth ports were identified in the quick check.",
            "impact": "This is not proof of strong auth controls; MFA, lockout, and SSO posture still need deeper testing.",
            "recommendation": "Validate MFA, password policy, session handling, and account recovery flows with application-aware tests.",
        })

    next_actions = dedupe_keep_order([item["recommendation"] for item in findings])[:5]
    risk = "High" if any(item["severity"] == "High" for item in findings) else "Medium" if any(item["severity"] == "Medium" for item in findings) else "Low"

    result = {
        "target": normalized_target,
        "ip": ip_address,
        "risk": risk,
        "summary": f"Authentication posture review generated {len(findings)} finding(s) from exposed access paths and transport signals.",
        "auth_signals": {
            "ssh_exposed": 22 in open_port_numbers,
            "ftp_exposed": 21 in open_port_numbers,
            "https_available": 443 in open_port_numbers,
            "database_exposed": 3306 in open_port_numbers,
        },
        "findings": findings,
        "next_actions": next_actions,
    }
    session["last_auth_scan"] = result

    return jsonify(result)


@app.route("/scan/alerts", methods=["POST"])
def scan_alerts():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or request.form
    target = (data.get("target") or "").strip()

    if not target:
        return jsonify({"error": "No target provided"}), 400

    try:
        normalized_target = normalize_target(target)
        ip_address = socket.gethostbyname(normalized_target)
        port_scan = run_port_scan(target)
        open_ports = port_scan["result"]
        domain_scan = resolve_domain_details(target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except socket.gaierror:
        return jsonify({"error": "Target could not be resolved."}), 400

    findings = []
    open_port_numbers = {item["port"] for item in open_ports}
    subdomain_count = len(domain_scan.get("subdomains", []))

    if subdomain_count >= 2:
        findings.append({
            "id": "ALERT-DISC-001",
            "title": "Expanded internet footprint should have alert coverage",
            "severity": "Medium",
            "category": "Asset Monitoring",
            "evidence": f"{subdomain_count} common subdomains were discovered for the target.",
            "impact": "New or forgotten edge assets can change without being noticed if alerting is not asset-aware.",
            "recommendation": "Add inventory-based alerts for DNS changes, certificate changes, and newly exposed hosts.",
        })

    if 22 in open_port_numbers or 3306 in open_port_numbers:
        findings.append({
            "id": "ALERT-ADMIN-001",
            "title": "High-value management services need real-time alerts",
            "severity": "High",
            "category": "Administrative Exposure",
            "evidence": "Sensitive services such as SSH or MySQL are externally reachable.",
            "impact": "Brute-force attempts or unauthorized access may go unnoticed without failed-login and exposure alerts.",
            "recommendation": "Create real-time alerts for admin logins, brute-force spikes, and unexpected source IPs.",
        })

    if 80 in open_port_numbers:
        findings.append({
            "id": "ALERT-WEB-001",
            "title": "Web exposure should trigger availability and security notifications",
            "severity": "Medium",
            "category": "Web Monitoring",
            "evidence": "HTTP service is reachable on port 80.",
            "impact": "Defacements, redirect changes, or unauthorized content updates can remain undetected without monitoring.",
            "recommendation": "Add HTTP status, content integrity, and certificate change alerts for public web services.",
        })

    if not findings:
        findings.append({
            "id": "ALERT-BASELINE-000",
            "title": "No immediate alerting gap inferred from baseline exposure",
            "severity": "Low",
            "category": "Baseline",
            "evidence": "Quick scan found limited externally visible services and no large discovery footprint.",
            "impact": "Alerting quality still depends on log sources, routing, and response ownership, which were not tested here.",
            "recommendation": "Review who receives alerts, where they are sent, and whether playbooks exist for after-hours incidents.",
        })

    coverage_score = max(20, 100 - (25 * sum(1 for item in findings if item["severity"] == "High")) - (10 * sum(1 for item in findings if item["severity"] == "Medium")))
    next_actions = dedupe_keep_order([item["recommendation"] for item in findings])[:5]
    risk = "High" if any(item["severity"] == "High" for item in findings) else "Medium" if any(item["severity"] == "Medium" for item in findings) else "Low"

    result = {
        "target": normalized_target,
        "ip": ip_address,
        "risk": risk,
        "coverage_score": coverage_score,
        "summary": f"Alert-readiness review generated {len(findings)} finding(s) based on exposed services and asset footprint.",
        "observability_signals": {
            "subdomains_seen": subdomain_count,
            "open_services_seen": len(open_ports),
            "sensitive_services_seen": sorted(port for port in open_port_numbers if port in {22, 25, 3306}),
        },
        "findings": findings,
        "next_actions": next_actions,
    }
    session["last_alert_scan"] = result

    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True)


