from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from apps.detection.choices import AttackType, Severity
from apps.detection.models import DetectionRule
from apps.remediation.models import RemediationPlaybook

User = get_user_model()

SEED_USERS = [
    {
        "username": "admin",
        "email": "admin@socsentinel.local",
        "password": "Admin@12345",
        "first_name": "Himanshi",
        "last_name": "Gupta",
        "role": User.Role.ADMIN,
        "is_staff": True,
        "is_superuser": True,
    },
    {
        "username": "analyst1",
        "email": "analyst1@socsentinel.local",
        "password": "Analyst@12345",
        "first_name": "Haveesh",
        "last_name": "Pattapurati",
        "role": User.Role.ANALYST,
        "is_staff": False,
        "is_superuser": False,
    },
    {
        "username": "analyst2",
        "email": "analyst2@socsentinel.local",
        "password": "Analyst@12345",
        "first_name": "Aria",
        "last_name": "Vance",
        "role": User.Role.ANALYST,
        "system_id": "",
        "is_staff": False,
        "is_superuser": False,
    },
    {
        "username": "user1",
        "email": "user1@socsentinel.local",
        "password": "User@12345",
        "first_name": "Riya",
        "last_name": "Sharma",
        "role": User.Role.USER,
        "system_id": "sys-user1",
        "is_staff": False,
        "is_superuser": False,
    },
    {
        "username": "user2",
        "email": "user2@socsentinel.local",
        "password": "User@12345",
        "first_name": "Kabir",
        "last_name": "Mehta",
        "role": User.Role.USER,
        "system_id": "sys-user2",
        "is_staff": False,
        "is_superuser": False,
    },
]

SEED_PLAYBOOKS = [
    {
        "attack_type": AttackType.XSS,
        "owasp_category": "A03:2021 - Injection (XSS)",
        "mitre_technique": "T1059.007 - JavaScript Execution",
        "summary": (
            "Untrusted user input rendered without contextual output encoding or sanitization."
        ),
        "immediate_steps": [
            "Block or rate-limit offending source IP at the WAF/edge proxy.",
            "Inspect affected endpoint logs for persisted payloads in stored fields.",
            "Invalidate active user sessions if session token exfiltration is suspected.",
        ],
        "long_term_fixes": [
            (
                "Apply strict contextual output encoding in React/templates "
                "(avoid dangerouslySetInnerHTML)."
            ),
            "Enforce a strict Content-Security-Policy (CSP) disabling inline script execution.",
            "Mark authentication cookies HttpOnly, Secure, and SameSite=Strict.",
        ],
    },
    {
        "attack_type": AttackType.SQLI,
        "owasp_category": "A03:2021 - Injection (SQLi)",
        "mitre_technique": "T1190 - Exploit Public-Facing Application",
        "summary": "Malicious SQL syntax injected into query parameters or request bodies.",
        "immediate_steps": [
            "Quarantine or block the attacker IP immediately at the firewall/WAF.",
            "Audit database query logs for unauthorized SELECT/UNION/DROP execution.",
            "Rotate database credentials if data exfiltration is confirmed.",
        ],
        "long_term_fixes": [
            (
                "Replace raw string-concatenated SQL with parameterized queries "
                "or Django ORM bindings."
            ),
            "Enforce least-privilege database user permissions per microservice.",
            "Enable WAF SQLi signature rules and strict schema input validation.",
        ],
    },
    {
        "attack_type": AttackType.BRUTE_FORCE,
        "owasp_category": "A07:2021 - Identification and Authentication Failures",
        "mitre_technique": "T1110 - Brute Force",
        "summary": (
            "Repeated authentication failures indicating credential stuffing "
            "or password guessing."
        ),
        "immediate_steps": [
            "Temporarily block or throttle the offending source IP.",
            "Check targeted usernames for any subsequent successful login from the same IP.",
            "Force password reset on any compromised accounts.",
        ],
        "long_term_fixes": [
            "Enforce per-IP and per-account rate limiting with exponential backoff.",
            "Require Multi-Factor Authentication (MFA) for all Admin and Analyst logins.",
            "Enable breach-password screening and centralized auth anomaly alerting.",
        ],
    },
    {
        "attack_type": AttackType.PORT_SCAN,
        "owasp_category": "A05:2021 - Security Misconfiguration",
        "mitre_technique": "T1046 - Network Service Discovery",
        "summary": (
            "Automated reconnaissance probing multiple network ports to map exposed services."
        ),
        "immediate_steps": [
            "Drop traffic from the scanning source IP at the network perimeter/security group.",
            (
                "Verify no unintended admin or database ports (5432, 27017, 6379) "
                "are publicly reachable."
            ),
        ],
        "long_term_fixes": [
            "Close unused ports and apply default-deny inbound firewall policies.",
            "Restrict administrative interfaces behind VPN or zero-trust bastion hosts.",
            "Deploy port-knocking or automated IDS IP blacklisting.",
        ],
    },
    {
        "attack_type": AttackType.ANOMALY_SPIKE,
        "owasp_category": "A09:2021 - Security Logging and Monitoring Failures",
        "mitre_technique": "T1498 - Network Denial of Service / Volumetric Anomaly",
        "summary": (
            "Sudden statistically significant surge in security events above rolling baseline."
        ),
        "immediate_steps": [
            (
                "Identify top contributing source IPs and dominant attack vector "
                "during the spike window."
            ),
            "Engage upstream DDoS / rate-limiting protections on targeted endpoints.",
        ],
        "long_term_fixes": [
            "Configure adaptive rate-limiting and autoscaling thresholds.",
            "Fine-tune baseline alerting windows and automated containment webhooks.",
        ],
    },
]

SEED_RULES = [
    {
        "name": "Brute-Force Escalation",
        "attack_type": AttackType.BRUTE_FORCE,
        "threshold_count": 5,
        "window_seconds": 60,
        "severity": Severity.HIGH,
        "cooldown_seconds": 300,
    },
    {
        "name": "SQL Injection Burst",
        "attack_type": AttackType.SQLI,
        "threshold_count": 2,
        "window_seconds": 120,
        "severity": Severity.CRITICAL,
        "cooldown_seconds": 300,
    },
    {
        "name": "XSS Probe Pattern",
        "attack_type": AttackType.XSS,
        "threshold_count": 3,
        "window_seconds": 120,
        "severity": Severity.HIGH,
        "cooldown_seconds": 300,
    },
    {
        "name": "Port Scan Sweep",
        "attack_type": AttackType.PORT_SCAN,
        "threshold_count": 10,
        "window_seconds": 30,
        "severity": Severity.MEDIUM,
        "cooldown_seconds": 300,
    },
]


class Command(BaseCommand):
    help = "Seeds default Admin/Analyst/User accounts, remediation playbooks, and detection rules."

    def handle(self, *args, **options):
        admin_user = None
        for spec in SEED_USERS:
            user, created = User.objects.get_or_create(
                username=spec["username"],
                defaults={
                    "email": spec["email"],
                    "first_name": spec["first_name"],
                    "last_name": spec["last_name"],
                    "role": spec["role"],
                    "system_id": spec.get("system_id", ""),
                    "is_staff": spec["is_staff"],
                    "is_superuser": spec["is_superuser"],
                },
            )
            if created:
                user.set_password(spec["password"])
                user.save()
                msg = f"Created user: {user.username} ({user.role})"
                self.stdout.write(self.style.SUCCESS(msg))
            else:
                self.stdout.write(f"User already exists: {user.username}")

            if user.role == User.Role.ADMIN and admin_user is None:
                admin_user = user

        for pb in SEED_PLAYBOOKS:
            obj, created = RemediationPlaybook.objects.update_or_create(
                attack_type=pb["attack_type"],
                defaults={
                    "owasp_category": pb["owasp_category"],
                    "mitre_technique": pb["mitre_technique"],
                    "summary": pb["summary"],
                    "immediate_steps": pb["immediate_steps"],
                    "long_term_fixes": pb["long_term_fixes"],
                },
            )
            action = "Created" if created else "Updated"
            self.stdout.write(self.style.SUCCESS(f"{action} playbook: {obj.attack_type}"))

        for rule in SEED_RULES:
            obj, created = DetectionRule.objects.get_or_create(
                name=rule["name"],
                defaults={
                    "attack_type": rule["attack_type"],
                    "threshold_count": rule["threshold_count"],
                    "window_seconds": rule["window_seconds"],
                    "severity": rule["severity"],
                    "cooldown_seconds": rule["cooldown_seconds"],
                    "created_by": admin_user,
                },
            )
            if created:
                self.stdout.write(self.style.SUCCESS(f"Created rule: {obj.name}"))
            else:
                self.stdout.write(f"Rule already exists: {obj.name}")

        self.stdout.write(self.style.SUCCESS("SOC Sentinel initial data seeding complete."))
