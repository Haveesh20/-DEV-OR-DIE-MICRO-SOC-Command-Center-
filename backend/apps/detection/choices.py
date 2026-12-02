from django.db import models


class AttackType(models.TextChoices):
    XSS = "XSS", "Cross-Site Scripting (XSS)"
    SQLI = "SQLI", "SQL Injection"
    PORT_SCAN = "PORT_SCAN", "Port Scan"
    BRUTE_FORCE = "BRUTE_FORCE", "Brute Force / Failed Login"
    ANOMALY_SPIKE = "ANOMALY_SPIKE", "Anomaly Traffic Spike"
    ANY = "ANY", "Any Attack Type"


class Severity(models.TextChoices):
    LOW = "LOW", "Low"
    MEDIUM = "MEDIUM", "Medium"
    HIGH = "HIGH", "High"
    CRITICAL = "CRITICAL", "Critical"
