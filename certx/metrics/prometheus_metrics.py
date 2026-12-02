from prometheus_client import Counter, Gauge, Histogram


# Total TLS scans
TOTAL_SCANS = Counter(
    "certx_total_scans",
    "Total number of TLS certificate scans"
)


# Successful TLS scans
SUCCESSFUL_SCANS = Counter(
    "certx_successful_scans",
    "Total number of successful TLS scans"
)


# Failed TLS scans
FAILED_SCANS = Counter(
    "certx_failed_scans",
    "Total number of failed TLS scans"
)


# Currently monitored domains
ACTIVE_DOMAINS = Gauge(
    "certx_active_domains",
    "Number of active monitored domains"
)


# Total alerts by severity
TOTAL_ALERTS = Counter(
    "certx_total_alerts",
    "Total number of security alerts",
    ["severity"]
)


# TLS scan execution time
SCAN_DURATION = Histogram(
    "certx_scan_duration_seconds",
    "Time taken to complete TLS certificate scans"
)