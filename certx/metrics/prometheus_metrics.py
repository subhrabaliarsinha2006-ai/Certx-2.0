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

for severity in ("CRITICAL", "HIGH", "MEDIUM"):
    TOTAL_ALERTS.labels(severity=severity)


# TLS scan execution time
SCAN_DURATION = Histogram(
    "certx_scan_duration_seconds",
    "Time taken to complete TLS certificate scans"
)


# Successfully claimed monitoring tasks
TASKS_CLAIMED = Counter(
    "certx_tasks_claimed",
    "Total number of monitoring tasks successfully claimed"
)


# Successfully completed monitoring tasks
TASKS_COMPLETED = Counter(
    "certx_tasks_completed",
    "Total number of monitoring tasks successfully completed"
)


# Monitoring tasks permanently failed
TASKS_PERMANENTLY_FAILED = Counter(
    "certx_tasks_permanently_failed",
    "Total number of monitoring tasks permanently failed"
)


# Monitoring tasks scheduled for retry
TASKS_RETRIED = Counter(
    "certx_tasks_retried",
    "Total number of monitoring tasks scheduled for retry"
)


# Currently executing tasks in this worker process
TASKS_IN_PROGRESS = Gauge(
    "certx_tasks_in_progress",
    "Number of monitoring tasks currently executing in this worker process"
)


# Monitoring task execution time
TASK_EXECUTION_DURATION = Histogram(
    "certx_task_execution_duration_seconds",
    "Time taken to execute monitoring tasks"
)
