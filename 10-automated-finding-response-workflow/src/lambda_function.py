import json
import logging
import os

logger = logging.getLogger()
logger.setLevel(logging.INFO)

INCIDENT_ID = "INC-GD-010"
ALLOWED_SOURCES = {"aws.guardduty", "gd10.lab"}


def severity_label(value):
    try:
        severity = float(value)
    except (TypeError, ValueError):
        return "UNKNOWN"

    if severity >= 9:
        return "CRITICAL"
    if severity >= 7:
        return "HIGH"
    if severity >= 4:
        return "MEDIUM"
    if severity >= 1:
        return "LOW"

    return "UNKNOWN"


def lambda_handler(event, context):
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    source = event.get("source")
    detail_type = event.get("detail-type")

    if source not in ALLOWED_SOURCES:
        raise ValueError("Unrecognized event source")

    if detail_type != "GuardDuty Finding":
        raise ValueError("Unexpected event detail type")

    detail = event.get("detail")

    if not isinstance(detail, dict):
        raise ValueError("Missing finding detail object")

    finding_id = detail.get("id")
    finding_type = detail.get("type")

    if not isinstance(finding_id, str) or not finding_id:
        raise ValueError("Missing finding ID")

    if not isinstance(finding_type, str) or not finding_type:
        raise ValueError("Missing finding type")

    severity = severity_label(detail.get("severity"))

    is_synthetic = source == "gd10.lab"

    report = {
        "incident_id": INCIDENT_ID,
        "mode": os.environ.get("RESPONSE_MODE", "DRY_RUN"),
        "action": "INVESTIGATE_ONLY",
        "source": source,
        "synthetic": is_synthetic,
        "finding_id": finding_id,
        "finding_type": finding_type,
        "severity": severity,
        "account": event.get("account"),
        "region": event.get("region"),
        "status": "PROCESSED",
        "resource_changes": False
    }

    logger.info("INCIDENT_REPORT %s", json.dumps(report))

    return {
        "statusCode": 200,
        "body": report
    }