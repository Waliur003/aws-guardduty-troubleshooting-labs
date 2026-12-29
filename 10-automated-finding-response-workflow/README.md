# Lab 10 — Amazon GuardDuty Automated Finding Response Workflow

**Production-Style AWS Cloud Security Engineering Troubleshooting and Incident Response**

## Overview

This lab demonstrates how to build, investigate, troubleshoot, and repair an automated AWS security finding response workflow using Amazon GuardDuty, Amazon EventBridge, AWS Lambda, AWS Identity and Access Management (IAM), Amazon CloudWatch Logs, Python, Bash, and AWS CLI.

In production AWS environments, security teams frequently automate the initial processing of security findings to reduce the time required to investigate potential threats.

A common cloud security architecture is:

**Amazon GuardDuty → Amazon EventBridge → AWS Lambda → CloudWatch Logs → Security Engineer**

Amazon GuardDuty identifies suspicious activity and generates security findings. EventBridge receives those findings and uses event rules to route them to appropriate destinations. AWS Lambda then validates the events, classifies their severity, and performs approved response logic.

However, automated security response workflows can fail even when GuardDuty, EventBridge, and Lambda are individually functioning.

One common failure occurs when an EventBridge rule has a Lambda target but the function's resource-based policy does not authorize EventBridge to invoke it.

In this lab, we reproduce that configuration failure, investigate the missing permission, implement a safe remediation, and verify successful event processing.

The deliberately missing permission is:

```text
Principal: events.amazonaws.com
Action: lambda:InvokeFunction
SourceArn: EventBridge rule ARN
```

We also create a Python Lambda response handler that validates and classifies security findings without modifying AWS infrastructure.

The Lambda operates in `DRY_RUN` mode and only writes structured investigation results to CloudWatch Logs.

To make testing repeatable, we use synthetic custom EventBridge events and optional AWS-generated GuardDuty sample findings.

Finally, we document root cause analysis, security considerations, production remediation patterns, verification results, costs, and complete cleanup.

**Primary Learning Outcome:** Troubleshoot automated security response pipelines, understand EventBridge-to-Lambda authorization, investigate runtime execution failures, and implement safe, auditable security automation.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-010` |
| Lab | 10 — Automated Finding Response Workflow |
| Difficulty | Advanced |
| Incident Category | Automated Security Response Failure |
| Primary Services | GuardDuty, EventBridge, Lambda |
| Supporting Services | IAM, CloudWatch Logs |
| Language | Python 3.12 |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq, Python, ZIP |
| AWS Region | `us-east-1` |
| AWS Account | Authorized sandbox |
| GuardDuty Detector | Existing enabled detector |
| Event Bus | Default |
| Event Source | `aws.guardduty` |
| Diagnostic Source | `gd10.lab` |
| Event Detail Type | `GuardDuty Finding` |
| Finding Type | `Backdoor:EC2/DenialOfService.Tcp` |
| EventBridge Target | AWS Lambda |
| Fault Injection | Missing invocation permission |
| Root Cause | Lambda resource-based policy |
| Remediation | Add scoped `lambda:InvokeFunction` permission |
| Response Mode | `DRY_RUN` |
| Actual AWS Remediation | None |
| Verification | Unique test event and Lambda logs |
| Cleanup | Remove lab-created resources |
| Existing GuardDuty Detector | Preserved |

### Simulated Incident Priority

**High operational priority — Automated security response failure**

### Potential Business Impact

A genuine failure in an automated incident-response system can cause:

- Delayed processing of security findings.
- Missed security escalations.
- Increased mean time to respond.
- Failure of approved containment workflows.
- Uninvestigated suspicious activity.
- Reduced security operations visibility.
- Inconsistent incident documentation.
- Missed security monitoring objectives.
- Increased exposure during active incidents.
- Additional manual investigation work.

### Expected Outcome

Identify the invocation permission failure, repair the EventBridge-to-Lambda integration, verify automated processing, document the root cause, and clean up the lab infrastructure safely.

---

## 02. Learning Objectives

This lab covers:

1. GuardDuty finding publication.
2. EventBridge security event routing.
3. EventBridge default event bus.
4. GuardDuty event schema.
5. EventBridge event patterns.
6. Lambda event targets.
7. Lambda Python handlers.
8. AWS Lambda execution roles.
9. IAM trust policies.
10. AWS-managed logging permissions.
11. Lambda resource-based policies.
12. `lambda:InvokeFunction`.
13. EventBridge service principals.
14. Fault injection.
15. EventBridge target invocation failures.
16. Synthetic EventBridge events.
17. Lambda direct invocation.
18. CloudWatch execution logs.
19. Finding input validation.
20. GuardDuty severity classification.
21. Dry-run security automation.
22. EventBridge monitoring metrics.
23. Root cause analysis.
24. Least-privilege remediation.
25. Runtime troubleshooting.
26. Incident report generation.
27. Idempotency concepts.
28. Cost management.
29. Complete resource cleanup.
30. Cloud Security Engineering interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company operates several AWS applications protected by Amazon GuardDuty.

Its security engineering team has developed an automated response pipeline to process selected GuardDuty findings.

The workflow is designed to:

- Receive a finding.
- Validate the event.
- Extract finding details.
- Determine severity.
- Record incident information.
- Route validated incidents to approved response procedures.

Expected architecture:

```text
Amazon GuardDuty
       |
       v
Security Finding
       |
       v
Amazon EventBridge
       |
       v
AWS Lambda Response Function
       |
       v
Finding Validation
       |
       v
Severity Classification
       |
       v
CloudWatch Logs
       |
       v
Security Engineer
```

### Incident Description

The security team notices that the Lambda response function does not execute automatically after matching security events are published.

The following components appear healthy:

```text
GuardDuty: ENABLED

EventBridge rule: ENABLED

Event pattern: CORRECT

Lambda function: ACTIVE

Lambda target: ATTACHED
```

However, EventBridge cannot invoke the Lambda function.

### Investigation Questions

1. Is GuardDuty enabled?
2. Does the EventBridge rule match?
3. Is Lambda active?
4. Is the Lambda target attached?
5. Can Lambda execute when invoked directly?
6. Does Lambda authorize EventBridge invocation?
7. Which IAM permission is missing?
8. Are EventBridge target invocations failing?
9. Does Lambda write execution logs?
10. Can the pipeline process a test finding?
11. Does the Lambda modify infrastructure?
12. How can the workflow be restored safely?

### Injected Fault

The Lambda function lacks a resource-based permission statement authorizing EventBridge to perform:

```text
lambda:InvokeFunction
```

This creates an automated response failure even though the EventBridge rule and Lambda function exist.

---

## 04. Healthy System Architecture

```text
                        AWS ACCOUNT
                             |
                             v
                       Amazon GuardDuty
                             |
                             v
                       Security Finding
                             |
                             v
                  EventBridge Default Bus
                             |
                             v
                       EventBridge Rule
                             |
                      Pattern Matches
                             |
                             v
                     AWS Lambda Target
                             |
                 Lambda Resource Policy
                             |
                   Invoke Permission
                         ALLOWED
                             |
                             v
                    Lambda Python Handler
                             |
                   Validate Finding Data
                             |
                             v
                    Classify Severity
                             |
                             v
                      DRY_RUN Response
                             |
                             v
                     CloudWatch Logs
                             |
                             v
                     Security Engineer
```

### Healthy Configuration

| Component | Expected |
|---|---|
| GuardDuty | ENABLED |
| EventBridge rule | ENABLED |
| Event pattern | Matches |
| Lambda function | Active |
| Lambda execution role | Valid |
| Logging permissions | Available |
| Lambda target | Attached |
| Invocation permission | Granted |
| Response mode | DRY_RUN |
| CloudWatch Logs | Receiving logs |
| Real infrastructure changes | None |

### Important Security Principle

EventBridge target configuration and Lambda invocation authorization are separate requirements.

Attaching a Lambda function to a rule does not automatically guarantee permission to invoke it when configuring the integration through AWS CLI.

---

## 05. Faulty Architecture

```text
Amazon GuardDuty
       |
       v
GuardDuty Finding
       |
       v
EventBridge Default Bus
       |
       v
EventBridge Rule
       |
       v
Event Pattern Matches
       |
       v
AWS Lambda Target
       |
       v
Lambda Resource-Based Policy
       |
       X
Missing lambda:InvokeFunction Permission
       |
       X
Lambda Invocation Rejected
       |
       X
Automated Response Not Executed
```

### Fault Explanation

The EventBridge service attempts to invoke Lambda using:

```text
Service Principal:
events.amazonaws.com
```

But Lambda does not have a resource-based policy granting the service permission to invoke the specific function.

### Root Cause

```text
Lambda resource-based policy misconfiguration
```

### Production Lesson

A healthy security event rule does not guarantee that its target is authorized to execute.

---

## 06. Understanding the GuardDuty Automated Response Workflow

Amazon GuardDuty generates findings for supported security threats.

EventBridge routes matching finding events to a Lambda function.

The Lambda handler processes the finding.

### Example GuardDuty Event Pattern

```json
{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"]
}
```

### Finding-Type Filter

```json
{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"],
  "detail": {
    "type": [
      "Backdoor:EC2/DenialOfService.Tcp"
    ]
  }
}
```

### Common Lambda Response Operations

Production systems may perform authorized actions such as:

- Generate incident records.
- Notify responders.
- Enrich findings.
- Retrieve related security evidence.
- Create incident tickets.
- Request containment approval.
- Execute tightly controlled remediation.

### Lab Safety

Our Lambda performs only:

```text
Validate
Classify
Log
Return
```

It does not perform:

```text
Quarantine EC2
Disable IAM credentials
Delete S3 objects
Modify security groups
Terminate instances
Change production resources
```

This lets us test the response architecture without introducing destructive activity.

---

## 07. Understanding Lambda Permission Types

AWS Lambda commonly involves two important permission boundaries.

### A. Lambda Execution Role

Controls what the function can do after it starts.

Examples:

```text
logs:CreateLogGroup
logs:CreateLogStream
logs:PutLogEvents
```

### B. Lambda Resource-Based Policy

Controls which authorized services or principals can invoke the function.

Example:

```text
Principal: events.amazonaws.com
Action: lambda:InvokeFunction
```

### Permission Comparison

| Permission | Purpose |
|---|---|
| IAM execution role | Lambda actions after execution |
| Lambda resource policy | Invocation authorization |
| EventBridge event pattern | Event selection |
| EventBridge target | Invocation destination |

### Critical Distinction

Direct Lambda invocation can succeed while EventBridge invocation fails.

The CLI identity may have permission to invoke Lambda directly, while EventBridge does not.

This is the main troubleshooting lesson of Lab 10.

---

## 08. Prerequisites and Safety

### Required Environment

- Authorized AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Python 3.
- Bash.
- jq.
- ZIP.
- Existing GuardDuty detector.

### Relevant IAM Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings

iam:CreateRole
iam:GetRole
iam:AttachRolePolicy
iam:ListAttachedRolePolicies
iam:PassRole
iam:DetachRolePolicy
iam:DeleteRole

lambda:CreateFunction
lambda:GetFunctionConfiguration
lambda:InvokeFunction
lambda:GetPolicy
lambda:AddPermission
lambda:RemovePermission
lambda:DeleteFunction

events:PutRule
events:DescribeRule
events:TestEventPattern
events:PutTargets
events:ListTargetsByRule
events:PutEvents
events:RemoveTargets
events:DeleteRule
events:ListRules

logs:CreateLogGroup
logs:PutRetentionPolicy
logs:FilterLogEvents
logs:DeleteLogGroup

cloudwatch:GetMetricStatistics
```

### Safety Rules

1. Use a sandbox AWS account.
2. Verify account and Region.
3. Create unique resource names.
4. Do not modify production Lambda functions.
5. Do not modify production EventBridge rules.
6. Do not change the GuardDuty detector.
7. Use dry-run response logic.
8. Do not grant EC2 or IAM remediation permissions.
9. Avoid real isolation actions.
10. Keep evidence private.
11. Apply short CloudWatch log retention.
12. Delete only lab-created resources.

---

## 09. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 10-automated-finding-response-workflow

cd 10-automated-finding-response-workflow

mkdir -p evidence src
```

### Step 3 — Verify Dependencies

```bash
aws --version
python3 --version
jq --version
zip -v | head -n 2
```

### Step 4 — Install Missing Packages

```bash
sudo apt update
sudo apt install -y jq zip python3
```

### Step 5 — Configure AWS Environment

```bash
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""

export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)

export INCIDENT_ID="INC-GD-010"

export FINDING_TYPE="Backdoor:EC2/DenialOfService.Tcp"

export LAB_SUFFIX=$(date -u +%Y%m%d%H%M%S)

export ROLE_NAME="gd10-lambda-role-$LAB_SUFFIX"
export FUNCTION_NAME="gd10-response-$LAB_SUFFIX"
export RULE_NAME="gd10-event-rule-$LAB_SUFFIX"

export TARGET_ID="GD10LambdaTarget"

export ROLE_ARN="arn:aws:iam::$ACCOUNT_ID:role/$ROLE_NAME"

export FUNCTION_ARN="arn:aws:lambda:$AWS_REGION:$ACCOUNT_ID:function:$FUNCTION_NAME"

export RULE_ARN="arn:aws:events:$AWS_REGION:$ACCOUNT_ID:rule/$RULE_NAME"

export LOG_GROUP="/aws/lambda/$FUNCTION_NAME"

export LAMBDA_PERMISSION_SID="AllowGD10EventBridge"
```

### Step 6 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private investigation evidence
evidence/

# Local AWS resource references
lab10-resources.env

# Deployment packages
*.zip

# Python caches
__pycache__/
*.pyc

# Sensitive and temporary files
.env
.env.*
*.pem
*.key
*.log
EOF
```

### Step 7 — Save AWS Identity

```bash
aws sts get-caller-identity \
  > evidence/aws-identity.json
```

### Step 8 — Save Resource References

```bash
cat > lab10-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export INCIDENT_ID="$INCIDENT_ID"
export FINDING_TYPE="$FINDING_TYPE"

export ROLE_NAME="$ROLE_NAME"
export ROLE_ARN="$ROLE_ARN"

export FUNCTION_NAME="$FUNCTION_NAME"
export FUNCTION_ARN="$FUNCTION_ARN"

export RULE_NAME="$RULE_NAME"
export RULE_ARN="$RULE_ARN"

export TARGET_ID="$TARGET_ID"
export LOG_GROUP="$LOG_GROUP"

export LAMBDA_PERMISSION_SID="$LAMBDA_PERMISSION_SID"
EOF

chmod 600 lab10-resources.env
```

### Step 9 — Verify Environment

```bash
echo "Incident: $INCIDENT_ID"
echo "Account: $ACCOUNT_ID"
echo "Region: $AWS_REGION"
echo "Function: $FUNCTION_NAME"
echo "EventBridge rule: $RULE_NAME"
```

---

## 10. Establish GuardDuty Healthy Baseline

### Step 1 — List Detectors

```bash
aws guardduty list-detectors \
  --region "$AWS_REGION" \
  > evidence/detectors.json
```

### Step 2 — Extract Detector ID

```bash
export DETECTOR_ID=$(jq -r \
  '.DetectorIds[0] // empty' \
  evidence/detectors.json)
```

### Step 3 — Verify Detector Exists

```bash
test -n "$DETECTOR_ID" \
  || {
    echo "STOP: GuardDuty detector missing"
    exit 1
  }
```

### Step 4 — Retrieve Detector Configuration

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-baseline.json
```

### Step 5 — Verify Enabled Status

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-baseline.json
```

Expected:

```text
true
```

### Step 6 — Inspect Publishing Frequency

```bash
jq '{
  Status,
  FindingPublishingFrequency
}' evidence/detector-baseline.json
```

### Healthy Baseline

| Component | Expected |
|---|---|
| AWS account | Correct sandbox |
| Region | us-east-1 |
| GuardDuty detector | Exists |
| Detector status | ENABLED |
| Publishing frequency | Inspected |
| Existing configuration | Preserved |

### Important

GuardDuty publishes new unique findings near real time.

Updates to existing finding IDs can be aggregated.

This is why the lab uses custom synthetic events for repeatable EventBridge-to-Lambda testing.

---

## 11. Create the Lambda IAM Execution Role

### Objective

Create an execution role that allows the Lambda function to write logs but not change production AWS resources.

### Step 1 — Create the Trust Policy

```bash
cat > evidence/lambda-trust-policy.json <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Service": "lambda.amazonaws.com"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
```

### Step 2 — Inspect Trust Policy

```bash
jq . evidence/lambda-trust-policy.json
```

### Step 3 — Create IAM Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://evidence/lambda-trust-policy.json \
  > evidence/role-created.json
```

### Step 4 — Attach Basic Logging Permissions

```bash
aws iam attach-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
```

### Step 5 — Verify Attached Policy

```bash
aws iam list-attached-role-policies \
  --role-name "$ROLE_NAME" \
  > evidence/role-policies.json
```

```bash
jq . evidence/role-policies.json
```

### IAM Security Analysis

| Configuration | Purpose |
|---|---|
| Lambda trust policy | Allows Lambda service to assume role |
| Basic execution policy | Allows CloudWatch logging |
| EC2 modification permissions | Not granted |
| IAM credential changes | Not granted |
| S3 deletion permissions | Not granted |
| Security group modifications | Not granted |

### Important

The IAM execution role does not automatically grant EventBridge permission to invoke Lambda.

Invocation authorization is configured separately.

---

## 12. Create the Python Incident Response Function

### Objective

Build a Lambda function that:

1. Validates incoming events.
2. Checks event source.
3. Checks event detail type.
4. Extracts finding ID.
5. Extracts finding type.
6. Classifies severity.
7. Creates a structured incident report.
8. Logs the result.
9. Performs no AWS remediation actions.

### File: `src/lambda_function.py`

```python
import json
import logging
import os

logger = logging.getLogger()
logger.setLevel(logging.INFO)

INCIDENT_ID = "INC-GD-010"

ALLOWED_SOURCES = {
    "aws.guardduty",
    "gd10.lab"
}


def severity_label(value):
    try:
        severity = float(value)
    except (TypeError, ValueError):
        return "UNKNOWN"

    if 9 <= severity <= 10:
        return "CRITICAL"

    if 7 <= severity < 9:
        return "HIGH"

    if 4 <= severity < 7:
        return "MEDIUM"

    if 1 <= severity < 4:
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
        raise ValueError("Unexpected detail type")

    detail = event.get("detail")

    if not isinstance(detail, dict):
        raise ValueError("Finding detail object missing")

    finding_id = detail.get("id")
    finding_type = detail.get("type")

    if not isinstance(finding_id, str) or not finding_id:
        raise ValueError("Finding ID missing")

    if not isinstance(finding_type, str) or not finding_type:
        raise ValueError("Finding type missing")

    severity = severity_label(detail.get("severity"))

    synthetic = source == "gd10.lab"

    report = {
        "incident_id": INCIDENT_ID,
        "mode": "DRY_RUN",
        "action": "INVESTIGATE_ONLY",
        "source": source,
        "synthetic": synthetic,
        "finding_id": finding_id,
        "finding_type": finding_type,
        "severity": severity,
        "account": event.get("account"),
        "region": event.get("region"),
        "status": "PROCESSED",
        "resource_changes": False
    }

    logger.info(
        "INCIDENT_REPORT %s",
        json.dumps(report, sort_keys=True)
    )

    return {
        "statusCode": 200,
        "body": report
    }
```

### Code Explanation

| Code | Purpose |
|---|---|
| `lambda_handler()` | Lambda entry point |
| `severity_label()` | Converts numeric severity into labels |
| `ALLOWED_SOURCES` | Accepted event source values |
| `event.get()` | Safely reads JSON fields |
| `ValueError` | Rejects invalid event structure |
| `synthetic` | Identifies custom test events |
| `logger.info()` | Writes incident evidence |
| `resource_changes` | Records dry-run behavior |

### Security Considerations

The function performs no AWS API calls.

It has no boto3 remediation operations.

It cannot quarantine EC2 instances, disable IAM credentials, or modify infrastructure through its code.

The execution role is also intentionally limited to logging permissions.

### Important

The source field in an event is useful for routing and validation, but it is not an independent authentication mechanism.

The AWS IAM and resource-based permissions form the authorization boundary.

---

## 13. Package and Deploy the Lambda Function

### Step 1 — Create ZIP Package

```bash
cd src

zip -q ../gd10-response.zip lambda_function.py

cd ..
```

### Step 2 — Verify ZIP

```bash
unzip -l gd10-response.zip
```

Expected:

```text
lambda_function.py
```

### Step 3 — Create Dedicated Log Group

```bash
aws logs create-log-group \
  --log-group-name "$LOG_GROUP" \
  --region "$AWS_REGION"
```

### Step 4 — Apply Short Retention

```bash
aws logs put-retention-policy \
  --log-group-name "$LOG_GROUP" \
  --retention-in-days 1 \
  --region "$AWS_REGION"
```

### Step 5 — Create Lambda Function

```bash
aws lambda create-function \
  --function-name "$FUNCTION_NAME" \
  --runtime python3.12 \
  --role "$ROLE_ARN" \
  --handler lambda_function.lambda_handler \
  --zip-file fileb://gd10-response.zip \
  --timeout 10 \
  --memory-size 128 \
  --environment "Variables={RESPONSE_MODE=DRY_RUN}" \
  --region "$AWS_REGION" \
  > evidence/function-created.json
```

### Important IAM Propagation Note

If Lambda reports that the newly created role cannot yet be assumed, IAM changes may not have propagated.

Confirm the role exists and retry creation after it becomes available.

Do not create duplicate IAM roles.

### Step 6 — Verify Function Active

```bash
aws lambda wait function-active-v2 \
  --function-name "$FUNCTION_NAME" \
  --region "$AWS_REGION"
```

### Step 7 — Retrieve Function Configuration

```bash
aws lambda get-function-configuration \
  --function-name "$FUNCTION_NAME" \
  --region "$AWS_REGION" \
  > evidence/function-baseline.json
```

### Step 8 — Inspect Configuration

```bash
jq '{
  FunctionName,
  Runtime,
  Handler,
  Role,
  Timeout,
  MemorySize,
  State,
  Environment
}' evidence/function-baseline.json
```

### Expected

```text
State: Active

Runtime: python3.12

Handler: lambda_function.lambda_handler

RESPONSE_MODE: DRY_RUN
```

---

## 14. Establish Healthy Lambda Baseline

### Objective

Verify that the function itself works before injecting an EventBridge invocation failure.

### Step 1 — Create Direct Invocation Payload

```bash
jq -n \
  --arg account "$ACCOUNT_ID" \
  --arg region "$AWS_REGION" \
  --arg type "$FINDING_TYPE" '
{
  source: "gd10.lab",
  "detail-type": "GuardDuty Finding",
  account: $account,
  region: $region,
  detail: {
    id: "gd10-direct-test",
    type: $type,
    severity: 8,
    synthetic: true
  }
}' > evidence/lambda-test-event.json
```

### Step 2 — Invoke Lambda Directly

```bash
aws lambda invoke \
  --function-name "$FUNCTION_NAME" \
  --invocation-type RequestResponse \
  --payload fileb://evidence/lambda-test-event.json \
  --region "$AWS_REGION" \
  evidence/lambda-direct-response.json \
  > evidence/lambda-direct-invocation.json
```

### Step 3 — Inspect Invocation Metadata

```bash
jq . evidence/lambda-direct-invocation.json
```

### Step 4 — Inspect Function Response

```bash
jq . evidence/lambda-direct-response.json
```

### Step 5 — Verify Execution Success

```bash
jq -e '
  .statusCode == 200
  and .body.mode == "DRY_RUN"
  and .body.action == "INVESTIGATE_ONLY"
  and .body.resource_changes == false
' evidence/lambda-direct-response.json
```

Expected:

```text
true
```

### Step 6 — Verify Lambda Did Not Report a Function Error

```bash
jq -e '
  .StatusCode == 200
  and (.FunctionError == null)
' evidence/lambda-direct-invocation.json
```

Expected:

```text
true
```

### Baseline Conclusion

Lambda can process a valid event successfully when invoked directly.

This isolates the subsequent failure to the EventBridge integration rather than the Lambda handler itself.

---

## 15. Create EventBridge Rule and Lambda Target

### Step 1 — Create Diagnostic Event Pattern

```bash
jq -n \
  --arg type "$FINDING_TYPE" '
{
  source: [
    "aws.guardduty",
    "gd10.lab"
  ],
  "detail-type": [
    "GuardDuty Finding"
  ],
  detail: {
    type: [$type]
  }
}' > evidence/diagnostic-pattern.json
```

### Step 2 — Create EventBridge Rule

```bash
aws events put-rule \
  --name "$RULE_NAME" \
  --event-pattern file://evidence/diagnostic-pattern.json \
  --state ENABLED \
  --description "Lab 10 automated finding response troubleshooting" \
  --region "$AWS_REGION" \
  > evidence/rule-created.json
```

### Step 3 — Retrieve Rule Configuration

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/rule-baseline.json
```

### Step 4 — Inspect Rule

```bash
jq '{
  Name,
  State,
  EventPattern,
  Arn
}' evidence/rule-baseline.json
```

### Step 5 — Create Target JSON

```bash
jq -n \
  --arg id "$TARGET_ID" \
  --arg arn "$FUNCTION_ARN" '
[
  {
    Id: $id,
    Arn: $arn
  }
]' > evidence/target.json
```

### Step 6 — Attach Lambda Target

```bash
aws events put-targets \
  --rule "$RULE_NAME" \
  --targets file://evidence/target.json \
  --region "$AWS_REGION" \
  > evidence/put-targets.json
```

### Step 7 — Verify Target Attachment

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/put-targets.json
```

Expected:

```text
true
```

### Step 8 — Inspect Targets

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-baseline.json
```

```bash
jq '.Targets' evidence/targets-baseline.json
```

### Important

EventBridge now knows which Lambda function should receive matching events.

However, the required Lambda invocation permission has not been created yet.

---

## 16. Fault Injection — Missing Lambda Invocation Permission

### Objective

Deliberately configure the EventBridge rule and target without granting EventBridge permission to invoke Lambda.

### Step 1 — Inspect Lambda Resource Policy

```bash
aws lambda get-policy \
  --function-name "$FUNCTION_NAME" \
  --region "$AWS_REGION" \
  > evidence/lambda-policy-before.json
```

For a newly created function with no resource-based invocation statements, AWS may return:

```text
ResourceNotFoundException
```

This indicates that no Lambda resource-based policy is available through the requested operation.

The function itself can still exist and work.

### Step 2 — Inspect Lambda Execution Role

```bash
aws iam list-attached-role-policies \
  --role-name "$ROLE_NAME" \
  > evidence/role-policies-before.json
```

### Step 3 — Inspect the EventBridge Rule

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/rule-faulty.json
```

### Step 4 — Inspect Target Configuration

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-faulty.json
```

### Observed Fault

| Component | State |
|---|---|
| Lambda function | Active |
| Lambda execution role | Valid |
| Direct invocation | Successful |
| EventBridge rule | Enabled |
| Event pattern | Correct |
| Lambda target | Attached |
| EventBridge invocation permission | Missing |

### Important

A missing invocation permission is separate from Lambda execution-role permissions.

The execution role can write logs, but it does not grant EventBridge permission to invoke the function.

---

## 17. Reproduce the EventBridge Invocation Failure

### Step 1 — Create Synthetic Event Pattern Test

```bash
jq -n \
  --arg account "$ACCOUNT_ID" \
  --arg region "$AWS_REGION" \
  --arg type "$FINDING_TYPE" \
  --arg time "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" '
{
  version: "0",
  id: "00000000-0000-4000-8000-000000000010",
  source: "gd10.lab",
  "detail-type": "GuardDuty Finding",
  account: $account,
  time: $time,
  region: $region,
  resources: [],
  detail: {
    id: "gd10-fault-test",
    type: $type,
    severity: 8,
    synthetic: true
  }
}' > evidence/test-event.json
```

### Step 2 — Validate Event Pattern

```bash
aws events test-event-pattern \
  --event-pattern file://evidence/diagnostic-pattern.json \
  --event file://evidence/test-event.json \
  --region "$AWS_REGION" \
  > evidence/pattern-test.json
```

### Step 3 — Verify Pattern Matches

```bash
jq -e '.Result == true' \
  evidence/pattern-test.json
```

Expected:

```text
true
```

### Step 4 — Prepare an EventBridge Test Entry

```bash
jq -n \
  --arg type "$FINDING_TYPE" '
[
  {
    Source: "gd10.lab",
    DetailType: "GuardDuty Finding",
    EventBusName: "default",
    Detail: (
      {
        id: "gd10-permission-fault",
        type: $type,
        severity: 8,
        synthetic: true,
        incident: "INC-GD-010"
      } | tojson
    )
  }
]' > evidence/fault-event-entry.json
```

### Step 5 — Publish the Custom Event

```bash
aws events put-events \
  --entries file://evidence/fault-event-entry.json \
  --region "$AWS_REGION" \
  > evidence/put-events-before.json
```

### Step 6 — Verify Event Acceptance

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/put-events-before.json
```

Expected:

```text
true
```

### Important

A successful `PutEvents` response only means EventBridge accepted the event.

It does not mean EventBridge invoked Lambda successfully.

### Expected Failure

The rule matches the custom event, but the target invocation is unauthorized because Lambda lacks the required resource policy.

EventBridge may retry delivery, so metrics may not immediately show a permanent failure.

---

## 18. Investigate EventBridge Metrics

### Relevant Metrics

| Metric | Investigation Purpose |
|---|---|
| `MatchedEvents` | Events selected by the rule |
| `Invocations` | Target invocation attempts |
| `FailedInvocations` | Permanently failed target invocations |

### Step 1 — Set Metrics Window

```bash
export METRIC_START=$(date -u -d '1 hour ago' \
  '+%Y-%m-%dT%H:%M:%SZ')

export METRIC_END=$(date -u \
  '+%Y-%m-%dT%H:%M:%SZ')
```

### Step 2 — Retrieve Matched Events

```bash
aws cloudwatch get-metric-statistics \
  --namespace AWS/Events \
  --metric-name MatchedEvents \
  --dimensions Name=RuleName,Value="$RULE_NAME" \
  --statistics Sum \
  --period 300 \
  --start-time "$METRIC_START" \
  --end-time "$METRIC_END" \
  --region "$AWS_REGION" \
  > evidence/matched-events-before.json
```

### Step 3 — Retrieve Invocations

```bash
aws cloudwatch get-metric-statistics \
  --namespace AWS/Events \
  --metric-name Invocations \
  --dimensions Name=RuleName,Value="$RULE_NAME" \
  --statistics Sum \
  --period 300 \
  --start-time "$METRIC_START" \
  --end-time "$METRIC_END" \
  --region "$AWS_REGION" \
  > evidence/invocations-before.json
```

### Step 4 — Retrieve Failed Invocations

```bash
aws cloudwatch get-metric-statistics \
  --namespace AWS/Events \
  --metric-name FailedInvocations \
  --dimensions Name=RuleName,Value="$RULE_NAME" \
  --statistics Sum \
  --period 300 \
  --start-time "$METRIC_START" \
  --end-time "$METRIC_END" \
  --region "$AWS_REGION" \
  > evidence/failed-invocations-before.json
```

### Step 5 — Inspect Metrics

```bash
for NAME in matched-events invocations failed-invocations; do
  echo "=== $NAME ==="
  jq '.Datapoints' "evidence/${NAME}-before.json"
done
```

### Metrics Interpretation

| Observation | Possible Cause |
|---|---|
| No matched events | Pattern, rule, or publication problem |
| Matched events exist | Event selection occurred |
| Invocation errors | Target authorization or invocation issue |
| No Lambda execution logs | Function may not have run |
| Lambda errors present | Handler or execution issue |
| Empty metric datapoints | Data unavailable; not proof of zero |

### Important

`FailedInvocations` represents unsuccessful target deliveries after applicable retry handling.

Metric delivery can be delayed.

Use the Lambda resource-policy inspection to identify the missing permission directly rather than depending only on metric timing.

---

## 19. Investigate Lambda Resource-Based Permissions

### Step 1 — Inspect Current Lambda Policy

```bash
aws lambda get-policy \
  --function-name "$FUNCTION_NAME" \
  --region "$AWS_REGION"
```

### Step 2 — Understand the Required Principal

```text
events.amazonaws.com
```

### Step 3 — Understand the Required Action

```text
lambda:InvokeFunction
```

### Step 4 — Understand Source ARN

```text
arn:aws:events:us-east-1:ACCOUNT_ID:rule/RULE_NAME
```

### Step 5 — Confirm Target ARN

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  --query Targets \
  --output json
```

### Permission Comparison

| Permission | Status Before Remediation |
|---|---|
| Lambda execution role | Configured |
| Logging policy | Attached |
| EventBridge rule | Configured |
| Lambda target | Attached |
| Lambda invocation permission | Missing |

### Production Lesson

Always inspect the Lambda function's resource-based policy when an EventBridge rule matches but the Lambda target is not executing.

---

## 20. Root Cause Analysis — Five Whys

### Why 1 — Why was automated security response not executed?

EventBridge could not invoke the Lambda function.

### Why 2 — Why was EventBridge unable to invoke Lambda?

Lambda did not authorize EventBridge invocation.

### Why 3 — What permission was missing?

```text
Principal: events.amazonaws.com
Action: lambda:InvokeFunction
SourceArn: EventBridge rule ARN
```

### Why 4 — Why was the permission missing?

The EventBridge target was attached without creating the corresponding Lambda resource-based permission.

### Why 5 — How can recurrence be prevented?

Use reviewed infrastructure-as-code templates, resource-policy validation, integration testing, and target invocation monitoring.

### Root Cause Matrix

| Component | Finding |
|---|---|
| Incident | INC-GD-010 |
| GuardDuty | ENABLED |
| EventBridge rule | ENABLED |
| Pattern | Valid |
| Lambda function | Active |
| Execution role | Valid |
| Target | Attached |
| Invocation permission | Missing |
| Root cause | Lambda resource policy |
| Remediation | Grant scoped invoke permission |

### Root Cause Statement

**The Lambda resource-based policy lacked an authorization statement allowing the EventBridge rule to invoke the function.**

This prevented the automated GuardDuty finding response workflow from executing.

---

## 21. Remediation — Add EventBridge Invoke Permission

### Step 1 — Grant Invocation Permission

```bash
aws lambda add-permission \
  --function-name "$FUNCTION_NAME" \
  --statement-id "$LAMBDA_PERMISSION_SID" \
  --action lambda:InvokeFunction \
  --principal events.amazonaws.com \
  --source-arn "$RULE_ARN" \
  --region "$AWS_REGION" \
  > evidence/lambda-permission-added.json
```

### Why `--source-arn`?

It restricts the invocation authorization to the specified EventBridge rule.

This is safer than allowing the EventBridge service principal to invoke the function without any source restriction.

### Step 2 — Retrieve Lambda Policy

```bash
aws lambda get-policy \
  --function-name "$FUNCTION_NAME" \
  --region "$AWS_REGION" \
  > evidence/lambda-policy-after.json
```

### Step 3 — Decode the Policy

```bash
jq -r '.Policy' \
  evidence/lambda-policy-after.json |
jq . > evidence/lambda-policy-decoded.json
```

### Step 4 — Inspect Policy

```bash
jq . evidence/lambda-policy-decoded.json
```

### Step 5 — Verify Permission

```bash
jq -e \
  --arg sid "$LAMBDA_PERMISSION_SID" \
  --arg rule "$RULE_ARN" '
  any(.Statement[];
    .Sid == $sid
    and .Effect == "Allow"
    and .Principal.Service == "events.amazonaws.com"
    and .Action == "lambda:InvokeFunction"
    and .Condition.ArnLike."AWS:SourceArn" == $rule
  )
' evidence/lambda-policy-decoded.json
```

Expected:

```text
true
```

### Remediation Outcome

EventBridge is now authorized to invoke the Lambda function from the specified rule.

### Important

This confirms that the resource-based permission was created.

Actual invocation success must still be verified with a new event.

---

## 22. End-to-End Verification — EventBridge to Lambda

### Step 1 — Generate Unique Test ID

```bash
export TEST_ID="gd10-verified-$(date -u +%s)"
```

### Step 2 — Create New Test Event

```bash
jq -n \
  --arg type "$FINDING_TYPE" \
  --arg id "$TEST_ID" '
[
  {
    Source: "gd10.lab",
    DetailType: "GuardDuty Finding",
    EventBusName: "default",
    Detail: (
      {
        id: $id,
        type: $type,
        severity: 8,
        synthetic: true,
        incident: "INC-GD-010"
      } | tojson
    )
  }
]' > evidence/verified-event-entry.json
```

### Step 3 — Record Verification Time

```bash
export VERIFY_START_MS=$(($(date +%s) * 1000))
```

### Step 4 — Publish Verification Event

```bash
aws events put-events \
  --entries file://evidence/verified-event-entry.json \
  --region "$AWS_REGION" \
  > evidence/put-events-after.json
```

### Step 5 — Verify Event Accepted

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/put-events-after.json
```

Expected:

```text
true
```

### Step 6 — Retrieve Lambda Logs

```bash
aws logs filter-log-events \
  --log-group-name "$LOG_GROUP" \
  --start-time "$VERIFY_START_MS" \
  --region "$AWS_REGION" \
  > evidence/lambda-logs-after.json
```

### Step 7 — Find Incident Records

```bash
jq -r '.events[]?.message' \
  evidence/lambda-logs-after.json |
grep 'INCIDENT_REPORT'
```

### Step 8 — Find the Unique Test ID

```bash
jq -r '.events[]?.message' \
  evidence/lambda-logs-after.json |
grep -F "$TEST_ID" |
grep -F 'INCIDENT_REPORT'
```

### Expected Incident Data

```json
{
  "incident_id": "INC-GD-010",
  "mode": "DRY_RUN",
  "action": "INVESTIGATE_ONLY",
  "source": "gd10.lab",
  "synthetic": true,
  "finding_type": "Backdoor:EC2/DenialOfService.Tcp",
  "severity": "HIGH",
  "status": "PROCESSED",
  "resource_changes": false
}
```

The log includes additional fields, including the unique finding ID.

### Step 9 — Verify Structured Logging

```bash
jq -r '.events[]?.message' \
  evidence/lambda-logs-after.json |
grep 'INCIDENT_REPORT' |
sed -n 's/^.*INCIDENT_REPORT //p' |
jq -c '{
  incident_id,
  mode,
  action,
  severity,
  resource_changes
}'
```

### Step 10 — Verify No Resource Changes

Expected:

```text
mode = DRY_RUN

action = INVESTIGATE_ONLY

resource_changes = false
```

### Important

CloudWatch Logs delivery may not be immediate.

If a matching log entry is not yet visible, repeat the read-only log query and investigate Lambda metrics.

Do not report end-to-end success until the unique test event is actually observed.

---

## 23. Validate Severity Classification and Error Handling

### Objective

Confirm that the response handler classifies findings consistently.

### Step 1 — Run Local Python Tests

```bash
python3 - <<'PY'
import sys

sys.path.insert(0, "src")

from lambda_function import severity_label

tests = [
    (2, "LOW"),
    (5, "MEDIUM"),
    (8, "HIGH"),
    (9.5, "CRITICAL"),
    (None, "UNKNOWN")
]

for value, expected in tests:
    actual = severity_label(value)
    print(f"{value} => {actual}")
    assert actual == expected

print("ALL SEVERITY TESTS PASSED")
PY
```

### Expected Output

```text
2 => LOW
5 => MEDIUM
8 => HIGH
9.5 => CRITICAL
None => UNKNOWN
ALL SEVERITY TESTS PASSED
```

### Step 2 — Test Invalid Event Sources

```bash
python3 - <<'PY'
import sys

sys.path.insert(0, "src")

from lambda_function import lambda_handler

invalid_event = {
    "source": "untrusted.example",
    "detail-type": "GuardDuty Finding",
    "detail": {
        "id": "invalid",
        "type": "Example",
        "severity": 8
    }
}

try:
    lambda_handler(invalid_event, None)
except ValueError as error:
    print("REJECTED:", error)
else:
    raise AssertionError("Invalid source was accepted")
PY
```

### Expected

```text
REJECTED: Unrecognized event source
```

### Security Considerations

The response handler must not:

- Execute arbitrary event content.
- Trust unvalidated resource identifiers.
- Assume all fields exist.
- Perform destructive actions based solely on severity.
- Treat a sample finding as a confirmed compromise.

### Important

These checks improve application reliability but are not substitutes for AWS authorization controls.

---

## 24. Restore GuardDuty-Only Event Routing

### Objective

Remove the temporary diagnostic event source after successful testing.

### Step 1 — Create GuardDuty-Only Pattern

```bash
jq -n \
  --arg type "$FINDING_TYPE" '
{
  source: ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"],
  detail: {
    type: [$type]
  }
}' > evidence/guardduty-only-pattern.json
```

### Step 2 — Update EventBridge Rule

```bash
aws events put-rule \
  --name "$RULE_NAME" \
  --event-pattern file://evidence/guardduty-only-pattern.json \
  --state ENABLED \
  --description "Lab 10 validated GuardDuty response routing" \
  --region "$AWS_REGION" \
  > evidence/rule-restored.json
```

### Step 3 — Inspect Final Rule

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/rule-final.json
```

### Step 4 — Verify Only GuardDuty Source Remains

```bash
jq -e '
  .EventPattern
  | fromjson
  | .source == ["aws.guardduty"]
' evidence/rule-final.json
```

Expected:

```text
true
```

### Why This Matters

A production GuardDuty response rule should normally match only its intended security events.

The synthetic diagnostic source was temporary and is no longer required.

---

## 25. Optional GuardDuty Sample Finding Verification

### Step 1 — Generate GuardDuty Sample

```bash
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "$FINDING_TYPE" \
  --region "$AWS_REGION"
```

### Step 2 — Retrieve Lambda Logs

```bash
aws logs filter-log-events \
  --log-group-name "$LOG_GROUP" \
  --region "$AWS_REGION" \
  > evidence/guardduty-response-logs.json
```

### Step 3 — Search for GuardDuty-Source Records

```bash
jq -r '.events[]?.message' \
  evidence/guardduty-response-logs.json |
grep 'INCIDENT_REPORT' |
grep '"source": "aws.guardduty"'
```

### Interpretation

If a matching record appears, Lambda processed a GuardDuty-originated event.

### GuardDuty Publishing Limitation

The same sample finding type was used in earlier labs.

GuardDuty may aggregate subsequent occurrences instead of immediately generating a new event.

Therefore:

- A matching synthetic event proves the EventBridge-to-Lambda path.
- A GuardDuty-originated log record proves GuardDuty-specific processing.
- Missing immediate GuardDuty logs do not automatically indicate another permission failure.

Do not confuse those outcomes.

---

## 26. Production Security Architecture and Best Practices

### Recommended Production Workflow

```text
Amazon GuardDuty
       |
       v
Amazon EventBridge
       |
       v
Validation Lambda
       |
       v
Finding ID Validation
       |
       v
Deduplication / Idempotency
       |
       v
Risk Assessment
       |
       +-------------------------+
       |                         |
       v                         v
Human Approval             Approved Safe Action
       |                         |
       v                         v
Incident Ticket           Controlled Remediation
       |                         |
       +------------+------------+
                    |
                    v
               Verification
                    |
                    v
              Audit Evidence
```

### Best Practice 1 — Least Privilege

Separate the permissions needed for investigation from permissions used for actual remediation.

Do not grant broad administrative access to response functions.

### Best Practice 2 — Idempotency

The same finding may be received more than once.

A production response system should track whether a response was already performed for a finding and action version.

### Best Practice 3 — Validate Input

Validate finding IDs, resource identifiers, event types, and expected account/Region details before taking action.

### Best Practice 4 — Use Approval Gates

Destructive remediation can require human approval or a rigorously approved policy.

### Best Practice 5 — Preserve Evidence

Collect required incident data before actions that could destroy forensic evidence.

### Best Practice 6 — Monitor Failures

Use Lambda and EventBridge monitoring, appropriate alarms, retries, and dead-letter handling.

### Best Practice 7 — Protect Logs

Limit access to findings and incident evidence.

### Best Practice 8 — Prevent Sample-Driven Remediation

Never let GuardDuty sample findings automatically trigger destructive production changes.

### Best Practice 9 — Include Recovery Procedures

Containment plans should define how to verify service health and restore legitimate operation.

### Best Practice 10 — Test End to End

A working event pattern does not prove Lambda execution.

A successful Lambda direct invocation does not prove EventBridge authorization.

Observe a unique matching event being processed by Lambda.

---

## 27. Generate Structured Incident Report

### Step 1 — Create Incident Summary

```bash
jq -n \
  --arg incident "$INCIDENT_ID" \
  --arg region "$AWS_REGION" \
  --arg rule "$RULE_NAME" \
  --arg function "$FUNCTION_NAME" \
  --arg finding "$FINDING_TYPE" '
{
  IncidentId: $incident,
  Scenario: "Automated Finding Response Workflow Failure",
  Region: $region,
  EventBridgeRule: $rule,
  LambdaFunction: $function,
  FindingType: $finding,
  RootCause: "Missing EventBridge Lambda invocation permission",
  Fault: "Lambda resource-based policy",
  EventPatternValidated: true,
  Remediation: "Added scoped lambda:InvokeFunction permission",
  ResponseMode: "DRY_RUN",
  ResourceChangesPerformed: false,
  DeliveryStatus: "Requires positive Lambda log evidence",
  ExistingGuardDutyDetectorModified: false
}' > evidence/incident-summary.json
```

### Step 2 — Inspect Incident Summary

```bash
jq . evidence/incident-summary.json
```

### Step 3 — Create Human-Readable Report

```bash
cat > evidence/investigation-conclusion.txt <<'EOF'
Incident: INC-GD-010
Scenario: Automated Finding Response Workflow Failure

Fault:
Lambda resource policy did not allow EventBridge invocation.

Investigation:
Verified GuardDuty detector.
Created least-privilege Lambda execution role.
Deployed Python dry-run response handler.
Verified direct Lambda execution.
Created EventBridge rule and Lambda target.
Validated the event pattern.
Injected a custom diagnostic event.
Reviewed target configuration and metrics.
Investigated Lambda resource-based permissions.

Root Cause:
Missing lambda:InvokeFunction permission
for events.amazonaws.com.

Remediation:
Added scoped Lambda invocation permission
for the dedicated EventBridge rule.

Verification:
Retested with a unique synthetic event.
Reviewed Lambda response logs.
Restored GuardDuty-only routing.

Security:
No infrastructure remediation performed.

Cleanup:
Delete only lab-created resources.
Preserve the GuardDuty detector.
EOF
```

### Step 4 — Record Completion Time

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/investigation-completed.txt
```

### Incident Summary Matrix

| Item | Finding |
|---|---|
| Incident | INC-GD-010 |
| Fault | Missing invocation authorization |
| Affected service | AWS Lambda target |
| EventBridge rule | Valid |
| Lambda handler | Valid |
| Execution role | Valid |
| Resource policy | Missing before remediation |
| Remediation | Scoped invoke permission |
| Safe response | DRY_RUN |
| Infrastructure changes | None from response function |
| Final delivery | Verified through execution evidence |

---

## 28. Final Verification, Cost Management, and Cleanup

### A. Final Verification

#### Verify GuardDuty

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-final.json

jq -e '.Status == "ENABLED"' \
  evidence/detector-final.json
```

Expected:

```text
true
```

#### Verify Lambda

```bash
aws lambda get-function-configuration \
  --function-name "$FUNCTION_NAME" \
  --region "$AWS_REGION" \
  > evidence/function-final.json
```

```bash
jq -e '
  .State == "Active"
  and .Environment.Variables.RESPONSE_MODE == "DRY_RUN"
' evidence/function-final.json
```

Expected:

```text
true
```

#### Verify Rule

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/rule-verified.json
```

```bash
jq -e '.State == "ENABLED"' \
  evidence/rule-verified.json
```

Expected:

```text
true
```

#### Verify Target

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-final.json
```

```bash
jq -e \
  --arg arn "$FUNCTION_ARN" '
  any(.Targets[]?; .Arn == $arn)
' evidence/targets-final.json
```

Expected:

```text
true
```

### Verification Matrix

| Component | Expected |
|---|---|
| GuardDuty | ENABLED |
| Lambda | Active |
| IAM execution role | Configured |
| Logging permission | Attached |
| EventBridge rule | ENABLED |
| Lambda target | Attached |
| Invocation permission | Granted |
| Response mode | DRY_RUN |
| Unique test event | Processed when observed |
| CloudWatch logs | Incident record present |
| Actual remediation | None |

### B. Cost Management

Potential charges include:

| Resource | Cost |
|---|---|
| Existing GuardDuty | Existing monitoring charges |
| Lambda | Invocations and compute |
| EventBridge | Applicable event charges |
| CloudWatch Logs | Ingestion and storage |
| IAM role | No direct charge |
| EC2 | None created |
| EKS | None created |
| SNS | None created |

This lab uses a small Lambda memory configuration and one-day log retention.

Actual costs depend on AWS account pricing and usage.

### C. Thorough Cleanup

Perform cleanup only after collecting incident evidence.

#### Step 1 — Remove EventBridge Target

```bash
aws events remove-targets \
  --rule "$RULE_NAME" \
  --ids "$TARGET_ID" \
  --region "$AWS_REGION" \
  > evidence/remove-targets.json
```

Verify:

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/remove-targets.json
```

#### Step 2 — Delete EventBridge Rule

```bash
aws events delete-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION"
```

#### Step 3 — Remove Lambda Invocation Permission

```bash
aws lambda remove-permission \
  --function-name "$FUNCTION_NAME" \
  --statement-id "$LAMBDA_PERMISSION_SID" \
  --region "$AWS_REGION"
```

If the permission was never created, record the missing-statement result.

#### Step 4 — Delete Lambda Function

```bash
aws lambda delete-function \
  --function-name "$FUNCTION_NAME" \
  --region "$AWS_REGION"
```

#### Step 5 — Delete CloudWatch Log Group

```bash
aws logs delete-log-group \
  --log-group-name "$LOG_GROUP" \
  --region "$AWS_REGION"
```

#### Step 6 — Detach Managed Logging Policy

```bash
aws iam detach-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
```

#### Step 7 — Delete IAM Role

```bash
aws iam delete-role \
  --role-name "$ROLE_NAME"
```

#### Step 8 — Verify EventBridge Cleanup

```bash
aws events list-rules \
  --name-prefix "$RULE_NAME" \
  --region "$AWS_REGION"
```

#### Step 9 — Verify Lambda Cleanup

```bash
aws lambda list-functions \
  --region "$AWS_REGION" \
  --query "Functions[?FunctionName=='$FUNCTION_NAME'].FunctionName"
```

Expected:

```json
[]
```

#### Step 10 — Verify GuardDuty Preserved

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query Status \
  --output text
```

Expected:

```text
ENABLED
```

### Cleanup Matrix

| Resource | Final State |
|---|---|
| Existing GuardDuty detector | Retained |
| Lab EventBridge rule | Deleted |
| Lab EventBridge target | Removed |
| Lab Lambda function | Deleted |
| Lambda invoke permission | Removed |
| Lab IAM execution role | Deleted |
| Lab CloudWatch log group | Deleted |
| Other AWS resources | Unchanged |
| Local evidence | Retained privately |

### Important

Do not delete the GuardDuty detector.

Do not remove unrelated IAM roles, Lambda functions, EventBridge rules, or log groups.

---

## 29. Interview Preparation and Repository Structure

### Interview Questions

**Q1. How does GuardDuty trigger automated incident response?**

GuardDuty publishes security findings to EventBridge. Matching rules invoke a Lambda function that processes the finding.

**Q2. What caused the failure in Lab 10?**

The Lambda resource-based policy lacked permission for EventBridge to invoke the function.

**Q3. What is the EventBridge service principal?**

`events.amazonaws.com`.

**Q4. Which Lambda action is required?**

`lambda:InvokeFunction`.

**Q5. What is the difference between an execution role and a resource-based policy?**

An execution role controls what Lambda can do after it starts. A resource policy controls who can invoke it.

**Q6. Why did direct Lambda invocation work while EventBridge failed?**

The AWS CLI caller had invocation permission, while the EventBridge service lacked authorization.

**Q7. What does TestEventPattern verify?**

It determines whether a representative event matches an EventBridge pattern.

**Q8. Does PutEvents success prove Lambda executed?**

No. It only confirms EventBridge accepted the event.

**Q9. How do you confirm Lambda processed a specific finding?**

Check a CloudWatch log entry containing the unique finding or test identifier.

**Q10. Why use DRY_RUN?**

To test the workflow without changing AWS infrastructure.

**Q11. What is least privilege?**

Granting only the permissions required to perform the intended function.

**Q12. What is idempotency?**

Ensuring repeated processing of an event does not produce harmful duplicate actions.

**Q13. Why validate a GuardDuty finding before remediation?**

Findings can be incomplete, synthetic, repeated, or require additional investigation.

**Q14. Why preserve evidence before containment?**

Containment can change or destroy useful forensic information.

**Q15. What happens if Lambda throws an exception?**

The invocation may result in a function error, and asynchronous invocation retry behavior and error handling must be considered.

**Q16. Why inspect CloudWatch Logs?**

They provide execution and debugging evidence for the Lambda handler.

**Q17. What does FailedInvocations indicate?**

EventBridge target delivery attempts that ultimately failed.

**Q18. Why might GuardDuty not send a new notification immediately?**

Existing finding occurrences may be aggregated according to the finding publishing frequency.

**Q19. Why restrict invocation using SourceArn?**

It limits the permission to a specific EventBridge rule.

**Q20. Why should remediation logic be separate from validation?**

It improves safety, auditability, testing, and access control.

**Q21. What is a dead-letter queue?**

A destination used to retain failed events or messages for later investigation when supported and configured.

**Q22. Why should production response functions support recovery?**

Automated containment can affect legitimate services and must be reversible when appropriate.

**Q23. Why are duplicate GuardDuty findings important?**

They can lead to repeated processing unless the response system implements appropriate idempotency.

**Q24. What should the cleanup process preserve?**

The existing GuardDuty detector and all unrelated AWS resources.

**Q25. How would you explain this lab in an interview?**

I built and troubleshot an automated GuardDuty security response workflow using Amazon EventBridge, AWS Lambda, IAM, Python, and CloudWatch Logs.

First, I verified the GuardDuty detector was enabled.

I created a dedicated IAM execution role with basic CloudWatch logging permissions and deployed a Python Lambda function that validates and classifies findings in dry-run mode.

I verified that the function worked when invoked directly.

Next, I created an EventBridge rule and attached the Lambda function as its target.

To simulate a production failure, I deliberately omitted the Lambda resource-based permission required for EventBridge invocation.

I reproduced the failure with a synthetic EventBridge event and inspected the rule, target, metrics, and Lambda policies.

After identifying the missing invocation authorization, I added a scoped `lambda:InvokeFunction` permission for `events.amazonaws.com`.

I then generated a unique test event and investigated CloudWatch Logs to verify that Lambda processed the event successfully without changing any infrastructure.

Finally, I restored the GuardDuty-only event pattern, documented the incident, and removed the temporary Lambda, IAM, EventBridge, and logging resources.

This lab demonstrated event-driven security automation, Lambda authorization, AWS troubleshooting, incident response, and safe cloud security engineering practices.

### Repository Structure

```text
aws-guardduty-troubleshooting-labs/
│
├── README.md
│
├── 01-guardduty-not-enabled/
│   └── README.md
│
├── 02-expected-finding-missing/
│   └── README.md
│
├── 03-guardduty-finding-investigation/
│   └── README.md
│
├── 04-suspicious-ec2-network-activity/
│   └── README.md
│
├── 05-suspicious-iam-credential-activity/
│   └── README.md
│
├── 06-s3-protection-finding-investigation/
│   └── README.md
│
├── 07-eks-runtime-finding-investigation/
│   └── README.md
│
├── 08-guardduty-to-eventbridge-failure/
│   └── README.md
│
├── 09-guardduty-findings-not-reaching-sns/
│   └── README.md
│
└── 10-automated-finding-response-workflow/
    ├── README.md
    ├── .gitignore
    ├── src/
    │   └── lambda_function.py
    ├── lab10-resources.env
    ├── gd10-response.zip
    └── evidence/
```

### Lab Evidence Directory

```text
10-automated-finding-response-workflow/
│
├── README.md
├── .gitignore
│
├── src/
│   └── lambda_function.py
│
├── evidence/
│   ├── aws-identity.json
│   ├── detectors.json
│   ├── detector-baseline.json
│   ├── lambda-trust-policy.json
│   ├── role-created.json
│   ├── role-policies.json
│   ├── function-created.json
│   ├── function-baseline.json
│   ├── lambda-test-event.json
│   ├── lambda-direct-response.json
│   ├── lambda-direct-invocation.json
│   ├── diagnostic-pattern.json
│   ├── rule-created.json
│   ├── rule-baseline.json
│   ├── target.json
│   ├── put-targets.json
│   ├── targets-baseline.json
│   ├── lambda-policy-before.json
│   ├── role-policies-before.json
│   ├── rule-faulty.json
│   ├── targets-faulty.json
│   ├── test-event.json
│   ├── pattern-test.json
│   ├── fault-event-entry.json
│   ├── put-events-before.json
│   ├── matched-events-before.json
│   ├── invocations-before.json
│   ├── failed-invocations-before.json
│   ├── lambda-permission-added.json
│   ├── lambda-policy-after.json
│   ├── lambda-policy-decoded.json
│   ├── verified-event-entry.json
│   ├── put-events-after.json
│   ├── lambda-logs-after.json
│   ├── guardduty-only-pattern.json
│   ├── rule-restored.json
│   ├── rule-final.json
│   ├── guardduty-response-logs.json
│   ├── incident-summary.json
│   ├── investigation-conclusion.txt
│   ├── investigation-completed.txt
│   ├── detector-final.json
│   ├── function-final.json
│   ├── rule-verified.json
│   ├── targets-final.json
│   └── remove-targets.json
│
├── lab10-resources.env
└── gd10-response.zip
```

Files generated by optional or unsuccessful steps may be absent.

### Public GitHub Directory

Only commit the documentation and the safe Python source code:

```text
10-automated-finding-response-workflow/
├── README.md
├── .gitignore
└── src/
    └── lambda_function.py
```

The `.gitignore` keeps local investigation evidence, resource identifiers, and deployment ZIP files out of Git.

### Skills Demonstrated

- GuardDuty finding investigation.
- EventBridge event-driven security architecture.
- Lambda automated response.
- Python input validation.
- IAM execution roles.
- Lambda resource-based permissions.
- CloudWatch logging.
- EventBridge target troubleshooting.
- Fault injection.
- Root cause analysis.
- Least-privilege remediation.
- Dry-run security automation.
- Safe end-to-end verification.
- Incident response documentation.
- AWS resource cleanup.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates how Cloud Security Engineers design and troubleshoot automated security response workflows on AWS.

We established a healthy GuardDuty detector baseline and created a dedicated Lambda execution role.

We deployed a Python Lambda function designed to validate, classify, and log security findings without changing AWS resources.

We confirmed that the Lambda function worked through direct invocation.

Next, we created an EventBridge rule and attached the Lambda function as its target.

We deliberately omitted the resource-based permission required for EventBridge invocation.

This introduced a production-style failure in which EventBridge could accept and match events but could not invoke the response function.

We investigated the rule, target, metrics, execution role, and Lambda resource-based policy.

We identified the missing `lambda:InvokeFunction` permission and applied a narrowly scoped remediation.

We then generated a new synthetic event to test the repaired integration and examined CloudWatch Logs for the corresponding incident record.

We also reviewed GuardDuty sample findings, severity classification, input validation, idempotency, evidence preservation, and safe incident-response architecture.

Finally, we restored the GuardDuty-only event pattern and documented a complete cleanup procedure.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-010 |
| Scenario | Automated Finding Response Workflow |
| AWS Region | us-east-1 |
| GuardDuty Detector | ENABLED |
| Lambda Function | Deployed |
| Python Handler | Validated |
| Execution Role | Least privilege |
| EventBridge Rule | Created |
| Event Pattern | Validated |
| Lambda Target | Attached |
| Fault | Missing invoke permission |
| Root Cause | Lambda resource-based policy |
| Remediation | Scoped invocation permission |
| Test Event | Generated |
| Lambda Execution | Verified when log observed |
| Response Mode | DRY_RUN |
| Severity Classification | Tested |
| Actual Infrastructure Remediation | None |
| Incident Report | Created |
| Cleanup | Lab resources deleted |
| GuardDuty Detector | Retained |
| Incident Status | Permission remediation completed |

### Final Conclusion

Automated cloud security response depends on reliable integration between threat detection, event routing, identity permissions, runtime execution, and incident logging.

A GuardDuty detector can be healthy, an EventBridge rule can be enabled, and a Lambda function can be active while the automated response pipeline still fails.

Cloud Security Engineers must verify event matching, target attachment, invocation authorization, Lambda execution, and response safety independently.

**Key Takeaway: Effective cloud security automation requires correct permissions, controlled response logic, verified event delivery, least-privilege execution, and reliable operational evidence.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [Processing GuardDuty Findings with EventBridge](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)
- [GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [Amazon EventBridge Targets](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-targets.html)
- [EventBridge Resource-Based Policies](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html)
- [EventBridge Troubleshooting](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-troubleshooting.html)
- [AWS Lambda Execution Roles](https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html)
- [Lambda Resource-Based Permissions](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html)
- [AWS CLI — Lambda AddPermission](https://docs.aws.amazon.com/cli/latest/reference/lambda/add-permission.html)
- [AWS CLI — EventBridge PutEvents](https://docs.aws.amazon.com/cli/latest/reference/events/put-events.html)
- [Packaging Python Lambda Functions](https://docs.aws.amazon.com/lambda/latest/dg/python-package.html)
- [Amazon Lambda Pricing](https://aws.amazon.com/lambda/pricing/)
- [Amazon EventBridge Pricing](https://aws.amazon.com/eventbridge/pricing/)