# Lab 08 — Amazon GuardDuty to EventBridge Failure

**Production-Style AWS Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to troubleshoot an Amazon GuardDuty security finding that is not reaching its intended destination through Amazon EventBridge.

Amazon GuardDuty continuously analyzes supported AWS activity and generates security findings when potentially malicious or unauthorized behavior is detected.

Amazon EventBridge enables organizations to route these findings to monitoring, notification, and incident-response services.

In production, GuardDuty findings may be forwarded to Amazon SNS, AWS Lambda, Amazon SQS, CloudWatch Logs, or centralized security platforms.

A failure in the integration can prevent critical security alerts from reaching the security operations team.

In this lab, we deliberately introduce an incorrect EventBridge event pattern.

The EventBridge rule is enabled, the target is configured, and GuardDuty is functioning normally. However, the EventBridge rule does not match incoming GuardDuty finding events.

The incorrect event pattern uses:

```text
GuardDuty Findings
```

The correct value is:

```text
GuardDuty Finding
```

We reproduce the problem using AWS CLI, investigate the configuration, inspect EventBridge metrics, and identify the root cause.

Next, we correct the event pattern, verify the matching logic, generate an AWS GuardDuty sample finding, and inspect the CloudWatch Logs target for evidence of actual event delivery.

Finally, we document the incident, verify the corrected configuration, and safely remove only the resources created for this lab.

**Primary Learning Outcome:** Understand how to troubleshoot GuardDuty-to-EventBridge integrations, distinguish filtering failures from target invocation failures, and verify end-to-end security alert delivery.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-008` |
| Lab | 08 — GuardDuty to EventBridge Failure |
| Difficulty | Intermediate–Advanced |
| Category | Security Alert Delivery Failure |
| Primary Services | GuardDuty, EventBridge |
| Supporting Service | CloudWatch Logs |
| AWS Region | `us-east-1` |
| AWS Account | Authorized sandbox |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Event Bus | `default` |
| Event Source | `aws.guardduty` |
| Correct Detail Type | `GuardDuty Finding` |
| Injected Fault | Incorrect event pattern |
| Faulty Detail Type | `GuardDuty Findings` |
| Finding Type | `Backdoor:EC2/DenialOfService.Tcp` |
| Target | CloudWatch Logs |
| Root Cause | Event pattern mismatch |
| Remediation | Correct rule configuration |
| Verification | Pattern matching and actual event delivery |
| Cleanup | Delete only lab resources |
| GuardDuty Detector | Retained |

### Simulated Incident Severity

**High operational priority — Security alert delivery failure**

### Potential Business Impact

A real GuardDuty-to-EventBridge integration failure can lead to:

- Missed security alerts.
- Delayed incident detection.
- Delayed containment.
- Unreported suspicious activity.
- Failed automated incident-response workflows.
- Reduced security operations visibility.
- Increased time to detect and respond.
- Potential compliance and monitoring gaps.

### Expected Outcome

Identify and correct the EventBridge routing failure, then verify that matching security events can reach the configured target.

---

## 02. Learning Objectives

This lab covers:

1. Amazon GuardDuty finding publication.
2. Amazon EventBridge architecture.
3. EventBridge default event bus.
4. AWS service event routing.
5. GuardDuty finding event schema.
6. EventBridge event patterns.
7. Exact string matching.
8. EventBridge rules.
9. EventBridge targets.
10. CloudWatch Logs destinations.
11. CloudWatch Logs resource policies.
12. EventBridge service permissions.
13. Fault injection.
14. Event pattern testing.
15. EventBridge rule investigation.
16. Target configuration verification.
17. CloudWatch metrics.
18. `MatchedEvents`.
19. `Invocations`.
20. `FailedInvocations`.
21. GuardDuty finding publishing frequency.
22. Synthetic EventBridge event testing.
23. GuardDuty sample findings.
24. End-to-end alert verification.
25. Root cause analysis.
26. Safe remediation.
27. Security logging.
28. Cost management.
29. Thorough cleanup.
30. Production incident interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company uses Amazon GuardDuty to monitor its AWS environment for potential security threats.

The Cloud Security Engineering team has configured EventBridge rules to deliver GuardDuty findings to downstream systems.

A typical workflow is:

```text
Amazon GuardDuty
       |
       v
Amazon EventBridge
       |
       v
Security Notification Target
       |
       v
Security Operations Team
```

One day, the security team observes that GuardDuty findings exist in the AWS Console, but no corresponding alerts are appearing in the configured destination.

The GuardDuty detector is enabled.

The EventBridge rule also appears enabled.

However, the target is not receiving the expected alerts.

### Incident Questions

The Cloud Security Engineer must determine:

- Is GuardDuty enabled?
- Did GuardDuty generate a finding?
- Is EventBridge receiving the relevant event type?
- Is the EventBridge rule enabled?
- Does the event pattern match?
- Is the target attached?
- Does the target have the correct permissions?
- Are target invocations failing?
- Is the issue related to publishing frequency?
- How can end-to-end delivery be verified?

### Lab Fault

We deliberately configure an incorrect EventBridge event pattern.

The rule expects:

```text
GuardDuty Findings
```

But real GuardDuty events use:

```text
GuardDuty Finding
```

The additional letter prevents the event from matching.

---

## 04. Healthy Architecture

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
                  Correct Event Pattern
                          |
                          v
                  CloudWatch Logs Target
                          |
                          v
                    Security Event Log
                          |
                          v
                 Security Investigation
```

### Healthy Configuration

| Component | Expected |
|---|---|
| GuardDuty | ENABLED |
| Event bus | Default |
| Event source | `aws.guardduty` |
| Detail type | `GuardDuty Finding` |
| Rule | ENABLED |
| Event pattern | Matches incoming finding |
| Target | Attached |
| Target permissions | Correct |
| Delivery | Verified with target evidence |

---

## 05. Faulty Architecture

```text
                   Amazon GuardDuty
                          |
                          v
                   GuardDuty Finding
                          |
                          v
                 EventBridge Event Bus
                          |
                          v
                   EventBridge Rule
                          |
                          v
                Incorrect Detail Type
                          |
                  "GuardDuty Findings"
                          |
                          X
                    NO EVENT MATCH
                          |
                          X
                  CloudWatch Logs Target
                          |
                          X
                     NO ALERT
```

### Fault Explanation

EventBridge event patterns use exact matching for string values.

The correct event contains:

```json
{
  "source": "aws.guardduty",
  "detail-type": "GuardDuty Finding"
}
```

Our broken rule expects:

```json
{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Findings"]
}
```

The mismatch prevents routing.

### Production Lesson

An enabled EventBridge rule is not necessarily a functioning alert pipeline.

---

## 06. Understanding GuardDuty and EventBridge

Amazon GuardDuty publishes findings as events that can be processed by EventBridge.

These events can trigger:

- Security notifications.
- Lambda functions.
- SQS queues.
- SNS topics.
- Logging systems.
- Incident-response applications.

### GuardDuty Event Structure

A simplified example:

```json
{
  "version": "0",
  "id": "example-event-id",
  "detail-type": "GuardDuty Finding",
  "source": "aws.guardduty",
  "account": "111122223333",
  "time": "2026-12-28T10:00:00Z",
  "region": "us-east-1",
  "resources": [],
  "detail": {
    "id": "example-finding-id",
    "type": "Backdoor:EC2/DenialOfService.Tcp",
    "severity": 8
  }
}
```

### Important Fields

| Field | Meaning |
|---|---|
| `source` | Event-producing AWS service |
| `detail-type` | Event classification |
| `account` | AWS account |
| `region` | AWS Region |
| `detail.id` | GuardDuty finding ID |
| `detail.type` | Threat finding type |
| `detail.severity` | Finding severity |

### Correct Pattern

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

This lab uses the more specific pattern.

---

## 07. Understanding EventBridge Failure Categories

| Failure Category | Example | Expected Symptom |
|---|---|---|
| Wrong event source | `aws.guard-duty` | No match |
| Wrong detail type | `GuardDuty Findings` | No match |
| Wrong finding type | Incorrect `detail.type` | No match |
| Rule disabled | State = DISABLED | No routing |
| Missing target | Empty targets | No delivery |
| Incorrect target ARN | Wrong destination | Invocation problems |
| Missing target permissions | Resource policy error | Failed delivery |
| Wrong AWS Region | Rule not receiving event | No match |
| Finding aggregation | Existing finding update | Delayed notification |

### Important Distinction

An event-pattern failure is different from a target invocation failure.

**Event-pattern failure:** EventBridge does not select the event.

**Target invocation failure:** The rule matches the event, but delivering it to the target fails.

This distinction is fundamental to troubleshooting.

---

## 08. Prerequisites and Safety

### Required Environment

- Authorized AWS sandbox.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- Existing GuardDuty detector.

### Relevant IAM Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings

events:PutRule
events:DescribeRule
events:PutTargets
events:ListTargetsByRule
events:TestEventPattern
events:RemoveTargets
events:DeleteRule
events:ListRules

logs:CreateLogGroup
logs:PutRetentionPolicy
logs:PutResourcePolicy
logs:DescribeResourcePolicies
logs:DescribeLogGroups
logs:FilterLogEvents
logs:DeleteResourcePolicy
logs:DeleteLogGroup

cloudwatch:GetMetricStatistics
```

### Safety Requirements

1. Use a sandbox account.
2. Verify account and Region.
3. Use unique resource names.
4. Do not modify existing production rules.
5. Do not modify shared logging policies.
6. Do not disable GuardDuty.
7. Do not generate all GuardDuty sample types.
8. Do not connect the lab to production automation.
9. Limit CloudWatch log retention.
10. Preserve evidence before cleanup.
11. Delete only lab-created resources.
12. Review potential AWS charges.

---

## 09. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 08-guardduty-to-eventbridge-failure

cd 08-guardduty-to-eventbridge-failure

mkdir -p evidence
```

### Step 3 — Verify Tools

```bash
aws --version
jq --version
aws sts get-caller-identity
```

### Step 4 — Configure AWS Environment

```bash
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""

export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)

export INCIDENT_ID="INC-GD-008"

export FINDING_TYPE="Backdoor:EC2/DenialOfService.Tcp"
```

### Step 5 — Define Unique Lab Resources

```bash
export LAB_SUFFIX=$(date -u +%Y%m%d%H%M%S)

export RULE_NAME="gd08-finding-route-$LAB_SUFFIX"

export LOG_GROUP="/aws/events/gd08-findings-$LAB_SUFFIX"

export POLICY_NAME="gd08-logs-policy-$LAB_SUFFIX"

export TARGET_ID="GD08CloudWatchLogs"
```

### Step 6 — Define Resource ARNs

```bash
export RULE_ARN="arn:aws:events:$AWS_REGION:$ACCOUNT_ID:rule/$RULE_NAME"

export LOG_GROUP_ARN="arn:aws:logs:$AWS_REGION:$ACCOUNT_ID:log-group:$LOG_GROUP"
```

### Step 7 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private incident evidence
evidence/

# Resource references
lab08-resources.env

# Sensitive and temporary files
.env
.env.*
*.pem
*.key
*.log
*.tmp
EOF
```

### Step 8 — Save Resource References

```bash
cat > lab08-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export INCIDENT_ID="$INCIDENT_ID"
export FINDING_TYPE="$FINDING_TYPE"
export RULE_NAME="$RULE_NAME"
export RULE_ARN="$RULE_ARN"
export LOG_GROUP="$LOG_GROUP"
export LOG_GROUP_ARN="$LOG_GROUP_ARN"
export POLICY_NAME="$POLICY_NAME"
export TARGET_ID="$TARGET_ID"
EOF

chmod 600 lab08-resources.env
```

### Step 9 — Verify Environment

```bash
echo "Incident: $INCIDENT_ID"
echo "Account: $ACCOUNT_ID"
echo "Region: $AWS_REGION"
echo "Rule: $RULE_NAME"
echo "Log group: $LOG_GROUP"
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

### Step 5 — Verify Enabled State

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-baseline.json
```

Expected:

```text
true
```

### Step 6 — Review Publishing Frequency

```bash
jq '{
  Status,
  FindingPublishingFrequency
}' evidence/detector-baseline.json
```

### Baseline Interpretation

| Component | Expected |
|---|---|
| GuardDuty detector | Exists |
| Status | ENABLED |
| Region | us-east-1 |
| Publishing frequency | Inspected |
| Existing monitoring | Preserved |

### Important

GuardDuty sends newly generated findings to EventBridge near real time.

Updates to existing findings can be aggregated and published according to the configured frequency.

This timing must be considered when troubleshooting apparently missing notifications.

---

## 11. Create the CloudWatch Logs Destination

### Step 1 — Create the Log Group

```bash
aws logs create-log-group \
  --log-group-name "$LOG_GROUP" \
  --region "$AWS_REGION"
```

### Step 2 — Configure Short Retention

```bash
aws logs put-retention-policy \
  --log-group-name "$LOG_GROUP" \
  --retention-in-days 1 \
  --region "$AWS_REGION"
```

### Step 3 — Retrieve Log Group Configuration

```bash
aws logs describe-log-groups \
  --log-group-name-prefix "$LOG_GROUP" \
  --region "$AWS_REGION" \
  > evidence/log-group-baseline.json
```

### Step 4 — Inspect Exact Log Group

```bash
jq --arg name "$LOG_GROUP" '
  .logGroups[]
  | select(.logGroupName == $name)
  | {
      logGroupName,
      arn,
      retentionInDays
    }
' evidence/log-group-baseline.json
```

### Expected Result

The log group exists and has one-day retention.

### Why CloudWatch Logs?

It provides a convenient destination for observing actual event payloads.

This avoids creating additional infrastructure such as Lambda functions, SQS queues, or EC2 instances.

---

## 12. Configure CloudWatch Logs Resource Permissions

EventBridge requires permission to write to a CloudWatch Logs target.

For this target type, EventBridge uses a resource-based policy rather than a target execution role.

### Step 1 — Create a Scoped Policy

```bash
jq -n \
  --arg resource "$LOG_GROUP_ARN:*" \
  --arg rule "$RULE_ARN" \
  --arg account "$ACCOUNT_ID" '
{
  Version: "2012-10-17",
  Statement: [
    {
      Sid: "AllowEventBridgeWrite",
      Effect: "Allow",
      Principal: {
        Service: [
          "events.amazonaws.com",
          "delivery.logs.amazonaws.com"
        ]
      },
      Action: [
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ],
      Resource: $resource,
      Condition: {
        ArnEquals: {
          "aws:SourceArn": $rule
        },
        StringEquals: {
          "aws:SourceAccount": $account
        }
      }
    }
  ]
}' > evidence/logs-resource-policy.json
```

### Step 2 — Inspect the Policy

```bash
jq . evidence/logs-resource-policy.json
```

### Step 3 — Create the Resource-Scoped Policy

```bash
aws logs put-resource-policy \
  --policy-name "$POLICY_NAME" \
  --policy-document file://evidence/logs-resource-policy.json \
  --resource-arn "$LOG_GROUP_ARN" \
  --expected-revision-id null \
  --region "$AWS_REGION" \
  > evidence/logs-policy-created.json
```

### Step 4 — Verify the Policy

```bash
aws logs describe-resource-policies \
  --resource-arn "$LOG_GROUP_ARN" \
  --policy-scope RESOURCE \
  --region "$AWS_REGION" \
  > evidence/logs-resource-policies.json
```

### Step 5 — Inspect Policy Metadata

```bash
jq '.resourcePolicies' \
  evidence/logs-resource-policies.json
```

### Security Considerations

- Scope the policy to the lab log group.
- Restrict access to the intended rule where supported.
- Avoid modifying existing shared resource policies.
- Keep event contents private.
- Never give permissions broader than the target needs.

### Important

If policy creation fails because of insufficient permissions or an existing policy conflict, investigate the failure rather than modifying unrelated logging configurations.

The first-time `--expected-revision-id null` option applies to creating a new resource-scoped policy.

---

## 13. Fault Injection — Create an Incorrect Event Pattern

### Objective

Create an EventBridge rule that is enabled but cannot match the intended GuardDuty events.

### Step 1 — Create Broken Pattern

```bash
jq -n \
  --arg type "$FINDING_TYPE" '
{
  source: ["aws.guardduty"],
  "detail-type": ["GuardDuty Findings"],
  detail: {
    type: [$type]
  }
}' > evidence/broken-pattern.json
```

### Step 2 — Inspect the Pattern

```bash
jq . evidence/broken-pattern.json
```

### Injected Fault

Incorrect:

```text
GuardDuty Findings
```

Correct:

```text
GuardDuty Finding
```

### Step 3 — Create EventBridge Rule

```bash
aws events put-rule \
  --name "$RULE_NAME" \
  --event-pattern file://evidence/broken-pattern.json \
  --state ENABLED \
  --description "Lab 08 GuardDuty EventBridge troubleshooting" \
  --region "$AWS_REGION" \
  > evidence/rule-created.json
```

### Step 4 — Inspect Rule ARN

```bash
jq . evidence/rule-created.json
```

### Step 5 — Retrieve Rule Configuration

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/rule-broken.json
```

### Step 6 — Inspect Rule

```bash
jq '{
  Name,
  State,
  EventPattern,
  Arn
}' evidence/rule-broken.json
```

### Result

The rule exists and is enabled.

However, its event pattern is intentionally incorrect.

---

## 14. Attach the CloudWatch Logs Target

### Step 1 — Generate Target Configuration

```bash
jq -n \
  --arg id "$TARGET_ID" \
  --arg arn "$LOG_GROUP_ARN" \
  '[{
    Id: $id,
    Arn: $arn
  }]' > evidence/target.json
```

### Step 2 — Attach Target

```bash
aws events put-targets \
  --rule "$RULE_NAME" \
  --targets file://evidence/target.json \
  --region "$AWS_REGION" \
  > evidence/put-targets.json
```

### Step 3 — Inspect Result

```bash
jq . evidence/put-targets.json
```

### Step 4 — Check Failed Entries

```bash
jq '.FailedEntryCount' \
  evidence/put-targets.json
```

Expected:

```text
0
```

### Step 5 — List Attached Targets

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-baseline.json
```

### Step 6 — Inspect Targets

```bash
jq '.Targets' evidence/targets-baseline.json
```

### Important

A successful `PutTargets` request only confirms that the target was attached.

It does not confirm that a matching event has been delivered.

---

## 15. Reproduce the Event Pattern Failure

### Step 1 — Create a Synthetic GuardDuty Event

```bash
jq -n \
  --arg account "$ACCOUNT_ID" \
  --arg region "$AWS_REGION" \
  --arg type "$FINDING_TYPE" \
  --arg time "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" '
{
  version: "0",
  id: "00000000-0000-4000-8000-000000000008",
  "detail-type": "GuardDuty Finding",
  source: "aws.guardduty",
  account: $account,
  time: $time,
  region: $region,
  resources: [],
  detail: {
    id: "lab08-synthetic-finding",
    type: $type,
    severity: 8,
    title: "Synthetic GuardDuty routing test"
  }
}' > evidence/test-guardduty-event.json
```

### Step 2 — Inspect Synthetic Event

```bash
jq . evidence/test-guardduty-event.json
```

### Step 3 — Test the Broken Pattern

```bash
aws events test-event-pattern \
  --event-pattern file://evidence/broken-pattern.json \
  --event file://evidence/test-guardduty-event.json \
  --region "$AWS_REGION" \
  > evidence/broken-pattern-test.json
```

### Step 4 — Inspect Result

```bash
jq . evidence/broken-pattern-test.json
```

Expected:

```json
{
  "Result": false
}
```

### Step 5 — Verify Failure Programmatically

```bash
jq -e '.Result == false' \
  evidence/broken-pattern-test.json
```

Expected:

```text
true
```

### Root Cause Observation

The synthetic GuardDuty event contains:

```text
detail-type = GuardDuty Finding
```

The EventBridge rule expects:

```text
detail-type = GuardDuty Findings
```

Because the strings differ, the rule does not match.

### Important

`TestEventPattern` evaluates matching logic.

It does not publish an event, invoke a target, or prove live delivery.

---

## 16. Investigate EventBridge Rule and Target

### Step 1 — Verify Rule State

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  --query State \
  --output text
```

Expected:

```text
ENABLED
```

### Step 2 — Inspect the Deployed Pattern

```bash
jq -r '.EventPattern | fromjson' \
  evidence/rule-broken.json
```

### Step 3 — Verify Target Attachment

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-investigation.json
```

### Step 4 — Inspect Target ARN

```bash
jq -r '.Targets[]?.Arn' \
  evidence/targets-investigation.json
```

### Step 5 — Verify Target Permission

```bash
aws logs describe-resource-policies \
  --resource-arn "$LOG_GROUP_ARN" \
  --policy-scope RESOURCE \
  --region "$AWS_REGION" \
  > evidence/resource-policy-investigation.json
```

### Findings

| Component | Observation |
|---|---|
| GuardDuty | Enabled |
| EventBridge rule | Enabled |
| Event pattern | Incorrect |
| Target | Attached |
| Resource policy | Configured |
| Pattern test | false |
| Root cause | String mismatch |

### Production Lesson

Always inspect each layer separately instead of assuming that the first enabled service proves the entire integration is working.

---

## 17. Investigate EventBridge CloudWatch Metrics

### Important Metrics

| Metric | Purpose |
|---|---|
| `MatchedEvents` | Events matching a rule |
| `Invocations` | Target invocation attempts |
| `FailedInvocations` | Permanently failed invocations |
| `TriggeredRules` | Rules triggered by matching events |

### Step 1 — Define Metric Window

```bash
export METRIC_END=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

export METRIC_START=$(date -u -d '1 hour ago' \
  '+%Y-%m-%dT%H:%M:%SZ')
```

### Step 2 — Query Matched Events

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

### Step 3 — Query Invocations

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

### Step 4 — Query Failed Invocations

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
jq '.Datapoints' evidence/matched-events-before.json

jq '.Datapoints' evidence/invocations-before.json

jq '.Datapoints' evidence/failed-invocations-before.json
```

### Important Interpretation

An empty `Datapoints` array does not always mean a reported metric value of zero.

The metric may not yet have been published, or no matching event may have occurred during the query window.

`TestEventPattern` does not generate live EventBridge invocation metrics.

### Troubleshooting Decision

If no events match, investigate the event pattern and rule configuration.

If events match but target invocation fails, investigate the target and permissions.

---

## 18. Root Cause Analysis — Five Whys

### Why 1 — Why did GuardDuty alerts fail to reach the target?

The EventBridge rule did not match the incoming GuardDuty event.

### Why 2 — Why did the rule fail to match?

The event pattern contained an incorrect `detail-type`.

### Why 3 — What was incorrect?

The rule expected:

```text
GuardDuty Findings
```

Instead of:

```text
GuardDuty Finding
```

### Why 4 — Why was the problem not detected earlier?

The event pattern was not validated against a representative GuardDuty event before deployment.

### Why 5 — How can recurrence be prevented?

Use automated event-pattern tests, reviewed rule definitions, deployment validation, and delivery monitoring.

### Root Cause Summary

| Component | Finding |
|---|---|
| Incident | INC-GD-008 |
| Affected service | EventBridge |
| GuardDuty state | ENABLED |
| Rule state | ENABLED |
| Target | Attached |
| Fault | Incorrect detail-type |
| Result | No event-pattern match |
| Root cause | Configuration mismatch |
| Remediation | Correct event pattern |

### Root Cause Statement

**The EventBridge rule used an incorrect detail-type string, preventing GuardDuty finding events from matching the rule and reaching the configured target.**

---

## 19. Remediation — Correct the Event Pattern

### Step 1 — Create the Correct Pattern

```bash
jq -n \
  --arg type "$FINDING_TYPE" '
{
  source: ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"],
  detail: {
    type: [$type]
  }
}' > evidence/correct-pattern.json
```

### Step 2 — Inspect the Correct Pattern

```bash
jq . evidence/correct-pattern.json
```

### Step 3 — Test the Correct Pattern

```bash
aws events test-event-pattern \
  --event-pattern file://evidence/correct-pattern.json \
  --event file://evidence/test-guardduty-event.json \
  --region "$AWS_REGION" \
  > evidence/correct-pattern-test.json
```

### Step 4 — Inspect Result

```bash
jq . evidence/correct-pattern-test.json
```

Expected:

```json
{
  "Result": true
}
```

### Step 5 — Verify Programmatically

```bash
jq -e '.Result == true' \
  evidence/correct-pattern-test.json
```

Expected:

```text
true
```

### Step 6 — Update the EventBridge Rule

```bash
aws events put-rule \
  --name "$RULE_NAME" \
  --event-pattern file://evidence/correct-pattern.json \
  --state ENABLED \
  --description "Lab 08 corrected GuardDuty event pattern" \
  --region "$AWS_REGION" \
  > evidence/rule-remediated.json
```

### Step 7 — Retrieve Final Rule Configuration

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/rule-final.json
```

### Step 8 — Inspect the Deployed Pattern

```bash
jq -r '.EventPattern | fromjson' \
  evidence/rule-final.json
```

Expected:

```json
{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"],
  "detail": {
    "type": ["Backdoor:EC2/DenialOfService.Tcp"]
  }
}
```

### Remediation Result

The rule now matches the representative GuardDuty event.

This confirms the event-pattern error is corrected.

---

## 20. Verify Target Configuration After Remediation

### Step 1 — List Targets

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-final.json
```

### Step 2 — Inspect Targets

```bash
jq '.Targets' evidence/targets-final.json
```

### Step 3 — Verify Expected Target ARN

```bash
jq -e \
  --arg arn "$LOG_GROUP_ARN" '
  any(.Targets[]?; .Arn == $arn)
' evidence/targets-final.json
```

Expected:

```text
true
```

### Step 4 — Verify Log Group

```bash
aws logs describe-log-groups \
  --log-group-name-prefix "$LOG_GROUP" \
  --region "$AWS_REGION" \
  > evidence/log-group-final.json
```

### Step 5 — Inspect Log Group

```bash
jq --arg name "$LOG_GROUP" '
  .logGroups[]
  | select(.logGroupName == $name)
' evidence/log-group-final.json
```

### Step 6 — Verify Resource Policy

```bash
aws logs describe-resource-policies \
  --resource-arn "$LOG_GROUP_ARN" \
  --policy-scope RESOURCE \
  --region "$AWS_REGION" \
  > evidence/logs-policy-final.json
```

### Verification Matrix

| Item | Expected |
|---|---|
| Rule | ENABLED |
| Event pattern | Correct |
| Pattern test | true |
| CloudWatch target | Attached |
| Log group | Exists |
| Resource policy | Configured |
| End-to-end delivery | Requires actual event verification |

---

## 21. End-to-End GuardDuty Sample Finding Test

### Objective

Confirm that a newly published GuardDuty event can be delivered to the CloudWatch Logs target.

### Step 1 — Record Verification Time

```bash
export VERIFICATION_START_MS=$(($(date +%s) * 1000))

echo "$VERIFICATION_START_MS" \
  > evidence/verification-start-ms.txt
```

### Step 2 — Generate One GuardDuty Sample Finding Type

```bash
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "$FINDING_TYPE" \
  --region "$AWS_REGION"
```

### Important

This creates a GuardDuty sample finding, not a real security attack.

Use only the specified finding type to avoid unnecessary downstream alerts.

### Step 3 — Retrieve CloudWatch Log Events

```bash
aws logs filter-log-events \
  --log-group-name "$LOG_GROUP" \
  --start-time "$VERIFICATION_START_MS" \
  --region "$AWS_REGION" \
  > evidence/delivered-events.json
```

### Step 4 — Count Delivered Events

```bash
jq '.events | length' \
  evidence/delivered-events.json
```

Expected after actual delivery:

```text
One or more events
```

### Step 5 — Inspect Delivered Event Messages

```bash
jq -r '.events[]?.message' \
  evidence/delivered-events.json |
jq -c '{
  source,
  "detail-type": ."detail-type",
  findingType: .detail.type,
  findingId: .detail.id,
  severity: .detail.severity
}'
```

### Step 6 — Verify a Matching GuardDuty Event

```bash
jq -e \
  --arg type "$FINDING_TYPE" '
  [
    .events[]?
    | .message
    | fromjson
    | select(
        .source == "aws.guardduty"
        and ."detail-type" == "GuardDuty Finding"
        and .detail.type == $type
      )
  ] | length > 0
' evidence/delivered-events.json
```

Expected after successful delivery:

```text
true
```

### Potential Delay

A newly generated finding can appear near real time, but an existing finding that is updated may be republished according to GuardDuty's aggregation frequency.

### Important Verification Rule

A correct event pattern proves matching logic.

An attached target proves configuration.

An actual event in CloudWatch Logs provides stronger evidence that the integration delivered an event successfully.

Do not report end-to-end success solely because `TestEventPattern` returned true.

---

## 22. Troubleshooting If Delivery Still Fails

### Scenario A — Rule Disabled

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  --query State \
  --output text
```

Expected:

```text
ENABLED
```

### Scenario B — Missing Target

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION"
```

Verify the CloudWatch Logs target is attached.

### Scenario C — Incorrect Event Pattern

```bash
aws events test-event-pattern \
  --event-pattern file://evidence/correct-pattern.json \
  --event file://evidence/test-guardduty-event.json \
  --region "$AWS_REGION"
```

Expected:

```json
{
  "Result": true
}
```

### Scenario D — Incorrect Target Permissions

```bash
aws logs describe-resource-policies \
  --resource-arn "$LOG_GROUP_ARN" \
  --policy-scope RESOURCE \
  --region "$AWS_REGION"
```

Confirm that the policy grants appropriate CloudWatch Logs write permissions to the EventBridge service.

### Scenario E — Wrong Region

```bash
aws guardduty list-detectors \
  --region "$AWS_REGION"

aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION"
```

Verify the relevant GuardDuty detector and event rule are in the intended Region.

### Scenario F — GuardDuty Finding Aggregation

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query FindingPublishingFrequency \
  --output text
```

GuardDuty may aggregate subsequent occurrences of an existing finding.

### Scenario G — Target Invocation Failure

Inspect relevant EventBridge metrics.

A pattern matching correctly does not rule out target-permission failures.

### Troubleshooting Decision Matrix

| Observation | Likely Area |
|---|---|
| Pattern test false | Event pattern |
| Rule disabled | Rule configuration |
| Target missing | Target attachment |
| Matched events without successful delivery | Target or permissions |
| No CloudWatch log events yet | Publishing, matching, permissions, or delay |
| Wrong Region | Regional routing |
| Existing finding update | Publishing frequency |

---

## 23. Cloud Security Engineering Considerations

### Least Privilege

Scope EventBridge event patterns and CloudWatch Logs permissions to the intended resources.

### Avoid Alert Flooding

Do not route all generated sample findings to production incident automation.

### Protect Sensitive Logs

GuardDuty event payloads can include account IDs, resource identifiers, IP addresses, and incident details.

### Apply Appropriate Retention

Use organizational retention requirements for production logs.

The lab uses one-day retention because the destination is temporary.

### Monitor the Pipeline

A security monitoring pipeline is useful only if delivery continues working.

Production monitoring may include:

- EventBridge matched-event metrics.
- Invocation failures.
- Target-level delivery monitoring.
- Dead-letter queues where supported.
- Periodic test events.
- Automated configuration validation.

### Avoid Destructive Automation

Do not use an unverified EventBridge rule to invoke production remediation functions.

### Incident Response Principle

Security detection and incident response are separate layers.

A healthy detector does not guarantee a healthy notification pipeline.

---

## 24. Generate the Incident Report

### Step 1 — Create Structured Summary

```bash
jq -n \
  --arg id "$INCIDENT_ID" \
  --arg region "$AWS_REGION" \
  --arg rule "$RULE_NAME" \
  --arg target "$LOG_GROUP" \
  --arg type "$FINDING_TYPE" '
{
  IncidentId: $id,
  Scenario: "GuardDuty to EventBridge Failure",
  Region: $region,
  RuleName: $rule,
  Target: $target,
  FindingType: $type,
  RootCause: "Incorrect EventBridge detail-type",
  FaultValue: "GuardDuty Findings",
  CorrectValue: "GuardDuty Finding",
  BrokenPatternMatches: false,
  CorrectedPatternMatches: true,
  Remediation: "Corrected EventBridge event pattern",
  DeliveryStatus: "Requires actual target evidence",
  ActualSecurityAttack: false
}' > evidence/incident-summary.json
```

### Step 2 — Inspect Summary

```bash
jq . evidence/incident-summary.json
```

### Step 3 — Verify Test Evidence

```bash
jq -e '.Result == false' \
  evidence/broken-pattern-test.json
```

```bash
jq -e '.Result == true' \
  evidence/correct-pattern-test.json
```

Expected for both checks:

```text
true
```

### Step 4 — Check Whether Actual Delivery Was Observed

```bash
jq -e \
  --arg type "$FINDING_TYPE" '
  [
    .events[]?
    | .message
    | fromjson
    | select(
        .source == "aws.guardduty"
        and ."detail-type" == "GuardDuty Finding"
        and .detail.type == $type
      )
  ] | length > 0
' evidence/delivered-events.json
```

Only if the result is `true`, update the report's `DeliveryStatus`:

```bash
jq '.DeliveryStatus = "Confirmed by CloudWatch Logs"' \
  evidence/incident-summary.json \
  > evidence/incident-summary-verified.json
```

Otherwise, record that end-to-end delivery has not yet been confirmed.

### Step 5 — Create Human-Readable Report

```bash
cat > evidence/investigation-conclusion.txt <<'EOF'
Incident: INC-GD-008
Scenario: GuardDuty to EventBridge Failure

Root Cause:
Incorrect EventBridge detail-type.

Broken Value:
GuardDuty Findings

Correct Value:
GuardDuty Finding

Investigation:
Verified GuardDuty detector.
Created an EventBridge rule and CloudWatch Logs target.
Configured target resource permissions.
Reproduced incorrect pattern behavior.
Reviewed rule configuration and EventBridge metrics.
Corrected the event pattern.
Tested the corrected pattern.
Investigated actual target delivery.

Remediation:
Updated EventBridge rule to match GuardDuty Finding.

Verification:
Broken pattern returned false.
Corrected pattern returned true.
Actual delivery requires CloudWatch Logs evidence.

Cleanup:
Delete only lab-created resources.
Keep GuardDuty detector enabled.
EOF
```

---

## 25. Final Verification

### Step 1 — Verify GuardDuty Enabled

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-final.json
```

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-final.json
```

Expected:

```text
true
```

### Step 2 — Verify EventBridge Rule Enabled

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

### Step 3 — Verify Event Pattern

```bash
aws events test-event-pattern \
  --event-pattern file://evidence/correct-pattern.json \
  --event file://evidence/test-guardduty-event.json \
  --region "$AWS_REGION"
```

Expected:

```json
{
  "Result": true
}
```

### Step 4 — Verify Target

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-verified.json
```

```bash
jq -e \
  --arg arn "$LOG_GROUP_ARN" '
  any(.Targets[]?; .Arn == $arn)
' evidence/targets-verified.json
```

Expected:

```text
true
```

### Step 5 — Verify Actual Delivery

Inspect `evidence/delivered-events.json` for a matching GuardDuty finding event.

### Final Verification Matrix

| Component | Expected |
|---|---|
| GuardDuty detector | ENABLED |
| EventBridge rule | ENABLED |
| Event pattern | Correct |
| Pattern test | true |
| Target | Attached |
| Resource policy | Configured |
| CloudWatch Logs | Available |
| End-to-end delivery | Confirmed only when observed |
| Incident root cause | Identified |
| Remediation | Completed |

---

## 26. Cost Management

### Potential Charges

| Resource | Cost Consideration |
|---|---|
| Existing GuardDuty detector | Existing monitoring charges |
| EventBridge | Applicable event processing charges |
| CloudWatch Logs | Ingestion and storage |
| CloudWatch Metrics | Applicable monitoring charges |
| EKS | None created |
| EC2 | None created |
| Lambda | None created |
| SNS | None created |

### Cost Controls

- Use a single event type.
- Generate only the samples required.
- Use one-day log retention.
- Avoid unnecessary target integrations.
- Delete temporary resources.
- Preserve the existing GuardDuty detector.

### Important

Generating sample findings can trigger existing GuardDuty integrations elsewhere in the AWS account.

Use an isolated sandbox where possible.

---

## 27. Thorough Cleanup

Cleanup should be performed only after collecting investigation evidence.

### Step 1 — Remove EventBridge Target

```bash
aws events remove-targets \
  --rule "$RULE_NAME" \
  --ids "$TARGET_ID" \
  --region "$AWS_REGION" \
  > evidence/remove-targets.json
```

### Step 2 — Verify Target Removal Response

```bash
jq '.FailedEntryCount' \
  evidence/remove-targets.json
```

Expected:

```text
0
```

### Step 3 — Delete Lab EventBridge Rule

```bash
aws events delete-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION"
```

### Step 4 — Delete Lab Resource Policy

```bash
aws logs delete-resource-policy \
  --policy-name "$POLICY_NAME" \
  --resource-arn "$LOG_GROUP_ARN" \
  --region "$AWS_REGION"
```

### Step 5 — Delete Lab Log Group

```bash
aws logs delete-log-group \
  --log-group-name "$LOG_GROUP" \
  --region "$AWS_REGION"
```

### Step 6 — Verify EventBridge Rule Removal

```bash
aws events list-rules \
  --name-prefix "$RULE_NAME" \
  --region "$AWS_REGION"
```

### Step 7 — Verify Log Group Removal

```bash
aws logs describe-log-groups \
  --log-group-name-prefix "$LOG_GROUP" \
  --region "$AWS_REGION"
```

Check that the exact lab resources are absent.

### Step 8 — Verify GuardDuty Preserved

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
| GuardDuty detector | Retained |
| GuardDuty monitoring | ENABLED |
| Lab EventBridge target | Removed |
| Lab EventBridge rule | Deleted |
| Lab resource policy | Deleted |
| Lab CloudWatch log group | Deleted |
| Existing EventBridge rules | Unmodified |
| Existing security integrations | Unmodified |
| Local evidence | Retained privately |

### Important

Do not delete shared resource policies or unrelated EventBridge rules.

The GuardDuty detector will be reused for Lab 09.

---

## 28. Interview Preparation — Questions and Answers

### Q1. How does GuardDuty integrate with EventBridge?

GuardDuty publishes security finding events, and EventBridge rules route matching events to configured targets.

### Q2. What is the GuardDuty EventBridge source?

`aws.guardduty`.

### Q3. What is the correct GuardDuty finding detail type?

`GuardDuty Finding`.

### Q4. What caused the failure in this lab?

An incorrect event-pattern detail-type string.

### Q5. Why can a rule be enabled but still deliver no events?

Because the pattern may not match incoming events.

### Q6. What does TestEventPattern do?

It checks whether a supplied event matches an EventBridge event pattern.

### Q7. Does TestEventPattern invoke the target?

No.

### Q8. How do you check whether a target exists?

Use `aws events list-targets-by-rule`.

### Q9. How do you inspect a rule?

Use `aws events describe-rule`.

### Q10. What does MatchedEvents indicate?

Events that matched the EventBridge rule.

### Q11. What does Invocations indicate?

Target invocation attempts.

### Q12. What does FailedInvocations indicate?

Target invocation failures that were not successfully recovered.

### Q13. Why check CloudWatch Logs permissions?

Because EventBridge requires authorization to write events to the target log group.

### Q14. Does an EventBridge CloudWatch Logs target require an IAM execution role?

No. It uses a resource-based policy.

### Q15. Why is the AWS Region important?

GuardDuty finding events are published regionally. The rule must receive the relevant regional events.

### Q16. Why might a new GuardDuty finding arrive before an updated finding?

New finding notifications are published near real time, while subsequent occurrences can be aggregated.

### Q17. What is the difference between event filtering and invocation failure?

Filtering determines whether a rule matches. Invocation concerns delivery to the configured target.

### Q18. Why use a synthetic event?

To verify pattern logic without triggering downstream actions.

### Q19. Why generate a GuardDuty sample after fixing the rule?

To test the actual integration path.

### Q20. Why inspect the target rather than trusting TestEventPattern alone?

A pattern test does not prove that EventBridge successfully delivered anything.

### Q21. How can you avoid accidental alert flooding?

Use narrowly scoped patterns and generate only required sample finding types.

### Q22. Why must event payloads be protected?

They may contain sensitive infrastructure and incident information.

### Q23. Why use unique lab resource names?

To prevent accidental changes to existing resources.

### Q24. What should cleanup preserve?

The existing GuardDuty detector and unrelated EventBridge and CloudWatch resources.

### Q25. How would you explain this lab in an interview?

I investigated a GuardDuty-to-EventBridge alert delivery failure using AWS CLI, EventBridge, and CloudWatch Logs.

I first verified that GuardDuty was enabled and reviewed its publishing configuration.

I then created a dedicated EventBridge rule and CloudWatch Logs target with the required resource-based permissions.

To simulate a production misconfiguration, I deliberately used an incorrect `detail-type` in the event pattern.

I created a representative GuardDuty event and used `TestEventPattern` to show that the rule did not match.

Next, I inspected the rule, target configuration, permissions, and EventBridge metrics.

I identified the root cause as a mismatch between `GuardDuty Findings` and the correct `GuardDuty Finding` value.

I corrected the pattern and verified that the test event now matched successfully.

I then generated an AWS GuardDuty sample finding and checked the CloudWatch Logs target for evidence of actual delivery.

Finally, I documented the investigation and removed only the resources created for the lab while preserving the existing GuardDuty detector.

This lab demonstrated EventBridge troubleshooting, security alert routing, resource-based permissions, incident analysis, and end-to-end verification.

---

## 29. Evidence and Repository Structure

### Lab Directory

```text
08-guardduty-to-eventbridge-failure/
│
├── README.md
├── .gitignore
├── lab08-resources.env
│
└── evidence/
    ├── detectors.json
    ├── detector-baseline.json
    ├── log-group-baseline.json
    ├── logs-resource-policy.json
    ├── logs-policy-created.json
    ├── logs-resource-policies.json
    ├── broken-pattern.json
    ├── rule-created.json
    ├── rule-broken.json
    ├── target.json
    ├── put-targets.json
    ├── targets-baseline.json
    ├── test-guardduty-event.json
    ├── broken-pattern-test.json
    ├── targets-investigation.json
    ├── resource-policy-investigation.json
    ├── matched-events-before.json
    ├── invocations-before.json
    ├── failed-invocations-before.json
    ├── correct-pattern.json
    ├── correct-pattern-test.json
    ├── rule-remediated.json
    ├── rule-final.json
    ├── targets-final.json
    ├── log-group-final.json
    ├── logs-policy-final.json
    ├── verification-start-ms.txt
    ├── delivered-events.json
    ├── incident-summary.json
    ├── incident-summary-verified.json
    ├── investigation-conclusion.txt
    ├── detector-final.json
    ├── rule-verified.json
    ├── targets-verified.json
    └── remove-targets.json
```

Some evidence files are generated only if the corresponding optional investigation or successful verification step is completed.

### Main Repository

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
│   ├── README.md
│   └── .gitignore
│
├── 09-guardduty-findings-not-reaching-sns/
└── 10-automated-finding-response-workflow/
```

### Recommended Public GitHub Folder

```text
08-guardduty-to-eventbridge-failure/
├── README.md
└── .gitignore
```

### Skills Demonstrated

- Amazon GuardDuty.
- Amazon EventBridge.
- AWS security event routing.
- EventBridge rules and targets.
- Event pattern investigation.
- Fault injection.
- `TestEventPattern`.
- CloudWatch Logs.
- Resource-based permissions.
- EventBridge metrics.
- Alert delivery investigation.
- GuardDuty sample findings.
- Linux Bash.
- jq.
- Root cause analysis.
- Safe remediation.
- Production incident documentation.
- AWS resource cleanup.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates how a Cloud Security Engineer can investigate a failed GuardDuty-to-EventBridge security alert integration.

We established a healthy GuardDuty baseline and reviewed the service's finding publication behavior.

We created a temporary CloudWatch Logs destination and configured permissions to allow EventBridge to send matched events.

We then created an EventBridge rule with an intentionally incorrect event pattern.

Although the rule was enabled and a target was attached, the rule could not match the intended GuardDuty events.

We reproduced the failure using `TestEventPattern`, which returned `false`.

We examined the rule configuration, target attachment, permissions, and EventBridge metrics.

After identifying the incorrect `detail-type`, we created the correct pattern and verified that the same synthetic event matched successfully.

We updated the EventBridge rule and reviewed the configured target.

We then performed an end-to-end verification exercise using a GuardDuty sample finding and CloudWatch Logs.

This process showed the distinction between a correct event pattern and confirmed delivery.

Finally, we documented the root cause, planned the remediation, and cleaned up the temporary EventBridge and CloudWatch resources while preserving the existing GuardDuty detector.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-008 |
| Scenario | GuardDuty to EventBridge Failure |
| Region | us-east-1 |
| GuardDuty | ENABLED |
| Event Bus | Default |
| Broken Rule | Created |
| Broken Pattern Test | false |
| Root Cause | Incorrect detail-type |
| Correct Pattern | Applied |
| Corrected Pattern Test | true |
| Target | CloudWatch Logs |
| Target Permissions | Configured |
| Sample Finding | Generated |
| Actual Delivery | Verified separately when observed |
| Incident Report | Created |
| EventBridge Target Cleanup | Completed |
| EventBridge Rule Cleanup | Completed |
| CloudWatch Logs Cleanup | Completed |
| GuardDuty Detector | Retained |
| Incident Status | Pattern remediation completed |

### Final Conclusion

Amazon GuardDuty and EventBridge form an important integration for security detection and incident response.

However, a functioning GuardDuty detector does not guarantee that findings will reach downstream systems.

Alert delivery requires a correct event pattern, an enabled rule, a configured target, appropriate permissions, and successful event publication.

Cloud Security Engineers must troubleshoot each component independently and verify actual delivery rather than relying only on configuration status.

**Key Takeaway: A healthy security detection service is not enough. Production security engineering also requires reliable event routing, alert delivery monitoring, and end-to-end verification.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [Processing GuardDuty Findings with EventBridge](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)
- [GuardDuty EventBridge Event Schema](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-guardduty.html)
- [Creating EventBridge Event Patterns](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern.html)
- [AWS CLI — TestEventPattern](https://docs.aws.amazon.com/cli/latest/reference/events/test-event-pattern.html)
- [AWS CLI — PutRule](https://docs.aws.amazon.com/cli/latest/reference/events/put-rule.html)
- [AWS CLI — PutTargets](https://docs.aws.amazon.com/cli/latest/reference/events/put-targets.html)
- [EventBridge Resource-Based Permissions](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html)
- [AWS CLI — PutResourcePolicy](https://docs.aws.amazon.com/cli/latest/reference/logs/put-resource-policy.html)
- [AWS CLI — FilterLogEvents](https://docs.aws.amazon.com/cli/latest/reference/logs/filter-log-events.html)
- [Generating GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [Amazon EventBridge Pricing](https://aws.amazon.com/eventbridge/pricing/)
- [Amazon GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)