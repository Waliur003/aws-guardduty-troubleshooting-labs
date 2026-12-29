# Lab 09 — Amazon GuardDuty Findings Not Reaching SNS

**Production-Style AWS Cloud Security Engineering Troubleshooting and Incident Response**

## Overview

This lab demonstrates how to investigate and remediate a security notification failure between Amazon GuardDuty, Amazon EventBridge, and Amazon Simple Notification Service (SNS).

Amazon GuardDuty continuously monitors supported AWS activity and generates security findings when it identifies potentially malicious or unauthorized behavior.

In production environments, organizations commonly use EventBridge rules to forward GuardDuty findings to SNS topics, Lambda functions, SQS queues, incident-response platforms, and centralized monitoring systems.

A typical notification pipeline is:

**GuardDuty → EventBridge → SNS → Security Team**

However, even when GuardDuty is enabled and EventBridge correctly matches a finding, the notification may fail to reach SNS because of an incorrect resource-based policy.

In this lab, we reproduce a common production incident: **an SNS topic does not grant the EventBridge service permission to publish messages**.

The missing authorization is:

```text
Principal: events.amazonaws.com
Action: sns:Publish
Resource: SNS Topic ARN
```

We create a dedicated SNS topic and a correctly configured EventBridge rule, deliberately omit the necessary publish permission, and investigate the resulting delivery problem.

We use AWS CLI, Linux Bash, jq, EventBridge event-pattern testing, CloudWatch metrics, and SNS topic-policy inspection to determine the root cause.

We also use a temporary custom EventBridge test source to exercise the delivery path without relying solely on GuardDuty sample-finding publication timing.

After diagnosing the fault, we correct the SNS topic policy, verify SNS publication, optionally confirm email delivery, and restore the rule to match only GuardDuty events.

Finally, we document the incident, analyze related KMS encryption issues, and safely remove all resources created by the lab.

**Primary Learning Outcome:** Develop production troubleshooting skills for GuardDuty-to-SNS notification failures, EventBridge target permissions, SNS resource policies, and security alert delivery verification.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-009` |
| Lab | 09 — GuardDuty Findings Not Reaching SNS |
| Difficulty | Intermediate–Advanced |
| Category | Security Notification Delivery Failure |
| Primary Services | GuardDuty, EventBridge, SNS |
| Supporting Services | CloudWatch, optional AWS KMS |
| AWS Region | `us-east-1` |
| Environment | Authorized AWS sandbox |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Event Bus | Default |
| GuardDuty Source | `aws.guardduty` |
| Detail Type | `GuardDuty Finding` |
| Finding Type | `Backdoor:EC2/DenialOfService.Tcp` |
| Notification Target | Dedicated SNS topic |
| Fault Injection | Missing SNS publish permission |
| Root Cause | SNS resource-policy misconfiguration |
| Remediation | Authorize EventBridge to publish |
| Test Method | Event pattern + custom event + optional GuardDuty sample |
| Subscription | Optional confirmed email |
| Cleanup | Delete temporary EventBridge and SNS resources |
| Existing Detector | Retained |

### Simulated Incident Priority

**High — Security notification delivery failure**

This priority describes the operational importance of missed security alerts. It is not the severity assigned to the GuardDuty sample finding.

### Potential Production Impact

- Security alerts not reaching responders.
- Delayed threat detection.
- Missed incident-response triggers.
- Failure of notification workflows.
- Undetected suspicious activity.
- Reduced operational visibility.
- Delayed containment.
- Increased incident response time.
- Security monitoring gaps.
- Possible compliance implications.

### Expected Outcome

Identify the exact failure, restore EventBridge-to-SNS publication permission, validate the corrected workflow, and remove temporary resources without disrupting existing GuardDuty monitoring.

---

## 02. Learning Objectives

This lab covers:

1. Amazon GuardDuty security finding publication.
2. Amazon EventBridge integration.
3. EventBridge default event bus.
4. GuardDuty finding event schema.
5. EventBridge rule configuration.
6. Event pattern validation.
7. SNS topic creation.
8. SNS topic attributes.
9. SNS resource-based policies.
10. EventBridge service principals.
11. `sns:Publish` permissions.
12. EventBridge SNS target integration.
13. Fault injection.
14. Missing authorization investigation.
15. Target invocation failures.
16. CloudWatch EventBridge metrics.
17. SNS publication metrics.
18. Direct SNS publishing.
19. SNS subscriptions.
20. Email confirmation.
21. GuardDuty sample findings.
22. Custom EventBridge test events.
23. KMS-encrypted SNS topics.
24. KMS key-policy requirements.
25. Root cause analysis.
26. Least-privilege remediation.
27. Verification techniques.
28. Cost management.
29. Resource cleanup.
30. Interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company operates AWS workloads protected by Amazon GuardDuty.

Its Cloud Security Engineering team has configured EventBridge to forward selected security findings to an SNS topic.

The SNS topic distributes notifications to security responders.

Expected architecture:

```text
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
       v
Amazon SNS Topic
       |
       v
Security Operations Team
```

### Incident Description

The security team notices that notifications have stopped arriving.

An engineer checks the AWS environment and discovers:

- The GuardDuty detector is enabled.
- The EventBridge rule exists.
- The rule is enabled.
- The event pattern is correct.
- The SNS target is attached.
- The SNS topic exists.
- The topic policy does not explicitly permit EventBridge to publish.

### Investigation Questions

1. Is GuardDuty generating findings?
2. Is the EventBridge rule correctly configured?
3. Does the event pattern match?
4. Is the SNS topic attached as a target?
5. Does the SNS policy permit EventBridge publishing?
6. Are events matching the rule?
7. Are target invocations failing?
8. Is SNS accepting messages?
9. Are subscriptions confirmed?
10. Is KMS preventing publication?
11. How can the integration be verified?
12. How can the failure be prevented?

### Lab Scope

We reproduce the SNS authorization failure in an isolated sandbox.

No production notification topics or GuardDuty configurations are modified.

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
                EventBridge Default Event Bus
                            |
                            v
                    EventBridge Rule
                            |
                    Correct Event Pattern
                            |
                            v
                      SNS Target
                            |
                            v
                     SNS Topic Policy
                            |
                   sns:Publish ALLOWED
                            |
                            v
                      Amazon SNS Topic
                            |
                            v
                    Confirmed Subscription
                            |
                            v
                      Security Team
```

### Healthy Baseline

| Component | Expected |
|---|---|
| GuardDuty detector | ENABLED |
| Event source | `aws.guardduty` |
| Detail type | `GuardDuty Finding` |
| EventBridge rule | ENABLED |
| Event pattern | Correct |
| SNS target | Attached |
| SNS topic | Exists |
| Topic policy | Permits authorized EventBridge publish |
| KMS configuration | Valid when applicable |
| Email subscription | Confirmed if email is used |
| Notification delivery | Independently verified |

### Security Principle

The event source, event rule, target permissions, and subscriber delivery are separate components that must all function correctly.

---

## 05. Faulty Architecture

```text
                  Amazon GuardDuty
                         |
                         v
                   Security Finding
                         |
                         v
                     EventBridge
                         |
                         v
                  Rule Matches Event
                         |
                         v
                    SNS Target
                         |
                         v
                    SNS Topic Policy
                         |
                         X
                sns:Publish NOT ALLOWED
                         |
                         X
                   Publication Fails
                         |
                         X
                    No Notification
```

### Fault Description

The EventBridge rule matches the expected event, but the SNS topic policy does not authorize EventBridge to publish.

### Missing Policy Statement

```json
{
  "Sid": "AllowEventBridgePublish",
  "Effect": "Allow",
  "Principal": {
    "Service": "events.amazonaws.com"
  },
  "Action": "sns:Publish",
  "Resource": "SNS_TOPIC_ARN"
}
```

### Important

This is different from Lab 08.

**Lab 08:** Event pattern mismatch prevents the rule from matching.

**Lab 09:** Correctly matched events cannot be published to SNS because of authorization.

---

## 06. Understanding GuardDuty and EventBridge

Amazon GuardDuty generates findings when supported suspicious activity is detected.

It sends findings to Amazon EventBridge.

### GuardDuty Event Pattern

```json
{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"]
}
```

### Selected Finding Type

```text
Backdoor:EC2/DenialOfService.Tcp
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

### Important Event Fields

| Field | Purpose |
|---|---|
| `source` | AWS event producer |
| `detail-type` | Event classification |
| `account` | AWS account |
| `region` | AWS Region |
| `detail.id` | Finding identifier |
| `detail.type` | GuardDuty threat type |
| `detail.severity` | Finding severity |

### GuardDuty Publishing Behavior

Newly generated unique findings are generally sent to EventBridge near real time.

Subsequent occurrences of an existing finding may be aggregated and republished according to the configured frequency.

This can affect troubleshooting when the same sample type has already been generated.

---

## 07. Understanding SNS Topic Policies

Amazon SNS uses resource-based access policies to determine which principals may perform actions on a topic.

### Common SNS Actions

| Action | Purpose |
|---|---|
| `sns:Publish` | Publish messages |
| `sns:Subscribe` | Create subscriptions |
| `sns:GetTopicAttributes` | Read topic configuration |
| `sns:SetTopicAttributes` | Modify topic configuration |
| `sns:DeleteTopic` | Delete topic |
| `sns:ListSubscriptionsByTopic` | List subscriptions |

### Required EventBridge Principal

```text
events.amazonaws.com
```

### Required Action

```text
sns:Publish
```

### Key Concept

The EventBridge rule does not gain permission to publish merely because the SNS topic is attached as a target.

An appropriate authorization path must exist.

This lab uses the SNS resource-based topic policy for that authorization.

### Production Consideration

AWS also supports certain EventBridge target integrations using appropriate execution roles. Always validate the integration's chosen permission model.

---

## 08. Understanding SNS Delivery Layers

SNS notification troubleshooting involves multiple independent checks.

### Layer 1 — GuardDuty

Is there a finding that should generate an event?

### Layer 2 — EventBridge

Did the event reach and match the rule?

### Layer 3 — SNS Authorization

Can EventBridge publish to the topic?

### Layer 4 — SNS Publication

Did SNS accept the message?

### Layer 5 — Subscription

Is the endpoint subscribed and confirmed?

### Layer 6 — Delivery

Did the destination receive the notification?

### Verification Matrix

| Verification | What It Proves |
|---|---|
| GuardDuty finding exists | Detection occurred |
| Pattern test true | Test event matches pattern |
| Rule enabled | Rule configured to process events |
| SNS target attached | Routing destination configured |
| Topic policy correct | Required permission configured |
| Direct SNS publish succeeds | Current caller can publish |
| EventBridge invocation succeeds | Target integration works |
| Email received | Subscriber delivery works |

### Important

A successful direct SNS publish does not prove EventBridge has permission.

An SNS message ID does not prove that an email subscriber received the message.

---

## 09. Prerequisites and Safety

### Required Environment

- Authorized AWS sandbox.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- Existing GuardDuty detector.

### Required AWS Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings

events:PutRule
events:DescribeRule
events:TestEventPattern
events:PutTargets
events:PutEvents
events:ListTargetsByRule
events:RemoveTargets
events:DeleteRule
events:ListRules

sns:CreateTopic
sns:GetTopicAttributes
sns:SetTopicAttributes
sns:Publish
sns:Subscribe
sns:ListSubscriptionsByTopic
sns:DeleteTopic

cloudwatch:GetMetricStatistics
```

### Safety Rules

1. Use a dedicated AWS sandbox.
2. Confirm account and Region.
3. Create unique resource names.
4. Do not modify existing SNS topics.
5. Do not edit production EventBridge rules.
6. Do not disable GuardDuty.
7. Do not weaken shared topic policies.
8. Do not expose production subscriber addresses.
9. Use only an email address you control.
10. Avoid creating unnecessary KMS keys.
11. Preserve evidence before cleanup.
12. Delete only lab-created resources.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 09-guardduty-findings-not-reaching-sns

cd 09-guardduty-findings-not-reaching-sns

mkdir -p evidence
```

### Step 3 — Verify Tools

```bash
aws --version
jq --version
aws sts get-caller-identity
```

### Step 4 — Configure Environment Variables

```bash
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""

export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)

export INCIDENT_ID="INC-GD-009"

export FINDING_TYPE="Backdoor:EC2/DenialOfService.Tcp"

export LAB_SUFFIX=$(date -u +%Y%m%d%H%M%S)

export RULE_NAME="gd09-sns-route-$LAB_SUFFIX"

export TOPIC_NAME="gd09-findings-$LAB_SUFFIX"

export TARGET_ID="GD09SNSTarget"

export RULE_ARN="arn:aws:events:$AWS_REGION:$ACCOUNT_ID:rule/$RULE_NAME"
```

### Step 5 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private incident evidence
evidence/

# Local resources
lab09-resources.env

# Sensitive files
.env
.env.*
*.pem
*.key
*.log
*.tmp
EOF
```

### Step 6 — Save AWS Identity

```bash
aws sts get-caller-identity \
  > evidence/aws-identity.json
```

### Step 7 — Verify Environment

```bash
echo "Incident: $INCIDENT_ID"
echo "Account: $ACCOUNT_ID"
echo "Region: $AWS_REGION"
echo "Rule: $RULE_NAME"
echo "Topic: $TOPIC_NAME"
```

---

## 11. Verify GuardDuty Healthy Baseline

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
    echo "STOP: GuardDuty detector not found"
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

### Step 6 — Review Publishing Frequency

```bash
jq '{
  Status,
  FindingPublishingFrequency
}' evidence/detector-baseline.json
```

### Healthy Baseline

| Component | Expected |
|---|---|
| Account | Correct sandbox |
| Region | us-east-1 |
| Detector | Exists |
| Status | ENABLED |
| Publishing frequency | Inspected |
| Existing settings | Preserved |

---

## 12. Create a Dedicated SNS Topic

### Step 1 — Create Topic

```bash
aws sns create-topic \
  --name "$TOPIC_NAME" \
  --region "$AWS_REGION" \
  > evidence/topic-created.json
```

### Step 2 — Extract Topic ARN

```bash
export TOPIC_ARN=$(jq -r \
  '.TopicArn' evidence/topic-created.json)

echo "$TOPIC_ARN"
```

### Step 3 — Verify Topic ARN

```bash
test -n "$TOPIC_ARN" \
  || {
    echo "STOP: SNS topic creation failed"
    exit 1
  }
```

### Step 4 — Inspect Topic Attributes

```bash
aws sns get-topic-attributes \
  --topic-arn "$TOPIC_ARN" \
  --region "$AWS_REGION" \
  > evidence/topic-baseline.json
```

### Step 5 — Save Original Policy

```bash
jq -r '.Attributes.Policy' \
  evidence/topic-baseline.json |
jq . > evidence/topic-policy-original.json
```

### Step 6 — Inspect Policy

```bash
jq . evidence/topic-policy-original.json
```

### Step 7 — Inspect Encryption and Subscription Status

```bash
jq '{
  TopicArn: .Attributes.TopicArn,
  KmsMasterKeyId: .Attributes.KmsMasterKeyId,
  SubscriptionsConfirmed: .Attributes.SubscriptionsConfirmed,
  SubscriptionsPending: .Attributes.SubscriptionsPending
}' evidence/topic-baseline.json
```

### Important

Use this dedicated topic only.

The topic should not be connected to production workloads.

For the core exercise, do not configure a customer-managed KMS key.

---

## 13. Configure the Correct EventBridge Pattern

### Step 1 — Create Pattern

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

### Step 2 — Inspect Pattern

```bash
jq . evidence/correct-pattern.json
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

### Step 3 — Create EventBridge Rule

```bash
aws events put-rule \
  --name "$RULE_NAME" \
  --event-pattern file://evidence/correct-pattern.json \
  --state ENABLED \
  --description "Lab 09 GuardDuty SNS troubleshooting" \
  --region "$AWS_REGION" \
  > evidence/rule-created.json
```

### Step 4 — Inspect Rule

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/rule-baseline.json
```

```bash
jq '{
  Name,
  State,
  EventPattern,
  Arn
}' evidence/rule-baseline.json
```

### Expected

```text
State = ENABLED
```

---

## 14. Verify Event Pattern Before Fault Injection

### Step 1 — Create Synthetic GuardDuty Event

```bash
jq -n \
  --arg account "$ACCOUNT_ID" \
  --arg region "$AWS_REGION" \
  --arg type "$FINDING_TYPE" '
{
  version: "0",
  id: "00000000-0000-4000-8000-000000000009",
  "detail-type": "GuardDuty Finding",
  source: "aws.guardduty",
  account: $account,
  time: "2026-12-28T10:00:00Z",
  region: $region,
  resources: [],
  detail: {
    id: "lab09-synthetic-finding",
    type: $type,
    severity: 8
  }
}' > evidence/test-event.json
```

### Step 2 — Run Pattern Test

```bash
aws events test-event-pattern \
  --event-pattern file://evidence/correct-pattern.json \
  --event file://evidence/test-event.json \
  --region "$AWS_REGION" \
  > evidence/pattern-test.json
```

### Step 3 — Verify Result

```bash
jq -e '.Result == true' \
  evidence/pattern-test.json
```

Expected:

```text
true
```

### Interpretation

The event pattern is correct.

This proves the provided test event matches the rule's pattern.

It does not yet establish actual delivery to SNS.

---

## 15. Fault Injection — SNS Publish Permission Missing

### Objective

Attach the SNS topic as a target without granting the EventBridge service explicit publish permission.

### Step 1 — Generate Target Configuration

```bash
jq -n \
  --arg id "$TARGET_ID" \
  --arg arn "$TOPIC_ARN" '
[
  {
    Id: $id,
    Arn: $arn
  }
]' > evidence/target.json
```

### Step 2 — Attach SNS Target

```bash
aws events put-targets \
  --rule "$RULE_NAME" \
  --targets file://evidence/target.json \
  --region "$AWS_REGION" \
  > evidence/put-targets.json
```

### Step 3 — Verify Target Attachment

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/put-targets.json
```

Expected:

```text
true
```

### Step 4 — Inspect Targets

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-baseline.json
```

```bash
jq '.Targets' evidence/targets-baseline.json
```

### Step 5 — Retrieve SNS Policy

```bash
aws sns get-topic-attributes \
  --topic-arn "$TOPIC_ARN" \
  --region "$AWS_REGION" \
  > evidence/topic-faulty.json
```

### Step 6 — Save Policy

```bash
jq -r '.Attributes.Policy' \
  evidence/topic-faulty.json |
jq . > evidence/topic-policy-faulty.json
```

### Step 7 — Inspect Policy Statements

```bash
jq '.Statement' \
  evidence/topic-policy-faulty.json
```

### Step 8 — Check for Explicit EventBridge Permission

```bash
jq '
  [
    .Statement[]
    | select(
        .Principal.Service? == "events.amazonaws.com"
        and .Action == "sns:Publish"
      )
  ] | length
' evidence/topic-policy-faulty.json
```

Expected for the injected fault:

```text
0
```

### Important

A missing explicit EventBridge statement is the intended lab fault. Inspect the full effective permissions before concluding that publication must fail.

If the topic already has a policy allowing EventBridge publication, do not remove permissions from existing resources.

Use the dedicated topic and preserve its original policy.

---

## 16. Create a Repeatable EventBridge Delivery Test

GuardDuty finding publication can involve aggregation delays.

To reproduce the target-permission failure more reliably, we temporarily extend the lab rule to accept a **custom test event source**.

This is a lab-only diagnostic technique.

The final rule will be restored to the correct GuardDuty-only pattern.

### Step 1 — Create the Temporary Test Pattern

```bash
jq -n \
  --arg type "$FINDING_TYPE" '
{
  source: [
    "aws.guardduty",
    "gd09.lab"
  ],
  "detail-type": [
    "GuardDuty Finding"
  ],
  detail: {
    type: [$type]
  }
}' > evidence/diagnostic-pattern.json
```

### Step 2 — Apply Diagnostic Pattern

```bash
aws events put-rule \
  --name "$RULE_NAME" \
  --event-pattern file://evidence/diagnostic-pattern.json \
  --state ENABLED \
  --description "Lab 09 temporary SNS delivery diagnostic" \
  --region "$AWS_REGION" \
  > evidence/diagnostic-rule.json
```

### Step 3 — Create a Custom Test Event Entry

```bash
jq -n \
  --arg type "$FINDING_TYPE" '
[
  {
    Source: "gd09.lab",
    DetailType: "GuardDuty Finding",
    Detail: (
      {
        id: "lab09-delivery-test",
        type: $type,
        severity: 8,
        synthetic: true,
        incident: "INC-GD-009"
      } | tojson
    ),
    EventBusName: "default"
  }
]' > evidence/put-events-entry.json
```

### Step 4 — Validate Local JSON

```bash
jq empty evidence/put-events-entry.json \
  && echo "TEST EVENT JSON VALID"
```

### Step 5 — Inject the Custom Event

```bash
aws events put-events \
  --entries file://evidence/put-events-entry.json \
  --region "$AWS_REGION" \
  > evidence/put-events-faulty.json
```

### Step 6 — Verify EventBridge Accepted the Event

```bash
jq . evidence/put-events-faulty.json
```

Check:

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/put-events-faulty.json
```

Expected:

```text
true
```

### Critical Distinction

`PutEvents` accepting the event does not prove successful target delivery.

The injected event uses a custom lab source:

```text
gd09.lab
```

It is not a real GuardDuty event and does not claim to be one.

### Why This Test Is Useful

It allows engineers to test the EventBridge-to-SNS target path without waiting for a new GuardDuty finding.

---

## 17. Investigate EventBridge Delivery Failure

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

### Step 2 — Verify Target Attachment

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-investigation.json
```

### Step 3 — Inspect Target ARN

```bash
jq -r '.Targets[]?.Arn' \
  evidence/targets-investigation.json
```

### Step 4 — Verify EventBridge Policy Issue

```bash
jq '.Statement' \
  evidence/topic-policy-faulty.json
```

### Step 5 — Record Investigation Window

```bash
export METRIC_START=$(date -u -d '1 hour ago' \
  '+%Y-%m-%dT%H:%M:%SZ')

export METRIC_END=$(date -u \
  '+%Y-%m-%dT%H:%M:%SZ')
```

### Step 6 — Retrieve Matched Events

```bash
aws cloudwatch get-metric-statistics \
  --namespace AWS/Events \
  --metric-name MatchedEvents \
  --dimensions Name=RuleName,Value="$RULE_NAME" \
  --start-time "$METRIC_START" \
  --end-time "$METRIC_END" \
  --period 300 \
  --statistics Sum \
  --region "$AWS_REGION" \
  > evidence/matched-events-before.json
```

### Step 7 — Retrieve Invocations

```bash
aws cloudwatch get-metric-statistics \
  --namespace AWS/Events \
  --metric-name Invocations \
  --dimensions Name=RuleName,Value="$RULE_NAME" \
  --start-time "$METRIC_START" \
  --end-time "$METRIC_END" \
  --period 300 \
  --statistics Sum \
  --region "$AWS_REGION" \
  > evidence/invocations-before.json
```

### Step 8 — Retrieve Failed Invocations

```bash
aws cloudwatch get-metric-statistics \
  --namespace AWS/Events \
  --metric-name FailedInvocations \
  --dimensions Name=RuleName,Value="$RULE_NAME" \
  --start-time "$METRIC_START" \
  --end-time "$METRIC_END" \
  --period 300 \
  --statistics Sum \
  --region "$AWS_REGION" \
  > evidence/failed-invocations-before.json
```

### Step 9 — Inspect Metrics

```bash
jq '.Datapoints' evidence/matched-events-before.json

jq '.Datapoints' evidence/invocations-before.json

jq '.Datapoints' evidence/failed-invocations-before.json
```

### Important Interpretation

| Observation | Possible Meaning |
|---|---|
| Custom event accepted | EventBridge accepted the test request |
| Rule matched event | Event filtering succeeded |
| Failed invocation | Target delivery failed |
| Missing EventBridge SNS permission | Authorization misconfiguration |
| No metric datapoints | Not enough telemetry available yet |

EventBridge may retry target delivery, and CloudWatch metrics may not appear immediately.

A missing datapoint is not an explicit zero.

### Investigation Conclusion

The policy inspection establishes the intended configuration fault.

When corresponding failed target invocations are observed, they provide additional evidence of the live delivery failure.

---

## 18. Root Cause Analysis — Five Whys

### Why 1 — Why were GuardDuty notifications not reaching SNS?

EventBridge was unable to publish the matched security events to the SNS topic.

### Why 2 — Why was EventBridge unable to publish?

The SNS topic did not grant the required publish permission.

### Why 3 — What permission was missing?

```text
Principal: events.amazonaws.com
Action: sns:Publish
Resource: SNS topic ARN
```

### Why 4 — Why was the misconfiguration deployed?

The SNS resource-based policy was not validated as part of the integration setup.

### Why 5 — How can recurrence be prevented?

Validate SNS resource policies, test EventBridge targets, monitor invocation failures, and use reviewed infrastructure-as-code templates.

### Root Cause Matrix

| Component | Finding |
|---|---|
| Incident | INC-GD-009 |
| GuardDuty | ENABLED |
| EventBridge pattern | Valid |
| EventBridge rule | ENABLED |
| SNS topic | Exists |
| SNS target | Attached |
| Injected fault | Missing publish authorization |
| Root cause | SNS topic policy |
| Remediation | Add correct permission |
| Verification | Publication and delivery checks |

### Root Cause Statement

**The SNS topic policy did not authorize the EventBridge service to perform `sns:Publish`, preventing the intended security notification delivery.**

---

## 19. Remediation — Correct SNS Topic Permissions

### Step 1 — Back Up Current Policy

```bash
cp evidence/topic-policy-faulty.json \
   evidence/topic-policy-backup.json
```

### Step 2 — Create EventBridge Permission Statement

```bash
jq -n \
  --arg arn "$TOPIC_ARN" '
{
  Sid: "AllowEventBridgePublishGD09",
  Effect: "Allow",
  Principal: {
    Service: "events.amazonaws.com"
  },
  Action: "sns:Publish",
  Resource: $arn
}' > evidence/eventbridge-publish-statement.json
```

### Step 3 — Merge with Existing Policy

```bash
jq \
  --slurpfile statement evidence/eventbridge-publish-statement.json \
  '.Statement += $statement' \
  evidence/topic-policy-backup.json \
  > evidence/topic-policy-corrected.json
```

### Step 4 — Validate Corrected JSON

```bash
jq empty evidence/topic-policy-corrected.json \
  && echo "POLICY JSON VALID"
```

### Step 5 — Inspect Corrected Policy

```bash
jq . evidence/topic-policy-corrected.json
```

### Step 6 — Apply Policy to Lab SNS Topic

```bash
aws sns set-topic-attributes \
  --topic-arn "$TOPIC_ARN" \
  --attribute-name Policy \
  --attribute-value file://evidence/topic-policy-corrected.json \
  --region "$AWS_REGION"
```

### Step 7 — Retrieve Live Topic Attributes

```bash
aws sns get-topic-attributes \
  --topic-arn "$TOPIC_ARN" \
  --region "$AWS_REGION" \
  > evidence/topic-remediated.json
```

### Step 8 — Save Verified Policy

```bash
jq -r '.Attributes.Policy' \
  evidence/topic-remediated.json |
jq . > evidence/topic-policy-verified.json
```

### Step 9 — Verify Required Permission

```bash
jq -e '
  any(.Statement[];
    .Sid == "AllowEventBridgePublishGD09"
    and .Effect == "Allow"
    and .Principal.Service == "events.amazonaws.com"
    and .Action == "sns:Publish"
  )
' evidence/topic-policy-verified.json
```

Expected:

```text
true
```

### Security Considerations

The remediation changes only the lab-created topic.

Do not replace a shared SNS topic policy with a lab example.

For a production environment, review the full policy, target role configuration, and organization-specific permission requirements.

---

## 20. Verify SNS Publishing Directly

### Step 1 — Send a Direct Test Message

```bash
aws sns publish \
  --topic-arn "$TOPIC_ARN" \
  --message "INC-GD-009 SNS direct publish verification" \
  --subject "GuardDuty Lab 09 Test" \
  --region "$AWS_REGION" \
  > evidence/direct-publish.json
```

### Step 2 — Inspect the Response

```bash
jq . evidence/direct-publish.json
```

### Step 3 — Verify Message ID

```bash
jq -e '.MessageId != null' \
  evidence/direct-publish.json
```

Expected:

```text
true
```

### Important

This verifies publication using your AWS CLI identity.

It does not prove that the EventBridge service principal can publish.

That is why the separate custom-event test is required.

---

## 21. Verify EventBridge-to-SNS Delivery After Remediation

### Step 1 — Send Another Custom Test Event

```bash
aws events put-events \
  --entries file://evidence/put-events-entry.json \
  --region "$AWS_REGION" \
  > evidence/put-events-remediated.json
```

### Step 2 — Verify Event Acceptance

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/put-events-remediated.json
```

Expected:

```text
true
```

### Step 3 — Refresh Metric Window

```bash
export METRIC_END=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

export METRIC_START=$(date -u -d '1 hour ago' \
  '+%Y-%m-%dT%H:%M:%SZ')
```

### Step 4 — Retrieve EventBridge Metrics

```bash
for METRIC in MatchedEvents Invocations FailedInvocations; do
  aws cloudwatch get-metric-statistics \
    --namespace AWS/Events \
    --metric-name "$METRIC" \
    --dimensions Name=RuleName,Value="$RULE_NAME" \
    --start-time "$METRIC_START" \
    --end-time "$METRIC_END" \
    --period 300 \
    --statistics Sum \
    --region "$AWS_REGION" \
    > "evidence/${METRIC}-after.json"
done
```

### Step 5 — Inspect Results

```bash
for METRIC in MatchedEvents Invocations FailedInvocations; do
  echo "=== $METRIC ==="
  jq '.Datapoints' "evidence/${METRIC}-after.json"
done
```

### Step 6 — Retrieve SNS Publication Metrics

```bash
aws cloudwatch get-metric-statistics \
  --namespace AWS/SNS \
  --metric-name NumberOfMessagesPublished \
  --dimensions Name=TopicName,Value="$TOPIC_NAME" \
  --start-time "$METRIC_START" \
  --end-time "$METRIC_END" \
  --period 300 \
  --statistics Sum \
  --region "$AWS_REGION" \
  > evidence/sns-messages-published.json
```

### Step 7 — Inspect SNS Metrics

```bash
jq '.Datapoints' \
  evidence/sns-messages-published.json
```

### Verification Limitations

Direct SNS publication can also increment the topic's publication metrics.

Therefore, SNS metrics alone may not identify which publisher produced a message.

Use isolated time windows and, where available, an actual confirmed subscriber receiving the custom test event for stronger evidence.

### Expected Remediation

After the corrected topic policy is applied, EventBridge should be authorized to publish to the lab topic.

A real matching test event followed by successful publication evidence verifies the delivery path more strongly than a policy check alone.

---

## 22. Optional Email Subscription Verification

### Step 1 — Configure an Address You Control

```bash
export LAB_EMAIL="YOUR_EMAIL_ADDRESS"
```

### Step 2 — Subscribe to the Topic

```bash
aws sns subscribe \
  --topic-arn "$TOPIC_ARN" \
  --protocol email \
  --notification-endpoint "$LAB_EMAIL" \
  --region "$AWS_REGION"
```

### Step 3 — Confirm Subscription

Open the confirmation email from AWS and confirm the subscription.

### Step 4 — Inspect Subscription Status

```bash
aws sns list-subscriptions-by-topic \
  --topic-arn "$TOPIC_ARN" \
  --region "$AWS_REGION" \
  > evidence/subscriptions.json
```

### Step 5 — Inspect Subscriptions

```bash
jq '.Subscriptions[] | {
  Protocol,
  Endpoint,
  SubscriptionArn
}' evidence/subscriptions.json
```

### Expected

A confirmed subscription has an actual subscription ARN rather than:

```text
PendingConfirmation
```

### Step 6 — Send Another EventBridge Test

```bash
aws events put-events \
  --entries file://evidence/put-events-entry.json \
  --region "$AWS_REGION" \
  > evidence/email-delivery-test.json
```

### Step 7 — Verify Event Acceptance

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/email-delivery-test.json
```

### Step 8 — Verify Email Receipt

Check the confirmed email endpoint for the message containing:

```text
INC-GD-009
```

and:

```text
lab09-delivery-test
```

### Important

A confirmed email received from the custom EventBridge test provides evidence for:

**EventBridge → SNS → Email subscription**

It does not independently establish that a real GuardDuty finding was published.

---

## 23. Restore the GuardDuty-Only EventBridge Pattern

The custom test source was added only to make the troubleshooting exercise repeatable.

Restore the actual integration pattern before testing GuardDuty findings.

### Step 1 — Reapply the GuardDuty-Only Pattern

```bash
aws events put-rule \
  --name "$RULE_NAME" \
  --event-pattern file://evidence/correct-pattern.json \
  --state ENABLED \
  --description "Lab 09 GuardDuty SNS routing verified" \
  --region "$AWS_REGION" \
  > evidence/rule-restored.json
```

### Step 2 — Retrieve the Final Rule

```bash
aws events describe-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/rule-final.json
```

### Step 3 — Inspect the Final Event Pattern

```bash
jq -r '.EventPattern | fromjson' \
  evidence/rule-final.json
```

### Step 4 — Verify Only the GuardDuty Source Remains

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

### Result

The diagnostic source has been removed.

The rule now targets only the intended GuardDuty finding type.

---

## 24. End-to-End GuardDuty Sample Finding Verification

### Step 1 — Generate One GuardDuty Sample Finding Type

```bash
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "$FINDING_TYPE" \
  --region "$AWS_REGION"
```

### Step 2 — Check Rule State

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

### Step 3 — Verify Target

```bash
aws events list-targets-by-rule \
  --rule "$RULE_NAME" \
  --region "$AWS_REGION" \
  > evidence/targets-final.json
```

```bash
jq -e \
  --arg arn "$TOPIC_ARN" '
  any(.Targets[]?; .Arn == $arn)
' evidence/targets-final.json
```

Expected:

```text
true
```

### Step 4 — Inspect Publication Metrics

Use the EventBridge and SNS metric commands from Section 21.

### Step 5 — Verify Optional Email

If the email subscription is confirmed, inspect the received message for the GuardDuty finding payload.

### GuardDuty Publishing Caveat

The same sample finding type may have been generated in an earlier lab.

GuardDuty may aggregate subsequent occurrences instead of immediately publishing a unique new finding event.

If no new event is observed, record the GuardDuty-specific delivery check as **not confirmed**, rather than assuming the integration is broken.

The custom test in Sections 16 and 21 provides an independent way to verify the EventBridge-to-SNS permission and delivery path.

---

## 25. Troubleshooting KMS-Encrypted SNS Topics

A second important production issue involves encrypted SNS topics.

If an SNS topic uses a customer-managed AWS KMS key, the key policy must authorize the appropriate EventBridge use of that key.

### Step 1 — Inspect SNS Encryption

```bash
aws sns get-topic-attributes \
  --topic-arn "$TOPIC_ARN" \
  --region "$AWS_REGION" \
  --query 'Attributes.KmsMasterKeyId' \
  --output text
```

### Step 2 — Understand the Required KMS Actions

```text
kms:GenerateDataKey*
kms:Decrypt
```

### Step 3 — Understand the Relevant Principal

```text
events.amazonaws.com
```

### Example KMS Statement

```json
{
  "Sid": "AllowEventBridgeToUseSNSKey",
  "Effect": "Allow",
  "Principal": {
    "Service": "events.amazonaws.com"
  },
  "Action": [
    "kms:GenerateDataKey*",
    "kms:Decrypt"
  ],
  "Resource": "*"
}
```

This is an illustrative statement for inclusion in an appropriately reviewed KMS key policy, not a complete key policy.

### Production Investigation

Check:

- SNS topic KMS key configuration.
- KMS key enabled state.
- EventBridge KMS permissions.
- Explicit denies.
- Unsupported key-policy conditions.
- Relevant CloudTrail KMS errors.

### Important

AWS documentation warns that `aws:SourceArn`, `aws:SourceAccount`, and `aws:SourceOrgID` conditions are not supported for EventBridge-to-encrypted-SNS-topic KMS authorization.

Do not apply generic KMS policy examples without checking the supported integration requirements.

### Lab Safety

Do not create or modify a KMS key for this exercise.

The core fault is SNS topic authorization, not encryption.

---

## 26. Production Troubleshooting and Security Considerations

### Troubleshooting Decision Matrix

| Observation | Likely Investigation Area |
|---|---|
| No GuardDuty finding | GuardDuty or detection |
| Pattern test false | Event pattern |
| EventBridge rule disabled | Rule configuration |
| SNS target missing | Target configuration |
| SNS publish denied | Topic policy |
| Encrypted topic fails | KMS authorization |
| Direct SNS publish succeeds | Topic accepts current caller |
| EventBridge invocation fails | Target permissions or availability |
| SNS publish succeeds but no email | Subscription or delivery |
| Subscription pending | Email confirmation |
| No new finding notification | Finding aggregation or publishing timing |

### Security Best Practices

**Least privilege:** Grant the minimum required SNS publishing permissions through an approved authorization model.

**Dedicated resources:** Use isolated test topics and EventBridge rules.

**Protect incident data:** GuardDuty findings may contain account IDs, IP addresses, resource IDs, and sensitive security context.

**Monitor failures:** Use CloudWatch metrics and appropriate alarms for production notification workflows.

**Review encryption:** Ensure customer-managed KMS keys permit supported publisher operations when required.

**Control subscriptions:** Use approved security distribution lists and confirmed endpoints.

**Avoid automated destructive actions:** Notification troubleshooting should not invoke production remediation workflows unexpectedly.

### Important

A healthy threat detection service does not guarantee a healthy notification system.

Reliable security operations require visibility into each delivery stage.

---

## 27. Incident Report and Final Verification

### Step 1 — Generate a Structured Incident Summary

```bash
jq -n \
  --arg incident "$INCIDENT_ID" \
  --arg region "$AWS_REGION" \
  --arg rule "$RULE_NAME" \
  --arg topic "$TOPIC_ARN" \
  --arg type "$FINDING_TYPE" '
{
  IncidentId: $incident,
  Scenario: "GuardDuty Findings Not Reaching SNS",
  Region: $region,
  EventBridgeRule: $rule,
  SNSTopic: $topic,
  FindingType: $type,
  RootCause: "SNS topic missing EventBridge sns:Publish permission",
  FaultInjected: true,
  EventPatternValidated: true,
  Remediation: "Added EventBridge topic-policy permission",
  EndToEndDelivery: "Requires positive verification evidence",
  ExistingGuardDutyDetectorModified: false
}' > evidence/incident-summary.json
```

### Step 2 — Inspect Incident Summary

```bash
jq . evidence/incident-summary.json
```

### Step 3 — Verify SNS Policy

```bash
jq -e '
  any(.Statement[];
    .Sid == "AllowEventBridgePublishGD09"
    and .Principal.Service == "events.amazonaws.com"
    and .Action == "sns:Publish"
  )
' evidence/topic-policy-verified.json
```

Expected:

```text
true
```

### Step 4 — Verify EventBridge Pattern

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

### Step 5 — Verify Target ARN

```bash
jq -e \
  --arg arn "$TOPIC_ARN" '
  any(.Targets[]?; .Arn == $arn)
' evidence/targets-final.json
```

Expected:

```text
true
```

### Step 6 — Verify GuardDuty Detector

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

### Step 7 — Create Human-Readable Incident Conclusion

```bash
cat > evidence/investigation-conclusion.txt <<'EOF'
Incident ID: INC-GD-009
Scenario: GuardDuty Findings Not Reaching SNS

Fault:
Missing EventBridge sns:Publish permission.

Investigation:
Verified GuardDuty detector.
Created an EventBridge rule.
Validated the GuardDuty event pattern.
Attached a dedicated SNS topic.
Inspected the SNS resource policy.
Created a custom EventBridge diagnostic event.
Reviewed EventBridge and SNS metrics.

Root Cause:
SNS topic resource policy misconfiguration.

Remediation:
Added EventBridge sns:Publish permission.

Verification:
Validated topic policy and EventBridge configuration.
Retested EventBridge-to-SNS delivery.
Restored the GuardDuty-only event pattern.

Note:
Actual subscriber delivery requires positive evidence.

Cleanup:
Remove only resources created for the lab.
Preserve the GuardDuty detector.
EOF
```

### Step 8 — Record Completion

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/investigation-completed.txt
```

### Final Verification Matrix

| Component | Expected |
|---|---|
| GuardDuty | ENABLED |
| EventBridge rule | ENABLED |
| Event pattern | Correct |
| Diagnostic event | Accepted |
| SNS topic | Exists |
| SNS permission | Corrected |
| Direct SNS test | Accepted |
| EventBridge-to-SNS | Verified when positive delivery evidence exists |
| Email subscription | Optional |
| GuardDuty-specific delivery | Verified separately |
| Root cause | Documented |
| Remediation | Applied |
| Production resources | Unmodified |

---

## 28. Cost Management and Thorough Cleanup

### Potential AWS Charges

| Resource | Cost Consideration |
|---|---|
| Existing GuardDuty | Existing monitoring charges |
| EventBridge | Applicable event-processing charges |
| SNS | Publish and delivery charges |
| CloudWatch | Monitoring charges where applicable |
| Customer-managed KMS | Not created |
| EC2 | Not created |
| EKS | Not created |
| Lambda | Not created |

### Step 1 — Save Resource References

```bash
cat > lab09-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export INCIDENT_ID="$INCIDENT_ID"
export RULE_NAME="$RULE_NAME"
export RULE_ARN="$RULE_ARN"
export TOPIC_NAME="$TOPIC_NAME"
export TOPIC_ARN="$TOPIC_ARN"
export TARGET_ID="$TARGET_ID"
export DETECTOR_ID="$DETECTOR_ID"
export FINDING_TYPE="$FINDING_TYPE"
EOF

chmod 600 lab09-resources.env
```

### Step 2 — Remove EventBridge Target

```bash
aws events remove-targets \
  --rule "$RULE_NAME" \
  --ids "$TARGET_ID" \
  --region "$AWS_REGION" \
  > evidence/remove-targets.json
```

### Step 3 — Verify Removal Request

```bash
jq -e '.FailedEntryCount == 0' \
  evidence/remove-targets.json
```

Expected:

```text
true
```

### Step 4 — Delete the Lab EventBridge Rule

```bash
aws events delete-rule \
  --name "$RULE_NAME" \
  --region "$AWS_REGION"
```

### Step 5 — Delete the Dedicated SNS Topic

```bash
aws sns delete-topic \
  --topic-arn "$TOPIC_ARN" \
  --region "$AWS_REGION"
```

Deleting this dedicated topic also removes its associated subscriptions.

Do not delete any shared SNS topic.

### Step 6 — Verify EventBridge Rule Removal

```bash
aws events list-rules \
  --name-prefix "$RULE_NAME" \
  --region "$AWS_REGION"
```

Confirm that the exact lab rule is absent.

### Step 7 — Verify SNS Topic Removal

```bash
aws sns list-topics \
  --region "$AWS_REGION" |
jq --arg arn "$TOPIC_ARN" '
  [.Topics[] | select(.TopicArn == $arn)]
'
```

Expected:

```json
[]
```

### Step 8 — Verify GuardDuty Remains Enabled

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
| Lab EventBridge rule | Deleted |
| Lab EventBridge target | Removed |
| Lab SNS topic | Deleted |
| Lab email subscriptions | Removed with topic |
| Existing SNS topics | Unchanged |
| Existing EventBridge rules | Unchanged |
| KMS keys | Unchanged |
| IAM policies | Unchanged |
| Private evidence | Retained locally |

### Important

The existing GuardDuty detector will be reused in Lab 10.

Do not delete it.

---

## 29. Interview Preparation and Repository Structure

### Interview Questions

**Q1. How does GuardDuty send findings to SNS?**

GuardDuty publishes findings to EventBridge. EventBridge rules route matching events to an SNS topic.

**Q2. What is the root cause in this lab?**

The SNS topic policy is missing the EventBridge publish permission.

**Q3. Which service principal is required?**

`events.amazonaws.com`.

**Q4. Which SNS permission is required?**

`sns:Publish`.

**Q5. What is the difference between Lab 08 and Lab 09?**

Lab 08 focuses on event-pattern matching failure. Lab 09 focuses on SNS target authorization failure.

**Q6. Why can a rule match but still fail to notify users?**

The SNS target may reject publication, or the subscription may not be working.

**Q7. How do you inspect an SNS policy?**

Use `aws sns get-topic-attributes` and inspect `Attributes.Policy`.

**Q8. How do you inspect EventBridge targets?**

Use `aws events list-targets-by-rule`.

**Q9. What does TestEventPattern verify?**

Whether a supplied event matches an event pattern.

**Q10. Does TestEventPattern publish to SNS?**

No.

**Q11. Why use a custom EventBridge test event?**

It lets engineers exercise the EventBridge target independently of GuardDuty's publishing schedule.

**Q12. Does PutEvents success prove SNS delivery?**

No. It only confirms that EventBridge accepted the event.

**Q13. What does MatchedEvents indicate?**

The number of events matched by a rule.

**Q14. What does FailedInvocations indicate?**

Permanently failed target invocation attempts.

**Q15. Why might direct SNS publishing succeed while EventBridge fails?**

The IAM identity running the CLI may be authorized while EventBridge lacks its own authorization.

**Q16. Why might SNS accept a message but email not arrive?**

The subscription may be unconfirmed, or endpoint delivery may fail.

**Q17. What is PendingConfirmation?**

An SNS subscription awaiting confirmation by its endpoint owner.

**Q18. What KMS permissions may EventBridge need for an encrypted SNS topic?**

`kms:GenerateDataKey*` and `kms:Decrypt`.

**Q19. Why should you not overwrite a production SNS policy?**

It could remove existing permissions and interrupt applications or security notifications.

**Q20. Why use a dedicated SNS topic for troubleshooting?**

To avoid impacting existing production resources.

**Q21. Why review GuardDuty publishing frequency?**

Updates to existing findings may be aggregated rather than immediately republished.

**Q22. What confirms EventBridge-to-SNS delivery?**

Positive target-delivery evidence, such as a matching message received by a confirmed subscription with supporting metrics.

**Q23. What is the importance of least privilege?**

It reduces the impact of credential misuse or excessive service permissions.

**Q24. What should cleanup preserve?**

The existing GuardDuty detector and all unrelated AWS resources.

**Q25. How would you explain this lab in a Cloud Security Engineer interview?**

I investigated a GuardDuty-to-SNS security notification failure using AWS CLI, EventBridge, SNS, CloudWatch metrics, and Linux.

First, I verified that the GuardDuty detector was enabled.

Then I created a dedicated SNS topic and an EventBridge rule with a valid GuardDuty finding pattern.

I deliberately omitted the EventBridge publish permission from the SNS topic policy.

I inspected the rule, target, and resource policy to identify why matching events could not reach SNS.

To make the troubleshooting repeatable, I used a temporary custom EventBridge test source and investigated the event delivery behavior.

After determining that the topic policy lacked `sns:Publish` permission for `events.amazonaws.com`, I corrected the policy.

I then tested SNS publishing and EventBridge-to-SNS delivery, reviewed relevant CloudWatch metrics, and explored subscription and KMS troubleshooting considerations.

Finally, I restored the GuardDuty-only event pattern, documented the investigation, and deleted only the temporary lab resources.

This lab demonstrated security alert pipeline troubleshooting, IAM resource-policy analysis, SNS authorization, EventBridge monitoring, and safe AWS incident response practices.

### Lab Directory

```text
09-guardduty-findings-not-reaching-sns/
│
├── README.md
├── .gitignore
├── lab09-resources.env
│
└── evidence/
    ├── aws-identity.json
    ├── detectors.json
    ├── detector-baseline.json
    ├── topic-created.json
    ├── topic-baseline.json
    ├── topic-policy-original.json
    ├── correct-pattern.json
    ├── rule-created.json
    ├── rule-baseline.json
    ├── test-event.json
    ├── pattern-test.json
    ├── target.json
    ├── put-targets.json
    ├── targets-baseline.json
    ├── topic-faulty.json
    ├── topic-policy-faulty.json
    ├── diagnostic-pattern.json
    ├── diagnostic-rule.json
    ├── put-events-entry.json
    ├── put-events-faulty.json
    ├── targets-investigation.json
    ├── matched-events-before.json
    ├── invocations-before.json
    ├── failed-invocations-before.json
    ├── topic-policy-backup.json
    ├── eventbridge-publish-statement.json
    ├── topic-policy-corrected.json
    ├── topic-remediated.json
    ├── topic-policy-verified.json
    ├── direct-publish.json
    ├── put-events-remediated.json
    ├── MatchedEvents-after.json
    ├── Invocations-after.json
    ├── FailedInvocations-after.json
    ├── sns-messages-published.json
    ├── subscriptions.json
    ├── email-delivery-test.json
    ├── rule-restored.json
    ├── rule-final.json
    ├── targets-final.json
    ├── detector-final.json
    ├── incident-summary.json
    ├── investigation-conclusion.txt
    ├── investigation-completed.txt
    └── remove-targets.json
```

Optional evidence files are generated only when their associated steps are completed.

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
│   └── README.md
│
├── 09-guardduty-findings-not-reaching-sns/
│   ├── README.md
│   └── .gitignore
│
└── 10-automated-finding-response-workflow/
```

### Recommended Public GitHub Directory

```text
09-guardduty-findings-not-reaching-sns/
├── README.md
└── .gitignore
```

### Skills Demonstrated

- Amazon GuardDuty.
- Amazon EventBridge.
- Amazon SNS.
- AWS security notification pipelines.
- SNS resource-based policies.
- EventBridge service permissions.
- Fault injection.
- Event pattern validation.
- Custom EventBridge events.
- CloudWatch metrics.
- SNS subscriptions.
- KMS encryption troubleshooting.
- Linux Bash and jq.
- Root cause analysis.
- Incident reporting.
- Safe remediation.
- AWS cleanup.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates how Cloud Security Engineers troubleshoot GuardDuty security notifications that are not reaching Amazon SNS.

We began by verifying the existing GuardDuty detector.

Next, we created a dedicated SNS topic and configured an EventBridge rule with the correct GuardDuty event pattern.

We deliberately omitted the required EventBridge permission from the SNS topic policy.

The EventBridge rule and SNS target were configured, but the topic did not explicitly authorize EventBridge publication.

We investigated the topic policy, rule configuration, and available EventBridge metrics.

We also created a temporary custom test event to investigate the delivery path without depending exclusively on GuardDuty sample-finding publication timing.

After identifying the missing permission, we added the appropriate SNS topic-policy statement and verified its configuration.

We tested SNS publishing and the EventBridge delivery path.

We also learned how subscription confirmation, endpoint delivery, and KMS encryption permissions can cause additional notification failures.

Finally, we restored the rule to match only GuardDuty finding events and documented the investigation.

The cleanup procedure removes the temporary SNS topic and EventBridge rule while preserving the existing GuardDuty detector.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-009 |
| Scenario | GuardDuty Findings Not Reaching SNS |
| Region | us-east-1 |
| GuardDuty Detector | ENABLED |
| EventBridge Rule | Created |
| Event Pattern | Validated |
| SNS Topic | Created |
| SNS Target | Attached |
| Fault | Missing publish permission |
| Root Cause | SNS topic policy |
| Diagnostic Event | Generated |
| Remediation | Publish permission added |
| Topic Policy | Verified |
| Direct SNS Test | Performed |
| EventBridge-to-SNS Delivery | Verified when observed |
| GuardDuty Finding Test | Performed |
| Email Subscription | Optional |
| KMS Investigation | Reviewed |
| Incident Report | Created |
| Lab Resources | Removed during cleanup |
| Existing GuardDuty Detector | Retained |
| Incident Status | Configuration remediation completed |

### Final Conclusion

GuardDuty security findings rely on downstream event-routing and notification systems to reach security responders.

A healthy GuardDuty detector and a correctly configured EventBridge rule do not guarantee that SNS will accept or deliver a message.

Engineers must examine SNS topic policies, target configuration, KMS permissions where applicable, publication metrics, and subscriber confirmation.

Successful troubleshooting requires verifying every layer of the security notification pipeline.

**Key Takeaway: Production security monitoring is effective only when threat detection, event routing, publishing authorization, and subscriber delivery all work together.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [Processing GuardDuty Findings with EventBridge](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)
- [GuardDuty EventBridge Event Schema](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-guardduty.html)
- [Troubleshooting Amazon EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-troubleshooting.html)
- [EventBridge Resource-Based Policies](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html)
- [AWS CLI — PutEvents](https://docs.aws.amazon.com/cli/latest/reference/events/put-events.html)
- [AWS CLI — TestEventPattern](https://docs.aws.amazon.com/cli/latest/reference/events/test-event-pattern.html)
- [Amazon SNS Topic Access Policies](https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html)
- [Amazon SNS Encryption and KMS](https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html)
- [SNS Subscriptions](https://docs.aws.amazon.com/sns/latest/dg/sns-create-subscribe-endpoint-to-topic.html)
- [GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [Amazon SNS Pricing](https://aws.amazon.com/sns/pricing/)
- [Amazon EventBridge Pricing](https://aws.amazon.com/eventbridge/pricing/)