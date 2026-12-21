# Lab 03 — Amazon GuardDuty Finding Investigation

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate an Amazon GuardDuty security finding using AWS CLI, Linux Bash, jq, AWS CloudTrail, and structured incident response techniques.

Amazon GuardDuty is a managed AWS threat detection service that continuously analyzes supported AWS activity and data sources to identify potentially malicious, suspicious, or unauthorized behavior.

When GuardDuty detects suspicious activity, it generates a security finding containing information about the activity, affected resources, severity, timestamps, network details, and other available evidence.

However, receiving a finding is only the beginning of a security investigation.

A Cloud Security Engineer must understand what the finding means, identify the affected resource, evaluate the severity, investigate supporting evidence, determine the potential impact, and recommend an appropriate response.

This lab simulates a production security investigation involving an Amazon EC2 instance associated with suspicious outbound TCP network activity.

The simulated GuardDuty finding type is:

`Backdoor:EC2/DenialOfService.Tcp`

This finding type indicates behavior consistent with an EC2 instance participating in a TCP denial-of-service attack.

In a production environment, this activity might suggest a compromised instance, malicious software, unauthorized processes, or unexpected network behavior.

For this lab, we use an **AWS-generated sample finding**, not a real attack.

We verify the GuardDuty detector, generate a sample finding, retrieve its JSON data, and investigate its severity, description, resource information, network connections, timestamps, and additional metadata.

We also investigate available CloudTrail records and explain why CloudTrail alone cannot validate every network-related security event.

After collecting the evidence, we prepare a structured incident summary, perform a root cause assessment, discuss appropriate production remediation, verify the investigation, and preserve the existing GuardDuty monitoring configuration.

**Primary Learning Outcome:** Develop practical skills for investigating GuardDuty security findings, evaluating severity, analyzing EC2 network indicators, correlating evidence, and producing professional cloud security incident reports.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-003` |
| Lab | 03 — GuardDuty Finding Investigation |
| Difficulty | Intermediate |
| Incident Category | Security Threat Investigation |
| Primary Service | Amazon GuardDuty |
| Supporting Services | EC2, CloudTrail, IAM, VPC |
| AWS Region | `us-east-1` |
| AWS Account | Authorized sandbox |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| GuardDuty Detector | Existing enabled detector |
| Finding Type | `Backdoor:EC2/DenialOfService.Tcp` |
| Default Severity | High |
| Resource Category | Amazon EC2 |
| Activity | Suspected TCP denial-of-service behavior |
| Finding Origin | AWS-generated sample |
| Detection Data | Simulated |
| Actual Attack Traffic | None |
| EC2 Instance Created | No |
| Investigation | Finding metadata, network indicators, timeline |
| Supporting Evidence | GuardDuty JSON, available CloudTrail records |
| Response | Investigation and recommended containment |
| Cleanup | Preserve detector and remove private local artifacts as needed |
| Confirmed Compromise | No |
| Incident Classification | Simulated security investigation |

### Simulated Incident Severity

**High — Security investigation required**

The finding is a High-severity example, but its severity does not establish that a real compromise occurred.

### Potential Business Impact of a Real Finding

- EC2 instance compromise.
- Unauthorized network activity.
- Possible malware or botnet participation.
- Excessive outbound network traffic.
- AWS resource abuse.
- Increased cloud costs.
- Service reputation damage.
- Security policy violations.
- Potential customer-facing service disruption.
- Incident containment and recovery costs.

### Expected Outcome

The engineer retrieves and analyzes the GuardDuty finding, identifies its reported characteristics, documents investigation limitations, and produces a structured incident assessment without modifying unrelated AWS resources.

---

## 02. Learning Objectives

This lab covers:

1. Amazon GuardDuty architecture.
2. Regional GuardDuty detectors.
3. GuardDuty finding types.
4. AWS-provided sample findings.
5. Security finding triage.
6. Severity classification.
7. `ListDetectors`.
8. `GetDetector`.
9. `CreateSampleFindings`.
10. `ListFindings`.
11. `GetFindings`.
12. GuardDuty JSON structure.
13. Finding identifiers.
14. Finding descriptions.
15. EC2 instance metadata.
16. Instance networking details.
17. VPC and subnet information.
18. Security group metadata.
19. Network connection actions.
20. IP address investigation.
21. Source and destination ports.
22. Finding timestamps.
23. Finding occurrence counts.
24. Archived finding status.
25. Sample finding identification.
26. CloudTrail evidence correlation.
27. Incident root cause assessment.
28. Controlled remediation planning.
29. Recovery and verification.
30. Cloud Security Engineering interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company operates production applications on Amazon EC2.

The Cloud Security Engineering team uses Amazon GuardDuty to monitor suspicious activity involving the AWS account and its resources.

One day, GuardDuty reports a finding involving potentially malicious EC2 network behavior.

The reported finding type is:

```text
Backdoor:EC2/DenialOfService.Tcp
```

The finding indicates behavior consistent with an EC2 instance generating outbound TCP traffic associated with a denial-of-service attack.

The incident response team assigns a Cloud Security Engineer to investigate.

### Questions the Engineer Must Answer

- What is the finding type?
- What does GuardDuty believe happened?
- How severe is the finding?
- Which AWS account and Region are involved?
- Which EC2 instance is affected?
- What network activity is described?
- Which IP addresses and ports appear?
- When was the activity first observed?
- When was it most recently observed?
- How many occurrences were aggregated?
- What additional evidence is available?
- Does the finding represent confirmed malicious activity?
- Should the instance be isolated?
- How can the security team verify remediation?

### Simulation Scope

This lab uses a synthetic finding created by AWS.

No real EC2 instance is launched, and no actual denial-of-service attack is generated.

The objective is to practice the investigation workflow rather than simulate unauthorized network traffic.

---

## 04. Production Security Investigation Architecture

```text
                       AWS ACCOUNT
                            |
                            v
                 Supported AWS Activity
                            |
                            v
                      GuardDuty
                            |
                            v
                   Security Finding
                            |
                            v
                    Finding Triage
                            |
           +----------------+----------------+
           |                |                |
           v                v                v
       Severity         Resource         Activity
       Analysis         Analysis         Analysis
           |                |                |
           +----------------+----------------+
                            |
                            v
                     Evidence Review
                            |
              +-------------+-------------+
              |                           |
              v                           v
          CloudTrail                Network Evidence
              |                           |
              +-------------+-------------+
                            |
                            v
                   Root Cause Assessment
                            |
                            v
                   Response Recommendation
                            |
                            v
                     Incident Report
```

### Main Components

| Component | Purpose |
|---|---|
| GuardDuty | Generates security findings |
| EC2 | Resource represented by the finding |
| VPC | Network context |
| CloudTrail | AWS API and administrative activity |
| AWS CLI | Investigation commands |
| jq | JSON analysis |
| Linux Bash | Automation and evidence collection |

### Important

GuardDuty provides security observations, but engineers must correlate additional evidence before confirming a compromise.

---

## 05. Simulated EC2 Threat Architecture

```text
                 Simulated EC2 Instance
                           |
                           v
                  Outbound TCP Traffic
                           |
                           v
                 Suspicious Network Pattern
                           |
                           v
                      GuardDuty
                           |
                           v
            Backdoor:EC2/DenialOfService.Tcp
                           |
                           v
                   High-Severity Finding
                           |
                           v
                  Security Investigation
```

### Expected Finding Characteristics

| Component | Expected Information |
|---|---|
| Finding category | EC2 |
| Activity | Suspicious TCP network behavior |
| Default severity | High |
| Resource | EC2 instance metadata |
| Network details | Available action metadata |
| Timestamps | First seen, last seen, created |
| Finding origin | Sample |
| Confirmed real compromise | No |

### Important

Any instance identifiers, IP addresses, or network events included in the AWS-generated sample are simulated.

They must not be treated as verified production resources.

---

## 06. Understanding GuardDuty Findings

A GuardDuty finding is a structured record describing potentially suspicious or malicious activity.

### Common Fields

| Field | Description |
|---|---|
| `Id` | Finding identifier |
| `Type` | Classification of suspicious activity |
| `Title` | Short finding description |
| `Description` | Explanation of observed behavior |
| `Severity` | Risk score |
| `AccountId` | AWS account |
| `Region` | AWS Region |
| `Resource` | Affected resource metadata |
| `Service` | Additional detection information |
| `CreatedAt` | Finding creation time |
| `UpdatedAt` | Last update time |

### Example Finding Structure

```json
{
  "Findings": [
    {
      "Id": "EXAMPLE_FINDING_ID",
      "Type": "Backdoor:EC2/DenialOfService.Tcp",
      "Severity": 8,
      "AccountId": "EXAMPLE_ACCOUNT_ID",
      "Region": "us-east-1",
      "Resource": {
        "ResourceType": "Instance"
      },
      "Service": {
        "Action": {},
        "AdditionalInfo": {}
      }
    }
  ]
}
```

This is a simplified illustration, not actual evidence from an AWS account.

### Production Lesson

Use the full finding JSON to understand the reported activity instead of making decisions based only on the title.

---

## 07. Understanding GuardDuty Severity

GuardDuty assigns a severity score to security findings.

| Severity Level | Score |
|---|---|
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 1.0–3.9 |

### Selected Finding

```text
Backdoor:EC2/DenialOfService.Tcp
```

Default severity:

```text
HIGH
```

### Severity Interpretation

**Critical:** Potentially severe security activity requiring urgent attention.

**High:** Significant potential security impact requiring priority investigation.

**Medium:** Suspicious activity requiring investigation.

**Low:** Lower-severity observations requiring appropriate review.

### Important

Severity indicates potential risk, not confirmed compromise.

A High-severity sample finding does not mean a real EC2 instance has been attacked.

---

## 08. Understanding the Finding Type

### Finding Type

```text
Backdoor:EC2/DenialOfService.Tcp
```

### Meaning

This finding describes activity consistent with an EC2 instance being used to participate in a TCP denial-of-service attack.

### Potential Real-World Explanations

- Compromised EC2 instance.
- Malicious processes.
- Malware or botnet participation.
- Unauthorized scripts.
- Unexpected application network behavior.
- Other suspicious outbound traffic.

### Investigation Requirements

Before confirming a cause, examine:

- Instance identity.
- Network traffic.
- Process activity.
- Application logs.
- Relevant CloudTrail records.
- Network flow evidence.
- Workload purpose.
- Resource ownership.
- Historical behavior.

### Important

A GuardDuty classification is the starting point for an investigation, not a complete forensic conclusion.

---

## 09. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- An enabled GuardDuty detector.

### Relevant Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings
guardduty:ListFindings
guardduty:GetFindings

cloudtrail:LookupEvents

ec2:DescribeInstances
ec2:DescribeSecurityGroups
```

EC2 read permissions are needed only for optional investigation of verified, real EC2 resources.

### Safety Rules

1. Use an authorized AWS account.
2. Verify the intended Region.
3. Reuse the detector from previous labs.
4. Do not disable GuardDuty.
5. Do not delete the detector.
6. Generate only AWS-provided sample findings.
7. Do not generate malicious traffic.
8. Do not launch unnecessary EC2 instances.
9. Do not isolate or terminate real resources during this lab.
10. Preserve evidence privately.
11. Distinguish simulated data from real observations.
12. Do not claim a real compromise without supporting evidence.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 03-guardduty-finding-investigation

cd 03-guardduty-finding-investigation

mkdir -p evidence
```

### Step 3 — Verify AWS CLI

```bash
aws --version
```

### Step 4 — Verify jq

```bash
jq --version
```

### Step 5 — Verify Identity

```bash
aws sts get-caller-identity
```

### Step 6 — Configure Region

```bash
export AWS_REGION="us-east-1"

export AWS_DEFAULT_REGION="$AWS_REGION"

export AWS_PAGER=""
```

### Step 7 — Retrieve Account ID

```bash
export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)
```

### Step 8 — Configure Finding Type

```bash
export SAMPLE_TYPE="Backdoor:EC2/DenialOfService.Tcp"
```

### Step 9 — Verify Environment

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"

echo "Sample Finding: $SAMPLE_TYPE"
```

### Step 10 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private incident evidence
evidence/

# Lab resource identifiers
lab03-resources.env

# Credentials and temporary files
.env
.env.*
*.pem
*.key
*.log
*.tmp
EOF
```

### Step 11 — Save Identity Evidence

```bash
aws sts get-caller-identity \
  > evidence/aws-identity.json
```

### Result

The WSL2 Ubuntu environment is ready for AWS GuardDuty finding investigation.

---

## 11. Verify GuardDuty Detector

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
    echo "STOP: No GuardDuty detector found"
    exit 1
  }
```

### Step 4 — Get Detector Configuration

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-baseline.json
```

### Step 5 — Inspect Detector Status

```bash
jq '{
  Status,
  CreatedAt,
  UpdatedAt,
  FindingPublishingFrequency
}' evidence/detector-baseline.json
```

### Step 6 — Verify Monitoring Enabled

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-baseline.json
```

Expected:

```text
true
```

### Important

Do not continue if the detector is disabled.

Use the authorized restoration procedure from Lab 01 before starting this investigation.

---

## 12. Generate the Simulated Security Finding

### Step 1 — Generate Sample

```bash
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "$SAMPLE_TYPE" \
  --region "$AWS_REGION"
```

### Step 2 — Record Investigation Start

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/investigation-start.txt
```

### Step 3 — Create Finding Filter

```bash
jq -n \
  --arg type "$SAMPLE_TYPE" \
  '{
    Criterion: {
      type: {
        Eq: [$type]
      }
    }
  }' > evidence/sample-finding-filter.json
```

### Step 4 — Inspect Filter

```bash
jq . evidence/sample-finding-filter.json
```

### Step 5 — Search Findings

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/sample-finding-filter.json \
  --region "$AWS_REGION" \
  > evidence/finding-search.json
```

### Step 6 — Inspect IDs

```bash
jq '.FindingIds' evidence/finding-search.json
```

If no finding is immediately visible, repeat the query after the sample becomes available.

### Step 7 — Extract Finding ID

```bash
export FINDING_ID=$(jq -r \
  '.FindingIds[0] // empty' \
  evidence/finding-search.json)
```

### Step 8 — Verify ID

```bash
test -n "$FINDING_ID" \
  || {
    echo "STOP: Sample finding not yet available"
    exit 1
  }
```

### Result

An AWS-generated sample GuardDuty finding is available for investigation.

---

## 13. Retrieve and Validate Finding JSON

### Step 1 — Get Finding Details

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-raw.json
```

### Step 2 — Inspect Full Finding

```bash
jq '.Findings[0]' evidence/finding-raw.json
```

### Step 3 — Extract Important Metadata

```bash
jq '.Findings[0] | {
  Id,
  Type,
  Title,
  Description,
  Severity,
  AccountId,
  Region,
  CreatedAt,
  UpdatedAt
}' evidence/finding-raw.json
```

### Step 4 — Verify Finding Type

```bash
jq -e \
  --arg type "$SAMPLE_TYPE" '
  .Findings | any(.Type == $type)
' evidence/finding-raw.json
```

Expected:

```text
true
```

### Step 5 — Verify Account and Region

```bash
jq -e \
  --arg account "$ACCOUNT_ID" \
  --arg region "$AWS_REGION" '
  .Findings[0].AccountId == $account
  and .Findings[0].Region == $region
' evidence/finding-raw.json
```

Expected:

```text
true
```

### Investigation Result

The finding belongs to the expected AWS account and Region and matches the selected finding type.

---

## 14. Identify the Finding as a Sample

### Objective

Confirm that the GuardDuty finding is synthetic.

AWS-generated sample findings contain a sample indicator in their additional information.

### Step 1 — Inspect AdditionalInfo

```bash
jq '.Findings[0].Service.AdditionalInfo' \
  evidence/finding-raw.json
```

### Step 2 — Decode the JSON-Encoded Value

```bash
jq '
  .Findings[0].Service.AdditionalInfo.Value
  | if type == "string" then
      (try fromjson catch {})
    else
      . // {}
    end
' evidence/finding-raw.json \
  > evidence/additional-info.json
```

### Step 3 — Inspect Sample Indicator

```bash
jq '.sample' evidence/additional-info.json
```

Expected:

```text
true
```

### Step 4 — Verify Sample Status

```bash
jq -e '.sample == true' \
  evidence/additional-info.json \
  && echo "SYNTHETIC GUARDDUTY FINDING CONFIRMED"
```

### Important

If the sample indicator is absent, inspect the complete finding before drawing conclusions.

This lab should not be used to classify unrelated real findings as simulated.

### Security Lesson

A real security report must distinguish test events from genuine threat detections.

---

## 15. Analyze Finding Severity

### Step 1 — Extract Severity

```bash
export SEVERITY=$(jq -r \
  '.Findings[0].Severity' \
  evidence/finding-raw.json)
```

### Step 2 — Display Severity

```bash
echo "$SEVERITY"
```

### Step 3 — Classify Severity

```bash
jq -r '
  .Findings[0].Severity as $s |
  if $s >= 9 then "CRITICAL"
  elif $s >= 7 then "HIGH"
  elif $s >= 4 then "MEDIUM"
  else "LOW"
  end
' evidence/finding-raw.json
```

Expected classification for the selected sample type:

```text
HIGH
```

### Step 4 — Save Severity Evidence

```bash
jq '{
  FindingId: .Findings[0].Id,
  FindingType: .Findings[0].Type,
  Severity: .Findings[0].Severity
}' evidence/finding-raw.json \
  > evidence/severity-analysis.json
```

### Production Interpretation

A genuine High-severity finding should receive priority investigation according to the organization's incident response policy.

However, severity should be evaluated alongside resource criticality, available evidence, and operational context.

---

## 16. Identify the Affected EC2 Resource

### Step 1 — Inspect Resource Metadata

```bash
jq '.Findings[0].Resource' \
  evidence/finding-raw.json
```

### Step 2 — Extract Instance Information

```bash
jq '.Findings[0].Resource | {
  ResourceType,
  InstanceId: .InstanceDetails.InstanceId,
  InstanceType: .InstanceDetails.InstanceType,
  ImageId: .InstanceDetails.ImageId,
  LaunchTime: .InstanceDetails.LaunchTime,
  AvailabilityZone: .InstanceDetails.AvailabilityZone,
  VpcId: .InstanceDetails.NetworkInterfaces[0].VpcId,
  SubnetId: .InstanceDetails.NetworkInterfaces[0].SubnetId
}' evidence/finding-raw.json
```

### Step 3 — Extract Instance ID

```bash
export INSTANCE_ID=$(jq -r \
  '.Findings[0].Resource.InstanceDetails.InstanceId // empty' \
  evidence/finding-raw.json)
```

### Step 4 — Display Instance ID

```bash
echo "$INSTANCE_ID"
```

### Step 5 — Inspect Network Interfaces

```bash
jq '.Findings[0].Resource.InstanceDetails.NetworkInterfaces' \
  evidence/finding-raw.json
```

### Step 6 — Inspect Security Groups

```bash
jq -r '
  .Findings[0].Resource.InstanceDetails
  .NetworkInterfaces[]?
  .SecurityGroups[]?
  | .GroupId
' evidence/finding-raw.json
```

### Step 7 — Save Resource Investigation

```bash
jq '.Findings[0].Resource' \
  evidence/finding-raw.json \
  > evidence/resource-investigation.json
```

### Important

The instance and network metadata belong to the synthetic finding.

Do not assume that the sample instance exists in the actual AWS account.

---

## 17. Analyze Network Activity

### Step 1 — Inspect the Action

```bash
jq '.Findings[0].Service.Action' \
  evidence/finding-raw.json
```

### Step 2 — Inspect Action Type

```bash
jq -r '.Findings[0].Service.Action.ActionType' \
  evidence/finding-raw.json
```

### Step 3 — Extract Network Connection Details

```bash
jq '
  .Findings[0].Service.Action.NetworkConnectionAction
  | {
      ConnectionDirection,
      Protocol,
      Blocked,
      LocalPortDetails,
      RemotePortDetails,
      RemoteIpDetails
    }
' evidence/finding-raw.json \
  > evidence/network-investigation.json
```

### Step 4 — Display Network Evidence

```bash
jq . evidence/network-investigation.json
```

### Step 5 — Extract Network Indicators

```bash
jq -r '
  .Findings[0].Service.Action.NetworkConnectionAction as $n |
  "Direction: \($n.ConnectionDirection // "unknown")",
  "Protocol: \($n.Protocol // "unknown")",
  "Local port: \($n.LocalPortDetails.Port // "unknown")",
  "Remote IP: \($n.RemoteIpDetails.IpAddressV4 // "unknown")",
  "Remote port: \($n.RemotePortDetails.Port // "unknown")",
  "Blocked: \($n.Blocked // "unknown")"
' evidence/finding-raw.json
```

### Field Interpretation

| Field | Meaning |
|---|---|
| ConnectionDirection | Traffic direction |
| Protocol | Network protocol |
| LocalPortDetails | Local endpoint |
| RemoteIpDetails | Remote endpoint |
| RemotePortDetails | Remote endpoint port |
| Blocked | Whether relevant activity was blocked |

### Production Investigation Questions

- Is the traffic inbound or outbound?
- Which remote IP address was involved?
- Is the protocol expected?
- Is the destination port commonly used by the workload?
- Is outbound traffic unusually high?
- Is the instance exposed to the public internet?
- Does the workload owner recognize the activity?

### Important

IP addresses and ports alone do not prove compromise.

They must be correlated with additional evidence.

---

## 18. Analyze the Incident Timeline

### Step 1 — Inspect Timestamps

```bash
jq '.Findings[0] | {
  CreatedAt,
  UpdatedAt,
  FirstSeen: .Service.EventFirstSeen,
  LastSeen: .Service.EventLastSeen,
  Count: .Service.Count
}' evidence/finding-raw.json
```

### Step 2 — Save Timeline Evidence

```bash
jq '{
  CreatedAt: .Findings[0].CreatedAt,
  UpdatedAt: .Findings[0].UpdatedAt,
  EventFirstSeen: .Findings[0].Service.EventFirstSeen,
  EventLastSeen: .Findings[0].Service.EventLastSeen,
  Count: .Findings[0].Service.Count
}' evidence/finding-raw.json \
  > evidence/incident-timeline.json
```

### Important Fields

| Field | Description |
|---|---|
| CreatedAt | Finding creation time |
| UpdatedAt | Last finding update |
| EventFirstSeen | Earliest observed activity |
| EventLastSeen | Most recent observed activity |
| Count | Aggregated occurrences |

### Why Timestamps Matter

A finding observed repeatedly over a longer period may require a different investigation approach from a single isolated event.

Engineers should consider activity frequency, affected services, and the criticality of the resource.

### Important

Sample timestamps are simulated finding metadata.

They do not correspond to real denial-of-service activity in this lab.

---

## 19. Inspect Additional Finding Evidence

### Step 1 — Inspect Service Metadata

```bash
jq '.Findings[0].Service' \
  evidence/finding-raw.json
```

### Step 2 — Check Archived Status

```bash
jq -r '.Findings[0].Service.Archived' \
  evidence/finding-raw.json
```

### Step 3 — Inspect Evidence

```bash
jq '.Findings[0].Service.Evidence // {}' \
  evidence/finding-raw.json
```

### Step 4 — Inspect Additional Information

```bash
jq '.Findings[0].Service.AdditionalInfo' \
  evidence/finding-raw.json
```

### Step 5 — Save Service Metadata

```bash
jq '.Findings[0].Service' \
  evidence/finding-raw.json \
  > evidence/service-investigation.json
```

### Investigation Notes

Depending on the finding type, GuardDuty may include:

- Network action details.
- IP metadata.
- Resource information.
- Threat intelligence references.
- Additional service attributes.
- Occurrence counters.
- Finding archival information.

Not every GuardDuty finding contains every field.

---

## 20. Investigate CloudTrail Evidence

### Objective

Investigate AWS API activity that might provide additional context for the reported resource.

### Important Limitation

CloudTrail management events primarily record AWS API activity.

They do not capture every network packet or TCP connection.

Therefore, CloudTrail alone cannot prove a denial-of-service event occurred.

### Step 1 — Query EC2 API Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventSource,AttributeValue=ec2.amazonaws.com \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/ec2-cloudtrail-events.json
```

### Step 2 — Inspect Event Metadata

```bash
jq '.Events[] | {
  EventTime,
  EventName,
  Username,
  EventId
}' evidence/ec2-cloudtrail-events.json
```

### Step 3 — Inspect Full CloudTrail Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/ec2-cloudtrail-events.json |
jq -c '{
  eventTime,
  eventName,
  userIdentity: .userIdentity.arn,
  sourceIPAddress,
  requestParameters
}'
```

### Step 4 — Search for Instance References

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/ec2-cloudtrail-events.json |
jq -c --arg instance "$INSTANCE_ID" \
  'select(tostring | contains($instance))'
```

### Important

Because this finding is synthetic, it is normal for no corresponding EC2 administration events to exist.

### Production Evidence Sources

| Evidence Source | Purpose |
|---|---|
| GuardDuty | Detection details |
| CloudTrail | AWS API activity |
| VPC Flow Logs | Network flow information |
| CloudWatch | Workload and system logs |
| Systems Manager | Authorized instance investigation |
| EC2 Describe APIs | Current resource configuration |
| Firewall logs | Additional network activity |

### Security Lesson

Different AWS telemetry sources answer different investigation questions.

---

## 21. Verify Real Resource Metadata Safely

### Production Scenario

When investigating a genuine EC2 finding, the engineer should verify the reported resource.

### Example — Describe Instance

```bash
aws ec2 describe-instances \
  --instance-ids REAL_INSTANCE_ID \
  --region "$AWS_REGION"
```

### Example — Describe Security Group

```bash
aws ec2 describe-security-groups \
  --group-ids REAL_SECURITY_GROUP_ID \
  --region "$AWS_REGION"
```

### Investigation Checklist

- Verify the instance exists.
- Check the running state.
- Identify its VPC and subnet.
- Review security groups.
- Inspect attached IAM roles.
- Identify the workload owner.
- Review available network evidence.
- Correlate administrative changes.
- Determine whether activity is expected.

### Important

Replace the placeholders with verified real resource identifiers only when investigating authorized infrastructure.

Do not attempt to modify or contain the fictional instance represented by an AWS sample finding.

---

## 22. Create a Structured Incident Summary

### Objective

Produce a JSON summary that could support a security incident report.

### Step 1 — Generate Summary

```bash
jq '
  .Findings[0] |
  {
    IncidentId: "INC-GD-003",
    FindingId: .Id,
    FindingType: .Type,
    Title: .Title,
    Description: .Description,
    Severity: .Severity,
    AccountId: .AccountId,
    Region: .Region,
    ResourceType: .Resource.ResourceType,
    InstanceId: .Resource.InstanceDetails.InstanceId,
    ActionType: .Service.Action.ActionType,
    FirstSeen: .Service.EventFirstSeen,
    LastSeen: .Service.EventLastSeen,
    OccurrenceCount: .Service.Count,
    Archived: .Service.Archived,
    Classification: "AWS-generated sample finding",
    ConfirmedCompromise: false
  }
' evidence/finding-raw.json \
  > evidence/incident-summary.json
```

### Step 2 — Inspect Summary

```bash
jq . evidence/incident-summary.json
```

### Step 3 — Verify Required Fields

```bash
jq -e \
  --arg type "$SAMPLE_TYPE" '
  .FindingType == $type
  and .FindingId != null
  and .Severity != null
  and .Region == "us-east-1"
' evidence/incident-summary.json
```

Expected:

```text
true
```

### Step 4 — Save the Investigation Summary

Keep the generated file in the private evidence directory.

### Important

The summary explicitly labels the incident as synthetic and does not claim a confirmed compromise.

---

## 23. Root Cause Analysis — Five Whys

### Why 1 — Why was a security finding generated?

The AWS GuardDuty sample-generation API created a synthetic finding representing suspicious EC2 network activity.

### Why 2 — Why is this activity considered suspicious?

The selected finding type represents network behavior consistent with an EC2 instance participating in a TCP denial-of-service attack.

### Why 3 — What might cause this behavior in a real environment?

Possible causes include malware, unauthorized processes, instance compromise, or other unexpected workload activity.

### Why 4 — Can the exact underlying cause be determined from this lab?

No.

The finding is synthetic, and no real EC2 instance or corresponding malicious traffic was created.

### Why 5 — What evidence would be needed in production?

A real investigation would require verified resource identity, available network telemetry, workload logs, process information, administrative event history, and relevant security context.

### Root Cause Assessment

| Question | Conclusion |
|---|---|
| Why did the sample appear? | CreateSampleFindings |
| Is an actual attack confirmed? | No |
| Is malware confirmed? | No |
| Is an EC2 compromise confirmed? | No |
| Can severity be analyzed? | Yes |
| Can finding metadata be analyzed? | Yes |
| Can production remediation be planned? | Yes |
| Should infrastructure be changed? | No, not for this synthetic sample |

### Important

The root cause of the sample's existence is known.

The root cause of a hypothetical real compromise cannot be determined without genuine supporting evidence.

---

## 24. Production Remediation and Containment Plan

### Production Scenario

If the same finding appeared as a genuine High-severity incident involving a verified EC2 instance, the security team would investigate whether containment was necessary.

### Step 1 — Validate the Finding

Confirm the finding is not synthetic and identify the affected account, Region, and resource.

### Step 2 — Assess Severity and Business Impact

Determine the workload's criticality and whether suspicious activity is continuing.

### Step 3 — Preserve Evidence

Collect relevant finding details, logs, resource metadata, and available network information.

### Step 4 — Investigate Resource Behavior

Examine network connections, running processes, recent administrative activity, and workload configuration.

### Step 5 — Identify Potential Compromise

Determine whether suspicious software, unauthorized access, or abnormal workload behavior is present.

### Step 6 — Apply Approved Containment

If justified and authorized, restrict the instance's network communication using a controlled incident response procedure.

### Step 7 — Review IAM Permissions

Investigate the EC2 instance profile and any potentially exposed credentials.

### Step 8 — Remediate

Remove the source of compromise, rebuild from trusted images, or restore a clean workload when required.

### Step 9 — Verify

Confirm suspicious behavior has stopped and required business services are healthy.

### Step 10 — Document

Record evidence, actions, timeline, lessons learned, and follow-up improvements.

### Important

Do not terminate EC2 instances, disable IAM credentials, or change production network policies automatically based only on finding severity.

### Lab Outcome

No actual containment is performed because the finding is synthetic.

---

## 25. Final Verification

### Step 1 — Verify Detector Remains Enabled

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-final.json
```

### Step 2 — Verify Detector Status

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-final.json
```

Expected:

```text
true
```

### Step 3 — Retrieve Finding Again

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-final.json
```

### Step 4 — Verify Finding Identity

```bash
jq -e \
  --arg id "$FINDING_ID" \
  --arg type "$SAMPLE_TYPE" '
  .Findings | any(
    .Id == $id
    and .Type == $type
  )
' evidence/finding-final.json
```

Expected:

```text
true
```

### Step 5 — Verify Incident Classification

```bash
jq -e '
  .Classification == "AWS-generated sample finding"
  and .ConfirmedCompromise == false
' evidence/incident-summary.json
```

Expected:

```text
true
```

### Step 6 — Record Investigation Completion

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/investigation-completed.txt
```

### Verification Matrix

| Component | Expected |
|---|---|
| GuardDuty detector | ENABLED |
| Finding | Retrieved |
| Finding type | Correct |
| Severity | Analyzed |
| Resource metadata | Investigated |
| Network activity | Investigated |
| Timeline | Documented |
| CloudTrail | Reviewed |
| Incident summary | Generated |
| Real compromise | Not established |
| Infrastructure changes | None |

### Verification Conclusion

The sample finding has been successfully investigated and documented without modifying the existing AWS security configuration.

---

## 26. Cloud Security Engineering Considerations

### Finding Validation

Determine whether the finding is synthetic or represents actual observed activity.

### Severity Prioritization

Use severity as a guide while considering business context and available evidence.

### Resource Identification

Verify the correct AWS account, Region, and affected resource.

### Network Investigation

Review the reported traffic characteristics and correlate them with actual network telemetry when available.

### CloudTrail Correlation

Use CloudTrail to investigate relevant administrative and API activity, while recognizing that it does not provide complete network visibility.

### Evidence Preservation

Retain appropriate logs and records in a secure location.

### Least-Privilege Response

Avoid broad IAM or network policy changes unless justified.

### Controlled Containment

Use approved procedures for isolating potentially compromised workloads.

### Documentation

Record the investigation's findings, uncertainties, and recommended next steps.

### Security Controls Matrix

| Control | Purpose |
|---|---|
| GuardDuty | Threat detection |
| CloudTrail | AWS API auditing |
| VPC Flow Logs | Network flow analysis |
| CloudWatch | Workload log analysis |
| IAM least privilege | Reduce credential exposure |
| Systems Manager | Authorized host investigation |
| Incident runbooks | Standardize response |
| Evidence retention | Support investigation |
| Security reviews | Improve response quality |

---

## 27. Cost Management and Safe Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Existing GuardDuty detector | Ongoing monitoring charges |
| GuardDuty protection plans | Usage-based charges |
| CloudTrail | Applicable logging charges |
| EC2 infrastructure | None created |
| Additional VPC resources | None created |
| EKS resources | None created |

### Step 1 — Inspect Detector Features

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query 'Features[*].[Name,Status]' \
  --output table
```

### Step 2 — Save Lab Variables

```bash
cat > lab03-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export DETECTOR_ID="$DETECTOR_ID"
export FINDING_ID="$FINDING_ID"
export SAMPLE_TYPE="$SAMPLE_TYPE"
EOF

chmod 600 lab03-resources.env
```

### Step 3 — Restore Variables If Needed

```bash
source lab03-resources.env
```

### Step 4 — Verify GuardDuty Remains Enabled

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

### Step 5 — Preserve Existing Resources

This lab does not:

- Delete the GuardDuty detector.
- Disable GuardDuty monitoring.
- Modify protection plans.
- Launch an EC2 instance.
- Change security groups.
- Modify IAM policies.
- Create suppression rules.
- Terminate compute resources.

### Step 6 — Keep Evidence Private

The `.gitignore` excludes:

```text
evidence/
lab03-resources.env
```

### Cleanup Matrix

| Resource | Expected |
|---|---|
| GuardDuty detector | Retained |
| Detector status | ENABLED |
| Sample finding | Available for training |
| IAM configuration | Unchanged |
| EC2 instances | None created |
| Network infrastructure | None created |
| Local evidence | Private |
| Public GitHub | README and .gitignore only |

### Important

Because this lab reuses an existing detector, do not delete it during cleanup.

---

## 28. Interview Preparation — Questions and Answers

### Q1. What is an Amazon GuardDuty finding?

A structured security observation describing potentially suspicious or malicious activity involving AWS resources.

### Q2. What is the first step in investigating a finding?

Verify the AWS account, Region, finding type, severity, and whether the finding is synthetic or real.

### Q3. What does Backdoor:EC2/DenialOfService.Tcp indicate?

It represents behavior consistent with an EC2 instance participating in a TCP denial-of-service attack.

### Q4. What is the default severity of this finding type?

High.

### Q5. Does a High-severity finding automatically prove compromise?

No. It indicates potential risk requiring investigation.

### Q6. What does the Resource field contain?

Metadata about the AWS resource associated with the finding.

### Q7. What does Service.Action contain?

Information describing the activity that caused GuardDuty to generate the finding.

### Q8. What is NetworkConnectionAction?

A structure containing network activity details such as protocol, connection direction, IP information, and port information.

### Q9. What does ConnectionDirection indicate?

Whether the reported network connection was inbound or outbound.

### Q10. Why investigate a remote IP address?

To understand the external endpoint involved in the reported activity.

### Q11. Can IP information alone confirm compromise?

No. Additional evidence is required.

### Q12. What is the difference between CreatedAt and EventFirstSeen?

CreatedAt indicates when the finding was created. EventFirstSeen indicates the earliest reported occurrence of the associated activity.

### Q13. What does Service.Count represent?

The number of aggregated occurrences associated with a finding.

### Q14. How do you identify a sample finding?

Inspect the finding's additional information for the sample indicator.

### Q15. Does a sample finding represent an actual attack?

No. It is generated for testing and investigation practice.

### Q16. How can CloudTrail support a GuardDuty investigation?

It can provide related AWS API and resource-management activity.

### Q17. Can CloudTrail prove a TCP denial-of-service attack occurred?

Not by itself. Actual network evidence is needed.

### Q18. What AWS service can provide network flow information?

VPC Flow Logs, when enabled and available.

### Q19. How would you investigate a real suspicious EC2 instance?

Verify the resource, review networking and system evidence, correlate administrative events, and determine whether containment is required.

### Q20. Should you automatically terminate a suspicious EC2 instance?

No. Consider authorization, evidence preservation, incident severity, and business impact.

### Q21. What is the purpose of a finding timeline?

To understand when suspicious activity began, when it was last observed, and whether it continued.

### Q22. Why preserve GuardDuty finding JSON?

It provides structured evidence that supports analysis, documentation, and incident review.

### Q23. What is root cause analysis?

The process of identifying the underlying cause of an incident using available evidence.

### Q24. Can a sample finding establish the root cause of a real compromise?

No. It contains simulated activity rather than evidence of a real compromised resource.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I investigated an Amazon GuardDuty security finding using AWS CLI and Linux.

First, I verified the AWS account, Region, and enabled GuardDuty detector.

I generated an AWS-provided sample finding representing suspicious EC2 TCP network activity.

Next, I retrieved the finding's JSON data and investigated its type, title, description, severity, resource metadata, network connection details, and timestamps.

I examined the reported instance information, IP addresses, ports, and occurrence count.

I confirmed that the finding was synthetic and did not represent an actual compromised EC2 instance.

I also reviewed available CloudTrail evidence and learned that CloudTrail API activity alone cannot verify every network-related incident.

After gathering the evidence, I prepared a structured incident summary, performed a root cause assessment, and documented appropriate containment and remediation considerations for a genuine production incident.

Finally, I verified that the GuardDuty detector remained enabled and that no unnecessary infrastructure changes were made.

This lab demonstrated security finding investigation, EC2 threat analysis, evidence correlation, incident documentation, and cloud security response planning.

---

## 29. Evidence and Repository Structure

### Lab Folder

```text
03-guardduty-finding-investigation/
│
├── README.md
├── .gitignore
├── lab03-resources.env
│
└── evidence/
    ├── aws-identity.json
    ├── detectors.json
    ├── detector-baseline.json
    ├── investigation-start.txt
    ├── sample-finding-filter.json
    ├── finding-search.json
    ├── finding-raw.json
    ├── additional-info.json
    ├── severity-analysis.json
    ├── resource-investigation.json
    ├── network-investigation.json
    ├── incident-timeline.json
    ├── service-investigation.json
    ├── ec2-cloudtrail-events.json
    ├── incident-summary.json
    ├── detector-final.json
    ├── finding-final.json
    └── investigation-completed.txt
```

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
│   ├── README.md
│   └── .gitignore
│
├── 04-suspicious-ec2-network-activity/
├── 05-suspicious-iam-credential-activity/
├── 06-s3-protection-finding-investigation/
├── 07-eks-runtime-finding-investigation/
├── 08-guardduty-to-eventbridge-failure/
├── 09-guardduty-findings-not-reaching-sns/
└── 10-automated-finding-response-workflow/
```

### Recommended Public GitHub Folder

```text
03-guardduty-finding-investigation/
├── README.md
└── .gitignore
```

### Skills Demonstrated

- Amazon GuardDuty investigation.
- Finding type analysis.
- Severity classification.
- EC2 resource investigation.
- VPC and subnet metadata.
- Security group analysis.
- Network connection investigation.
- IP and port analysis.
- Finding timeline analysis.
- CloudTrail evidence review.
- JSON investigation with jq.
- AWS CLI troubleshooting.
- Linux Bash.
- Root cause assessment.
- Security incident reporting.
- Production containment planning.
- Safe cleanup.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates how Cloud Security Engineers investigate suspicious activity reported by Amazon GuardDuty.

We established a healthy GuardDuty detector baseline and generated a safe sample finding representing suspicious EC2 TCP network behavior.

We retrieved the finding's JSON data and analyzed its severity, resource information, network indicators, and timestamps.

We verified the sample classification to avoid treating synthetic data as evidence of a genuine attack.

We also examined available CloudTrail records and discussed why additional network telemetry is necessary for a real network-related incident.

After the investigation, we created a structured incident summary and assessed what further evidence would be required to determine the root cause of a real compromise.

We documented appropriate remediation and containment considerations without changing the underlying AWS infrastructure.

Finally, we confirmed that GuardDuty monitoring remained enabled and that the investigation was completed safely.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-003 |
| Scenario | GuardDuty Finding Investigation |
| Region | us-east-1 |
| Detector | Existing enabled detector |
| Finding Type | Backdoor:EC2/DenialOfService.Tcp |
| Severity | High |
| Finding Origin | AWS sample |
| Resource Type | Simulated EC2 instance |
| Network Activity | Simulated TCP activity |
| Finding JSON | Retrieved |
| Severity Analysis | Completed |
| Resource Investigation | Completed |
| Network Investigation | Completed |
| Timeline Analysis | Completed |
| CloudTrail Correlation | Reviewed |
| Root Cause Assessment | Documented |
| Real Compromise | Not established |
| Remediation Plan | Documented |
| Detector Configuration | Unchanged |
| Cleanup | Existing detector retained |
| Incident Status | Investigation completed |

### Final Conclusion

Amazon GuardDuty findings provide valuable information for cloud threat detection and security operations.

However, a finding is not automatically proof of compromise.

A Cloud Security Engineer must verify the finding, evaluate its severity, identify the affected resource, analyze the reported activity, correlate relevant evidence, and recommend an appropriate response.

**Key Takeaway: GuardDuty findings are starting points for security investigations. Reliable incident response requires evidence validation, resource analysis, severity assessment, timeline correlation, and controlled remediation.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [GuardDuty Finding Details](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-summary.html)
- [GuardDuty Finding Format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)
- [GuardDuty Severity Levels](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html)
- [GuardDuty EC2 Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html)
- [Generating Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [AWS CLI — CreateSampleFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/create-sample-findings.html)
- [AWS CLI — ListFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-findings.html)
- [AWS CLI — GetFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-findings.html)
- [AWS CLI — GetDetector](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-detector.html)
- [AWS CloudTrail Event History](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Amazon VPC Flow Logs](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html)
- [Amazon GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)