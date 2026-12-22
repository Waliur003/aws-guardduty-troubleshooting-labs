# Lab 04 — Amazon GuardDuty Suspicious EC2 Network Activity

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate suspicious Amazon EC2 network activity using Amazon GuardDuty, AWS CLI, Linux Bash, jq, VPC Flow Log analysis, and AWS CloudTrail.

Amazon GuardDuty is an AWS threat detection service that analyzes supported AWS activity and data sources to identify potentially malicious, suspicious, or unauthorized behavior.

One important responsibility of a Cloud Security Engineer is investigating unusual network activity involving EC2 instances.

A compromised EC2 instance may communicate with malicious infrastructure, send unauthorized outbound traffic, participate in distributed denial-of-service attacks, or perform other activities that violate an organization's security policies.

GuardDuty can generate findings describing these suspicious behaviors.

In this lab, we investigate the following GuardDuty finding type:

`Backdoor:EC2/DenialOfService.Tcp`

This finding indicates activity consistent with an EC2 instance participating in a TCP denial-of-service attack.

The finding has a default severity of **High**.

We generate an AWS-provided sample finding, retrieve its JSON details, identify the reported EC2 resource, analyze network connections, inspect security group metadata, and review the finding timeline.

Next, we investigate VPC Flow Logs, which record network flow metadata.

To avoid creating unnecessary EC2 resources or sending suspicious network traffic, we analyze a separate synthetic VPC Flow Log dataset using Linux commands.

We calculate packet counts, transferred bytes, accepted connections, rejected connections, and high-volume destination IP addresses.

We also examine available CloudTrail events to understand whether changes to EC2 instances, security groups, or network configurations could provide supporting evidence during a real incident.

Finally, we perform root cause analysis, prepare an evidence-based containment plan, create an incident summary, verify that GuardDuty monitoring remains enabled, and safely clean up local lab artifacts.

This exercise uses **synthetic finding data and fabricated flow-log records**. It does not demonstrate an actual compromise or denial-of-service attack.

**Primary Learning Outcome:** Understand how to investigate GuardDuty EC2 network findings, analyze suspicious traffic indicators, correlate network and administrative evidence, and plan safe production incident containment.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-004` |
| Lab | 04 — Suspicious EC2 Network Activity |
| Difficulty | Intermediate |
| Incident Category | Network Threat Investigation |
| Primary AWS Service | Amazon GuardDuty |
| Supporting Services | EC2, VPC, CloudTrail, CloudWatch |
| AWS Region | `us-east-1` |
| AWS Account | Authorized sandbox |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq, awk |
| GuardDuty Detector | Existing enabled detector |
| Finding Type | `Backdoor:EC2/DenialOfService.Tcp` |
| Default Severity | High |
| Resource Category | Amazon EC2 |
| Activity | Suspicious TCP network behavior |
| Finding Origin | AWS-generated sample |
| Network Log Origin | Synthetic local dataset |
| Actual Attack Traffic | None |
| Actual EC2 Instance Created | No |
| Fault Simulation | Suspicious outbound network traffic |
| Investigation | Finding, network, instance, security groups |
| Supporting Evidence | VPC Flow Log practice, CloudTrail |
| Remediation | Authorized containment plan |
| Verification | Detector enabled; investigation completed |
| Cleanup | Preserve existing GuardDuty detector |

### Simulated Incident Severity

**High — Potential network security threat**

### Potential Business Impact of a Real Incident

- EC2 instance compromise.
- Unauthorized outbound network activity.
- Malware or botnet participation.
- AWS infrastructure abuse.
- Unusual bandwidth consumption.
- Increased AWS network costs.
- Reputation damage.
- Service availability problems.
- Incident response costs.
- Potential security policy violations.

### Expected Outcome

An evidence-based investigation report identifying the reported EC2 network activity, relevant indicators, investigation limitations, and recommended production response.

---

## 02. Learning Objectives

This lab covers:

1. Amazon GuardDuty architecture.
2. EC2 network security findings.
3. High-severity security alerts.
4. GuardDuty detectors.
5. Sample finding generation.
6. Finding-type analysis.
7. EC2 resource identification.
8. EC2 instance metadata.
9. VPC and subnet information.
10. Elastic network interfaces.
11. Security group investigation.
12. Inbound and outbound traffic.
13. Network connection actions.
14. IP address analysis.
15. TCP ports and protocols.
16. Finding timelines.
17. Finding occurrence counts.
18. VPC Flow Logs.
19. ACCEPT and REJECT records.
20. Packet counts.
21. Network byte analysis.
22. High-volume destinations.
23. Linux awk.
24. JSON analysis with jq.
25. CloudTrail EC2 investigation.
26. Network evidence correlation.
27. Root cause analysis.
28. Security containment planning.
29. Safe AWS cleanup.
30. Production interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company operates a customer-facing application on Amazon EC2.

The instance communicates with application services, internal databases, and approved external endpoints.

During security monitoring, Amazon GuardDuty reports suspicious outbound TCP network activity.

The security team receives the following finding type:

```text
Backdoor:EC2/DenialOfService.Tcp
```

The finding suggests that an EC2 instance may be participating in a TCP denial-of-service attack.

### Security Operations Questions

The assigned Cloud Security Engineer must determine:

- Which instance is affected?
- Which AWS account owns the resource?
- Which Region contains the instance?
- What is the finding severity?
- Is traffic inbound or outbound?
- Which protocol is involved?
- Which remote IP addresses appear?
- Which ports are being used?
- Is traffic unusually high?
- Which security groups are attached?
- Are supporting network logs available?
- Were network-related settings recently modified?
- Does evidence justify isolating the instance?
- How should recovery be verified?

### Lab Simulation

We reproduce the investigation using:

1. An AWS-generated GuardDuty sample finding.
2. The sample's simulated EC2 and network metadata.
3. Fabricated VPC Flow Log records.
4. Read-only AWS API investigation.
5. A documented production containment plan.

No malicious traffic is generated.

---

## 04. Healthy AWS Network Architecture

```text
                     AWS ACCOUNT
                          |
                          v
                         VPC
                          |
                          v
                       Subnet
                          |
                          v
                    EC2 Instance
                          |
                          v
                   Security Group
                          |
                          v
                 Approved Network Traffic
                          |
                          v
                 Normal Application Access
                          |
                          v
                   Amazon GuardDuty
                          |
                          v
                 Threat Monitoring Active
```

### Healthy Configuration

| Component | Expected |
|---|---|
| EC2 workload | Authorized application |
| Security groups | Business-approved rules |
| Network access | Expected destinations |
| Traffic | Consistent with workload behavior |
| GuardDuty | Enabled |
| Threat monitoring | Active |
| Security alerts | Investigated when generated |

### Important

Normal application traffic may include large data transfers.

Traffic volume alone is not proof of malicious behavior.

---

## 05. Suspicious Network Architecture

```text
                   EC2 INSTANCE
                         |
                         v
              Unexpected Outbound TCP
                         |
                         v
                  Remote Destination
                         |
                         v
              Suspicious Traffic Pattern
                         |
                         v
                   Amazon GuardDuty
                         |
                         v
          Backdoor:EC2/DenialOfService.Tcp
                         |
                         v
                 High-Severity Finding
                         |
                         v
                Security Investigation
                         |
                +--------+--------+
                |                 |
                v                 v
           Flow Analysis     EC2 Configuration
                |                 |
                +--------+--------+
                         |
                         v
                  Root Cause Review
                         |
                         v
               Containment Decision
```

### Incident Characteristics

| Component | Simulated Finding |
|---|---|
| Resource | EC2 instance |
| Protocol | TCP-related |
| Network behavior | Suspicious outbound activity |
| Finding severity | High |
| Detection | GuardDuty sample |
| Evidence | Synthetic |
| Real compromise | Not established |

---

## 06. Understanding the GuardDuty Finding Type

### Finding

```text
Backdoor:EC2/DenialOfService.Tcp
```

### Meaning

The finding describes behavior consistent with an EC2 instance being used to participate in a TCP denial-of-service attack.

### Potential Production Causes

- Malware running on an EC2 instance.
- Botnet participation.
- Unauthorized network processes.
- A compromised application.
- Misuse of cloud infrastructure.
- Unexpected application traffic requiring further investigation.

### Important Questions

1. Is the traffic legitimate?
2. Is the affected instance real and currently running?
3. Does the application normally communicate with this destination?
4. Is the volume abnormal relative to its baseline?
5. Is the activity continuing?
6. Are other resources affected?

### Security Lesson

A GuardDuty finding identifies a potentially suspicious condition.

It is not a complete forensic determination.

---

## 07. Understanding GuardDuty Severity

GuardDuty uses numeric severity scores.

| Severity | Score |
|---|---|
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 1.0–3.9 |

### Selected Finding Severity

The default severity for this finding type is:

```text
HIGH
```

### Production Interpretation

A genuine High-severity finding should receive priority investigation according to organizational incident response procedures.

However, severity alone should not determine whether an instance is terminated or isolated.

Consider the supporting evidence and business impact.

---

## 08. Prerequisites and Safety

### Required Environment

- Authorized AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- jq.
- Linux Bash.
- awk.
- Existing enabled GuardDuty detector.

### Relevant AWS Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings
guardduty:ListFindings
guardduty:GetFindings

ec2:DescribeInstances
ec2:DescribeSecurityGroups
ec2:DescribeFlowLogs

logs:DescribeLogGroups

cloudtrail:LookupEvents
```

EC2 and CloudWatch read permissions support optional investigation of existing resources.

### Safety Requirements

1. Use a sandbox account.
2. Reuse the authorized GuardDuty detector.
3. Never generate denial-of-service traffic.
4. Never test against third-party systems.
5. Never assume sample resource IDs are real.
6. Never modify production security groups for a sample finding.
7. Do not terminate instances.
8. Do not disable GuardDuty.
9. Use documentation IP address ranges in synthetic logs.
10. Preserve investigation evidence privately.
11. Make remediation decisions based on verified evidence.
12. Review GuardDuty costs.

---

## 09. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 04-suspicious-ec2-network-activity

cd 04-suspicious-ec2-network-activity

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

### Step 8 — Define Incident Variables

```bash
export FINDING_TYPE="Backdoor:EC2/DenialOfService.Tcp"

export INCIDENT_ID="INC-GD-004"
```

### Step 9 — Verify Configuration

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"

echo "Incident: $INCIDENT_ID"

echo "Finding: $FINDING_TYPE"
```

### Step 10 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private security investigation evidence
evidence/

# Local resource references
lab04-resources.env

# Sensitive or temporary files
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

---

## 10. Verify GuardDuty Detector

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

### Step 6 — Inspect Monitoring Features

```bash
jq '{
  Status,
  CreatedAt,
  UpdatedAt,
  Features
}' evidence/detector-baseline.json
```

### Result

GuardDuty is enabled and ready for sample finding investigation.

---

## 11. Generate Suspicious EC2 Sample Finding

### Step 1 — Generate AWS Sample

```bash
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "$FINDING_TYPE" \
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
  --arg type "$FINDING_TYPE" \
  '{
    Criterion: {
      type: {
        Eq: [$type]
      }
    }
  }' > evidence/finding-filter.json
```

### Step 4 — Search for Finding

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/finding-filter.json \
  --region "$AWS_REGION" \
  > evidence/finding-search.json
```

### Step 5 — Inspect Results

```bash
jq '.FindingIds' \
  evidence/finding-search.json
```

If the result is empty immediately after sample generation, repeat the search after the sample becomes visible.

### Step 6 — Extract Finding ID

```bash
export FINDING_ID=$(jq -r \
  '.FindingIds[0] // empty' \
  evidence/finding-search.json)
```

### Step 7 — Verify Finding ID

```bash
test -n "$FINDING_ID" \
  || {
    echo "STOP: Sample finding not yet visible"
    exit 1
  }
```

### Step 8 — Retrieve Full Finding

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-raw.json
```

### Step 9 — Verify Finding Type

```bash
jq -e \
  --arg type "$FINDING_TYPE" '
  .Findings | any(.Type == $type)
' evidence/finding-raw.json
```

Expected:

```text
true
```

---

## 12. Verify Synthetic Finding Classification

### Step 1 — Inspect AdditionalInfo

```bash
jq '.Findings[0].Service.AdditionalInfo' \
  evidence/finding-raw.json
```

### Step 2 — Decode AdditionalInfo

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
jq '.sample' \
  evidence/additional-info.json
```

Expected:

```text
true
```

### Step 4 — Verify Synthetic Status

```bash
jq -e '.sample == true' \
  evidence/additional-info.json \
  && echo "SYNTHETIC GUARDDUTY FINDING CONFIRMED"
```

### Security Interpretation

The finding was generated for testing.

No actual EC2 compromise or denial-of-service traffic is established by this data.

---

## 13. Analyze Finding Metadata and Severity

### Step 1 — Inspect Metadata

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

### Step 2 — Classify Severity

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

Expected classification:

```text
HIGH
```

### Step 3 — Save Triage Evidence

```bash
jq '.Findings[0] | {
  Id,
  Type,
  Severity,
  Title,
  Description
}' evidence/finding-raw.json \
  > evidence/finding-triage.json
```

### Important Questions

- Is the severity appropriate for immediate investigation?
- Is the finding real or synthetic?
- Is the affected AWS account correct?
- Does the description match the reported activity?

### Finding Triage Matrix

| Attribute | Purpose |
|---|---|
| ID | Unique finding reference |
| Type | Threat classification |
| Title | Brief incident summary |
| Severity | Prioritization |
| AccountId | Account ownership |
| Region | Investigation location |
| Description | Reported activity |

---

## 14. Identify the Affected EC2 Instance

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
  AvailabilityZone: .InstanceDetails.AvailabilityZone,
  NetworkInterfaces: .InstanceDetails.NetworkInterfaces
}' evidence/finding-raw.json \
  > evidence/ec2-resource.json
```

### Step 3 — Extract Instance ID

```bash
export SAMPLE_INSTANCE_ID=$(jq -r \
  '.Findings[0].Resource.InstanceDetails.InstanceId // empty' \
  evidence/finding-raw.json)
```

### Step 4 — Display Instance ID

```bash
echo "$SAMPLE_INSTANCE_ID"
```

### Step 5 — Inspect Network Interfaces

```bash
jq '
  .Findings[0].Resource.InstanceDetails
  .NetworkInterfaces[]? |
  {
    NetworkInterfaceId,
    VpcId,
    SubnetId,
    PrivateIpAddress,
    PublicIp,
    SecurityGroups
  }
' evidence/finding-raw.json
```

### Step 6 — Extract Security Groups

```bash
jq -r '
  .Findings[0].Resource.InstanceDetails
  .NetworkInterfaces[]?
  .SecurityGroups[]?
  | .GroupId
' evidence/finding-raw.json
```

### Resource Investigation Matrix

| Field | Security Purpose |
|---|---|
| Instance ID | Identify affected workload |
| Instance type | Understand compute resource |
| VPC ID | Identify network boundary |
| Subnet ID | Determine network placement |
| Network interface | Correlate flow logs |
| Private IP | Internal resource identity |
| Public IP | External exposure assessment |
| Security group | Review network permissions |

### Important

The sample instance is not necessarily an actual AWS resource.

Do not issue destructive commands against the reported identifier.

---

## 15. Analyze Network Connection Action

### Step 1 — Inspect GuardDuty Action

```bash
jq '.Findings[0].Service.Action' \
  evidence/finding-raw.json
```

### Step 2 — Extract Network Action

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
  > evidence/network-action.json
```

### Step 3 — Inspect Network Evidence

```bash
jq . evidence/network-action.json
```

### Step 4 — Extract Important Indicators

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

### Network Field Interpretation

| Field | Meaning |
|---|---|
| ConnectionDirection | Inbound or outbound |
| Protocol | Network protocol |
| LocalPortDetails | Local endpoint port |
| RemoteIpDetails | Remote IP metadata |
| RemotePortDetails | Remote endpoint port |
| Blocked | Reported blocking status |

### Production Investigation Questions

1. Was the traffic outbound?
2. Was the destination expected?
3. Which port was used?
4. Was the connection blocked?
5. Was the remote IP associated with other findings?
6. Was traffic recurring?
7. Could an authorized application explain the behavior?

### Important

Some GuardDuty finding types do not populate every network field.

Absent fields should be recorded as unavailable rather than assumed.

---

## 16. Analyze the Finding Timeline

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

### Step 2 — Save Timeline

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

### Timeline Fields

| Field | Meaning |
|---|---|
| CreatedAt | Finding creation |
| UpdatedAt | Last modification |
| EventFirstSeen | Earliest associated activity |
| EventLastSeen | Latest associated activity |
| Count | Aggregated occurrences |

### Production Interpretation

Repeated suspicious activity over an extended period may indicate an ongoing threat.

However, aggregation counts and timestamps must be interpreted alongside actual telemetry.

### Important

The timestamps in this synthetic finding do not prove real network activity.

---

## 17. Investigate Security Group Exposure

### Step 1 — Save Reported Security Group IDs

```bash
jq -r '
  .Findings[0].Resource.InstanceDetails
  .NetworkInterfaces[]?
  .SecurityGroups[]?
  | .GroupId
' evidence/finding-raw.json \
  > evidence/reported-security-groups.txt
```

### Step 2 — Understand Real Security Group Investigation

For a genuine incident involving a verified security group:

```bash
aws ec2 describe-security-groups \
  --group-ids REAL_SECURITY_GROUP_ID \
  --region "$AWS_REGION"
```

Do not use the sample's fabricated IDs for production remediation.

### Step 3 — Examine a Hypothetical Egress Rule

```json
{
  "GroupId": "sg-example",
  "IpPermissionsEgress": [
    {
      "IpProtocol": "-1",
      "IpRanges": [
        {
          "CidrIp": "0.0.0.0/0"
        }
      ]
    }
  ]
}
```

### Interpretation

The example allows all outbound IPv4 protocols and ports at the security-group layer.

Such a rule can be appropriate for some workloads but increases the importance of other security controls and monitoring.

### Important Distinction

**Unrestricted outbound access does not prove compromise.**

It can, however, permit unwanted external communication if a workload becomes compromised and other network controls allow the traffic.

### Step 4 — Save Assessment

```bash
cat > evidence/security-group-assessment.json <<'EOF'
{
  "evidenceType": "SIMULATED_EXAMPLE",
  "instanceCompromiseConfirmed": false,
  "inboundExposure": "Not established",
  "outboundExposure": "Hypothetically unrestricted",
  "securityConcern": "Potential unauthorized outbound communication",
  "recommendedAction": "Verify real security group and egress requirements"
}
EOF
```

### Step 5 — Inspect Assessment

```bash
jq . evidence/security-group-assessment.json
```

### Production Questions

- Does the instance need internet access?
- Which destinations are approved?
- Are outbound rules unnecessarily broad?
- Is the workload hosted in a private subnet?
- Does the route table permit the reported traffic path?
- Are network ACLs or additional firewalls involved?
- Does the workload have an approved egress architecture?

---

## 18. Understand VPC Flow Logs

Amazon VPC Flow Logs provide metadata about IP traffic to and from VPC network interfaces.

They can help Cloud Security Engineers investigate accepted and rejected network traffic.

### Standard Flow Log Fields

```text
version
account-id
interface-id
srcaddr
dstaddr
srcport
dstport
protocol
packets
bytes
start
end
action
log-status
```

### Important Fields

| Field | Purpose |
|---|---|
| srcaddr | Source IP |
| dstaddr | Destination IP |
| srcport | Source port |
| dstport | Destination port |
| protocol | IP protocol number |
| packets | Packet count |
| bytes | Byte count |
| start | Aggregation start time |
| end | Aggregation end time |
| action | ACCEPT or REJECT |
| log-status | Logging status |

### Protocol Example

```text
6 = TCP
17 = UDP
1 = ICMP
```

### Important Limitations

VPC Flow Logs record network metadata rather than application payloads.

They may aggregate traffic over collection intervals, and some records can be skipped.

A flow-log record does not identify the process that generated a connection.

### GuardDuty Relationship

GuardDuty can analyze supported network telemetry without requiring a customer-created VPC Flow Log subscription.

Customer-managed VPC Flow Logs are useful for additional investigations but are a separate resource.

---

## 19. Create Synthetic VPC Flow Log Evidence

### Objective

Practice investigating suspicious outbound traffic without creating real EC2 resources or network activity.

### Step 1 — Create Synthetic Log File

```bash
cat > evidence/simulated-vpc-flow.log <<'EOF'
2 111122223333 eni-example 10.0.1.25 198.51.100.20 51001 443 6 9000 12500000 1700000000 1700000060 ACCEPT OK
2 111122223333 eni-example 10.0.1.25 198.51.100.20 51002 443 6 8500 12000000 1700000060 1700000120 ACCEPT OK
2 111122223333 eni-example 10.0.1.25 198.51.100.20 51003 443 6 10000 14000000 1700000120 1700000180 ACCEPT OK
2 111122223333 eni-example 10.0.1.25 192.0.2.10 51400 80 6 20 4000 1700000180 1700000240 ACCEPT OK
2 111122223333 eni-example 198.51.100.50 10.0.1.25 42000 22 6 15 2100 1700000240 1700000300 REJECT OK
EOF
```

### Step 2 — Inspect Records

```bash
column -t evidence/simulated-vpc-flow.log
```

### Step 3 — Review the Synthetic Source

```text
10.0.1.25
```

### Step 4 — Review Synthetic Destinations

```text
198.51.100.20
192.0.2.10
```

These public IP addresses belong to documentation address ranges.

### Step 5 — Verify Record Count

```bash
wc -l evidence/simulated-vpc-flow.log
```

Expected:

```text
5
```

### Important

This log file is separate from the AWS-generated GuardDuty sample.

Its values are fabricated and must not be presented as actual AWS telemetry.

---

## 20. Analyze Flow Logs with Linux awk

### Investigation A — Find Repeated Outbound Connections

```bash
awk '
  $4=="10.0.1.25" &&
  $6=="198.51.100.20" &&
  $14=="ACCEPT" {
    print "Destination:", $6,
          "Port:", $8,
          "Packets:", $10,
          "Bytes:", $11
  }
' evidence/simulated-vpc-flow.log
```

Expected:

```text
Destination: 198.51.100.20 Port: 443 Packets: 9000 Bytes: 12500000
Destination: 198.51.100.20 Port: 443 Packets: 8500 Bytes: 12000000
Destination: 198.51.100.20 Port: 443 Packets: 10000 Bytes: 14000000
```

### Investigation B — Calculate Total Bytes

```bash
awk '
  $4=="10.0.1.25" &&
  $6=="198.51.100.20" &&
  $14=="ACCEPT" {
    total += $11
  }
  END {
    print "Total bytes:", total
    printf "Total MiB: %.2f\n", total/1024/1024
  }
' evidence/simulated-vpc-flow.log
```

Expected:

```text
Total bytes: 38500000
Total MiB: 36.72
```

### Investigation C — Count Packets

```bash
awk '
  $4=="10.0.1.25" &&
  $6=="198.51.100.20" &&
  $14=="ACCEPT" {
    total += $10
  }
  END {
    print "Total packets:", total
  }
' evidence/simulated-vpc-flow.log
```

Expected:

```text
Total packets: 27500
```

### Investigation D — Count Accepted and Rejected Records

```bash
awk '
  {
    count[$14]++
  }
  END {
    for (action in count)
      print action, count[action]
  }
' evidence/simulated-vpc-flow.log
```

Expected counts:

```text
ACCEPT 4
REJECT 1
```

The output order may vary.

### Investigation E — Identify Busiest Destinations

```bash
awk '
  $4=="10.0.1.25" &&
  $14=="ACCEPT" {
    bytes[$6] += $11
    packets[$6] += $10
  }
  END {
    for (ip in bytes)
      print ip, packets[ip], bytes[ip]
  }
' evidence/simulated-vpc-flow.log |
sort -k3,3nr
```

Expected ranking:

```text
198.51.100.20 27500 38500000
192.0.2.10 20 4000
```

### Investigation F — Calculate Per-Record Throughput

```bash
awk '
  $4=="10.0.1.25" &&
  $6=="198.51.100.20" {
    duration=$13-$12
    if (duration>0) {
      printf "Destination=%s Bytes=%s Duration=%ss Rate=%.2f Mbps\n",
        $6,$11,duration,($11*8/duration)/1000000
    }
  }
' evidence/simulated-vpc-flow.log
```

The values represent estimated average traffic rates over the synthetic record intervals.

### Interpretation

The records show repeated connections toward the same destination and relatively high traffic volumes.

This may justify additional investigation in a real environment.

However, it is not sufficient evidence to declare a denial-of-service attack.

---

## 21. Investigate Actual VPC Flow Log Configuration

### Step 1 — List Existing Flow Logs

```bash
aws ec2 describe-flow-logs \
  --region "$AWS_REGION" \
  > evidence/flow-logs-config.json
```

### Step 2 — Inspect Flow Log Configuration

```bash
jq '.FlowLogs[]? | {
  FlowLogId,
  ResourceId,
  ResourceType,
  TrafficType,
  LogDestinationType,
  LogGroupName,
  FlowLogStatus
}' evidence/flow-logs-config.json
```

### Step 3 — Inspect Destinations

```bash
jq -r '
  .FlowLogs[]? |
  [
    .FlowLogId,
    .ResourceId,
    .LogDestinationType,
    (.LogGroupName // "N/A")
  ] | @tsv
' evidence/flow-logs-config.json
```

### Step 4 — Inspect Available CloudWatch Log Groups

```bash
aws logs describe-log-groups \
  --region "$AWS_REGION" \
  > evidence/cloudwatch-log-groups.json
```

### Investigation Matrix

| Result | Interpretation |
|---|---|
| No customer-managed flow logs | No matching flow-log configuration returned |
| Flow Logs active | Network logging configured |
| CloudWatch destination | Logs may be available in CloudWatch |
| S3 destination | Logs may be available in S3 |
| Delivery failure | Investigate permissions and destination |

### Important

An empty `DescribeFlowLogs` response does not mean GuardDuty cannot detect network threats.

GuardDuty uses supported AWS network data sources independently of customer-managed flow-log publication.

---

## 22. Investigate CloudTrail and Administrative Changes

### Objective

Determine whether AWS API changes provide relevant context for the suspected network activity.

### Step 1 — Query EC2 API Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventSource,AttributeValue=ec2.amazonaws.com \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/ec2-cloudtrail.json
```

### Step 2 — Inspect Event Summary

```bash
jq '.Events[] | {
  EventTime,
  EventName,
  Username,
  EventId
}' evidence/ec2-cloudtrail.json
```

### Step 3 — Extract Detailed Records

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/ec2-cloudtrail.json |
jq -c '{
  eventTime,
  eventName,
  userIdentity: .userIdentity.arn,
  sourceIPAddress,
  requestParameters
}'
```

### Step 4 — Investigate Network-Related Changes

Relevant events might include:

- `AuthorizeSecurityGroupIngress`
- `AuthorizeSecurityGroupEgress`
- `RevokeSecurityGroupIngress`
- `RevokeSecurityGroupEgress`
- `RunInstances`
- `ModifyInstanceAttribute`
- `AssociateIamInstanceProfile`

### Step 5 — Search for Instance References

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/ec2-cloudtrail.json |
jq -c --arg instance "$SAMPLE_INSTANCE_ID" \
  'select(tostring | contains($instance))'
```

Because the sample instance is fictional, finding no matching EC2 administrative events is expected.

### Important Limitations

CloudTrail Event history is not a complete record of network traffic.

An actual network incident requires additional telemetry such as VPC Flow Logs, firewall logs, host logs, or runtime monitoring data.

### Evidence Correlation Matrix

| Question | Evidence |
|---|---|
| What did GuardDuty detect? | GuardDuty finding |
| What network flow occurred? | Actual VPC Flow Logs, if available |
| Who modified security groups? | CloudTrail |
| Which instance was involved? | Verified EC2 metadata |
| Which process sent traffic? | Host or runtime telemetry |
| Was traffic malicious? | Correlated investigation |

---

## 23. Root Cause Analysis — Five Whys

### Why 1 — Why did GuardDuty report suspicious network activity?

An AWS sample finding was generated representing TCP denial-of-service behavior.

### Why 2 — Why would this behavior be suspicious in production?

An EC2 instance sending unexpected or excessive outbound traffic may indicate compromise or misuse.

### Why 3 — What might cause that behavior?

Potential causes include malware, unauthorized processes, compromised applications, or unexpected legitimate traffic.

### Why 4 — Can we determine the actual cause from the lab?

No.

The GuardDuty finding and local flow-log records are synthetic.

No real EC2 workload generated the simulated traffic.

### Why 5 — What evidence would be needed for production root cause analysis?

The engineer would need verified EC2 resource information, actual network telemetry, host process evidence, relevant application logs, and AWS administrative history.

### Root Cause Summary

| Component | Finding |
|---|---|
| Incident | INC-GD-004 |
| Finding type | Backdoor:EC2/DenialOfService.Tcp |
| Default severity | High |
| AWS finding | Synthetic |
| Local flow logs | Synthetic |
| Confirmed compromise | No |
| Actual cause of sample alert | Intentional sample generation |
| Production cause | Undetermined |
| Required next step | Correlate real evidence |

### Conclusion

The exercise establishes how to investigate a suspicious finding while preserving the distinction between detection and confirmed compromise.

---

## 24. Remediation and Containment Planning

### Phase 1 — Validate the Incident

Confirm the AWS account, Region, finding type, severity, and affected resource.

### Phase 2 — Identify the Workload Owner

Determine which team operates the instance and what network traffic is normally expected.

### Phase 3 — Preserve Evidence

Collect relevant GuardDuty data, network logs, host logs, security group configuration, and CloudTrail events.

### Phase 4 — Assess Ongoing Activity

Determine whether suspicious traffic is continuing and whether it poses an immediate threat.

### Phase 5 — Decide on Containment

If compromise or active malicious traffic is supported by evidence, authorized responders may isolate the instance using approved security controls.

### Phase 6 — Implement Controlled Network Isolation

Potential options include:

- Restricting approved outbound destinations.
- Applying an approved incident-response security group.
- Using suitable network firewalls.
- Redirecting or disabling access through controlled procedures.

Consider security-group statefulness, existing connections, routing, business dependencies, and evidence preservation.

### Phase 7 — Investigate Host Compromise

Inspect processes, applications, package changes, credentials, and available forensic evidence.

### Phase 8 — Remediate

Rebuild the workload or remove the confirmed source of compromise according to approved incident-response procedures.

### Phase 9 — Verify Recovery

Confirm suspicious traffic stops and required application functions remain healthy.

### Phase 10 — Document and Review

Record the incident timeline, evidence, actions, affected systems, and follow-up controls.

### Important

No actual isolation is executed in this lab.

The sample data does not justify modifying a real resource.

---

## 25. Generate Incident Report and Evidence Summary

### Step 1 — Create Structured Incident JSON

```bash
jq '
  .Findings[0] |
  {
    IncidentId: "INC-GD-004",
    Scenario: "Suspicious EC2 Network Activity",
    FindingId: .Id,
    FindingType: .Type,
    Severity: .Severity,
    AccountId: .AccountId,
    Region: .Region,
    ResourceType: .Resource.ResourceType,
    InstanceId: .Resource.InstanceDetails.InstanceId,
    ActionType: .Service.Action.ActionType,
    ConnectionDirection: .Service.Action.NetworkConnectionAction.ConnectionDirection,
    RemoteIp: .Service.Action.NetworkConnectionAction.RemoteIpDetails.IpAddressV4,
    FirstSeen: .Service.EventFirstSeen,
    LastSeen: .Service.EventLastSeen,
    Classification: "AWS-generated sample finding",
    ConfirmedCompromise: false,
    InfrastructureModified: false,
    RecommendedResponse: "Validate actual evidence before containment"
  }
' evidence/finding-raw.json \
  > evidence/incident-summary.json
```

### Step 2 — Inspect Summary

```bash
jq . evidence/incident-summary.json
```

### Step 3 — Verify Findings

```bash
jq -e \
  --arg type "$FINDING_TYPE" '
  .FindingType == $type
  and .FindingId != null
  and .ConfirmedCompromise == false
' evidence/incident-summary.json
```

Expected:

```text
true
```

### Step 4 — Create Human-Readable Conclusion

```bash
cat > evidence/investigation-conclusion.txt <<'EOF'
Incident ID: INC-GD-004
Scenario: Suspicious EC2 Network Activity

Finding:
Backdoor:EC2/DenialOfService.Tcp

Classification:
AWS-generated synthetic sample finding.

Investigation:
Reviewed finding severity, EC2 resource metadata,
network connection details, synthetic VPC Flow Logs,
security group exposure, and CloudTrail.

Assessment:
No actual EC2 compromise was confirmed.

The GuardDuty sample and local VPC Flow Log records
are independent synthetic datasets.

Recommended Response:
For a real incident, verify the workload, correlate
network and host evidence, and implement authorized
containment when justified.

Final Outcome:
Investigation documented.
AWS resources unchanged.
EOF
```

### Evidence Summary

| Evidence | Purpose |
|---|---|
| Finding JSON | Primary security observation |
| Severity analysis | Incident prioritization |
| EC2 metadata | Reported resource |
| Network action | Traffic indicators |
| Timeline | Activity chronology |
| Synthetic flow logs | Linux traffic analysis practice |
| Security group assessment | Network exposure review |
| CloudTrail records | Administrative activity |
| Incident summary | Final investigation record |

---

## 26. Final Recovery and Verification

### Step 1 — Verify GuardDuty Status

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-final.json
```

### Step 2 — Verify Monitoring Enabled

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-final.json
```

Expected:

```text
true
```

### Step 3 — Retrieve the Finding Again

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
  --arg type "$FINDING_TYPE" '
  .Findings | any(
    .Id == $id and .Type == $type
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
  and .InfrastructureModified == false
' evidence/incident-summary.json
```

Expected:

```text
true
```

### Step 6 — Record Completion Time

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/investigation-completed.txt
```

### Final Verification Matrix

| Component | Expected |
|---|---|
| GuardDuty detector | ENABLED |
| Sample finding | Retrieved |
| Finding severity | Analyzed |
| EC2 metadata | Investigated |
| Network connections | Investigated |
| Flow log exercise | Completed |
| Security group assessment | Documented |
| CloudTrail investigation | Completed |
| Root cause | Sample generation established |
| Production response | Planned |
| Actual EC2 compromise | Not established |
| AWS configuration changes | None |

### Verification Conclusion

The investigation is complete without modifying the existing GuardDuty detector or any EC2 infrastructure.

---

## 27. Cost Management and Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Existing GuardDuty detector | Ongoing monitoring charges |
| Enabled GuardDuty protection plans | Usage-dependent |
| Existing CloudTrail logging | Applicable logging charges |
| Sample finding | No compute instance required |
| Synthetic flow log file | Local only |
| EC2 resources | None created |
| VPC Flow Logs | None created |
| CloudWatch log groups | None created |

### Step 1 — Inspect GuardDuty Features

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query 'Features[*].[Name,Status]' \
  --output table
```

### Step 2 — Save Lab Variables

```bash
cat > lab04-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export DETECTOR_ID="$DETECTOR_ID"
export FINDING_ID="$FINDING_ID"
export FINDING_TYPE="$FINDING_TYPE"
EOF

chmod 600 lab04-resources.env
```

### Step 3 — Restore Variables If Needed

```bash
source lab04-resources.env
```

### Step 4 — Verify Detector Remains Enabled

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

- Disable GuardDuty.
- Delete the detector.
- Create or terminate EC2 instances.
- Modify security groups.
- Create flow-log subscriptions.
- Modify IAM policies.
- Create EKS resources.
- Perform malicious network activity.

### Step 6 — Keep Local Evidence Private

The `.gitignore` excludes:

```text
evidence/
lab04-resources.env
```

### Cleanup Matrix

| Resource | Final State |
|---|---|
| Existing GuardDuty detector | Retained |
| GuardDuty monitoring | ENABLED |
| Sample finding | Retained for training |
| EC2 resources | None created |
| Security groups | Unmodified |
| VPC Flow Logs | None created |
| CloudWatch resources | Unmodified |
| IAM permissions | Unmodified |
| Private evidence | Excluded from Git |

### Important

The GuardDuty detector will be reused in Lab 05.

Do not delete it as part of Lab 04 cleanup.

---

## 28. Interview Preparation — Questions and Answers

### Q1. What does Backdoor:EC2/DenialOfService.Tcp mean?

It indicates behavior consistent with an EC2 instance participating in a TCP denial-of-service attack.

### Q2. What is the default severity of this finding?

High.

### Q3. What should you investigate first?

The AWS account, Region, finding type, affected resource, severity, and reported network activity.

### Q4. Does the finding prove the instance was compromised?

No. The finding requires investigation and corroborating evidence.

### Q5. What is VPC Flow Logs?

A VPC feature that records metadata about IP traffic to and from network interfaces.

### Q6. What is the difference between VPC Flow Logs and CloudTrail?

VPC Flow Logs capture network flow metadata. CloudTrail records AWS API and management activity.

### Q7. What does ACCEPT mean in a VPC Flow Log?

The network flow was accepted by the applicable VPC networking controls represented in the record.

### Q8. What does REJECT mean?

The traffic was rejected by applicable networking controls.

### Q9. What does protocol 6 represent?

TCP.

### Q10. Why is outbound traffic important?

Unexpected outbound traffic may indicate unauthorized network communication, data transfer, or resource misuse.

### Q11. What does srcaddr represent?

The source IP address recorded for the flow.

### Q12. What does dstaddr represent?

The destination IP address.

### Q13. What does the bytes field mean?

The number of bytes recorded for the network flow during the aggregation interval.

### Q14. What does the packets field mean?

The number of packets recorded for the flow.

### Q15. Does high traffic volume always mean an attack?

No. The traffic must be compared with expected workload behavior and supporting evidence.

### Q16. Why review security groups?

To understand permitted inbound and outbound network communication.

### Q17. Does allowing 0.0.0.0/0 outbound prove compromise?

No. It allows broad outbound access at the security-group layer but does not establish malicious behavior.

### Q18. Can CloudTrail identify the process generating outbound TCP traffic?

No. Host or runtime telemetry is needed for process attribution.

### Q19. How would you investigate an actual suspicious EC2 instance?

Verify the instance, collect GuardDuty and network evidence, review its configuration and process activity, and determine whether authorized containment is required.

### Q20. Why preserve evidence before containment?

Containment or termination can change the system state and potentially destroy useful investigative evidence.

### Q21. Can you automatically terminate every High-severity EC2 finding?

That is not appropriate without authorization, safeguards, and consideration of business impact.

### Q22. What is the purpose of a root cause analysis?

To identify the actual cause of the incident instead of responding only to its symptoms.

### Q23. Why use synthetic VPC Flow Logs in this lab?

To practice network investigation without incurring EC2 costs or generating malicious traffic.

### Q24. Can synthetic flow logs be presented as real AWS evidence?

No. They are training examples and must remain clearly labeled as synthetic.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I investigated a suspicious EC2 network activity scenario using Amazon GuardDuty, AWS CLI, Linux, and VPC Flow Log analysis.

First, I verified the GuardDuty detector and generated an AWS-provided sample finding representing TCP denial-of-service behavior.

I analyzed the finding's severity, EC2 resource metadata, network connection details, IP addresses, ports, and timestamps.

I then examined the security group information and evaluated the potential risk of permissive outbound network access.

To practice network investigation without creating actual EC2 resources, I analyzed synthetic VPC Flow Log records using Linux awk.

I calculated packet counts, transferred bytes, accepted and rejected records, and the highest-volume destination IP addresses.

I also reviewed available CloudTrail EC2 administrative events and learned that CloudTrail cannot independently prove network traffic occurred.

After collecting the evidence, I completed a root cause assessment and documented a safe production containment plan.

Finally, I verified that GuardDuty monitoring remained enabled and that no unrelated AWS resources were modified.

This lab demonstrated cloud threat investigation, EC2 network analysis, VPC Flow Log interpretation, evidence correlation, and security incident response planning.

---

## 29. Evidence and Repository Structure

### Lab Folder Structure

```text
04-suspicious-ec2-network-activity/
│
├── README.md
├── .gitignore
├── lab04-resources.env
│
└── evidence/
    ├── aws-identity.json
    ├── detectors.json
    ├── detector-baseline.json
    ├── investigation-start.txt
    ├── finding-filter.json
    ├── finding-search.json
    ├── finding-raw.json
    ├── additional-info.json
    ├── finding-triage.json
    ├── ec2-resource.json
    ├── network-action.json
    ├── incident-timeline.json
    ├── reported-security-groups.txt
    ├── security-group-assessment.json
    ├── simulated-vpc-flow.log
    ├── flow-logs-config.json
    ├── cloudwatch-log-groups.json
    ├── ec2-cloudtrail.json
    ├── incident-summary.json
    ├── investigation-conclusion.txt
    ├── detector-final.json
    ├── finding-final.json
    └── investigation-completed.txt
```

### Main Repository Structure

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
│   ├── README.md
│   └── .gitignore
│
├── 05-suspicious-iam-credential-activity/
├── 06-s3-protection-finding-investigation/
├── 07-eks-runtime-finding-investigation/
├── 08-guardduty-to-eventbridge-failure/
├── 09-guardduty-findings-not-reaching-sns/
└── 10-automated-finding-response-workflow/
```

### Recommended Public GitHub Folder

```text
04-suspicious-ec2-network-activity/
├── README.md
└── .gitignore
```

### Skills Demonstrated

- Amazon GuardDuty.
- EC2 threat investigation.
- GuardDuty finding analysis.
- High-severity incident triage.
- Network connection investigation.
- VPC metadata analysis.
- Security group assessment.
- VPC Flow Logs.
- Linux awk.
- Packet and byte calculations.
- Accepted and rejected traffic analysis.
- CloudTrail correlation.
- AWS CLI v2.
- Linux Bash.
- JSON analysis with jq.
- Root cause analysis.
- Incident documentation.
- Containment planning.
- Safe AWS operations.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates how Cloud Security Engineers investigate suspicious EC2 network activity using Amazon GuardDuty and supporting AWS network information.

We established a healthy GuardDuty baseline and generated an AWS sample finding representing potentially malicious outbound TCP activity.

We retrieved the finding details and investigated its severity, resource metadata, network connection information, and timeline.

We reviewed the instance's reported VPC, subnet, network interface, and security group information.

We then analyzed a synthetic VPC Flow Log dataset using Linux commands to identify repeated connections, calculate traffic volume, count packets, and distinguish accepted from rejected records.

We inspected existing VPC Flow Log configuration and reviewed CloudTrail administrative events to understand how different data sources contribute to a security investigation.

We also documented why synthetic evidence cannot establish that a real EC2 instance was compromised.

Finally, we prepared a controlled production containment plan, generated an incident report, and verified that the existing GuardDuty detector remained enabled.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-004 |
| Scenario | Suspicious EC2 Network Activity |
| AWS Region | us-east-1 |
| Detector | Existing enabled detector |
| Finding Type | Backdoor:EC2/DenialOfService.Tcp |
| Severity | High |
| Resource | Simulated EC2 instance |
| Network activity | Synthetic |
| Finding retrieved | Yes |
| Finding metadata analyzed | Yes |
| Security groups reviewed | Yes |
| VPC Flow Log analysis | Completed |
| Packet analysis | Completed |
| Network byte analysis | Completed |
| CloudTrail review | Completed |
| Root cause assessment | Documented |
| Containment plan | Prepared |
| Actual compromise | Not established |
| AWS resource modifications | None |
| Cleanup | Detector retained |
| Incident Status | Investigation completed |

### Final Conclusion

Amazon GuardDuty is an important source of threat detection for EC2 workloads, but reliable incident response requires additional investigation.

A suspicious network finding should be analyzed alongside the affected resource's configuration, network activity, available logs, and business context.

Security engineers must distinguish potentially malicious behavior from confirmed compromise and avoid disruptive remediation without sufficient evidence and authorization.

**Key Takeaway: Investigating suspicious EC2 network activity requires correlating GuardDuty findings with network flow metadata, security group configuration, CloudTrail, and workload evidence before making containment decisions.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [GuardDuty EC2 Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-ec2.html)
- [GuardDuty Finding Format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)
- [GuardDuty Finding Severity](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html)
- [Generate GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [AWS CLI — CreateSampleFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/create-sample-findings.html)
- [AWS CLI — GetFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-findings.html)
- [Amazon VPC Flow Logs](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html)
- [VPC Flow Log Record Format](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html)
- [AWS CLI — DescribeFlowLogs](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-flow-logs.html)
- [AWS CloudTrail Event History](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Amazon GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)