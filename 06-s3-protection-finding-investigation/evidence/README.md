# Lab 06 — Amazon GuardDuty S3 Protection Finding Investigation

**Production-Style AWS Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate potentially unauthorized Amazon S3 object access using Amazon GuardDuty, S3 Protection, AWS CloudTrail, AWS CLI, Linux Bash, and jq.

Amazon S3 is commonly used to store application data, documents, backups, logs, and sensitive business information.

If an attacker obtains valid AWS credentials or gains unauthorized permissions, they may attempt to discover S3 buckets, list objects, retrieve sensitive files, modify bucket policies, or copy information outside an organization.

Amazon GuardDuty S3 Protection analyzes supported S3 object-level API activity to identify potentially malicious behavior, including anomalous data collection and possible exfiltration.

In this lab, we investigate the GuardDuty finding:

`Exfiltration:S3/AnomalousBehavior`

This High-severity finding indicates S3 API activity associated with data collection that differs from an IAM principal's established behavioral baseline.

We establish a healthy GuardDuty detector baseline, verify S3 Protection coverage, generate a safe AWS sample finding, and retrieve its JSON details.

Next, we investigate the reported S3 bucket, IAM principal, API operation, remote IP address, timestamps, and additional anomaly metadata.

We also examine S3 bucket security controls, including Block Public Access, bucket policy status, encryption, versioning, and logging, using an optional authorized bucket.

To practice object-level event analysis without accessing actual S3 data, we create a separate synthetic CloudTrail-style dataset containing multiple `GetObject` operations and one denied request.

We analyze that dataset using jq to identify repeated object access, source IP addresses, API failures, and potentially sensitive object prefixes.

Finally, we perform root cause analysis, prepare a safe production remediation plan, verify the GuardDuty detector and findings, and preserve all existing AWS resources.

**Primary learning outcome:** Develop the skills to investigate GuardDuty S3 Protection findings, distinguish unusual data access from confirmed exfiltration, and perform evidence-based cloud security incident response.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-006` |
| Lab | 06 — S3 Protection Finding Investigation |
| Difficulty | Intermediate |
| Incident Category | S3 Data Security Investigation |
| Primary Service | Amazon GuardDuty |
| Supporting Services | S3, IAM, STS, CloudTrail |
| AWS Account | Authorized sandbox |
| AWS Region | `us-east-1` |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Detector | Existing GuardDuty detector |
| Protection Feature | `S3_DATA_EVENTS` |
| Finding Type | `Exfiltration:S3/AnomalousBehavior` |
| Default Severity | High |
| Potential Threat | Unauthorized S3 data collection |
| Fault Simulation | AWS sample finding and synthetic object-access events |
| Investigation | Bucket, principal, API, IP, logs, permissions |
| Remediation | Evidence-based containment plan |
| Real Exfiltration | Not performed |
| Resource Cleanup | Preserve existing security infrastructure |
| Incident Classification | Simulated security incident |

### Simulated Incident Severity

**High — Potential unauthorized S3 data access**

### Potential Business Impact

A genuine S3 exfiltration incident could result in:

- Exposure of confidential business information.
- Unauthorized customer-data access.
- Intellectual-property theft.
- Compromised application secrets.
- Unauthorized copying of backups.
- Compliance and regulatory consequences.
- Financial loss.
- Reputational damage.
- Additional incident response costs.
- Loss of customer trust.

### Expected Outcome

An investigation report identifying the suspicious activity, relevant AWS resources, possible impact, evidence limitations, and appropriate production security response.

---

## 02. Learning Objectives

This lab covers:

1. Amazon GuardDuty architecture.
2. GuardDuty S3 Protection.
3. The `S3_DATA_EVENTS` feature.
4. Regional GuardDuty detectors.
5. S3 finding types.
6. S3 anomaly detection.
7. GuardDuty sample findings.
8. Finding severity analysis.
9. S3 bucket identification.
10. IAM principal investigation.
11. STS identity concepts.
12. S3 object-level API operations.
13. `GetObject` investigation.
14. Source IP analysis.
15. Finding timelines.
16. S3 Block Public Access.
17. S3 bucket policies.
18. S3 encryption.
19. S3 versioning.
20. S3 server access logging.
21. CloudTrail management events.
22. CloudTrail S3 data events.
23. CloudTrail event selectors.
24. Synthetic S3 API investigation.
25. Linux jq analysis.
26. Root cause analysis.
27. Data exposure assessment.
28. Containment planning.
29. Verification and safe cleanup.
30. Cloud Security Engineering interviews.

---

## 03. Production Incident Scenario

### Business Context

A company stores sensitive application files in an Amazon S3 bucket.

The bucket contains customer information, business documents, internal reports, and application backups.

Its applications use IAM roles to access the data.

One day, Amazon GuardDuty reports:

```text
Exfiltration:S3/AnomalousBehavior
```

The finding indicates that an IAM principal is performing unusual S3 API activity associated with possible data collection.

The Cloud Security Engineering team must determine whether the activity is legitimate, unauthorized, or evidence of a compromised identity.

### Investigation Questions

- Which S3 bucket is involved?
- Which IAM principal accessed the bucket?
- What API operation occurred?
- Which IP address originated the request?
- Was the API call successful?
- Which objects were requested?
- Is the access pattern unusual?
- Is the bucket publicly accessible?
- Are IAM permissions excessive?
- Are S3 object-level CloudTrail data events available?
- Was any confidential information accessed?
- Is data theft confirmed?
- Should credentials or bucket permissions be restricted?

### Lab Simulation

We will use an AWS-generated sample finding and a separate synthetic S3 event dataset.

No real S3 objects will be downloaded, modified, deleted, or exposed.

---

## 04. Healthy S3 Security Architecture

```text
                     AWS ACCOUNT
                          |
                          v
                       IAM Role
                          |
                          v
                   Authorized Access
                          |
                          v
                     Amazon S3
                          |
                +---------+---------+
                |                   |
                v                   v
          Bucket Policy       Block Public Access
                |                   |
                +---------+---------+
                          |
                          v
                  S3 Object Activity
                          |
                          v
                GuardDuty S3 Protection
                          |
                          v
                    Threat Monitoring
```

### Expected Healthy State

| Component | Expected |
|---|---|
| IAM principal | Authorized |
| Bucket permissions | Least privilege |
| Object access | Business-approved |
| Block Public Access | Appropriate for workload |
| Encryption | Configured |
| GuardDuty | ENABLED |
| S3 Protection | ENABLED |
| Suspicious activity | Investigated |

### Important

Encryption protects stored data, but it does not automatically prevent a principal with valid permissions from retrieving objects.

---

## 05. Suspicious S3 Access Architecture

```text
                  Suspicious IAM Session
                            |
                            v
                    AWS API Requests
                            |
                            v
                       Amazon S3
                            |
                            v
                Unusual Object Retrieval
                            |
                            v
                  GuardDuty S3 Protection
                            |
                            v
            Exfiltration:S3/AnomalousBehavior
                            |
                            v
                    High-Severity Finding
                            |
                            v
                   Security Investigation
                            |
              +-------------+-------------+
              |             |             |
              v             v             v
           Identity        Bucket       API Activity
              |             |             |
              +-------------+-------------+
                            |
                            v
                   CloudTrail Correlation
                            |
                            v
                    Root Cause Assessment
                            |
                            v
                   Containment Decision
```

### Potential Causes

- Compromised AWS credentials.
- Unexpected application behavior.
- Unauthorized scripts.
- Overly permissive IAM roles.
- Excessive S3 bucket permissions.
- Unapproved data processing.
- Legitimate but unusual business activity.

### Important

An anomalous access pattern is a security signal. It is not automatic proof that an attacker stole data.

---

## 06. Understanding GuardDuty S3 Protection

S3 Protection is an optional GuardDuty protection capability that analyzes supported Amazon S3 object-level CloudTrail data events.

### What S3 Protection Investigates

It helps detect activities associated with:

- Suspicious object retrieval.
- Unusual S3 API patterns.
- Potential data exfiltration.
- Suspicious data discovery.
- Unexpected object modifications.
- Other supported S3 threats.

### GuardDuty Feature Name

```text
S3_DATA_EVENTS
```

### Important Architectural Distinction

GuardDuty S3 Protection does not require users to configure their own CloudTrail data-event trail.

GuardDuty receives and analyzes supported S3 event information through its integrated detection capability.

A separate CloudTrail trail or event data store is useful when engineers want customer-accessible historical object-level event records.

### Why This Matters

GuardDuty may generate an S3 finding even when your account does not have a separately configured CloudTrail trail collecting S3 object-level data events.

---

## 07. Understanding the Finding Type

### Selected Finding

```text
Exfiltration:S3/AnomalousBehavior
```

### Default Severity

```text
HIGH
```

### Meaning

GuardDuty identified S3 API activity that deviates from an IAM principal's established baseline and resembles data-collection behavior.

### Detection Context

AWS evaluates relevant behavioral factors, which may include:

- IAM identity.
- API operation.
- Source location.
- Bucket accessed.
- Number of requests.
- Established access patterns.

### Other S3 Findings

| Finding Type | Investigation Focus |
|---|---|
| `Exfiltration:S3/AnomalousBehavior` | Unusual data-collection-related activity |
| `Exfiltration:S3/MaliciousIPCaller` | S3 data collection associated with malicious IP |
| `Discovery:S3/AnomalousBehavior` | Unusual resource discovery |
| `Impact:S3/AnomalousBehavior.Delete` | Suspicious object deletion |
| `Policy:S3/BucketAnonymousAccessGranted` | Public-access policy concern |

### Important

A data-exfiltration finding deserves urgent investigation, but engineers must verify actual object activity, authorization, and impact before confirming a breach.

---

## 08. Understanding S3 API Activity

### Important S3 Operations

| API | Purpose | Security Concern |
|---|---|---|
| `ListObjectsV2` | List objects | Resource discovery |
| `GetObject` | Retrieve object | Potential data access |
| `PutObject` | Upload object | Unauthorized modification |
| `CopyObject` | Copy object | Potential unauthorized copying |
| `DeleteObject` | Delete object | Possible data destruction |
| `PutBucketPolicy` | Modify policy | Permission changes |
| `PutBucketPublicAccessBlock` | Configure public access controls | Exposure changes |

### S3 Management Events

Management events concern administrative configuration operations.

Examples:

```text
PutBucketPolicy
DeleteBucket
PutBucketVersioning
```

### S3 Data Events

Data events concern object-level operations.

Examples:

```text
GetObject
PutObject
DeleteObject
```

### Important

CloudTrail Event history does not ordinarily expose S3 object data events through the `lookup-events` command.

For object-level historical evidence, use the appropriate configured CloudTrail logging destination or event data store.

---

## 09. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- Existing GuardDuty detector.

### Relevant AWS Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings
guardduty:ListFindings
guardduty:GetFindings

cloudtrail:ListTrails
cloudtrail:GetEventSelectors
cloudtrail:LookupEvents
```

Optional authorized S3 inspection:

```text
s3:ListBucket
s3:GetBucketLocation
s3:GetBucketPublicAccessBlock
s3:GetBucketPolicyStatus
s3:GetBucketEncryption
s3:GetBucketVersioning
s3:GetBucketLogging
s3:GetBucketPolicy
```

### Safety Requirements

1. Use an authorized account.
2. Confirm the intended AWS Region.
3. Do not modify production detectors.
4. Do not disable GuardDuty.
5. Do not expose S3 data.
6. Do not weaken bucket policies.
7. Do not disable Block Public Access.
8. Do not create public buckets.
9. Do not retrieve confidential objects.
10. Do not rotate real credentials for a sample finding.
11. Keep evidence private.
12. Review costs before enabling S3 Protection.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 06-s3-protection-finding-investigation
cd 06-s3-protection-finding-investigation

mkdir -p evidence
```

### Step 3 — Verify Tools

```bash
aws --version
jq --version
aws sts get-caller-identity
```

### Step 4 — Configure Environment

```bash
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""

export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)

export INCIDENT_ID="INC-GD-006"
export FINDING_TYPE="Exfiltration:S3/AnomalousBehavior"
```

### Step 5 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private investigation evidence
evidence/

# Local AWS resource identifiers
lab06-resources.env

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

### Step 7 — Verify Variables

```bash
echo "Incident: $INCIDENT_ID"
echo "Account: $ACCOUNT_ID"
echo "Region: $AWS_REGION"
echo "Finding: $FINDING_TYPE"
```

---

## 11. Establish Healthy GuardDuty Baseline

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

### Step 5 — Verify Status

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-baseline.json
```

Expected:

```text
true
```

### Baseline Matrix

| Component | Expected |
|---|---|
| Account | Correct |
| Region | us-east-1 |
| Detector | Exists |
| Detector status | ENABLED |
| Feature configuration | Available for inspection |

If the detector is disabled or missing, stop and use the authorized setup or troubleshooting procedure from Lab 01.

---

## 12. Verify S3 Protection Configuration

### Step 1 — Inspect S3 Feature

```bash
jq '.Features[]? |
  select(.Name == "S3_DATA_EVENTS")' \
  evidence/detector-baseline.json
```

### Step 2 — Display Feature Status

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query "Features[?Name=='S3_DATA_EVENTS'].[Name,Status]" \
  --output table
```

### Step 3 — Verify Programmatically

```bash
jq -e '
  any(.Features[]?;
    .Name == "S3_DATA_EVENTS"
    and .Status == "ENABLED"
  )
' evidence/detector-baseline.json
```

Expected when S3 Protection is active:

```text
true
```

### Possible Results

| Status | Meaning |
|---|---|
| ENABLED | S3 Protection monitoring active |
| DISABLED | Object-level protection not active |
| Not listed | Inspect current feature configuration |

### Optional — Enable S3 Protection in an Authorized Standalone Sandbox

Only if the detector is yours, not organization-managed, and the feature is currently disabled:

```bash
aws guardduty update-detector \
  --detector-id "$DETECTOR_ID" \
  --features '[{"Name":"S3_DATA_EVENTS","Status":"ENABLED"}]' \
  --region "$AWS_REGION"
```

Verify:

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query "Features[?Name=='S3_DATA_EVENTS'].[Name,Status]" \
  --output table
```

### Important

Enabling S3 Protection changes a potentially billable AWS security feature.

Record its original status before any modification.

For a production or delegated-administrator-managed detector, request the change through the approved security administration process.

The sample-finding exercise is not a substitute for verifying actual S3 Protection coverage.

---

## 13. Generate the GuardDuty S3 Sample Finding

### Step 1 — Generate Sample

```bash
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "$FINDING_TYPE" \
  --region "$AWS_REGION"
```

### Step 2 — Record Incident Start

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

### Step 4 — Search Findings

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/finding-filter.json \
  --region "$AWS_REGION" \
  > evidence/finding-search.json
```

### Step 5 — Inspect IDs

```bash
jq '.FindingIds' evidence/finding-search.json
```

### Step 6 — Extract Finding ID

```bash
export FINDING_ID=$(jq -r \
  '.FindingIds[0] // empty' \
  evidence/finding-search.json)
```

### Step 7 — Validate

```bash
test -n "$FINDING_ID" \
  || {
    echo "STOP: Finding not yet available"
    exit 1
  }
```

If the finding has not appeared immediately after sample generation, repeat the query once it becomes available.

### Step 8 — Retrieve Finding JSON

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-raw.json
```

### Step 9 — Verify Type

```bash
jq -e --arg type "$FINDING_TYPE" '
  .Findings | any(.Type == $type)
' evidence/finding-raw.json
```

Expected:

```text
true
```

---

## 14. Verify the Finding Is Synthetic

### Step 1 — Inspect Additional Information

```bash
jq '.Findings[0].Service.AdditionalInfo' \
  evidence/finding-raw.json
```

### Step 2 — Decode Metadata

```bash
jq '
  .Findings[0].Service.AdditionalInfo.Value
  | if type == "string" then
      (try fromjson catch {})
    else
      (. // {})
    end
' evidence/finding-raw.json \
  > evidence/additional-info.json
```

### Step 3 — Verify Sample Indicator

```bash
jq -e '.sample == true' \
  evidence/additional-info.json
```

Expected:

```text
true
```

### Security Interpretation

The finding was generated by AWS for testing.

No actual S3 object access, compromised bucket, or data exfiltration is established by this sample.

---

## 15. Analyze Finding Metadata and Severity

### Step 1 — Extract Metadata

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
}' evidence/finding-raw.json \
  > evidence/finding-triage.json
```

### Step 2 — Inspect Finding

```bash
jq . evidence/finding-triage.json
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

Expected default:

```text
HIGH
```

### Severity Matrix

| Classification | Score |
|---|---|
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 1.0–3.9 |

### Production Interpretation

High severity justifies priority investigation.

However, the engineer must verify the actual API activity, permissions, and affected data before concluding that confidential information was stolen.

---

## 16. Identify the Reported S3 Bucket

### Step 1 — Inspect Resources

```bash
jq '.Findings[0].Resource' \
  evidence/finding-raw.json
```

### Step 2 — Extract Bucket Information

```bash
jq '.Findings[0].Resource | {
  ResourceType,
  S3BucketDetails
}' evidence/finding-raw.json \
  > evidence/bucket-investigation.json
```

### Step 3 — Extract Bucket Name

```bash
export SAMPLE_BUCKET=$(jq -r '
  .Findings[0].Resource
  .S3BucketDetails[0].Name // empty
' evidence/finding-raw.json)
```

### Step 4 — Inspect Bucket Metadata

```bash
jq '
  .Findings[0].Resource.S3BucketDetails[]?
  | {
      Name,
      Arn,
      Type,
      Owner,
      CreatedAt,
      PublicAccess,
      DefaultServerSideEncryption,
      Tags
    }
' evidence/finding-raw.json
```

### Important Questions

- What bucket is associated with the finding?
- Does the bucket contain sensitive data?
- Is its access configuration appropriate?
- Who owns the bucket?
- Which principal accessed it?
- Was the access expected?

### Safety

Sample bucket identifiers are not verified real resources.

Do not modify a bucket based only on an AWS sample finding.

---

## 17. Investigate IAM Principal and S3 API Activity

### Step 1 — Inspect Identity

```bash
jq '.Findings[0].Resource.AccessKeyDetails' \
  evidence/finding-raw.json \
  > evidence/identity-investigation.json
```

### Step 2 — Display Principal Information

```bash
jq '{
  PrincipalId,
  UserName,
  UserType
}' evidence/identity-investigation.json
```

### Step 3 — Inspect API Action

```bash
jq '.Findings[0].Service.Action' \
  evidence/finding-raw.json
```

### Step 4 — Extract API Details

```bash
jq '
  .Findings[0].Service.Action.AwsApiCallAction
  | {
      Api,
      ServiceName,
      CallerType,
      ErrorCode,
      RemoteIpDetails,
      AffectedResources
    }
' evidence/finding-raw.json \
  > evidence/api-investigation.json
```

### Step 5 — Display API Information

```bash
jq -r '
  .Findings[0].Service.Action.AwsApiCallAction as $a |
  "API: \($a.Api // "unknown")",
  "Service: \($a.ServiceName // "unknown")",
  "Caller: \($a.CallerType // "unknown")",
  "Error: \($a.ErrorCode // "not reported")",
  "IP: \($a.RemoteIpDetails.IpAddressV4 // "unknown")"
' evidence/finding-raw.json
```

### Investigation Matrix

| Field | Purpose |
|---|---|
| PrincipalId | Identity involved |
| UserType | IAM/STS identity category |
| API | Operation performed |
| ServiceName | AWS service |
| ErrorCode | Reported failure |
| RemoteIpDetails | Source network context |
| AffectedResources | Reported resources |

### Important

A reported operation should be evaluated along with its actual outcome and the business purpose of the identity.

---

## 18. Analyze Source IP and Finding Timeline

### Step 1 — Save Remote IP Details

```bash
jq '
  .Findings[0].Service.Action
  .AwsApiCallAction.RemoteIpDetails
' evidence/finding-raw.json \
  > evidence/ip-investigation.json
```

### Step 2 — Inspect Location Information

```bash
jq -r '
  .Findings[0].Service.Action.AwsApiCallAction.RemoteIpDetails as $ip |
  "IP: \($ip.IpAddressV4 // "unknown")",
  "Country: \($ip.Country.CountryName // "unknown")",
  "Organization: \($ip.Organization.Org // "unknown")",
  "ASN: \($ip.Organization.Asn // "unknown")"
' evidence/finding-raw.json
```

### Step 3 — Extract Timeline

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

### Step 4 — Inspect Timeline

```bash
jq . evidence/incident-timeline.json
```

### Analysis

Repeated requests from an unexpected source may increase concern.

However, unusual source geography or repeated requests alone are not enough to prove unauthorized access.

Compare the findings with the principal's expected workload, permitted access patterns, and actual data events.

---

## 19. Inspect Real S3 Bucket Security Safely

This section is optional.

Use an authorized existing S3 bucket, not the name extracted from the synthetic sample.

### Step 1 — Select an Existing Bucket

```bash
export REAL_BUCKET="YOUR_AUTHORIZED_BUCKET_NAME"
```

### Step 2 — Verify Access

```bash
aws s3api head-bucket \
  --bucket "$REAL_BUCKET" \
  --region "$AWS_REGION"
```

### Step 3 — Check Bucket Region

```bash
aws s3api get-bucket-location \
  --bucket "$REAL_BUCKET" \
  --output json
```

A null location constraint is normal for `us-east-1`.

### Step 4 — Inspect Block Public Access

```bash
aws s3api get-public-access-block \
  --bucket "$REAL_BUCKET" \
  > evidence/bucket-public-access-block.json
```

### Step 5 — Inspect Public Policy Status

```bash
aws s3api get-bucket-policy-status \
  --bucket "$REAL_BUCKET" \
  > evidence/bucket-policy-status.json
```

### Step 6 — Inspect Encryption

```bash
aws s3api get-bucket-encryption \
  --bucket "$REAL_BUCKET" \
  > evidence/bucket-encryption.json
```

### Step 7 — Inspect Versioning

```bash
aws s3api get-bucket-versioning \
  --bucket "$REAL_BUCKET" \
  > evidence/bucket-versioning.json
```

### Step 8 — Inspect Logging

```bash
aws s3api get-bucket-logging \
  --bucket "$REAL_BUCKET" \
  > evidence/bucket-logging.json
```

### Step 9 — Inspect Bucket Policy

```bash
aws s3api get-bucket-policy \
  --bucket "$REAL_BUCKET" \
  > evidence/bucket-policy-response.json
```

Format policy:

```bash
jq -r '.Policy' \
  evidence/bucket-policy-response.json |
jq .
```

### Important

Some configuration calls may fail because of permissions or missing optional settings.

Those responses require investigation and do not automatically mean the bucket is publicly accessible or compromised.

### Security Configuration Matrix

| Control | Investigation Purpose |
|---|---|
| Block Public Access | Reduce unwanted public exposure |
| Bucket policy | Understand access permissions |
| IAM policy | Verify principal authorization |
| Encryption | Protect stored data |
| Versioning | Support object recovery |
| Logging | Improve investigation visibility |

Do not change any bucket settings as part of this read-only exercise.

---

## 20. Inspect CloudTrail S3 Logging Coverage

### Step 1 — List Trails

```bash
aws cloudtrail list-trails \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-trails.json
```

### Step 2 — Inspect Available Trails

```bash
jq '.Trails' evidence/cloudtrail-trails.json
```

### Step 3 — Select an Existing Trail

Only if an authorized trail exists:

```bash
export TRAIL_ARN="YOUR_EXISTING_TRAIL_ARN"
```

### Step 4 — Inspect Event Selectors

```bash
aws cloudtrail get-event-selectors \
  --trail-name "$TRAIL_ARN" \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-event-selectors.json
```

### Step 5 — Inspect Configuration

```bash
jq '{
  EventSelectors,
  AdvancedEventSelectors
}' evidence/cloudtrail-event-selectors.json
```

Look for S3 data-event coverage, such as:

```text
AWS::S3::Object
```

or advanced selector conditions involving:

```text
resources.type = AWS::S3::Object
```

### Step 6 — Review Available S3 Management Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventSource,AttributeValue=s3.amazonaws.com \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/s3-management-events.json
```

### Step 7 — Inspect Records

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/s3-management-events.json |
jq -c '{
  eventTime,
  eventName,
  userIdentity: .userIdentity.arn,
  sourceIPAddress,
  errorCode
}'
```

### Important Limitation

`lookup-events` is not a general-purpose S3 object-data-event search.

To investigate actual `GetObject` operations, use the correctly configured S3 data-event collection destination or CloudTrail Lake.

### Production Lesson

GuardDuty S3 Protection and customer-managed CloudTrail S3 object logging are separate but complementary capabilities.

---

## 21. Controlled Fault Simulation — Synthetic S3 Access

### Objective

Create fictional S3 object access records for a safe investigation exercise.

The dataset represents an assumed-role session making four `GetObject` requests to a fictional bucket.

Three have no reported API error and one returns `AccessDenied`.

### Step 1 — Create the Dataset

```bash
cat > evidence/simulated-s3-events.json <<'EOF'
[
  {
    "eventTime": "2026-12-20T10:00:00Z",
    "eventName": "GetObject",
    "eventSource": "s3.amazonaws.com",
    "awsRegion": "us-east-1",
    "sourceIPAddress": "198.51.100.45",
    "userIdentity": {
      "type": "AssumedRole",
      "arn": "arn:aws:sts::111122223333:assumed-role/ExampleReadRole/demo-session"
    },
    "requestParameters": {
      "bucketName": "gd-lab-fictional-bucket",
      "key": "confidential/customer-001.csv"
    },
    "errorCode": null
  },
  {
    "eventTime": "2026-12-20T10:00:10Z",
    "eventName": "GetObject",
    "eventSource": "s3.amazonaws.com",
    "awsRegion": "us-east-1",
    "sourceIPAddress": "198.51.100.45",
    "userIdentity": {
      "type": "AssumedRole",
      "arn": "arn:aws:sts::111122223333:assumed-role/ExampleReadRole/demo-session"
    },
    "requestParameters": {
      "bucketName": "gd-lab-fictional-bucket",
      "key": "confidential/customer-002.csv"
    },
    "errorCode": null
  },
  {
    "eventTime": "2026-12-20T10:00:20Z",
    "eventName": "GetObject",
    "eventSource": "s3.amazonaws.com",
    "awsRegion": "us-east-1",
    "sourceIPAddress": "198.51.100.45",
    "userIdentity": {
      "type": "AssumedRole",
      "arn": "arn:aws:sts::111122223333:assumed-role/ExampleReadRole/demo-session"
    },
    "requestParameters": {
      "bucketName": "gd-lab-fictional-bucket",
      "key": "confidential/customer-003.csv"
    },
    "errorCode": null
  },
  {
    "eventTime": "2026-12-20T10:00:30Z",
    "eventName": "GetObject",
    "eventSource": "s3.amazonaws.com",
    "awsRegion": "us-east-1",
    "sourceIPAddress": "198.51.100.45",
    "userIdentity": {
      "type": "AssumedRole",
      "arn": "arn:aws:sts::111122223333:assumed-role/ExampleReadRole/demo-session"
    },
    "requestParameters": {
      "bucketName": "gd-lab-fictional-bucket",
      "key": "confidential/admin-backup.zip"
    },
    "errorCode": "AccessDenied"
  }
]
EOF
```

### Step 2 — Validate the JSON

```bash
jq empty evidence/simulated-s3-events.json \
  && echo "SYNTHETIC DATA VALID"
```

### Step 3 — Inspect Events

```bash
jq . evidence/simulated-s3-events.json
```

### Step 4 — Display Timeline

```bash
jq -r '
  sort_by(.eventTime)[]
  | [
      .eventTime,
      .eventName,
      .sourceIPAddress,
      .requestParameters.key,
      (.errorCode // "No API error reported")
    ]
  | @tsv
' evidence/simulated-s3-events.json
```

### Expected Observation

Four object requests from the same simulated session and source IP, with one denied request.

### Important

This dataset is independent of the GuardDuty sample. The generated AWS finding does not contain these exact fictional events.

---

## 22. Investigate the Synthetic S3 Events with jq

### Investigation A — Count Total Requests

```bash
jq 'length' evidence/simulated-s3-events.json
```

Expected:

```text
4
```

### Investigation B — Count Requests Without API Errors

```bash
jq '
  [.[] | select(.errorCode == null)] | length
' evidence/simulated-s3-events.json
```

Expected:

```text
3
```

### Investigation C — Count Failed Requests

```bash
jq '
  [.[] | select(.errorCode != null)] | length
' evidence/simulated-s3-events.json
```

Expected:

```text
1
```

### Investigation D — Identify Source IPs

```bash
jq -r '
  map(.sourceIPAddress) | unique[]
' evidence/simulated-s3-events.json
```

Expected:

```text
198.51.100.45
```

### Investigation E — List Requested Objects

```bash
jq -r '
  .[]
  | [
      .eventTime,
      .requestParameters.key,
      (.errorCode // "No API error reported")
    ]
  | @tsv
' evidence/simulated-s3-events.json
```

### Investigation F — Filter Sensitive-Looking Prefixes

```bash
jq '
  .[]
  | select(
      .requestParameters.key
      | startswith("confidential/")
    )
  | {
      eventTime,
      eventName,
      key: .requestParameters.key,
      sourceIPAddress,
      errorCode
    }
' evidence/simulated-s3-events.json
```

### Investigation G — Group by Source IP

```bash
jq -r '
  sort_by(.sourceIPAddress)
  | group_by(.sourceIPAddress)[]
  | "\(.[0].sourceIPAddress): \(length) requests"
' evidence/simulated-s3-events.json
```

Expected:

```text
198.51.100.45: 4 requests
```

### Investigation H — Generate a Summary

```bash
jq '{
  DatasetType: "SYNTHETIC_S3_DATA_EVENTS",
  TotalRequests: length,
  RequestsWithoutErrors: (
    [.[] | select(.errorCode == null)] | length
  ),
  FailedRequests: (
    [.[] | select(.errorCode != null)] | length
  ),
  SourceIPs: (map(.sourceIPAddress) | unique),
  ObjectKeys: (map(.requestParameters.key)),
  ConfirmedRealExfiltration: false
}' evidence/simulated-s3-events.json \
  > evidence/s3-api-analysis.json
```

### Step — Inspect Summary

```bash
jq . evidence/s3-api-analysis.json
```

### Interpretation

| Observation | Meaning |
|---|---|
| Four GetObject requests | Multiple object access attempts |
| Three without errors | Potentially successful API activity |
| One AccessDenied | Denied object request |
| One source IP | Common origin |
| One assumed-role session | Common reported identity |
| Confidential prefix | Potentially sensitive-looking objects |

### Production Lesson

This pattern could warrant investigation.

However, object names, request success indicators, and request count are not sufficient by themselves to confirm data theft.

---

## 23. Root Cause Analysis — Five Whys

### Why 1 — Why did GuardDuty report potential S3 exfiltration?

We generated an AWS sample finding for anomalous S3 data collection.

### Why 2 — Why can unusual object access be suspicious?

Unexpected data retrieval may indicate an identity accessing information outside its normal business use.

### Why 3 — What could cause this in production?

Possible causes include compromised credentials, excessive permissions, malicious scripts, or legitimate workload changes.

### Why 4 — Can we determine the true production cause from this exercise?

No.

The GuardDuty finding and API event records are synthetic.

### Why 5 — What evidence would establish the real cause?

Actual S3 data events, verified IAM principal information, object-access history, bucket permissions, workload expectations, and evidence of unauthorized use.

### Root Cause Matrix

| Component | Finding |
|---|---|
| Incident | INC-GD-006 |
| Finding type | Exfiltration:S3/AnomalousBehavior |
| Severity | High |
| Real bucket accessed | No |
| Sample generation | Intentional |
| Synthetic object events | Fabricated |
| Confirmed data theft | No |
| Actual lab root cause | Sample creation |
| Production root cause | Undetermined |

### Conclusion

The lab demonstrates the investigation process without falsely claiming actual data exfiltration.

---

## 24. Production Remediation and Containment

### Phase 1 — Validate the Incident

Identify the account, Region, bucket, principal, API operations, source IP, and activity window.

### Phase 2 — Confirm the Data Access

Determine which objects were requested and whether available evidence supports successful, unauthorized retrieval.

### Phase 3 — Identify the Workload Owner

Verify whether the principal's activity was expected, such as a backup job, data-processing pipeline, or scheduled report.

### Phase 4 — Preserve Evidence

Collect the GuardDuty finding, relevant S3 data events, IAM and bucket policies, and appropriate logs.

### Phase 5 — Contain Confirmed Unauthorized Access

If evidence justifies containment, authorized actions may include:

- Disabling compromised IAM-user keys.
- Invalidating applicable temporary credentials.
- Restricting IAM permissions.
- Correcting bucket policies.
- Enforcing appropriate public-access controls.
- Reviewing S3 Access Points and cross-account access.
- Blocking unauthorized access paths.

### Phase 6 — Remediate

Resolve the credential or permission exposure, remove unauthorized changes, and correct overly broad access.

### Phase 7 — Verify Security

Confirm unauthorized access is stopped, legitimate workflows remain functional, and relevant monitoring is enabled.

### Phase 8 — Document Impact

Determine the affected information, investigation findings, and whether additional incident notification processes are required.

### Important

Do not automatically delete the bucket or revoke all permissions.

Use an approved incident-response process that considers evidence preservation and business continuity.

---

## 25. Create a Structured Incident Report

### Step 1 — Generate Summary JSON

```bash
jq '
  .Findings[0] |
  {
    IncidentId: "INC-GD-006",
    Scenario: "S3 Protection Finding Investigation",
    FindingId: .Id,
    FindingType: .Type,
    Severity: .Severity,
    AccountId: .AccountId,
    Region: .Region,
    ResourceType: .Resource.ResourceType,
    BucketName: .Resource.S3BucketDetails[0].Name,
    PrincipalId: .Resource.AccessKeyDetails.PrincipalId,
    Api: .Service.Action.AwsApiCallAction.Api,
    RemoteIp: .Service.Action.AwsApiCallAction.RemoteIpDetails.IpAddressV4,
    FirstSeen: .Service.EventFirstSeen,
    LastSeen: .Service.EventLastSeen,
    Classification: "AWS-generated sample",
    ConfirmedDataExfiltration: false,
    BucketModified: false
  }
' evidence/finding-raw.json \
  > evidence/incident-summary.json
```

### Step 2 — Inspect Summary

```bash
jq . evidence/incident-summary.json
```

### Step 3 — Verify Key Fields

```bash
jq -e \
  --arg type "$FINDING_TYPE" '
  .FindingType == $type
  and .FindingId != null
  and .ConfirmedDataExfiltration == false
  and .BucketModified == false
' evidence/incident-summary.json
```

Expected:

```text
true
```

### Step 4 — Create Human-Readable Conclusion

```bash
cat > evidence/investigation-conclusion.txt <<'EOF'
Incident ID: INC-GD-006
Scenario: S3 Protection Finding Investigation

Finding:
Exfiltration:S3/AnomalousBehavior

Classification:
AWS-generated GuardDuty sample.

Investigation:
Verified GuardDuty detector and S3 Protection status.
Reviewed finding severity, bucket metadata,
IAM principal, S3 API action, source IP, and timeline.

Inspected optional S3 security controls and available
CloudTrail event-logging configuration.

Analyzed a separate synthetic S3 object access dataset.

Assessment:
No real S3 data exfiltration was established.

Production Response:
Validate actual object access, preserve evidence,
investigate affected identity and bucket permissions,
and apply approved containment when justified.

Outcome:
Investigation documented.
Existing AWS resources preserved.
EOF
```

### Important

Clearly separate AWS sample evidence, fictional training records, and hypothetical production recommendations.

---

## 26. Final Verification

### Step 1 — Retrieve Detector Configuration

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-final.json
```

### Step 2 — Verify Detector Enabled

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-final.json
```

Expected:

```text
true
```

### Step 3 — Inspect S3 Protection Status

```bash
jq -r '
  .Features[]?
  | select(.Name == "S3_DATA_EVENTS")
  | .Status
' evidence/detector-final.json
```

If S3 Protection is enabled, expect:

```text
ENABLED
```

### Step 4 — Retrieve Finding Again

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-final.json
```

### Step 5 — Verify Finding Identity

```bash
jq -e \
  --arg id "$FINDING_ID" \
  --arg type "$FINDING_TYPE" '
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

### Step 6 — Record Completion

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/investigation-completed.txt
```

### Verification Matrix

| Component | Expected |
|---|---|
| GuardDuty | ENABLED |
| S3 Protection | Inspected and documented |
| Finding | Retrieved |
| Severity | Analyzed |
| Bucket details | Investigated |
| IAM principal | Investigated |
| API activity | Analyzed |
| Source IP | Investigated |
| CloudTrail coverage | Reviewed |
| Synthetic events | Analyzed |
| Incident summary | Created |
| Real compromise | Not established |

---

## 27. Cost Management and Safe Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Existing GuardDuty detector | Ongoing monitoring charges |
| S3 Protection | Usage-based charges |
| Customer CloudTrail S3 data events | Additional logging charges |
| CloudTrail Lake | Potential charges |
| Existing S3 storage | Normal storage charges |
| Synthetic JSON files | Local only |
| New S3 buckets | None required |

### Step 1 — Inspect GuardDuty Features

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query 'Features[*].[Name,Status]' \
  --output table
```

### Step 2 — Save Local References

```bash
cat > lab06-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export DETECTOR_ID="$DETECTOR_ID"
export FINDING_ID="$FINDING_ID"
export FINDING_TYPE="$FINDING_TYPE"
EOF

chmod 600 lab06-resources.env
```

### Step 3 — Restore Variables if Needed

```bash
source lab06-resources.env
```

### Step 4 — Verify GuardDuty State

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

This lab does not require:

- Deleting a GuardDuty detector.
- Disabling S3 Protection.
- Creating or deleting S3 buckets.
- Changing bucket policies.
- Disabling Block Public Access.
- Creating real IAM credentials.
- Modifying CloudTrail trails.
- Downloading confidential objects.

### Optional Feature Change

If S3 Protection was enabled explicitly for this lab in a standalone sandbox, follow the approved cleanup and billing policy for that account.

Do not disable a feature that was already active or is organization-managed.

### Cleanup Matrix

| Resource | Final State |
|---|---|
| GuardDuty detector | Retained |
| S3 Protection | Original or approved configuration |
| Sample finding | Retained for practice |
| S3 buckets | Unmodified |
| Bucket policies | Unmodified |
| IAM principals | Unmodified |
| CloudTrail | Unmodified |
| Synthetic files | Private |
| GitHub | Documentation only |

---

## 28. Interview Preparation — Questions and Answers

### Q1. What is Amazon GuardDuty S3 Protection?

A GuardDuty feature that analyzes supported S3 object-level events to detect suspicious activity involving Amazon S3 data.

### Q2. Which feature enables S3 Protection?

`S3_DATA_EVENTS`.

### Q3. What does `Exfiltration:S3/AnomalousBehavior` mean?

S3 data-collection-related API activity is unusual compared with an IAM principal's established baseline.

### Q4. What is its default severity?

High.

### Q5. Does this finding prove data theft?

No. Actual access and authorization must be investigated.

### Q6. What is the difference between S3 management events and data events?

Management events involve configuration and administrative operations. Data events involve object-level API activity.

### Q7. Does GuardDuty S3 Protection require a customer-managed CloudTrail trail?

No.

### Q8. Can CloudTrail LookupEvents show ordinary GetObject data events?

No. They require appropriate data-event logging and access to the collected records.

### Q9. How do you identify the affected bucket?

Inspect `Resource.S3BucketDetails` in the GuardDuty finding.

### Q10. How do you identify the principal?

Inspect available GuardDuty identity metadata and correlate it with actual CloudTrail records.

### Q11. What is GetObject?

An API operation used to retrieve an S3 object.

### Q12. Why investigate repeated GetObject requests?

Repeated retrieval can indicate data collection, although it can also occur in legitimate workloads.

### Q13. What does AccessDenied mean?

The request was rejected by the relevant authorization or access controls.

### Q14. Does SSE-KMS prevent a principal with valid access from retrieving an object?

Not necessarily. The principal may have both the required S3 and KMS permissions.

### Q15. What does S3 Block Public Access protect against?

Public-access exposure through supported bucket and account-level policy and ACL controls.

### Q16. Can a private bucket still experience unauthorized data access?

Yes. Compromised credentials or inappropriate IAM permissions can permit access.

### Q17. Why examine CloudTrail S3 data events?

To investigate available object-level API activity.

### Q18. Why is a source IP important?

It provides network context that may help distinguish expected and suspicious access.

### Q19. Can an unusual country prove compromise?

No. Additional evidence is required.

### Q20. What does the finding timeline help establish?

When activity was first and most recently observed.

### Q21. Should you immediately delete the bucket?

No. Preserve evidence and follow approved response procedures.

### Q22. What should you do if unauthorized object retrieval is confirmed?

Investigate scope, preserve evidence, contain affected credentials or permissions, and remediate the access path.

### Q23. Why is least privilege important for S3?

It reduces the scope of data an identity can access.

### Q24. What is the purpose of synthetic events in this lab?

They allow safe practice of API investigation without accessing real confidential data.

### Q25. How would you explain this lab in an interview?

I investigated an Amazon GuardDuty S3 Protection finding using AWS CLI and Linux.

First, I verified that the GuardDuty detector was enabled and checked its S3 Protection configuration through the S3_DATA_EVENTS feature.

Next, I generated a safe GuardDuty sample finding for anomalous S3 data access.

I retrieved the finding JSON and examined its severity, reported S3 bucket, IAM principal, API action, source IP address, and timestamps.

I also reviewed S3 security configurations such as Block Public Access, bucket policies, encryption, and versioning, using read-only commands.

Then I investigated CloudTrail event selectors to understand the difference between S3 management and object-level data events.

To practice identifying unusual object access patterns, I analyzed a separate synthetic dataset containing multiple GetObject requests and one denied request.

I summarized the evidence, assessed potential data exposure, and created a production containment plan.

Finally, I verified that GuardDuty monitoring remained enabled and no real S3 data or IAM credentials were modified.

This lab demonstrates S3 security investigation, CloudTrail analysis, threat detection, evidence correlation, and cloud incident response planning.

---

## 29. Evidence and Repository Structure

### Lab Directory

```text
06-s3-protection-finding-investigation/
│
├── README.md
├── .gitignore
├── lab06-resources.env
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
    ├── bucket-investigation.json
    ├── identity-investigation.json
    ├── api-investigation.json
    ├── ip-investigation.json
    ├── incident-timeline.json
    ├── bucket-public-access-block.json
    ├── bucket-policy-status.json
    ├── bucket-encryption.json
    ├── bucket-versioning.json
    ├── bucket-logging.json
    ├── bucket-policy-response.json
    ├── cloudtrail-trails.json
    ├── cloudtrail-event-selectors.json
    ├── s3-management-events.json
    ├── simulated-s3-events.json
    ├── s3-api-analysis.json
    ├── incident-summary.json
    ├── investigation-conclusion.txt
    ├── detector-final.json
    ├── finding-final.json
    └── investigation-completed.txt
```

Optional evidence files are generated only when those inspection steps are performed successfully.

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
│   └── README.md
│
├── 05-suspicious-iam-credential-activity/
│   └── README.md
│
├── 06-s3-protection-finding-investigation/
│   ├── README.md
│   └── .gitignore
│
├── 07-eks-runtime-finding-investigation/
├── 08-guardduty-to-eventbridge-failure/
├── 09-guardduty-findings-not-reaching-sns/
└── 10-automated-finding-response-workflow/
```

### Recommended Public GitHub Folder

```text
06-s3-protection-finding-investigation/
├── README.md
└── .gitignore
```

### Skills Demonstrated

- Amazon GuardDuty.
- S3 Protection.
- S3 threat detection.
- Finding severity assessment.
- IAM principal investigation.
- S3 API analysis.
- Bucket security review.
- S3 Block Public Access.
- CloudTrail data-event concepts.
- Event selector investigation.
- Synthetic S3 object-access analysis.
- Linux Bash.
- jq JSON processing.
- Root cause analysis.
- Data exposure assessment.
- Security incident reporting.
- Safe remediation planning.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates how a Cloud Security Engineer can investigate potentially suspicious Amazon S3 data-access activity using GuardDuty and supporting AWS security information.

We established a healthy GuardDuty detector baseline and verified S3 Protection configuration.

We generated an AWS sample finding representing anomalous S3 data-collection behavior.

We retrieved and analyzed the finding's severity, bucket metadata, IAM principal, API operation, source IP, and timestamps.

We reviewed important S3 security controls, including Block Public Access, encryption, versioning, and bucket policies.

We also examined CloudTrail logging configuration and distinguished S3 management events from object-level data events.

To practice event investigation safely, we created a separate synthetic dataset of S3 GetObject requests and analyzed it with jq.

We identified repeated access attempts, one denied request, and sensitive-looking object keys.

We documented why these observations are investigation signals rather than proof of actual data theft.

Finally, we prepared a safe production remediation plan, generated an incident report, and verified that GuardDuty monitoring remained enabled.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-006 |
| Scenario | S3 Protection Finding Investigation |
| Region | us-east-1 |
| GuardDuty Detector | Existing detector |
| Finding Type | Exfiltration:S3/AnomalousBehavior |
| Severity | High |
| S3 Protection | Inspected |
| Sample Finding | Generated |
| Finding Metadata | Analyzed |
| S3 Bucket | Investigated |
| IAM Principal | Investigated |
| API Operation | Analyzed |
| Source IP | Analyzed |
| CloudTrail Coverage | Reviewed |
| Synthetic S3 Events | Analyzed |
| Root Cause | Assessed |
| Containment Plan | Documented |
| Actual Data Theft | Not established |
| AWS Resources | Preserved |
| Incident Status | Investigation completed |

### Final Conclusion

GuardDuty S3 Protection helps identify suspicious object-level API activity that could indicate unauthorized data access or exfiltration.

However, a GuardDuty finding must be investigated alongside bucket permissions, IAM identity information, actual S3 API records, and business context.

Cloud Security Engineers should avoid assuming that anomalous access automatically proves data theft.

**Key Takeaway: Effective S3 threat investigation requires correlating GuardDuty findings with object-level activity, IAM permissions, bucket security controls, and available CloudTrail evidence before taking containment action.**

---

## Official AWS Documentation

- [Amazon GuardDuty S3 Protection](https://docs.aws.amazon.com/guardduty/latest/ug/s3-protection.html)
- [GuardDuty S3 Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-s3.html)
- [Enable S3 Protection](https://docs.aws.amazon.com/guardduty/latest/ug/data-source-configure.html)
- [Generating GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [GuardDuty Finding Format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)
- [Remediating a Potentially Compromised S3 Bucket](https://docs.aws.amazon.com/guardduty/latest/ug/compromised-s3.html)
- [CloudTrail S3 Events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [CloudTrail Data Events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
- [S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Amazon GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)