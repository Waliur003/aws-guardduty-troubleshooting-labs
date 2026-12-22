# Lab 05 — Amazon GuardDuty Suspicious IAM Credential Activity

**Production-Style AWS Cloud Security Engineering Troubleshooting and Incident Investigation**

## Overview

This lab demonstrates how to investigate suspicious AWS Identity and Access Management (IAM) credential activity using Amazon GuardDuty, AWS CloudTrail, AWS CLI, Linux Bash, and jq.

IAM credentials are a critical part of AWS security. Organizations use IAM users, IAM roles, and temporary AWS Security Token Service (STS) credentials to access cloud resources and perform API operations.

If attackers obtain valid AWS credentials, they may be able to enumerate cloud resources, access sensitive information, create unauthorized infrastructure, change IAM permissions, or establish persistent access.

Amazon GuardDuty helps detect certain suspicious activities involving AWS credentials and API calls.

In this lab, we investigate the GuardDuty finding:

`UnauthorizedAccess:IAMUser/MaliciousIPCaller`

This finding indicates that an AWS API operation was invoked from an IP address identified as malicious.

Its default severity is **Medium**.

We simulate a production IAM security incident by generating an AWS-provided sample finding.

Next, we investigate the reported AWS principal, access key identifier, API operation, source IP address, location metadata, severity, and activity timeline.

We also examine CloudTrail management events and create a separate synthetic CloudTrail-style dataset to practice identifying suspicious API activity.

The fabricated dataset represents resource enumeration followed by an unsuccessful attempt to create an IAM access key.

After collecting evidence, we assess the potential security impact, investigate possible privilege escalation or credential misuse, document a root cause assessment, and prepare an authorized credential containment and remediation plan.

Finally, we verify that the GuardDuty detector remains enabled and that no real credentials, IAM policies, or production resources have been modified.

**Primary Learning Outcome:** Develop practical skills investigating suspicious IAM credential activity, analyzing GuardDuty findings, correlating AWS API evidence, and planning safe cloud security incident responses.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-005` |
| Lab | 05 — Suspicious IAM Credential Activity |
| Difficulty | Intermediate |
| Category | Identity Threat Detection |
| Primary Service | Amazon GuardDuty |
| Supporting Services | IAM, STS, CloudTrail |
| Region | `us-east-1` |
| Account | Authorized AWS sandbox |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Detector | Existing GuardDuty detector |
| Finding Type | `UnauthorizedAccess:IAMUser/MaliciousIPCaller` |
| Default Severity | Medium |
| Finding Resource | AWS IAM identity or credential metadata |
| Threat Indicator | API activity from known malicious IP |
| Primary Investigation | IAM principal, API, IP, timeline |
| CloudTrail Exercise | Synthetic suspicious API activity |
| Fault Injection | AWS-generated sample finding |
| Remediation | Credential response planning |
| Real Credential Rotation | Not performed |
| Real IAM Changes | None |
| Cleanup | Preserve existing GuardDuty detector |
| Incident Classification | Simulated security incident |

### Simulated Incident Severity

**SEV-3 — Potential IAM credential misuse**

### Potential Business Impact

A genuine IAM compromise may lead to:

- Unauthorized AWS resource access.
- Sensitive data exposure.
- IAM permission changes.
- New access key creation.
- Unauthorized EC2 or other infrastructure provisioning.
- Cloud resource enumeration.
- Cross-account access attempts.
- Persistence through new IAM identities.
- Security logging modifications.
- Financial and operational damage.

### Expected Outcome

A structured security investigation identifying the reported identity and suspicious API activity, with an evidence-based response plan and no unauthorized changes to real credentials.

---

## 02. Learning Objectives

This lab develops skills in:

1. Amazon GuardDuty IAM findings.
2. AWS IAM identity investigation.
3. IAM users and access keys.
4. STS temporary credentials.
5. GuardDuty sample findings.
6. Threat severity classification.
7. AWS API activity analysis.
8. Identifying affected principals.
9. Access key metadata investigation.
10. User and role session identification.
11. Source IP investigation.
12. IP geography and organization metadata.
13. CloudTrail management events.
14. CloudTrail access key searches.
15. Suspicious API sequences.
16. Resource enumeration.
17. Credential persistence attempts.
18. IAM privilege escalation indicators.
19. Failed API operations.
20. Investigation timelines.
21. Event correlation.
22. Linux JSON analysis.
23. Bash troubleshooting.
24. jq filtering.
25. Evidence collection.
26. Root cause analysis.
27. Credential containment planning.
28. Least-privilege remediation.
29. Verification and cleanup.
30. Cloud Security Engineering interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company uses AWS IAM and role-based access to operate its cloud infrastructure.

Developers, automation pipelines, and production workloads make AWS API requests using authorized credentials.

The Cloud Security Engineering team monitors this activity using Amazon GuardDuty and AWS CloudTrail.

One day, GuardDuty reports:

```text
UnauthorizedAccess:IAMUser/MaliciousIPCaller
```

The finding indicates that an AWS API request originated from an IP address associated with malicious activity.

The security team is concerned that credentials may have been leaked or misused.

### Investigation Questions

The assigned engineer must determine:

- Which AWS identity made the request?
- Was the identity an IAM user or temporary role session?
- Which access key was used?
- What API operation occurred?
- Did the operation succeed?
- What was the originating IP address?
- Was that IP expected?
- When did the activity occur?
- Were other API operations performed?
- Did the identity attempt to change permissions?
- Were unauthorized resources created?
- Is credential containment necessary?

### Lab Simulation

This lab uses an AWS-generated sample finding and fabricated CloudTrail-style events.

No real credential theft, unauthorized resource access, or privilege escalation occurs.

---

## 04. IAM Threat Detection Architecture

```text
                      AWS ACCOUNT
                           |
                           v
                     IAM Identity
                           |
             +-------------+-------------+
             |                           |
             v                           v
        IAM Access Key             STS Credentials
             |                           |
             +-------------+-------------+
                           |
                           v
                     AWS API Calls
                           |
               +-----------+-----------+
               |                       |
               v                       v
           CloudTrail              GuardDuty
               |                       |
               v                       v
           API Records            Threat Finding
               |                       |
               +-----------+-----------+
                           |
                           v
                    Security Engineer
                           |
                           v
                   Incident Investigation
                           |
                           v
                   Root Cause Assessment
                           |
                           v
                  Authorized Response
```

### Key Responsibilities

| Service | Responsibility |
|---|---|
| IAM | Identity and permissions |
| STS | Temporary AWS credentials |
| CloudTrail | Supported AWS API activity records |
| GuardDuty | Threat detection |
| AWS CLI | Investigation |
| jq | JSON analysis |
| Bash | Automation |

### Production Lesson

A GuardDuty identity finding identifies suspicious behavior, while CloudTrail helps reconstruct the associated AWS API activity.

---

## 05. Suspicious Credential Activity Architecture

```text
                   AWS Credentials
                         |
                         v
                 Suspicious Source IP
                         |
                         v
                    AWS API Request
                         |
                         v
                    Amazon GuardDuty
                         |
                         v
       UnauthorizedAccess:IAMUser/MaliciousIPCaller
                         |
                         v
                 Security Investigation
                         |
           +-------------+-------------+
           |             |             |
           v             v             v
         Identity      API Activity   Source IP
           |             |             |
           +-------------+-------------+
                         |
                         v
                   CloudTrail Review
                         |
                         v
                 Scope and Risk Analysis
                         |
                         v
                Credential Response Plan
```

### Security Considerations

A suspicious source IP may indicate credential misuse, but the source IP alone cannot establish that credentials were stolen.

An engineer must examine the identity, request context, timing, permissions, and associated API activity.

---

## 06. Understanding the GuardDuty Finding

### Finding Type

```text
UnauthorizedAccess:IAMUser/MaliciousIPCaller
```

### Meaning

This finding reports an AWS API call from an IP address identified by GuardDuty as malicious.

### Default Severity

```text
MEDIUM
```

### Potential Causes

- Leaked AWS access key.
- Compromised development environment.
- Exposed application secrets.
- Unauthorized credential use.
- An attacker using a valid session.
- A malicious network source associated with an otherwise legitimate request.

### Important Distinction

A `MaliciousIPCaller` finding and a `CompromisedCredentials` finding are not identical.

`MaliciousIPCaller` identifies suspicious source-IP activity.

`CredentialAccess:IAMUser/CompromisedCredentials` involves stronger indicators concerning potentially compromised credentials.

Neither finding eliminates the need for investigation.

---

## 07. Understanding AWS Credential Types

### IAM Users

IAM users may have long-term programmatic access keys.

These consist of:

- Access key ID.
- Secret access key.

The secret access key must never be published.

### IAM Roles

IAM roles provide permissions that can be assumed by authorized principals.

Role sessions generally use temporary credentials issued by STS.

### STS Credentials

Temporary credentials generally include:

- Access key ID.
- Secret access key.
- Session token.
- Expiration.

### Comparison

| Credential Type | Typical Use |
|---|---|
| IAM user access key | Long-term programmatic access |
| IAM role session | Temporary access |
| EC2 instance profile | Temporary credentials for EC2 |
| Lambda execution role | Temporary credentials for Lambda |
| Federated role session | User or workload federation |

### Investigation Principle

Do not assume every GuardDuty IAM-related finding represents a long-term IAM user access key.

Inspect the actual identity fields.

---

## 08. Understanding CloudTrail and Credential Evidence

CloudTrail records supported AWS API activity and provides important details for identity investigations.

### Useful CloudTrail Fields

| Field | Purpose |
|---|---|
| `eventTime` | Time of request |
| `eventName` | AWS API operation |
| `eventSource` | AWS service |
| `userIdentity` | Calling identity |
| `sourceIPAddress` | Request origin |
| `userAgent` | Calling software or tool |
| `requestParameters` | API request details |
| `errorCode` | Failure information |
| `awsRegion` | Region associated with event |
| `recipientAccountId` | Target account |

### Important

CloudTrail Event history generally supports recent management-event investigation.

For a complete production investigation, centralized CloudTrail trails or CloudTrail Lake may provide additional evidence, including configured data events.

CloudTrail `LookupEvents` supports one lookup attribute per request.

---

## 09. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- jq.
- Bash.
- Existing enabled GuardDuty detector.

### Relevant IAM Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings
guardduty:ListFindings
guardduty:GetFindings

cloudtrail:LookupEvents
```

Optional read-only production investigation permissions:

```text
iam:ListAccessKeys
iam:GetAccessKeyLastUsed
iam:GetUser
iam:ListAttachedUserPolicies
iam:ListUserPolicies
```

### Safety Rules

1. Use an authorized sandbox account.
2. Verify account and Region.
3. Do not create unnecessary access keys.
4. Do not expose AWS secrets.
5. Do not deactivate production credentials.
6. Do not rotate actual credentials for sample findings.
7. Do not modify IAM permissions.
8. Do not create unauthorized IAM users.
9. Do not assume sample identities are real.
10. Preserve sensitive evidence privately.
11. Use synthetic data for attack-sequence exercises.
12. Keep GuardDuty monitoring enabled.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open the Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create the Lab Directory

```bash
mkdir -p 05-suspicious-iam-credential-activity

cd 05-suspicious-iam-credential-activity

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

Install jq if required:

```bash
sudo apt update
sudo apt install -y jq
```

### Step 5 — Configure Environment

```bash
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""

export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)

export FINDING_TYPE="UnauthorizedAccess:IAMUser/MaliciousIPCaller"

export INCIDENT_ID="INC-GD-005"
```

### Step 6 — Verify Account

```bash
aws sts get-caller-identity
```

### Step 7 — Save Identity Evidence

```bash
aws sts get-caller-identity \
  > evidence/aws-identity.json
```

### Step 8 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private incident evidence
evidence/

# Local resource references
lab05-resources.env

# Credentials and temporary files
.env
.env.*
*.pem
*.key
*.log
*.tmp
*.credentials
EOF
```

### Step 9 — Verify Variables

```bash
echo "Incident: $INCIDENT_ID"
echo "Region: $AWS_REGION"
echo "Account: $ACCOUNT_ID"
echo "Finding type: $FINDING_TYPE"
```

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
    echo "STOP: GuardDuty detector missing"
    exit 1
  }
```

### Step 4 — Retrieve Configuration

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

### Step 6 — Inspect Detector Features

```bash
jq '{
  Status,
  CreatedAt,
  UpdatedAt,
  Features
}' evidence/detector-baseline.json
```

### Healthy Baseline

| Component | Expected |
|---|---|
| Account | Correct sandbox |
| Region | us-east-1 |
| Detector | Exists |
| Status | ENABLED |
| Threat monitoring | Active |
| IAM findings | Supported |

---

## 12. Generate the IAM Sample Finding

### Step 1 — Create Sample Finding

```bash
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "$FINDING_TYPE" \
  --region "$AWS_REGION"
```

### Step 2 — Record Investigation Time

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

### Step 5 — Inspect Finding IDs

```bash
jq '.FindingIds' \
  evidence/finding-search.json
```

If the result is empty, repeat the query when the generated sample becomes available.

### Step 6 — Extract Finding ID

```bash
export FINDING_ID=$(jq -r \
  '.FindingIds[0] // empty' \
  evidence/finding-search.json)
```

### Step 7 — Verify Finding Exists

```bash
test -n "$FINDING_ID" \
  || {
    echo "STOP: Sample finding not yet available"
    exit 1
  }
```

### Step 8 — Retrieve Complete Finding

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

### Result

A synthetic IAM-related security finding is available for investigation.

---

## 13. Verify Sample Finding Classification

### Step 1 — Inspect Additional Information

```bash
jq '.Findings[0].Service.AdditionalInfo' \
  evidence/finding-raw.json
```

### Step 2 — Decode Additional Information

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

### Step 4 — Verify Explicitly

```bash
jq -e '.sample == true' \
  evidence/additional-info.json \
  && echo "SYNTHETIC IAM FINDING CONFIRMED"
```

### Security Significance

The finding represents simulated credential activity.

It is not evidence that a real access key was leaked or that an actual IAM identity was compromised.

---

## 14. Analyze Finding Metadata and Severity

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
MEDIUM
```

### Step 3 — Save Triage Evidence

```bash
jq '.Findings[0] | {
  Id,
  Type,
  Title,
  Description,
  Severity,
  AccountId,
  Region
}' evidence/finding-raw.json \
  > evidence/finding-triage.json
```

### Severity Interpretation

Medium severity means the activity warrants investigation.

The actual incident priority could become higher if the identity has broad permissions, accesses critical resources, or performs unauthorized changes.

### Triage Matrix

| Attribute | Investigation Purpose |
|---|---|
| Finding ID | Incident reference |
| Finding type | Threat classification |
| Severity | Initial priority |
| Account ID | Affected environment |
| Region | Regional context |
| Description | Reported behavior |

---

## 15. Identify the IAM Principal

### Step 1 — Inspect Resource Metadata

```bash
jq '.Findings[0].Resource' \
  evidence/finding-raw.json
```

### Step 2 — Extract Access Key Details

```bash
jq '.Findings[0].Resource.AccessKeyDetails | {
  AccessKeyId,
  PrincipalId,
  UserName,
  UserType
}' evidence/finding-raw.json \
  > evidence/identity-investigation.json
```

### Step 3 — Inspect Identity Metadata

```bash
jq '{
  PrincipalId,
  UserName,
  UserType
}' evidence/identity-investigation.json
```

### Step 4 — Extract Principal ID

```bash
export SAMPLE_PRINCIPAL_ID=$(jq -r \
  '.Findings[0].Resource.AccessKeyDetails.PrincipalId // empty' \
  evidence/finding-raw.json)
```

### Step 5 — Extract User Name

```bash
export SAMPLE_USERNAME=$(jq -r \
  '.Findings[0].Resource.AccessKeyDetails.UserName // empty' \
  evidence/finding-raw.json)
```

### Step 6 — Extract Key Identifier Privately

```bash
export SAMPLE_ACCESS_KEY_ID=$(jq -r \
  '.Findings[0].Resource.AccessKeyDetails.AccessKeyId // empty' \
  evidence/finding-raw.json)
```

### Step 7 — Display Non-Key Identity Fields

```bash
echo "Principal ID: $SAMPLE_PRINCIPAL_ID"

echo "User name: $SAMPLE_USERNAME"
```

### Identity Fields

| Field | Meaning |
|---|---|
| AccessKeyId | Credential identifier |
| PrincipalId | Principal identifier |
| UserName | Associated username, when available |
| UserType | Identity type |

### Important

Do not confuse an access key ID with its secret access key.

Also, do not assume a sample identity exists in the actual AWS account.

---

## 16. Investigate the Suspicious AWS API Call

### Step 1 — Inspect Action Metadata

```bash
jq '.Findings[0].Service.Action' \
  evidence/finding-raw.json
```

### Step 2 — Extract AWS API Details

```bash
jq '
  .Findings[0].Service.Action.AwsApiCallAction
  | {
      Api,
      ServiceName,
      CallerType,
      ErrorCode,
      RemoteIpDetails,
      RemoteAccountDetails,
      AffectedResources
    }
' evidence/finding-raw.json \
  > evidence/api-investigation.json
```

### Step 3 — Inspect API Evidence

```bash
jq . evidence/api-investigation.json
```

### Step 4 — Extract Relevant Fields

```bash
jq -r '
  .Findings[0].Service.Action.AwsApiCallAction as $a |
  "API: \($a.Api // "unknown")",
  "Service: \($a.ServiceName // "unknown")",
  "Caller type: \($a.CallerType // "unknown")",
  "Error code: \($a.ErrorCode // "none reported")",
  "Source IP: \($a.RemoteIpDetails.IpAddressV4 // "unknown")"
' evidence/finding-raw.json
```

### API Risk Examples

| API | Possible Security Significance |
|---|---|
| ListBuckets | S3 resource discovery |
| DescribeInstances | EC2 enumeration |
| ListUsers | IAM discovery |
| CreateAccessKey | New credential creation |
| AttachUserPolicy | Permission assignment |
| PutUserPolicy | Permission modification |
| AssumeRole | Temporary credential acquisition |
| RunInstances | Compute provisioning |

These are examples of operations an investigator might review.

They are not necessarily operations present in the GuardDuty sample.

### Security Lesson

The API operation and the resulting effect are often more important than the source IP alone.

---

## 17. Investigate Source IP and Location

### Step 1 — Inspect Remote IP Information

```bash
jq '
  .Findings[0].Service.Action
  .AwsApiCallAction.RemoteIpDetails
' evidence/finding-raw.json
```

### Step 2 — Save IP Metadata

```bash
jq '
  .Findings[0].Service.Action.AwsApiCallAction.RemoteIpDetails
  | {
      IpAddressV4,
      Country,
      City,
      GeoLocation,
      Organization
    }
' evidence/finding-raw.json \
  > evidence/ip-investigation.json
```

### Step 3 — Inspect Metadata

```bash
jq . evidence/ip-investigation.json
```

### Step 4 — Extract Readable Indicators

```bash
jq -r '
  .Findings[0].Service.Action.AwsApiCallAction.RemoteIpDetails as $ip |
  "IP: \($ip.IpAddressV4 // "unknown")",
  "Country: \($ip.Country.CountryName // "unknown")",
  "City: \($ip.City.CityName // "unknown")",
  "Organization: \($ip.Organization.Org // "unknown")",
  "ASN: \($ip.Organization.Asn // "unknown")"
' evidence/finding-raw.json
```

### Investigation Questions

- Does the identity usually operate from this network?
- Does the reported organization make sense?
- Is the IP associated with known malicious infrastructure?
- Was the request part of an approved service?
- Was the identity using a VPN or corporate proxy?
- Were multiple unusual requests made?

### Important

IP geolocation is contextual evidence, not proof of an attack.

The sample IP metadata is simulated.

---

## 18. Analyze the Incident Timeline

### Step 1 — Inspect Timestamps

```bash
jq '.Findings[0] | {
  CreatedAt,
  UpdatedAt,
  EventFirstSeen: .Service.EventFirstSeen,
  EventLastSeen: .Service.EventLastSeen,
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

### Timeline Fields

| Field | Meaning |
|---|---|
| CreatedAt | Finding created |
| UpdatedAt | Finding updated |
| EventFirstSeen | Earliest associated activity |
| EventLastSeen | Most recent associated activity |
| Count | Aggregated occurrences |

### Production Considerations

A real investigation should establish whether activity happened once, occurred repeatedly, or is still ongoing.

Compare the finding timeline with actual CloudTrail timestamps.

---

## 19. Investigate CloudTrail IAM Activity

### Step 1 — Query IAM Management Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventSource,AttributeValue=iam.amazonaws.com \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/iam-cloudtrail.json
```

### Step 2 — Inspect Event Summaries

```bash
jq '.Events[] | {
  EventTime,
  EventName,
  Username,
  EventId
}' evidence/iam-cloudtrail.json
```

### Step 3 — Extract Detailed Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/iam-cloudtrail.json |
jq -c '{
  eventTime,
  eventName,
  eventSource,
  userIdentity: .userIdentity.arn,
  sourceIPAddress,
  errorCode
}'
```

### Step 4 — Search a Genuine Access Key

For a verified real access key in an authorized incident:

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=AccessKeyId,AttributeValue=REAL_ACCESS_KEY_ID \
  --region "$AWS_REGION" \
  --max-results 50
```

Replace the placeholder with the real key ID only when permitted.

### Important

Do not use the sample key as proof of a real identity's activity.

CloudTrail Event history can provide recent management events, but a complete production investigation may require other Regions, trails, or CloudTrail Lake.

IAM is a global service. Relevant global-service events and regional service events may need to be investigated in different logging locations.

---

## 20. Create Synthetic CloudTrail Investigation Evidence

### Objective

Practice suspicious API sequence analysis without using real credentials or generating unauthorized API activity.

### Step 1 — Create Fabricated Dataset

```bash
cat > evidence/simulated-cloudtrail.json <<'EOF'
[
  {
    "eventTime": "2026-12-20T10:00:00Z",
    "eventName": "ListBuckets",
    "eventSource": "s3.amazonaws.com",
    "sourceIPAddress": "198.51.100.45",
    "userIdentity": {
      "type": "IAMUser",
      "userName": "lab-simulated-user",
      "accessKeyId": "AKIAIOSFODNN7EXAMPLE"
    },
    "errorCode": null
  },
  {
    "eventTime": "2026-12-20T10:02:00Z",
    "eventName": "DescribeInstances",
    "eventSource": "ec2.amazonaws.com",
    "sourceIPAddress": "198.51.100.45",
    "userIdentity": {
      "type": "IAMUser",
      "userName": "lab-simulated-user",
      "accessKeyId": "AKIAIOSFODNN7EXAMPLE"
    },
    "errorCode": null
  },
  {
    "eventTime": "2026-12-20T10:04:00Z",
    "eventName": "CreateAccessKey",
    "eventSource": "iam.amazonaws.com",
    "sourceIPAddress": "198.51.100.45",
    "userIdentity": {
      "type": "IAMUser",
      "userName": "lab-simulated-user",
      "accessKeyId": "AKIAIOSFODNN7EXAMPLE"
    },
    "errorCode": "AccessDenied"
  }
]
EOF
```

### Step 2 — Validate JSON

```bash
jq empty evidence/simulated-cloudtrail.json \
  && echo "SYNTHETIC JSON VALID"
```

### Step 3 — Display Events

```bash
jq . evidence/simulated-cloudtrail.json
```

### Step 4 — Extract Timeline

```bash
jq -r '
  sort_by(.eventTime)[] |
  [
    .eventTime,
    .eventName,
    .sourceIPAddress,
    (.errorCode // "Success")
  ] | @tsv
' evidence/simulated-cloudtrail.json
```

Expected sequence:

```text
10:00 — ListBuckets — Success
10:02 — DescribeInstances — Success
10:04 — CreateAccessKey — AccessDenied
```

### Step 5 — Filter by Source IP

```bash
jq '
  .[]
  | select(.sourceIPAddress == "198.51.100.45")
' evidence/simulated-cloudtrail.json
```

### Step 6 — Count API Events

```bash
jq -r '
  group_by(.eventName)[]
  | "\(.[0].eventName): \(length)"
' evidence/simulated-cloudtrail.json
```

### Step 7 — Identify Failed Requests

```bash
jq '
  .[]
  | select(.errorCode != null)
  | {
      eventTime,
      eventName,
      sourceIPAddress,
      errorCode
    }
' evidence/simulated-cloudtrail.json
```

### Step 8 — Generate API Sequence Summary

```bash
jq '{
  DatasetType: "SYNTHETIC_CLOUDTRAIL_STYLE",
  TotalEvents: length,
  SourceIPs: (map(.sourceIPAddress) | unique),
  APIs: map(.eventName),
  FailedOperations: [
    .[]
    | select(.errorCode != null)
    | {eventName, errorCode}
  ]
}' evidence/simulated-cloudtrail.json \
  > evidence/api-sequence-analysis.json
```

### Investigation Interpretation

| Time | API | Possible Meaning |
|---|---|---|
| 10:00 | ListBuckets | S3 enumeration |
| 10:02 | DescribeInstances | EC2 enumeration |
| 10:04 | CreateAccessKey | Attempted credential creation |
| 10:04 | AccessDenied | Permission denied |

This pattern could warrant investigation if unexpected in a real environment.

The failed `CreateAccessKey` call does not mean a new key was created.

### Important

The synthetic CloudTrail records are independent of the AWS-generated GuardDuty sample.

They do not prove the GuardDuty sample's reported identity performed those operations.

---

## 21. Investigate Potential Privilege Escalation

### Important AWS API Operations

| API | Potential Security Concern |
|---|---|
| CreateAccessKey | Credential persistence |
| CreateUser | New identity creation |
| AttachUserPolicy | New permissions |
| PutUserPolicy | Inline policy changes |
| CreatePolicyVersion | Policy alteration |
| SetDefaultPolicyVersion | Activation of modified permissions |
| UpdateAssumeRolePolicy | Trust policy changes |
| AssumeRole | Temporary role access |
| StopLogging | CloudTrail logging disruption |
| DeleteTrail | Removal of a trail |

### Step 1 — Identify Sensitive Operations

```bash
jq '
  .[]
  | select(
      .eventName == "CreateAccessKey"
      or .eventName == "AttachUserPolicy"
      or .eventName == "PutUserPolicy"
      or .eventName == "AssumeRole"
  )
' evidence/simulated-cloudtrail.json
```

### Step 2 — Identify Denied Operations

```bash
jq -r '
  .[]
  | select(.errorCode != null)
  | "\(.eventTime) | \(.eventName) | \(.errorCode)"
' evidence/simulated-cloudtrail.json
```

### Step 3 — Group Events by Identity

```bash
jq -r '
  sort_by(.userIdentity.userName)
  | group_by(.userIdentity.userName)[]
  | "\((.[0].userIdentity.userName)): \(length) events"
' evidence/simulated-cloudtrail.json
```

### Security Interpretation

The simulated identity performed two read-oriented API calls and attempted a credential-management operation.

This could represent reconnaissance followed by an attempted persistence action.

However, the actions are fictional, and the final call failed.

### Production Lesson

Both successful and failed API calls can provide useful incident evidence.

---

## 22. Inspect Actual IAM Key Usage Safely

For a genuine IAM-user credential incident, engineers can investigate access key status and usage.

### Step 1 — Get Access Key Last Used

```bash
aws iam get-access-key-last-used \
  --access-key-id REAL_IAM_ACCESS_KEY_ID
```

### Step 2 — Inspect User Access Keys

```bash
aws iam list-access-keys \
  --user-name REAL_IAM_USERNAME
```

### Step 3 — Inspect User Metadata

```bash
aws iam get-user \
  --user-name REAL_IAM_USERNAME
```

### Step 4 — Inspect Attached Policies

```bash
aws iam list-attached-user-policies \
  --user-name REAL_IAM_USERNAME
```

### Step 5 — Inspect Inline Policies

```bash
aws iam list-user-policies \
  --user-name REAL_IAM_USERNAME
```

### Important Limitations

These are optional examples for an authorized real investigation.

They are not intended to run against the fictional IAM identity in the GuardDuty sample.

For assumed-role sessions, inspect the relevant STS and CloudTrail identity context rather than assuming an IAM username is available.

### Investigation Questions

- Is the key active?
- When was it last used?
- Which AWS service was accessed?
- From which Region?
- What permissions does the principal have?
- Does the principal have administrator access?
- Was the activity expected?

---

## 23. Root Cause Analysis — Five Whys

### Why 1 — Why did GuardDuty generate the alert?

The AWS sample-finding operation generated a simulated finding representing API activity from a known malicious IP address.

### Why 2 — Why is this activity suspicious?

An AWS API request from a malicious IP may indicate unauthorized credential use.

### Why 3 — What might cause this in production?

Potential causes include credential leakage, compromised endpoints, exposed secrets, or unauthorized use of temporary sessions.

### Why 4 — Can we prove credential compromise in this lab?

No.

The GuardDuty finding and CloudTrail-style events are synthetic.

### Why 5 — What evidence would be needed for a real root cause?

Actual CloudTrail records, validated identity metadata, source-IP context, affected resource changes, workload ownership, and information about credential exposure.

### Root Cause Matrix

| Component | Finding |
|---|---|
| Incident | INC-GD-005 |
| Finding type | UnauthorizedAccess:IAMUser/MaliciousIPCaller |
| Severity | Medium |
| Reported threat | Suspicious API caller IP |
| Finding origin | AWS sample |
| CloudTrail dataset | Fabricated |
| Confirmed compromise | No |
| Actual reason for lab alert | Sample generation |
| Production root cause | Undetermined |
| Next production step | Correlate genuine evidence |

### Conclusion

The lab simulates credential misuse indicators but does not establish an actual unauthorized AWS access event.

---

## 24. Production Remediation and Credential Containment

### Phase 1 — Validate the Finding

Confirm account, Region, identity type, credential identifier, source IP, API activity, and timestamps.

### Phase 2 — Determine Scope

Investigate which resources and AWS services were accessed.

Identify successful and failed operations.

### Phase 3 — Preserve Evidence

Retain GuardDuty finding data, available CloudTrail events, relevant IAM configurations, and change history.

### Phase 4 — Assess Credential Compromise

Determine whether the credentials were exposed or used without authorization.

### Phase 5 — Authorized Containment

Depending on evidence and identity type, approved actions may include:

- Deactivating a compromised IAM-user access key.
- Invalidating applicable temporary role sessions.
- Restricting permissions.
- Applying emergency access controls.
- Removing unauthorized IAM policy changes.

### Phase 6 — Remediation

Investigate and resolve the original credential exposure.

Rotate affected credentials when appropriate.

Remove unauthorized identities or resources.

Review application secret-management practices.

### Phase 7 — Restore Legitimate Access

Confirm legitimate workloads can authenticate and operate using approved credentials.

### Phase 8 — Verify

Check for continued unusual API activity, new GuardDuty findings, and unauthorized changes.

### Production Response Matrix

| Evidence | Potential Action |
|---|---|
| Sample finding | No credential changes |
| Unfamiliar IP, no confirmation | Investigate further |
| Confirmed leaked IAM-user key | Authorized containment and rotation |
| Compromised STS session | Investigate and invalidate applicable sessions |
| Unauthorized IAM policy change | Restore approved policy |
| Unauthorized resource creation | Investigate and remediate |
| Legitimate operation | Document and close appropriately |

### Important

Credential containment can disrupt production workloads.

It must follow approved incident response and recovery procedures.

---

## 25. Create Structured Incident Report

### Step 1 — Generate Incident Summary

```bash
jq '
  .Findings[0] |
  {
    IncidentId: "INC-GD-005",
    Scenario: "Suspicious IAM Credential Activity",
    FindingId: .Id,
    FindingType: .Type,
    Severity: .Severity,
    AccountId: .AccountId,
    Region: .Region,
    UserType: .Resource.AccessKeyDetails.UserType,
    UserName: .Resource.AccessKeyDetails.UserName,
    PrincipalId: .Resource.AccessKeyDetails.PrincipalId,
    Api: .Service.Action.AwsApiCallAction.Api,
    ServiceName: .Service.Action.AwsApiCallAction.ServiceName,
    RemoteIp: .Service.Action.AwsApiCallAction.RemoteIpDetails.IpAddressV4,
    FirstSeen: .Service.EventFirstSeen,
    LastSeen: .Service.EventLastSeen,
    Classification: "AWS-generated sample",
    ConfirmedCompromise: false,
    CredentialsChanged: false
  }
' evidence/finding-raw.json \
  > evidence/incident-summary.json
```

The report intentionally omits the access key ID.

### Step 2 — Inspect Summary

```bash
jq . evidence/incident-summary.json
```

### Step 3 — Verify Report Fields

```bash
jq -e \
  --arg type "$FINDING_TYPE" '
  .FindingType == $type
  and .FindingId != null
  and .ConfirmedCompromise == false
  and .CredentialsChanged == false
' evidence/incident-summary.json
```

Expected:

```text
true
```

### Step 4 — Create Human-Readable Conclusion

```bash
cat > evidence/investigation-conclusion.txt <<'EOF'
Incident: INC-GD-005
Scenario: Suspicious IAM Credential Activity

GuardDuty Finding:
UnauthorizedAccess:IAMUser/MaliciousIPCaller

Classification:
AWS-generated synthetic sample finding.

Investigation:
Reviewed IAM identity metadata, credential identifier,
AWS API action, source IP, severity, and timestamps.

Reviewed available CloudTrail management events.

Performed a separate synthetic CloudTrail API sequence
investigation involving resource discovery and a denied
access-key creation attempt.

Assessment:
No real IAM credential compromise confirmed.

Recommended Production Response:
Validate the identity and API activity, determine scope,
preserve evidence, and apply authorized containment if
credential misuse is established.

Outcome:
Investigation documented.
Real IAM credentials unchanged.
GuardDuty monitoring preserved.
EOF
```

### Evidence Quality Requirement

Separate all conclusions into:

- Facts supported by the actual GuardDuty sample.
- Observations from the fabricated training dataset.
- Hypothetical production risks.
- Recommended response actions.

Never present sample or fictional evidence as a real customer security incident.

---

## 26. Final Verification

### Step 1 — Verify Detector Status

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
  .Classification == "AWS-generated sample"
  and .ConfirmedCompromise == false
  and .CredentialsChanged == false
' evidence/incident-summary.json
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

### Final Verification Matrix

| Component | Expected |
|---|---|
| Detector | ENABLED |
| Finding | Retrieved |
| Finding type | Correct |
| Severity | Analyzed |
| IAM identity | Investigated |
| Access key metadata | Inspected privately |
| API operation | Investigated |
| Source IP | Investigated |
| Timeline | Documented |
| CloudTrail | Reviewed |
| Synthetic API sequence | Analyzed |
| Root cause | Assessed |
| Containment plan | Documented |
| Actual compromise | Not established |
| Credential modifications | None |

---

## 27. Cost Management and Safe Cleanup

### Cost Considerations

| Resource | Cost |
|---|---|
| Existing GuardDuty detector | Potential ongoing monitoring charges |
| GuardDuty protection features | Usage-dependent charges |
| CloudTrail Event history | Available for recent management-event investigation |
| Optional trails or CloudTrail Lake | May incur charges |
| New IAM users | None created |
| New access keys | None created |
| EC2 resources | None created |
| Synthetic JSON dataset | Local only |

### Step 1 — Inspect GuardDuty Features

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query 'Features[*].[Name,Status]' \
  --output table
```

### Step 2 — Save Local Resource References

```bash
cat > lab05-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export DETECTOR_ID="$DETECTOR_ID"
export FINDING_ID="$FINDING_ID"
export FINDING_TYPE="$FINDING_TYPE"
EOF

chmod 600 lab05-resources.env
```

### Step 3 — Restore Variables in a New Terminal

```bash
source lab05-resources.env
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

### Step 5 — Preserve AWS Security Resources

This lab does not:

- Disable GuardDuty.
- Delete the detector.
- Create IAM users.
- Generate real IAM access keys.
- Rotate credentials.
- Deactivate existing access keys.
- Change IAM policies.
- Modify trust relationships.
- Revoke role sessions.
- Create unauthorized AWS infrastructure.

### Cleanup Matrix

| Resource | Final State |
|---|---|
| GuardDuty detector | Retained |
| GuardDuty status | ENABLED |
| Sample finding | Retained for practice |
| IAM users | Unchanged |
| Access keys | Unchanged |
| IAM roles | Unchanged |
| IAM policies | Unchanged |
| CloudTrail | Read-only investigation |
| Local synthetic dataset | Private |
| Public GitHub | Documentation only |

### Security Warning

The detector will be reused in Lab 06.

Do not delete it during this lab's cleanup.

---

## 28. Interview Preparation — Questions and Answers

### Q1. What does UnauthorizedAccess:IAMUser/MaliciousIPCaller indicate?

An AWS API request originated from an IP address identified as malicious.

### Q2. What is the default severity?

Medium.

### Q3. Does a malicious-IP finding prove credentials were stolen?

No. It requires investigation.

### Q4. How do you identify the affected principal?

Inspect the GuardDuty finding's `Resource.AccessKeyDetails`.

### Q5. What is an access key ID?

An identifier associated with programmatic AWS credentials.

### Q6. What is the difference between an access key ID and a secret access key?

The access key ID identifies the credential. The secret access key is confidential material used to sign AWS requests.

### Q7. How do you identify the suspicious API call?

Inspect `Service.Action.AwsApiCallAction`.

### Q8. What does the source IP tell you?

The reported origin of the API request, which can provide useful security context.

### Q9. Can IP geolocation prove malicious activity?

No. It must be correlated with other evidence.

### Q10. What is the difference between IAM users and IAM roles?

IAM users may use long-term credentials, while IAM roles commonly provide temporary session credentials through STS.

### Q11. How can CloudTrail help investigate credential misuse?

It records supported API operations, caller identity, source IP, timestamps, and request details.

### Q12. How can you search CloudTrail using an access key ID?

Use `LookupEvents` with the `AccessKeyId` lookup attribute.

### Q13. Why examine failed API requests?

They may reveal attempted unauthorized actions or permission exploration.

### Q14. What might CreateAccessKey indicate?

Creation of additional long-term credentials, which may be legitimate administration or suspicious persistence depending on context.

### Q15. Does an AccessDenied CreateAccessKey event mean a key was created?

No. The denied request did not succeed.

### Q16. Why is ListBuckets relevant during an identity investigation?

It may represent resource discovery.

### Q17. Is ListBuckets automatically suspicious?

No. It is a common legitimate administration operation.

### Q18. What is privilege escalation?

Obtaining additional permissions beyond an identity's authorized access.

### Q19. What APIs might be relevant to IAM privilege escalation?

Examples include AttachUserPolicy, PutUserPolicy, CreatePolicyVersion, and UpdateAssumeRolePolicy.

### Q20. What should you do if an IAM access key is confirmed compromised?

Follow approved containment procedures, investigate impact, replace affected credentials, and remediate unauthorized changes.

### Q21. Can revoking credentials disrupt production?

Yes. Applications and automation may depend on the affected credentials.

### Q22. Should you rotate credentials from a GuardDuty sample finding?

No. Sample identities are synthetic.

### Q23. Why is least privilege important?

It limits the damage possible if a credential is compromised.

### Q24. What is the biggest lesson from this lab?

Suspicious credential activity requires correlation of identity, API operations, source IP, timestamps, permissions, and business context.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I investigated a suspicious IAM credential activity scenario using Amazon GuardDuty, CloudTrail, AWS CLI, and Linux.

First, I verified that the GuardDuty detector was enabled in the correct AWS Region.

I generated an AWS-provided sample finding representing API activity from a malicious IP address.

I retrieved and analyzed the finding's severity, principal identifier, credential metadata, API operation, source IP information, and timestamps.

Next, I reviewed available CloudTrail management events and practiced analyzing suspicious API behavior using a separate synthetic dataset.

The simulated events included S3 and EC2 enumeration followed by a denied attempt to create an IAM access key.

I assessed the possible security implications, identified the difference between successful and failed API operations, and documented appropriate credential containment procedures.

Finally, I created an incident summary and verified that GuardDuty remained enabled and no real AWS credentials or IAM policies had been modified.

This lab demonstrated IAM threat investigation, GuardDuty finding analysis, CloudTrail correlation, root cause assessment, and secure incident response planning.

---

## 29. Evidence and Repository Structure

### Lab Directory

```text
05-suspicious-iam-credential-activity/
│
├── README.md
├── .gitignore
├── lab05-resources.env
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
    ├── identity-investigation.json
    ├── api-investigation.json
    ├── ip-investigation.json
    ├── incident-timeline.json
    ├── iam-cloudtrail.json
    ├── simulated-cloudtrail.json
    ├── api-sequence-analysis.json
    ├── incident-summary.json
    ├── investigation-conclusion.txt
    ├── detector-final.json
    ├── finding-final.json
    └── investigation-completed.txt
```

The actual evidence files will depend on which commands and optional investigation branches are executed.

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
│   ├── README.md
│   └── .gitignore
│
├── 06-s3-protection-finding-investigation/
├── 07-eks-runtime-finding-investigation/
├── 08-guardduty-to-eventbridge-failure/
├── 09-guardduty-findings-not-reaching-sns/
└── 10-automated-finding-response-workflow/
```

### Recommended Public GitHub Folder

```text
05-suspicious-iam-credential-activity/
├── README.md
└── .gitignore
```

### Skills Demonstrated

- Amazon GuardDuty IAM finding investigation.
- AWS IAM credential security.
- STS credential concepts.
- AWS API activity analysis.
- CloudTrail management-event investigation.
- Access key metadata analysis.
- Source IP investigation.
- IAM principal identification.
- Finding severity assessment.
- Suspicious API sequence analysis.
- Privilege escalation awareness.
- Linux Bash.
- jq JSON parsing.
- Root cause analysis.
- Incident reporting.
- Credential containment planning.
- Least-privilege security operations.
- Safe cleanup.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates how Cloud Security Engineers investigate potentially suspicious AWS credential activity using GuardDuty and CloudTrail.

We established a healthy GuardDuty baseline and generated an AWS-provided sample finding for API requests associated with malicious IP infrastructure.

We retrieved the finding and inspected its severity, IAM principal information, access key identifier, API operation, source IP, and activity timeline.

We confirmed that the sample did not represent actual stolen credentials.

We also examined available CloudTrail management events and practiced reconstructing suspicious API activity from fabricated logs.

The synthetic API sequence included resource enumeration followed by an unsuccessful attempt to create an access key.

We evaluated the possible significance of these actions without assuming they represented actual attacker activity.

Next, we documented the evidence needed to confirm a genuine IAM credential compromise and outlined appropriate credential containment and remediation procedures.

Finally, we created a structured incident report and verified that GuardDuty monitoring remained enabled.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-005 |
| Scenario | Suspicious IAM Credential Activity |
| Region | us-east-1 |
| Finding Type | UnauthorizedAccess:IAMUser/MaliciousIPCaller |
| Default Severity | Medium |
| GuardDuty Sample | Generated |
| IAM Principal | Investigated |
| Access Key Metadata | Inspected |
| API Operation | Analyzed |
| Source IP | Analyzed |
| Timeline | Documented |
| CloudTrail | Reviewed |
| Synthetic API Sequence | Analyzed |
| Root Cause Assessment | Documented |
| Containment Plan | Prepared |
| Real Compromise | Not established |
| Real Credential Changes | None |
| GuardDuty Detector | Retained |
| Monitoring State | ENABLED |
| Incident Status | Investigation completed |

### Final Conclusion

AWS IAM credentials are a critical security boundary in cloud environments.

A suspicious credential-related GuardDuty finding should be investigated by identifying the AWS principal, credential type, API operations, source IP, timestamps, permissions, and affected resources.

Cloud Security Engineers should distinguish detection signals from confirmed compromise, preserve relevant evidence, and apply credential containment only through authorized procedures.

**Key Takeaway: Effective IAM credential incident response requires correlating GuardDuty findings with CloudTrail and IAM evidence before making high-impact access changes.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [GuardDuty IAM Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)
- [Generating GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [GuardDuty Finding Format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)
- [GuardDuty Finding Severity](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings-severity.html)
- [AWS CLI — ListDetectors](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-detectors.html)
- [AWS CLI — GetDetector](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-detector.html)
- [AWS CLI — CreateSampleFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/create-sample-findings.html)
- [AWS CLI — ListFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-findings.html)
- [AWS CLI — GetFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-findings.html)
- [CloudTrail LookupEvents](https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/lookup-events.html)
- [IAM GetAccessKeyLastUsed](https://docs.aws.amazon.com/cli/latest/reference/iam/get-access-key-last-used.html)
- [Responding to Potentially Compromised AWS Credentials](https://docs.aws.amazon.com/guardduty/latest/ug/compromised-creds.html)
- [Amazon GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)