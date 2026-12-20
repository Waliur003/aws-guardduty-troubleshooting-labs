# Lab 01 — Amazon GuardDuty Not Enabled

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve an Amazon GuardDuty monitoring outage caused by a disabled detector.

Amazon GuardDuty is an AWS threat detection service that continuously analyzes supported AWS data sources and workload activity to identify potentially malicious, suspicious, or unauthorized behavior.

Organizations rely on GuardDuty to detect suspicious IAM API activity, EC2 network behavior, S3 threats, Kubernetes security events, and other supported security findings.

However, GuardDuty cannot provide active threat detection in a Region when its detector is disabled.

An AWS account may contain a GuardDuty detector, but that does not necessarily mean monitoring is active.

A detector can have one of two primary states:

- `ENABLED` — GuardDuty monitoring is active.
- `DISABLED` — GuardDuty monitoring is suspended.

This lab reproduces a realistic security operations incident.

A Cloud Security Engineer discovers that GuardDuty is not actively monitoring the company's AWS account in `us-east-1`.

The detector exists, but its status is `DISABLED`.

We investigate the configuration, reproduce the monitoring outage in a controlled sandbox, identify the root cause, restore the detector, and verify recovery.

We also generate an AWS-provided sample finding to validate the findings workflow without creating malicious traffic.

Finally, we investigate CloudTrail management events, discuss preventive security controls, review costs, and safely clean up the lab resources.

**Primary Learning Outcome:** Understand how to verify Amazon GuardDuty regional monitoring status, distinguish suspended detectors from missing detectors, investigate administrative changes, and restore threat detection safely.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-001` |
| Lab | 01 — GuardDuty Not Enabled |
| Difficulty | Beginner |
| Incident Category | Security Monitoring Outage |
| Primary Service | Amazon GuardDuty |
| Supporting Services | AWS IAM, AWS CloudTrail |
| AWS Region | `us-east-1` |
| AWS Account | Authorized sandbox account |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Detector | Dedicated lab-created detector |
| Project Tag | `GuardDuty-Troubleshooting-Lab01` |
| Initial State | No detector or disabled lab detector |
| Healthy State | `ENABLED` |
| Fault State | `DISABLED` |
| Fault Injection | `update-detector --no-enable` |
| Investigation | ListDetectors, GetDetector, CloudTrail |
| Remediation | `update-detector --enable` |
| Verification | Enabled detector and sample finding |
| Sample Finding Type | `Backdoor:EC2/DenialOfService.Tcp` |
| Cleanup | Keep authorized lab detector or delete it |
| Production Safety | Never suspend an existing detector |

### Simulated Incident Severity

**SEV-2 — Security monitoring unavailable**

### Potential Business Impact

- Security monitoring is suspended.
- New threat findings are not generated during suspension.
- Suspicious activity may go undetected by GuardDuty.
- Incident response teams lose an important detection source.
- Security operations may incorrectly assume the account is protected.
- Compliance and security monitoring requirements may not be satisfied.
- Existing threats could remain undiscovered during the monitoring gap.

### Expected Outcome

GuardDuty is restored to `ENABLED` status in the intended AWS Region, and a safe sample finding confirms access to the findings workflow.

---

## 02. Learning Objectives

By completing this lab, we practice:

1. Amazon GuardDuty architecture.
2. AWS regional security monitoring.
3. GuardDuty detectors.
4. Detector creation.
5. Detector activation.
6. Detector suspension.
7. Detector status investigation.
8. Missing versus disabled detectors.
9. GuardDuty finding generation.
10. AWS-provided sample findings.
11. `guardduty:ListDetectors`.
12. `guardduty:GetDetector`.
13. `guardduty:CreateDetector`.
14. `guardduty:UpdateDetector`.
15. `guardduty:CreateSampleFindings`.
16. `guardduty:ListFindings`.
17. `guardduty:GetFindings`.
18. AWS account identification.
19. AWS Region verification.
20. CloudTrail management event investigation.
21. Healthy baseline establishment.
22. Controlled fault injection.
23. Security configuration comparison.
24. Root cause analysis.
25. Monitoring restoration.
26. Recovery verification.
27. Least-privilege security management.
28. GuardDuty cost awareness.
29. Safe cleanup.
30. Cloud Security Engineering interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company operates AWS workloads in the `us-east-1` Region.

Its security team expects Amazon GuardDuty to continuously monitor supported AWS activity for potential threats.

During a routine security audit, an engineer discovers that GuardDuty monitoring is unavailable.

The security team initially assumes that GuardDuty may not have been configured.

However, a detector ID appears when checking the account.

Further investigation reveals:

```text
Status: DISABLED
```

### Production Symptoms

- A GuardDuty detector exists.
- GuardDuty monitoring is suspended.
- Previously generated findings may still be visible.
- No new threat findings are generated during suspension.
- The security team cannot rely on GuardDuty for current threat detection.

### Investigation Questions

- Are the AWS account credentials correct?
- Is the intended Region selected?
- Does a GuardDuty detector exist?
- Is its status `ENABLED` or `DISABLED`?
- When was the detector last updated?
- Who changed its monitoring configuration?
- Were the changes authorized?
- Can monitoring be restored without deleting existing findings?
- How can recovery be verified?
- How can the organization prevent recurrence?

### Incident Goal

Identify the disabled detector as the root cause and restore monitoring without affecting existing production security controls.

---

## 04. Healthy GuardDuty Architecture

```text id="axcnrj"
                    AWS ACCOUNT
                        |
                        v
               AWS Activity Sources
                        |
          +-------------+-------------+
          |             |             |
          v             v             v
     API Activity   Network/DNS   Protection Plans
          |             |             |
          +-------------+-------------+
                        |
                        v
                 Amazon GuardDuty
                        |
                        v
                 Regional Detector
                        |
                        v
                  ENABLED State
                        |
                        v
                 Threat Detection
                        |
                        v
                 Security Findings
                        |
              +---------+---------+
              |                   |
              v                   v
         GuardDuty Console    EventBridge
                                  |
                                  v
                           Security Workflow
```

### Healthy Configuration

| Component | Expected |
|---|---|
| AWS account | Correct |
| AWS Region | `us-east-1` |
| GuardDuty detector | Exists |
| Detector status | `ENABLED` |
| Monitoring | Active |
| Finding API | Accessible |
| Security finding workflow | Available |

### Important

GuardDuty uses a regional detector.

A detector configured in one Region does not automatically establish GuardDuty coverage in every other Region.

---

## 05. Faulty GuardDuty Architecture

```text id="tgsyuc"
                  AWS ACCOUNT
                       |
                       v
                AWS Activity
                       |
                       v
              GuardDuty Detector
                       |
                       v
                   DISABLED
                       |
                       X
              Monitoring Suspended
                       |
                       v
            No New Threat Findings
                       |
                       v
                Security Blind Spot
```

### Fault Characteristics

| Component | State |
|---|---|
| AWS account | Correct |
| Region | Correct |
| Detector ID | Present |
| Detector status | `DISABLED` |
| Monitoring | Suspended |
| Existing findings | Retained |
| New threat findings | Not generated |
| Root cause | GuardDuty detector suspension |

### Important

The presence of a detector ID does not prove GuardDuty is enabled.

Always check the detector's actual status.

---

## 06. Understanding GuardDuty Detectors

A GuardDuty detector is a regional resource that represents the service's threat detection configuration in an AWS account.

### Detector Properties

A detector contains information such as:

```text id="woykxd"
Detector ID
Status
Creation Time
Update Time
Finding Publishing Frequency
Protection Feature Configuration
```

### Important Detector States

| State | Meaning |
|---|---|
| `ENABLED` | GuardDuty monitoring is active |
| `DISABLED` | GuardDuty monitoring is suspended |

### Detector Existence Versus Status

| ListDetectors Result | GetDetector Status | Interpretation |
|---|---|---|
| Empty list | Not applicable | No detector exists |
| Detector ID | ENABLED | GuardDuty is enabled |
| Detector ID | DISABLED | GuardDuty is suspended |

### Production Lesson

A Cloud Security Engineer must verify both resource existence and operational status.

---

## 07. Suspending Versus Deleting GuardDuty

Amazon GuardDuty supports suspending monitoring and deleting the detector.

These are different administrative operations.

### Suspend Monitoring

```bash
aws guardduty update-detector \
  --detector-id DETECTOR_ID \
  --no-enable \
  --region us-east-1
```

### Effect

- Stops GuardDuty threat monitoring.
- Stops generation of new threat findings.
- Preserves existing findings.
- Preserves detector configuration.
- Allows monitoring to be resumed later.

### Delete Detector

```bash
aws guardduty delete-detector \
  --detector-id DETECTOR_ID \
  --region us-east-1
```

### Effect

- Deletes the regional detector.
- Removes its configuration.
- Removes its existing findings.
- Stops GuardDuty monitoring.

### Comparison

| Feature | Suspend | Delete |
|---|---|---|
| Detector remains | Yes | No |
| Monitoring active | No | No |
| Existing findings retained | Yes | No |
| Configuration retained | Yes | No |
| Restore with UpdateDetector | Yes | No |
| Requires creating a new detector | No | Yes |

### Security Warning

Never suspend or delete an existing production detector just to reproduce a troubleshooting scenario.

---

## 08. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- jq.
- Bash.
- Authorized AWS credentials.

### Relevant AWS Permissions

```text id="ue2ltc"
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateDetector
guardduty:UpdateDetector
guardduty:DeleteDetector
guardduty:CreateSampleFindings
guardduty:ListFindings
guardduty:GetFindings

cloudtrail:LookupEvents
```

The setup identity may also need IAM permissions for GuardDuty service-linked role creation when enabling GuardDuty for the first time.

### Safety Rules

1. Use an authorized sandbox account.
2. Verify account ID before beginning.
3. Use `us-east-1` for the lab.
4. Check for an existing detector.
5. Never overwrite existing security monitoring.
6. Never suspend an existing detector.
7. Create a disposable detector only when none exists.
8. Save the lab-created detector ID.
9. Generate AWS-provided sample findings only.
10. Never generate unauthorized malicious traffic.
11. Inspect protection-plan costs.
12. Delete only resources created for this exercise.

### Existing Detector Rule

If a detector already exists, stop before the mutation steps.

Use read-only investigation commands or a separate isolated sandbox account.

---

## 09. Prepare WSL2 Ubuntu

### Step 1 — Open the Repository

```bash id="jxf398"
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Folder

```bash id="r6mpf4"
mkdir -p 01-guardduty-not-enabled

cd 01-guardduty-not-enabled

mkdir -p evidence
```

### Step 3 — Verify AWS CLI

```bash id="bv89tt"
aws --version
```

### Step 4 — Verify jq

```bash id="q38ml3"
jq --version
```

Install jq if necessary:

```bash id="i0yip4"
sudo apt update
sudo apt install -y jq
```

### Step 5 — Configure Region

```bash id="l58pa3"
export AWS_REGION="us-east-1"

export AWS_DEFAULT_REGION="$AWS_REGION"

export AWS_PAGER=""
```

### Step 6 — Retrieve Account ID

```bash id="pe0u5e"
export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)
```

### Step 7 — Configure Project Tag

```bash id="dyt9n3"
export PROJECT_TAG="GuardDuty-Troubleshooting-Lab01"
```

### Step 8 — Verify Identity

```bash id="sx6n2t"
aws sts get-caller-identity \
  > evidence/aws-identity.json
```

```bash id="sfdav1"
jq . evidence/aws-identity.json
```

### Step 9 — Create .gitignore

```bash id="b6yzvl"
cat > .gitignore <<'EOF'
# Private troubleshooting evidence
evidence/

# Local resource identifiers
lab01-resources.env

# Credentials and sensitive files
.env
.env.*
*.pem
*.key
*.log
*.tmp
EOF
```

### Important

Keep the evidence directory out of your public GitHub repository.

---

## 10. Verify Existing GuardDuty Detectors

### Step 1 — List Detectors

```bash id="om2qpa"
aws guardduty list-detectors \
  --region "$AWS_REGION" \
  > evidence/detectors-initial.json
```

### Step 2 — Inspect Results

```bash id="konllk"
jq . evidence/detectors-initial.json
```

### Possible Result — No Detector

```json id="dz9j0o"
{
  "DetectorIds": []
}
```

### Possible Result — Existing Detector

```json id="kci02j"
{
  "DetectorIds": [
    "EXISTING_DETECTOR_ID"
  ]
}
```

### Step 3 — Count Detectors

```bash id="whanoc"
jq '.DetectorIds | length' \
  evidence/detectors-initial.json
```

### Step 4 — Extract Existing Detector ID

```bash id="fbqxdx"
export EXISTING_DETECTOR_ID=$(jq -r \
  '.DetectorIds[0] // empty' \
  evidence/detectors-initial.json)
```

### Step 5 — Inspect Existing Detector

If an ID exists:

```bash id="pb8xwh"
aws guardduty get-detector \
  --detector-id "$EXISTING_DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/existing-detector.json
```

### Step 6 — Inspect Status

```bash id="fecqw6"
jq '{
  Status,
  CreatedAt,
  UpdatedAt,
  FindingPublishingFrequency,
  Features
}' evidence/existing-detector.json
```

### Important Safety Decision

If a pre-existing detector is present, do not proceed with the fault injection.

This lab will only modify a detector created specifically for the exercise.

---

## 11. Create a Disposable GuardDuty Detector

### Step 1 — Verify No Existing Detector

```bash id="hxa8k1"
test "$(jq '.DetectorIds | length' \
  evidence/detectors-initial.json)" -eq 0 \
  || {
    echo "STOP: Existing detector detected"
    exit 1
  }
```

### Step 2 — Create Detector in Disabled State

```bash id="yp8gu1"
aws guardduty create-detector \
  --no-enable \
  --tags "Project=$PROJECT_TAG" \
  --region "$AWS_REGION" \
  > evidence/detector-created.json
```

### Step 3 — Extract Detector ID

```bash id="v3o5ce"
export DETECTOR_ID=$(jq -r \
  '.DetectorId' \
  evidence/detector-created.json)
```

### Step 4 — Verify Detector ID

```bash id="8d4j59"
echo "$DETECTOR_ID"
```

### Step 5 — Save Ownership Marker

```bash id="tcfut2"
printf '%s\n' "$DETECTOR_ID" \
  > evidence/lab-created-detector.id
```

### Step 6 — Retrieve Detector Status

```bash id="frvgrj"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-created-disabled.json
```

### Step 7 — Verify Disabled State

```bash id="yeo6lt"
jq -e '.Status == "DISABLED"' \
  evidence/detector-created-disabled.json
```

Expected:

```text id="34lusx"
true
```

### Result

A dedicated GuardDuty detector exists in the sandbox account but is not currently enabled.

---

## 12. Establish Healthy Baseline

### Step 1 — Enable Detector

```bash id="k6996h"
aws guardduty update-detector \
  --detector-id "$DETECTOR_ID" \
  --enable \
  --region "$AWS_REGION"
```

### Step 2 — Retrieve Healthy Configuration

```bash id="lotf7g"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-healthy.json
```

### Step 3 — Inspect Status

```bash id="xl26kb"
jq -r '.Status' \
  evidence/detector-healthy.json
```

Expected:

```text id="z7d64n"
ENABLED
```

### Step 4 — Verify Enabled State

```bash id="46c6zt"
jq -e '.Status == "ENABLED"' \
  evidence/detector-healthy.json
```

Expected:

```text id="o0a4iq"
true
```

### Step 5 — Inspect Protection Features

```bash id="5f3h9z"
jq '.Features' \
  evidence/detector-healthy.json
```

### Step 6 — Inspect Detector Metadata

```bash id="ewdj96"
jq '{
  Status,
  CreatedAt,
  UpdatedAt,
  FindingPublishingFrequency
}' evidence/detector-healthy.json
```

### Healthy Baseline Matrix

| Component | Expected |
|---|---|
| AWS account | Sandbox |
| Region | us-east-1 |
| Detector ID | Present |
| Status | ENABLED |
| Monitoring | Active |
| Protection features | Inspected |
| Findings API | Available |

### Important

A detector's status verifies the primary monitoring state.

Specific optional protection features should be verified separately.

---

## 13. Generate Healthy Sample Finding

### Objective

Validate that GuardDuty can generate and expose a safe sample finding.

### Step 1 — Generate Sample

```bash id="1s9pf4"
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "Backdoor:EC2/DenialOfService.Tcp" \
  --region "$AWS_REGION"
```

### Step 2 — List Findings

```bash id="xy18cr"
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/findings-healthy.json
```

### Step 3 — Inspect Finding IDs

```bash id="af0q5v"
jq '.FindingIds' \
  evidence/findings-healthy.json
```

### Step 4 — Extract Finding ID

```bash id="irt8f2"
export FINDING_ID=$(jq -r \
  '.FindingIds[0] // empty' \
  evidence/findings-healthy.json)
```

If no finding ID appears immediately, repeat ListFindings after the sample becomes available.

### Step 5 — Retrieve Finding Details

Once the ID is available:

```bash id="hmt3aq"
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/sample-finding-details.json
```

### Step 6 — Inspect Finding

```bash id="0yfz1h"
jq '.Findings[] | {
  Id,
  Type,
  Title,
  Severity,
  Description,
  AccountId,
  Region,
  CreatedAt,
  UpdatedAt
}' evidence/sample-finding-details.json
```

### Step 7 — Verify Finding Exists

```bash id="snvr7j"
jq -e '.Findings | length > 0' \
  evidence/sample-finding-details.json
```

Expected:

```text id="m8a4gf"
true
```

### Important

This is an AWS-generated sample finding.

It does not indicate an actual EC2 compromise or malicious network activity.

---

## 14. Fault Injection — Suspend GuardDuty

### Production Scenario

An administrator unintentionally suspends GuardDuty monitoring through a configuration change.

### Step 1 — Verify Ownership Marker

```bash id="g38n9l"
test "$DETECTOR_ID" = "$(cat \
  evidence/lab-created-detector.id)" \
  && echo "LAB DETECTOR VERIFIED"
```

Expected:

```text id="0hyipq"
LAB DETECTOR VERIFIED
```

### Step 2 — Record Fault Timestamp

```bash id="qk3lw8"
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault-start.txt
```

### Step 3 — Suspend Detector

```bash id="z6tmut"
aws guardduty update-detector \
  --detector-id "$DETECTOR_ID" \
  --no-enable \
  --region "$AWS_REGION"
```

### Step 4 — Retrieve Faulty Configuration

```bash id="q9mw0j"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-faulty.json
```

### Step 5 — Inspect Status

```bash id="p0w5jv"
jq -r '.Status' \
  evidence/detector-faulty.json
```

Expected:

```text id="1ouahg"
DISABLED
```

### Step 6 — Verify Fault

```bash id="ecg4c6"
jq -e '.Status == "DISABLED"' \
  evidence/detector-faulty.json \
  && echo "GUARDDUTY MONITORING OUTAGE REPRODUCED"
```

### Fault Result

The detector is suspended.

New GuardDuty threat monitoring and new threat finding generation stop until monitoring is restored.

---

## 15. Investigate Detector Existence and State

### Step 1 — List Detectors During Fault

```bash id="ujjdrc"
aws guardduty list-detectors \
  --region "$AWS_REGION" \
  > evidence/detectors-during-fault.json
```

### Step 2 — Verify Detector Still Exists

```bash id="bdrziq"
jq -e \
  --arg id "$DETECTOR_ID" '
  .DetectorIds | index($id) != null
' evidence/detectors-during-fault.json
```

Expected:

```text id="w7mw0n"
true
```

### Step 3 — Inspect Faulty Configuration

```bash id="qaugtl"
jq '{
  Status,
  CreatedAt,
  UpdatedAt,
  FindingPublishingFrequency,
  Features
}' evidence/detector-faulty.json
```

### Step 4 — Compare Healthy and Faulty States

```bash id="774oyk"
jq -n \
  --slurpfile healthy evidence/detector-healthy.json \
  --slurpfile faulty evidence/detector-faulty.json \
  '{
    HealthyStatus: $healthy[0].Status,
    FaultyStatus: $faulty[0].Status,
    HealthyUpdatedAt: $healthy[0].UpdatedAt,
    FaultyUpdatedAt: $faulty[0].UpdatedAt
  }'
```

### Expected State Comparison

```text id="isg7qy"
HealthyStatus = ENABLED
FaultyStatus = DISABLED
```

### Root Cause Evidence

The GuardDuty detector still exists, but its monitoring state changed from enabled to disabled.

---

## 16. Investigate Existing Findings During Suspension

### Step 1 — List Findings

```bash id="5xm3dr"
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/findings-during-fault.json
```

### Step 2 — Inspect IDs

```bash id="qxv90x"
jq '.FindingIds' \
  evidence/findings-during-fault.json
```

### Step 3 — Compare Healthy and Faulty Findings

```bash id="v05cdc"
echo "Healthy finding IDs:"

jq '.FindingIds' evidence/findings-healthy.json

echo "Findings during suspension:"

jq '.FindingIds' evidence/findings-during-fault.json
```

### Important

Existing findings may remain visible while GuardDuty is suspended.

Therefore, existing findings do not prove that GuardDuty is currently monitoring the account.

### Production Lesson

Always use detector status to verify active monitoring.

---

## 17. Investigate CloudTrail UpdateDetector Events

### Objective

Determine which principal changed GuardDuty monitoring and when.

### Step 1 — Query UpdateDetector Events

```bash id="fw1eje"
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=UpdateDetector \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-update-detector.json
```

### Step 2 — Extract Relevant Details

```bash id="8j8724"
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-update-detector.json |
jq -c '{
  eventTime,
  eventName,
  userIdentity: .userIdentity.arn,
  sourceIPAddress,
  requestParameters,
  errorCode
}'
```

### Important CloudTrail Fields

| Field | Purpose |
|---|---|
| `eventTime` | When the change occurred |
| `eventName` | API operation |
| `userIdentity` | Principal making the change |
| `sourceIPAddress` | Source of the request |
| `requestParameters` | Detector ID and requested setting |
| `errorCode` | API failure, if present |

### Step 3 — Look for Disabled Configuration

Inspect the relevant CloudTrail event for a detector update with:

```text id="0oquyl"
enable=false
```

### Step 4 — Compare Incident Timestamp

```bash id="r20p8t"
echo "Fault start:"

cat evidence/fault-start.txt

echo "Detector updated at:"

jq -r '.UpdatedAt' \
  evidence/detector-faulty.json
```

### Production Investigation

Determine whether the configuration change originated from:

- An approved administrator.
- A deployment pipeline.
- Infrastructure as Code.
- An automated security workflow.
- An unexpected or unauthorized principal.

### CloudTrail Limitations

CloudTrail event delivery can be delayed.

Event history is Region-specific and depends on available logging records.

---

## 18. Root Cause Analysis — Five Whys

### Why 1 — Why did GuardDuty monitoring stop?

The detector was disabled.

### Why 2 — Why was the detector disabled?

An `UpdateDetector` operation changed its enabled setting to false.

### Why 3 — Why was the operation permitted?

The calling AWS principal had authorization to modify the GuardDuty detector.

### Why 4 — Why was the monitoring outage not automatically detected?

The sandbox did not include a separate configuration-change alert.

### Why 5 — How can this be prevented?

Restrict detector-management permissions, require change approval, monitor GuardDuty administrative events, and verify monitoring status regularly.

### Root Cause Summary

| Component | Finding |
|---|---|
| Incident | INC-GD-001 |
| GuardDuty detector | Exists |
| Healthy state | ENABLED |
| Fault state | DISABLED |
| Root cause | Monitoring suspended |
| Detection gap | New findings unavailable during suspension |
| Remediation | Re-enable detector |
| Prevention | IAM least privilege and configuration monitoring |

### Root Cause Conclusion

GuardDuty was not missing.

The detector existed but was suspended, preventing active threat monitoring.

---

## 19. Remediation — Restore GuardDuty Monitoring

### Step 1 — Re-enable Detector

```bash id="9n4shd"
aws guardduty update-detector \
  --detector-id "$DETECTOR_ID" \
  --enable \
  --region "$AWS_REGION"
```

### Step 2 — Retrieve Restored Configuration

```bash id="fslbga"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-restored.json
```

### Step 3 — Verify Status

```bash id="gprgi9"
jq -e '.Status == "ENABLED"' \
  evidence/detector-restored.json
```

Expected:

```text id="3s7k45"
true
```

### Step 4 — Verify Detector Exists

```bash id="6zcy8f"
aws guardduty list-detectors \
  --region "$AWS_REGION" \
  > evidence/detectors-restored.json
```

```bash id="sklhyx"
jq -e \
  --arg id "$DETECTOR_ID" '
  .DetectorIds | index($id) != null
' evidence/detectors-restored.json
```

Expected:

```text id="3ijg87"
true
```

### Step 5 — Verify Using AWS CLI Query

```bash id="vdwvn9"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query Status \
  --output text
```

Expected:

```text id="u9fg8b"
ENABLED
```

### Remediation Result

GuardDuty monitoring is restored for the lab detector in `us-east-1`.

---

## 20. Recovery Verification — Sample Finding

### Step 1 — Generate a Sample Finding

```bash id="fiu4a2"
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "Backdoor:EC2/DenialOfService.Tcp" \
  --region "$AWS_REGION"
```

### Step 2 — List Findings

```bash id="djvl4r"
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/findings-after-recovery.json
```

### Step 3 — Inspect Finding IDs

```bash id="8d6gv5"
jq '.FindingIds' \
  evidence/findings-after-recovery.json
```

### Step 4 — Extract Finding ID

```bash id="sfqbsz"
export RECOVERY_FINDING_ID=$(jq -r \
  '.FindingIds[0] // empty' \
  evidence/findings-after-recovery.json)
```

### Step 5 — Retrieve Finding Details

Once the ID is available:

```bash id="ex3hqy"
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$RECOVERY_FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/recovery-finding-details.json
```

### Step 6 — Verify Finding

```bash id="m95v3b"
jq -e '.Findings | length > 0' \
  evidence/recovery-finding-details.json
```

Expected:

```text id="a6h0f2"
true
```

### Step 7 — Inspect Finding Metadata

```bash id="xlazsf"
jq '.Findings[] | {
  Type,
  Title,
  Severity,
  AccountId,
  Region,
  CreatedAt,
  UpdatedAt
}' evidence/recovery-finding-details.json
```

### Important

Generating a second sample of the same finding type may update or aggregate an existing sample finding.

Do not require a new finding ID as the only proof of recovery.

The primary recovery verification is:

```text id="9hutbe"
Detector Status = ENABLED
```

The sample finding is an additional functional check.

---

## 21. Final Verification Matrix

| Component | Baseline | Fault | Recovery |
|---|---|---|---|
| Detector exists | Yes | Yes | Yes |
| Detector status | ENABLED | DISABLED | ENABLED |
| Monitoring | Active | Suspended | Active |
| Existing findings | Available | Retained | Available |
| New threat detection | Active | Suspended | Restored |
| Sample finding API | Success | Not tested | Success |
| Incident state | Healthy | Monitoring outage | Resolved |

### Recovery Checklist

- Detector ID is unchanged.
- Detector status is enabled.
- AWS account is correct.
- AWS Region is correct.
- Sample findings can be retrieved.
- Root cause has been documented.
- No unrelated security configuration was changed.

### Final Recovery Conclusion

The monitoring outage is resolved after GuardDuty is re-enabled and its operational status is verified.

---

## 22. Security Engineering and Prevention

### Least-Privilege IAM

Restrict permissions such as:

```text id="ml77e9"
guardduty:CreateDetector
guardduty:UpdateDetector
guardduty:DeleteDetector
```

to authorized security administrators.

### CloudTrail Monitoring

Audit GuardDuty configuration changes.

### EventBridge Notifications

Create monitoring rules for relevant administrative events involving detector modification or deletion.

### Regional Compliance Checks

Verify GuardDuty status across all required Regions.

### Centralized Security Management

Organizations using multiple accounts can consider delegated GuardDuty administration through AWS Organizations.

### Configuration Drift Detection

Detect when the enabled state differs from the organization's approved security baseline.

### Change Approval

Require approved change procedures before suspending or deleting GuardDuty.

### Production Prevention Matrix

| Control | Purpose |
|---|---|
| IAM least privilege | Restrict detector modification |
| CloudTrail | Audit configuration changes |
| EventBridge | Detect relevant management events |
| Regional checks | Find monitoring gaps |
| Organizations | Centralize GuardDuty governance |
| Change control | Prevent unintended suspension |
| Security review | Validate monitoring coverage |

### Production Lesson

Threat detection must be continuously verified.

A configured but disabled security service creates a monitoring gap.

---

## 23. Cost Management

Amazon GuardDuty is a paid service.

Costs depend on monitored activity, enabled protection plans, supported resources, and the applicable pricing model.

### Potential Cost Sources

| Service | Cost Consideration |
|---|---|
| GuardDuty foundational monitoring | Usage-based charges |
| S3 Protection | Applicable monitoring charges |
| EKS Runtime Monitoring | Runtime monitoring charges |
| Other protection features | Feature-specific charges |
| CloudTrail | Applicable logging charges |
| EventBridge | Event-processing charges if configured |
| CloudWatch | Logs and metrics charges if configured |

### Step 1 — Inspect Protection Features

```bash id="414qnq"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query 'Features[*].[Name,Status]' \
  --output table
```

### Step 2 — Inspect Detector State

```bash id="80pv58"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query Status \
  --output text
```

### Cost-Control Recommendations

- Use a sandbox account.
- Prefer AWS sample findings.
- Avoid unnecessary EC2 or EKS resources.
- Inspect the enabled protection plans.
- Review billing before keeping the detector active.
- Delete the lab-created detector when it is no longer needed.
- Never delete pre-existing organizational monitoring to reduce lab costs.

### Important

AWS GuardDuty free trials and charges depend on the account and enabled features.

Do not assume that a newly enabled detector is always free.

---

## 24. Safe Cleanup — Keep Detector for Lab 02

### Option A — Keep the Detector

This option is convenient when continuing the GuardDuty troubleshooting series in the same sandbox account.

### Step 1 — Verify Enabled Status

```bash id="33gf17"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query Status \
  --output text
```

Expected:

```text id="zn434d"
ENABLED
```

### Step 2 — Save Resource Information

```bash id="nlcurs"
cat > lab01-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export DETECTOR_ID="$DETECTOR_ID"
export PROJECT_TAG="$PROJECT_TAG"
EOF

chmod 600 lab01-resources.env
```

Restore variables in a new terminal:

```bash id="74q67m"
source lab01-resources.env
```

### Step 3 — Preserve Lab Ownership Marker

Keep:

```text id="z8nput"
evidence/lab-created-detector.id
```

### Important

Keeping GuardDuty enabled may continue incurring charges.

Use this option only if continued monitoring in the sandbox is intentional.

---

## 25. Safe Cleanup — Delete the Lab Detector

### Option B — Remove the Disposable Detector

Use this option if the detector was created exclusively for this lab and is no longer required.

**Warning:** Deleting a GuardDuty detector removes its findings and configuration in the Region.

### Step 1 — Verify Ownership Marker

```bash id="gp91h2"
test -f evidence/lab-created-detector.id \
  || {
    echo "STOP: Ownership marker missing"
    exit 1
  }
```

### Step 2 — Verify Detector ID

```bash id="6s7h66"
test "$DETECTOR_ID" = "$(cat \
  evidence/lab-created-detector.id)" \
  || {
    echo "STOP: Detector ID mismatch"
    exit 1
  }
```

### Step 3 — Verify Account Identity

```bash id="grh9qx"
aws sts get-caller-identity
```

### Step 4 — Verify Detector Exists

```bash id="dpfj0g"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION"
```

### Step 5 — Delete Lab Detector

Only proceed after confirming that it is your disposable, standalone sandbox detector and is not used by organizational security management.

```bash id="lytegs"
aws guardduty delete-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION"
```

### Step 6 — Verify Removal

```bash id="5oi808"
aws guardduty list-detectors \
  --region "$AWS_REGION" \
  > evidence/detectors-after-cleanup.json
```

### Step 7 — Confirm No Detector Remains

```bash id="48jbsv"
jq -e '.DetectorIds | length == 0' \
  evidence/detectors-after-cleanup.json
```

Expected:

```text id="q0zy3o"
true
```

### Cleanup Matrix

| Component | Option A | Option B |
|---|---|---|
| Detector | Retained | Deleted |
| Status | ENABLED | Not applicable |
| Monitoring | Active | Stopped |
| Existing findings | Preserved | Deleted |
| Configuration | Preserved | Removed |
| Future costs | Possible | Detector billing stops |
| Lab 02 | Reuse detector | Create a new one |

---

## 26. Common Troubleshooting Errors

### Error 1 — AccessDeniedException

The AWS identity may lack the necessary GuardDuty API permissions.

**Investigation:**

```bash id="1i6ad9"
aws sts get-caller-identity
```

Review the exact denied API action and applicable IAM permissions.

### Error 2 — Detector Already Exists

The account already has GuardDuty configured in the Region.

**Investigation:**

```bash id="8yvlp4"
aws guardduty list-detectors \
  --region "$AWS_REGION"
```

Do not attempt to create a second detector for the same account and Region.

### Error 3 — Wrong AWS Region

The detector exists in another Region.

**Investigation:**

```bash id="pyy0of"
echo "$AWS_REGION"

aws guardduty list-detectors \
  --region "$AWS_REGION"
```

### Error 4 — Detector Exists but Is Disabled

**Investigation:**

```bash id="im2ai1"
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query Status \
  --output text
```

**Remediation:** Re-enable only if authorized.

### Error 5 — No Findings Visible

An enabled detector may have no genuine findings.

Use a supported sample finding to test findings visibility.

### Error 6 — CloudTrail Event Missing

CloudTrail may not have delivered the event yet, or logging visibility may be limited.

Retry the lookup and verify account, Region, and event name.

### Error 7 — Existing Findings Appear During Suspension

Existing findings remain available while GuardDuty is suspended.

They do not prove that the detector is currently enabled.

---

## 27. Production Incident Response Workflow

```text id="j44mrt"
Security Monitoring Issue Reported
                |
                v
Verify AWS Account
                |
                v
Verify AWS Region
                |
                v
List GuardDuty Detectors
                |
                v
Detector Exists?
       |                 |
      No                Yes
       |                 |
       v                 v
Review Enablement    GetDetector Status
Requirements              |
                          v
                   ENABLED or DISABLED?
                       |        |
                    ENABLED   DISABLED
                       |        |
                       v        v
                  Investigate  Review Update
                  Other Causes Detector Events
                                |
                                v
                         Identify Root Cause
                                |
                                v
                         Approved Remediation
                                |
                                v
                         Restore Monitoring
                                |
                                v
                         Verify Detector Status
                                |
                                v
                         Test Sample Finding
                                |
                                v
                         Document Recovery
```

### Engineering Principles

- Verify before changing.
- Preserve evidence.
- Avoid production fault injection.
- Investigate the exact configuration.
- Restore only the intended setting.
- Verify recovery.
- Apply least privilege.
- Control costs.
- Document the incident.

---

## 28. Interview Preparation — Questions and Answers

### Q1. What is Amazon GuardDuty?

Amazon GuardDuty is an AWS threat detection service that analyzes supported AWS activity to identify suspicious or potentially malicious behavior.

### Q2. What is a GuardDuty detector?

A regional resource representing GuardDuty monitoring configuration in an AWS account.

### Q3. How do you check whether GuardDuty is enabled?

Run `ListDetectors` to find the detector ID and `GetDetector` to check its status.

### Q4. Can a detector exist while monitoring is disabled?

Yes. Its status can be `DISABLED`.

### Q5. What is the difference between a missing detector and a disabled detector?

A missing detector has no GuardDuty detector resource in that account and Region. A disabled detector exists but monitoring is suspended.

### Q6. What happens when GuardDuty is suspended?

It stops monitoring new activity and generating new threat findings.

### Q7. Are existing findings deleted when GuardDuty is suspended?

No. Existing findings and detector configuration are retained.

### Q8. What happens when a detector is deleted?

The regional detector, its configuration, and existing findings are removed.

### Q9. How would you enable GuardDuty using AWS CLI?

Use CreateDetector if no detector exists, or UpdateDetector with `--enable` to restore a suspended detector.

### Q10. How would you suspend GuardDuty?

Use `UpdateDetector` with `--no-enable`, but only for an authorized detector.

### Q11. How can you investigate who disabled GuardDuty?

Search CloudTrail for `UpdateDetector` and inspect the caller identity, timestamp, and request parameters.

### Q12. Is GuardDuty regional or global?

GuardDuty is a regional service.

### Q13. Does an empty finding list mean GuardDuty is broken?

No. An enabled detector may have no findings.

### Q14. What is a GuardDuty sample finding?

Synthetic finding data generated by AWS to help test finding visibility and integrations.

### Q15. Does a sample finding represent a real attack?

No.

### Q16. How do you generate sample findings?

Use `CreateSampleFindings` with a detector ID and supported finding type.

### Q17. Can GuardDuty send findings to EventBridge?

Yes. GuardDuty integrates with Amazon EventBridge.

### Q18. Can GuardDuty monitor EC2-related threats?

Yes. GuardDuty supports threat detection involving EC2-related activity.

### Q19. Can GuardDuty monitor suspicious IAM credential activity?

Yes. GuardDuty can detect suspicious AWS account and API activity.

### Q20. Does enabling a detector guarantee all optional protection plans are active?

No. Verify supported feature configurations separately.

### Q21. Why is monitoring status important?

A configured but disabled detector creates a security visibility gap.

### Q22. How can you prevent accidental GuardDuty suspension?

Use least-privilege IAM, configuration monitoring, change approval, and alerts on administrative changes.

### Q23. What is the safest way to test a disabled-detector incident?

Create a disposable detector in an isolated sandbox account, rather than modifying production monitoring.

### Q24. How do you verify remediation?

Confirm the detector's status is `ENABLED` and validate the expected findings workflow.

### Q25. How would you explain this lab in an interview?

I created an Amazon GuardDuty troubleshooting environment in a dedicated AWS sandbox account.

First, I verified the account, Region, and existing detector configuration.

I created a disposable detector and established a healthy monitoring baseline by enabling it.

I generated an AWS-provided sample finding to validate the findings workflow.

Next, I deliberately suspended the detector using the AWS CLI and reproduced a monitoring outage.

I investigated the detector using ListDetectors and GetDetector and compared the healthy and faulty configurations.

I also inspected CloudTrail UpdateDetector events to identify the administrative configuration change.

The root cause was a detector with `Status=DISABLED`.

I restored monitoring using UpdateDetector with the enable option and confirmed that the detector returned to `ENABLED`.

Finally, I verified the sample finding workflow, reviewed security controls and cost considerations, and documented safe cleanup procedures.

This lab demonstrated GuardDuty configuration troubleshooting, CloudTrail investigation, root cause analysis, monitoring recovery, and production security practices.

---

## 29. Evidence and Repository Structure

### Lab Folder

```text id="be8s9x"
01-guardduty-not-enabled/
│
├── README.md
├── .gitignore
├── lab01-resources.env
│
└── evidence/
    ├── aws-identity.json
    ├── detectors-initial.json
    ├── existing-detector.json
    ├── detector-created.json
    ├── lab-created-detector.id
    ├── detector-created-disabled.json
    ├── detector-healthy.json
    ├── findings-healthy.json
    ├── sample-finding-details.json
    ├── fault-start.txt
    ├── detector-faulty.json
    ├── detectors-during-fault.json
    ├── findings-during-fault.json
    ├── cloudtrail-update-detector.json
    ├── detector-restored.json
    ├── detectors-restored.json
    ├── findings-after-recovery.json
    ├── recovery-finding-details.json
    └── detectors-after-cleanup.json
```

Evidence files are created by the relevant workflow branches. Some files, such as `existing-detector.json` or `detectors-after-cleanup.json`, may not exist when those branches are not used.

### Main Repository

```text id="l9h5sv"
aws-guardduty-troubleshooting-labs/
│
├── README.md
│
├── 01-guardduty-not-enabled/
│   ├── README.md
│   └── .gitignore
│
├── 02-expected-finding-missing/
├── 03-guardduty-finding-investigation/
├── 04-suspicious-ec2-network-activity/
├── 05-suspicious-iam-credential-activity/
├── 06-s3-protection-finding-investigation/
├── 07-eks-runtime-finding-investigation/
├── 08-guardduty-to-eventbridge-failure/
├── 09-guardduty-findings-not-reaching-sns/
└── 10-automated-finding-response-workflow/
```

### Recommended Public GitHub Folder

```text id="5eaata"
01-guardduty-not-enabled/
├── README.md
└── .gitignore
```

The evidence directory and generated resource identifiers should remain private.

### Skills Demonstrated

- Amazon GuardDuty administration.
- Regional threat detection.
- Detector status verification.
- AWS CLI troubleshooting.
- Linux Bash.
- jq JSON analysis.
- Controlled fault injection.
- Sample finding generation.
- CloudTrail management event investigation.
- Security configuration comparison.
- Root cause analysis.
- Monitoring remediation.
- Least-privilege security engineering.
- Cost management.
- Safe AWS cleanup.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates that a GuardDuty detector can exist without actively monitoring an AWS environment.

We created a disposable GuardDuty detector and verified the enabled baseline.

We generated an AWS-provided sample finding to confirm the findings workflow.

Next, we intentionally suspended monitoring and reproduced a `DISABLED` detector state.

We investigated the regional detector configuration, preserved troubleshooting evidence, and inspected CloudTrail events.

After identifying the disabled detector as the root cause, we restored monitoring and verified the enabled state.

We also examined the difference between suspension and deletion, learned how to preserve production security controls, and documented safe cleanup options.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-001 |
| Scenario | GuardDuty Not Enabled |
| AWS Region | us-east-1 |
| Primary Service | Amazon GuardDuty |
| Detector | Dedicated lab detector |
| Baseline | ENABLED |
| Fault | DISABLED |
| Root Cause | Detector monitoring suspended |
| Investigation | GetDetector, ListDetectors, CloudTrail |
| Remediation | UpdateDetector --enable |
| Recovery | ENABLED |
| Finding Test | Sample finding available |
| Cleanup | Keep or delete lab-created detector |
| Production Safety | Existing detectors untouched |
| Incident Status | Resolved after verification |

### Final Conclusion

Amazon GuardDuty is an important AWS threat detection service, but it must be enabled and appropriately configured to provide security monitoring.

The existence of a detector does not automatically mean the account is protected.

Cloud Security Engineers should verify detector status, investigate configuration changes, and apply controlled remediation whenever monitoring is unavailable.

**Key Takeaway: For GuardDuty monitoring incidents, verify the AWS account, Region, detector existence, and detector status. A detector with `Status=DISABLED` is not actively monitoring threats.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [Getting Started with GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_settingup.html)
- [Suspending or Disabling GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_suspend-disable.html)
- [Generating GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [GuardDuty Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html)
- [GuardDuty Finding Format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)
- [AWS CLI — ListDetectors](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-detectors.html)
- [AWS CLI — CreateDetector](https://docs.aws.amazon.com/cli/latest/reference/guardduty/create-detector.html)
- [AWS CLI — GetDetector](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-detector.html)
- [AWS CLI — UpdateDetector](https://docs.aws.amazon.com/cli/latest/reference/guardduty/update-detector.html)
- [AWS CLI — CreateSampleFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/create-sample-findings.html)
- [AWS CLI — DeleteDetector](https://docs.aws.amazon.com/cli/latest/reference/guardduty/delete-detector.html)
- [Amazon GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)