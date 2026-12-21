# Lab 02 — Amazon GuardDuty Expected Finding Missing

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve an Amazon GuardDuty incident in which an expected security finding appears to be missing.

Amazon GuardDuty continuously analyzes supported AWS activity to identify suspicious, malicious, or potentially unauthorized behavior.

Security engineers use GuardDuty findings to investigate threats involving IAM credentials, EC2 instances, network activity, Amazon S3, Amazon EKS, and other supported services.

However, an expected finding may not appear during an investigation even when GuardDuty is enabled and functioning correctly.

The issue can be caused by an incorrect AWS Region, the wrong detector ID, mismatched finding filters, archived findings, suppression rules, delayed finding availability, or an incorrect assumption about detection coverage.

This lab simulates two production-style incidents.

**Incident 1 — Incorrect Finding Filter**

An engineer expects a GuardDuty finding of type:

`Backdoor:EC2/DenialOfService.Tcp`

However, the investigation query filters for:

`UnauthorizedAccess:EC2/TorClient`

The expected finding is excluded from the results.

**Incident 2 — Incorrect AWS Region**

The engineer attempts to retrieve a GuardDuty detector and finding from `us-west-2`, even though both belong to `us-east-1`.

The detector cannot be retrieved using the original detector ID in the incorrect Region.

We establish a healthy GuardDuty baseline, generate an AWS-provided sample finding, reproduce both visibility failures, inspect archived findings and suppression configurations, investigate CloudTrail, and restore the correct queries.

The exercise requires no malicious activity, EC2 instances, or changes to GuardDuty monitoring configuration.

**Primary Learning Outcome:** Learn how to investigate apparently missing GuardDuty findings, distinguish visibility problems from monitoring failures, and restore accurate security investigations without weakening existing monitoring.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-002` |
| Lab | 02 — Expected Finding Missing |
| Difficulty | Beginner to Intermediate |
| Incident Category | Security Finding Visibility Failure |
| Primary Service | Amazon GuardDuty |
| Supporting Services | IAM, CloudTrail |
| AWS Account | Authorized sandbox |
| AWS Region | `us-east-1` |
| Incorrect Region | `us-west-2` |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Detector | Existing authorized GuardDuty detector |
| Detector State | `ENABLED` |
| Sample Finding | `Backdoor:EC2/DenialOfService.Tcp` |
| Incorrect Filter | `UnauthorizedAccess:EC2/TorClient` |
| Fault 1 | Incorrect finding-type filter |
| Fault 2 | Wrong AWS Region |
| Additional Investigation | Archived findings and suppression rules |
| Remediation | Correct filter and Region |
| Verification | Retrieve original finding |
| Monitoring Changes | None |
| Cleanup | Preserve existing GuardDuty detector |

### Simulated Incident Severity

**SEV-3 — Security investigation and visibility issue**

The severity can differ in a real environment depending on whether the missing result affects security response or alerting.

### Potential Business Impact

- Security engineers overlook an existing finding.
- A threat investigation is delayed.
- Incident response decisions rely on incomplete information.
- Security teams incorrectly conclude GuardDuty is malfunctioning.
- Alerts may be missed because of inappropriate filters or suppression rules.
- Engineers may make unnecessary detector configuration changes.
- Security monitoring confidence decreases.
- Investigation time and operational costs increase.

### Expected Outcome

The engineer identifies the incorrect finding filter and Region mismatch, restores accurate search criteria, and retrieves the original finding without modifying GuardDuty monitoring.

---

## 02. Learning Objectives

By completing this lab, we practice:

1. Amazon GuardDuty architecture.
2. Regional GuardDuty detectors.
3. Detector status verification.
4. AWS account verification.
5. GuardDuty sample findings.
6. Finding types.
7. Finding IDs.
8. Finding metadata.
9. Finding search criteria.
10. Finding-type filters.
11. JSON-based GuardDuty filtering.
12. `ListDetectors`.
13. `GetDetector`.
14. `CreateSampleFindings`.
15. `ListFindings`.
16. `GetFindings`.
17. `ListFilters`.
18. `GetFilter`.
19. Finding archival status.
20. Suppression rules.
21. Regional endpoint troubleshooting.
22. CloudTrail management events.
23. Finding availability and eventual visibility.
24. Healthy baseline establishment.
25. Controlled fault injection.
26. Root cause analysis.
27. Query remediation.
28. Recovery verification.
29. Safe cleanup.
30. Security engineering interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company uses Amazon GuardDuty to monitor AWS security activity in `us-east-1`.

The Cloud Security Engineering team receives a report that an expected EC2-related finding cannot be located.

The reported finding type is:

```text
Backdoor:EC2/DenialOfService.Tcp
```

The security analyst searches GuardDuty but receives no matching findings.

The team suspects that GuardDuty has stopped detecting threats.

### Initial Questions

- Is GuardDuty enabled?
- Does the detector exist?
- Is the correct AWS Region selected?
- Does the finding exist?
- Is the query filtering the correct finding type?
- Is the finding archived?
- Is a suppression rule involved?
- Was the finding generated?
- Is the API response delayed?
- Does the engineer have sufficient IAM permissions?

### Incident 1

The analyst applies an incorrect finding-type filter.

```text
UnauthorizedAccess:EC2/TorClient
```

The expected finding does not match the search criteria.

### Incident 2

The analyst attempts to use the `us-east-1` detector ID in `us-west-2`.

The regional API cannot identify that detector.

### Expected Engineering Response

Verify the environment and retrieve the actual finding before changing GuardDuty monitoring settings.

---

## 04. Healthy System Architecture

```text
                    AWS ACCOUNT
                        |
                        v
                Region: us-east-1
                        |
                        v
                 GuardDuty Detector
                        |
                        v
                   ENABLED
                        |
                        v
              CreateSampleFindings
                        |
                        v
            Sample Security Finding
                        |
                        v
                 ListFindings
                        |
                        v
              Correct Finding Filter
                        |
                        v
                Matching Finding ID
                        |
                        v
                  GetFindings
                        |
                        v
               Finding Details
```

### Healthy Configuration

| Component | State |
|---|---|
| Account | Correct |
| Region | us-east-1 |
| Detector | Exists |
| Detector status | ENABLED |
| Sample finding | Generated |
| Finding filter | Correct type |
| Finding ID | Available |
| GetFindings | Successful |

### Expected Behavior

A matching finding query returns an ID that can be used to retrieve the corresponding finding details.

---

## 05. Faulty Architecture — Incorrect Filter

```text
                GuardDuty Detector
                        |
                        v
                 Sample Finding
                        |
                        v
      Backdoor:EC2/DenialOfService.Tcp
                        |
                        v
                  ListFindings
                        |
                        v
                Incorrect Filter
                        |
                        v
       UnauthorizedAccess:EC2/TorClient
                        |
                        X
              Expected Finding Excluded
```

### Fault Characteristics

| Component | Finding |
|---|---|
| Detector | ENABLED |
| Finding | Exists |
| Search criteria | Wrong finding type |
| Expected finding ID | Excluded |
| Monitoring | Unchanged |
| Root cause | Query mismatch |

### Important

An empty query result does not establish that a security finding was never generated.

---

## 06. Faulty Architecture — Wrong Region

```text
                   AWS Account
                        |
          +-------------+-------------+
          |                           |
          v                           v
      us-east-1                   us-west-2
          |                           |
          v                           v
   GuardDuty Detector          Other Regional
          |                     Environment
          v                           |
   Expected Finding                  X
          |                           |
          v                           v
       Available              Original Detector ID
                               Not Valid Here
```

### Fault Characteristics

| Component | Finding |
|---|---|
| Correct Region | us-east-1 |
| Incorrect Region | us-west-2 |
| Detector ID | From us-east-1 |
| Request endpoint | us-west-2 |
| Retrieval | Fails |
| Root cause | Regional mismatch |

### Important

The same AWS account may have different GuardDuty detectors in different Regions.

A detector ID must be used with its corresponding Region.

---

## 07. Understanding GuardDuty Findings

A GuardDuty finding is a structured security observation about potentially suspicious or malicious activity.

### Common Finding Attributes

| Field | Description |
|---|---|
| `Id` | Finding identifier |
| `Type` | Threat or activity classification |
| `Title` | Human-readable finding title |
| `Description` | Activity summary |
| `Severity` | Estimated security severity |
| `AccountId` | Associated AWS account |
| `Region` | AWS Region |
| `Resource` | Affected AWS resource |
| `Service` | Detection details |
| `CreatedAt` | Finding creation timestamp |
| `UpdatedAt` | Finding update timestamp |

### Example Finding Type

```text
Backdoor:EC2/DenialOfService.Tcp
```

This is an EC2-related GuardDuty finding type involving network activity associated with denial-of-service behavior.

In this lab, AWS generates a synthetic example of that finding type.

### Important

A sample finding is not proof of a real compromise.

It is designed for testing and learning.

---

## 08. Understanding ListFindings and GetFindings

### ListFindings

Returns finding IDs matching the requested criteria.

Example:

```bash
aws guardduty list-findings \
  --detector-id DETECTOR_ID \
  --region us-east-1
```

### GetFindings

Returns detailed finding records for supplied IDs.

Example:

```bash
aws guardduty get-findings \
  --detector-id DETECTOR_ID \
  --finding-ids FINDING_ID \
  --region us-east-1
```

### Comparison

| API | Purpose |
|---|---|
| ListFindings | Search for matching finding IDs |
| GetFindings | Retrieve full finding details |
| GetDetector | Inspect detector configuration |
| ListDetectors | Discover regional detector IDs |

### Production Lesson

When the finding ID is already known, direct retrieval is useful for distinguishing a search-filter problem from a missing finding.

---

## 09. Understanding Finding Criteria

GuardDuty supports structured filters through the `FindingCriteria` API input.

### Correct Filter Example

```json
{
  "Criterion": {
    "type": {
      "Eq": [
        "Backdoor:EC2/DenialOfService.Tcp"
      ]
    }
  }
}
```

### Incorrect Filter Example

```json
{
  "Criterion": {
    "type": {
      "Eq": [
        "UnauthorizedAccess:EC2/TorClient"
      ]
    }
  }
}
```

### Important Fields

| Field | Meaning |
|---|---|
| `Criterion` | Collection of finding conditions |
| `type` | Finding-type attribute |
| `Eq` | Values accepted by the condition |

### Important

A finding-type filter is exact enough that searching for an unrelated type excludes the original finding.

### Finding Criteria Versus Suppression Rules

A finding query limits what is returned in a search.

A suppression rule can automatically archive matching GuardDuty findings.

These operations serve different purposes and have different downstream consequences.

---

## 10. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- jq.
- Bash.
- Authorized AWS credentials.
- An existing enabled GuardDuty detector.

### Relevant IAM Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings
guardduty:ListFindings
guardduty:GetFindings
guardduty:ListFilters
guardduty:GetFilter

cloudtrail:LookupEvents
```

These are relevant actions, not a complete IAM policy.

### Safety Rules

1. Use an authorized sandbox account.
2. Verify the AWS account.
3. Use `us-east-1` as the primary Region.
4. Do not modify production detectors.
5. Do not disable GuardDuty.
6. Do not delete GuardDuty detectors.
7. Use AWS sample findings.
8. Do not generate malicious traffic.
9. Do not create unnecessary suppression rules.
10. Do not archive real findings merely to test this lab.
11. Save sanitized evidence privately.
12. Preserve existing monitoring.

### Cost Warning

GuardDuty monitoring may incur charges based on enabled protection plans and monitored usage.

This lab does not require any EC2 instance or EKS cluster.

---

## 11. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Folder

```bash
mkdir -p 02-expected-finding-missing

cd 02-expected-finding-missing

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

### Step 5 — Verify AWS Identity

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

### Step 8 — Set Finding Types

```bash
export SAMPLE_TYPE="Backdoor:EC2/DenialOfService.Tcp"

export WRONG_FILTER_TYPE="UnauthorizedAccess:EC2/TorClient"

export PROJECT_TAG="GuardDuty-Troubleshooting-Lab02"
```

### Step 9 — Verify Variables

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"

echo "Sample Type: $SAMPLE_TYPE"

echo "Wrong Filter: $WRONG_FILTER_TYPE"
```

### Step 10 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private troubleshooting evidence
evidence/

# Generated resource references
lab02-resources.env

# Credentials and temporary files
.env
.env.*
*.pem
*.key
*.log
*.tmp
EOF
```

### Step 11 — Preserve AWS Identity

```bash
aws sts get-caller-identity \
  > evidence/aws-identity.json
```

---

## 12. Identify the Existing GuardDuty Detector

### Step 1 — List Detectors

```bash
aws guardduty list-detectors \
  --region "$AWS_REGION" \
  > evidence/detectors-initial.json
```

### Step 2 — Inspect Results

```bash
jq . evidence/detectors-initial.json
```

### Step 3 — Extract Detector ID

```bash
export DETECTOR_ID=$(jq -r \
  '.DetectorIds[0] // empty' \
  evidence/detectors-initial.json)
```

### Step 4 — Verify Detector Exists

```bash
test -n "$DETECTOR_ID" \
  && echo "DETECTOR FOUND"
```

If the detector ID is empty, stop.

Create or enable an authorized sandbox detector using Lab 01 before continuing.

### Step 5 — Retrieve Detector Metadata

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-baseline.json
```

### Step 6 — Inspect Status

```bash
jq '{
  Status,
  CreatedAt,
  UpdatedAt,
  FindingPublishingFrequency,
  Features
}' evidence/detector-baseline.json
```

### Step 7 — Verify Enabled State

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-baseline.json
```

Expected:

```text
true
```

### Result

An enabled GuardDuty detector is available in the intended AWS Region.

---

## 13. Establish Healthy Finding Baseline

### Step 1 — List Existing Findings

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/findings-before.json
```

### Step 2 — Count Findings

```bash
jq '.FindingIds | length' \
  evidence/findings-before.json
```

A zero count is not necessarily a problem.

### Step 3 — Generate Sample Finding

```bash
aws guardduty create-sample-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-types "$SAMPLE_TYPE" \
  --region "$AWS_REGION"
```

### Step 4 — Record Sample Generation Time

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/sample-generated-at.txt
```

### Step 5 — Create Correct Filter

```bash
jq -n \
  --arg type "$SAMPLE_TYPE" \
  '{
    Criterion: {
      type: {
        Eq: [$type]
      }
    }
  }' > evidence/filter-correct.json
```

### Step 6 — Verify Filter JSON

```bash
jq . evidence/filter-correct.json
```

### Step 7 — Search for Sample Finding

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/filter-correct.json \
  --region "$AWS_REGION" \
  > evidence/findings-matching-type.json
```

### Step 8 — Inspect Finding IDs

```bash
jq '.FindingIds' \
  evidence/findings-matching-type.json
```

If no finding appears immediately, repeat the query after the sample finding becomes visible.

### Step 9 — Extract Finding ID

```bash
export FINDING_ID=$(jq -r \
  '.FindingIds[0] // empty' \
  evidence/findings-matching-type.json)
```

### Step 10 — Verify Finding ID Exists

```bash
test -n "$FINDING_ID" \
  && echo "EXPECTED FINDING FOUND"
```

Do not proceed with fault injection until the sample finding is visible.

---

## 14. Retrieve and Validate Baseline Finding

### Step 1 — Retrieve Finding Details

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-baseline.json
```

### Step 2 — Inspect Finding Metadata

```bash
jq '.Findings[] | {
  Id,
  Type,
  Title,
  Severity,
  Description,
  AccountId,
  Region,
  CreatedAt,
  UpdatedAt,
  Service
}' evidence/finding-baseline.json
```

### Step 3 — Verify Finding Type

```bash
jq -e \
  --arg type "$SAMPLE_TYPE" '
  .Findings | any(.Type == $type)
' evidence/finding-baseline.json
```

Expected:

```text
true
```

### Step 4 — Verify Region

```bash
jq -e \
  --arg region "$AWS_REGION" '
  .Findings | any(.Region == $region)
' evidence/finding-baseline.json
```

Expected:

```text
true
```

### Step 5 — Verify the Actual Finding ID

```bash
jq -e \
  --arg id "$FINDING_ID" '
  .Findings | any(.Id == $id)
' evidence/finding-baseline.json
```

Expected:

```text
true
```

### Healthy Baseline Matrix

| Component | Expected |
|---|---|
| Detector | Exists |
| Detector status | ENABLED |
| Region | us-east-1 |
| Sample creation | Successful |
| Correct filter | Matching result |
| Finding ID | Available |
| Finding type | Matches |
| GetFindings | Successful |

### Important

This baseline establishes that the expected sample finding can be retrieved before injecting search-related faults.

---

## 15. Fault Injection 1 — Incorrect Finding Filter

### Production Scenario

A security analyst filters for an unrelated finding type.

The original finding still exists, but the search does not return it.

### Step 1 — Create Incorrect Filter

```bash
jq -n \
  --arg type "$WRONG_FILTER_TYPE" \
  '{
    Criterion: {
      type: {
        Eq: [$type]
      }
    }
  }' > evidence/filter-wrong.json
```

### Step 2 — Inspect Faulty Criteria

```bash
jq . evidence/filter-wrong.json
```

### Step 3 — Record Fault Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault1-start.txt
```

### Step 4 — Execute Incorrect Query

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/filter-wrong.json \
  --region "$AWS_REGION" \
  > evidence/findings-wrong-filter.json
```

### Step 5 — Inspect Results

```bash
jq '.FindingIds' \
  evidence/findings-wrong-filter.json
```

In a clean sandbox without findings of the alternative type:

```json
[]
```

If unrelated findings exist, they may be returned.

### Step 6 — Verify Expected Finding Is Excluded

```bash
jq -e \
  --arg id "$FINDING_ID" '
  (.FindingIds | index($id)) == null
' evidence/findings-wrong-filter.json
```

Expected:

```text
true
```

### Fault Result

The expected finding does not appear in the incorrect query.

The detector remains enabled and the original finding remains stored.

---

## 16. Investigate Incorrect Filter Configuration

### Step 1 — Verify Detector State

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-during-fault.json
```

### Step 2 — Confirm Enabled Status

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-during-fault.json
```

Expected:

```text
true
```

### Step 3 — Compare Filter Files

```bash
diff -u \
  evidence/filter-correct.json \
  evidence/filter-wrong.json
```

### Step 4 — Compare Finding Types

```bash
echo "Expected: $SAMPLE_TYPE"

echo "Incorrect: $WRONG_FILTER_TYPE"
```

### Step 5 — Retrieve Original Finding Directly

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-direct-retrieval.json
```

### Step 6 — Verify Direct Retrieval

```bash
jq -e \
  --arg id "$FINDING_ID" '
  .Findings | any(.Id == $id)
' evidence/finding-direct-retrieval.json
```

Expected:

```text
true
```

### Investigation Matrix

| Component | Finding |
|---|---|
| Detector | Enabled |
| Original finding | Exists |
| Direct retrieval | Successful |
| Correct type | Backdoor:EC2/DenialOfService.Tcp |
| Query type | UnauthorizedAccess:EC2/TorClient |
| Root cause | Incorrect search criteria |

### Root Cause

The analyst searched for a finding type different from the actual finding.

---

## 17. Remediate Incorrect Finding Filter

### Step 1 — Restore Correct Filter

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/filter-correct.json \
  --region "$AWS_REGION" \
  > evidence/findings-corrected.json
```

### Step 2 — Verify Original ID Is Returned

```bash
jq -e \
  --arg id "$FINDING_ID" '
  (.FindingIds | index($id)) != null
' evidence/findings-corrected.json
```

Expected:

```text
true
```

### Step 3 — Retrieve Original Finding

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-after-filter-correction.json
```

### Step 4 — Verify Finding Type

```bash
jq -e \
  --arg type "$SAMPLE_TYPE" '
  .Findings | any(.Type == $type)
' evidence/finding-after-filter-correction.json
```

Expected:

```text
true
```

### Remediation Result

The original finding is visible with the correct search criteria.

No GuardDuty configuration change was required.

---

## 18. Fault Injection 2 — Incorrect AWS Region

### Production Scenario

A security engineer attempts to retrieve the original detector and finding through the `us-west-2` GuardDuty API endpoint.

The original detector belongs to `us-east-1`.

### Step 1 — Define Regions

```bash
export CORRECT_REGION="$AWS_REGION"

export WRONG_REGION="us-west-2"
```

### Step 2 — Record Fault Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault2-start.txt
```

### Step 3 — List Detectors in Wrong Region

```bash
aws guardduty list-detectors \
  --region "$WRONG_REGION" \
  > evidence/detectors-wrong-region.json
```

### Step 4 — Inspect Results

```bash
jq . evidence/detectors-wrong-region.json
```

Possible outcomes:

- No detector exists in us-west-2.
- A different detector exists in us-west-2.

Both outcomes are valid.

### Step 5 — Request Original Detector in Wrong Region

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$WRONG_REGION" \
  > evidence/wrong-region-response.json \
  2> evidence/wrong-region-error.txt
```

### Step 6 — Inspect Error

```bash
cat evidence/wrong-region-error.txt
```

Expected:

An error indicating the supplied detector ID is not valid or cannot be found in the requested Region.

The exact error text can vary.

### Fault Result

The original detector cannot be retrieved from the incorrect regional endpoint.

---

## 19. Investigate and Remediate Region Mismatch

### Step 1 — Verify Current Account

```bash
aws sts get-caller-identity
```

### Step 2 — Compare Regions

```bash
echo "Correct Region: $CORRECT_REGION"

echo "Wrong Region: $WRONG_REGION"
```

### Step 3 — Retrieve Detector in Correct Region

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$CORRECT_REGION" \
  > evidence/detector-correct-region.json
```

### Step 4 — Verify Enabled Status

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-correct-region.json
```

Expected:

```text
true
```

### Step 5 — Retrieve Original Finding

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$CORRECT_REGION" \
  > evidence/finding-correct-region.json
```

### Step 6 — Verify Finding Exists

```bash
jq -e '.Findings | length > 0' \
  evidence/finding-correct-region.json
```

Expected:

```text
true
```

### Region Investigation Matrix

| Component | Finding |
|---|---|
| AWS account | Correct |
| Intended Region | us-east-1 |
| Faulty Region | us-west-2 |
| Detector in correct Region | Exists |
| Detector in wrong Region | Original ID unavailable |
| Original finding in correct Region | Available |
| Root cause | Wrong Region |

### Remediation Result

The engineer restores the correct regional endpoint and successfully retrieves the original finding.

---

## 20. Investigate Archived Findings

### Production Scenario

A finding is present in GuardDuty but does not appear in the analyst's current findings view.

It may be archived.

### Step 1 — Create Archived Filter

```bash
cat > evidence/filter-archived.json <<'EOF'
{
  "Criterion": {
    "service.archived": {
      "Eq": ["true"]
    }
  }
}
EOF
```

### Step 2 — Query Archived Findings

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/filter-archived.json \
  --region "$AWS_REGION" \
  > evidence/findings-archived.json
```

### Step 3 — Inspect Archived Finding IDs

```bash
jq '.FindingIds' \
  evidence/findings-archived.json
```

### Step 4 — Create Unarchived Filter

```bash
cat > evidence/filter-unarchived.json <<'EOF'
{
  "Criterion": {
    "service.archived": {
      "Eq": ["false"]
    }
  }
}
EOF
```

### Step 5 — Query Unarchived Findings

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/filter-unarchived.json \
  --region "$AWS_REGION" \
  > evidence/findings-unarchived.json
```

### Step 6 — Compare Counts

```bash
echo "Archived:"

jq '.FindingIds | length' \
  evidence/findings-archived.json

echo "Unarchived:"

jq '.FindingIds | length' \
  evidence/findings-unarchived.json
```

### Important

An archived finding is not necessarily deleted.

It can still be investigated using the relevant archived-finding query.

---

## 21. Investigate GuardDuty Suppression Rules

### Production Scenario

An organization's GuardDuty configuration contains suppression rules that automatically archive findings matching specific criteria.

### Step 1 — List Configured Filters

```bash
aws guardduty list-filters \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/guardduty-filters.json
```

### Step 2 — Inspect Filter Names

```bash
jq '.FilterNames' \
  evidence/guardduty-filters.json
```

### Step 3 — Inspect Each Existing Filter

For an actual filter returned by the previous command:

```bash
aws guardduty get-filter \
  --detector-id "$DETECTOR_ID" \
  --filter-name "FILTER_NAME" \
  --region "$AWS_REGION"
```

Replace `FILTER_NAME` with the actual filter name.

### Step 4 — Review Filter Actions

Inspect whether a rule uses:

```text
Action = ARCHIVE
```

### Step 5 — Review Criteria

Check whether the configured criteria match the missing finding type, affected resource, or other finding attributes.

### Important Production Behavior

Automatically suppressed findings can be archived and excluded from normal downstream GuardDuty finding delivery, including EventBridge integrations.

### Safety Rule

This lab does not create, update, or delete suppression rules.

Changing suppression rules in production can affect security detection visibility and notifications.

---

## 22. Investigate Missing Detection Versus Missing Visibility

An enabled detector and an empty finding search do not necessarily indicate a failure.

### Investigation Checklist

**Detector status**

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query Status \
  --output text
```

**Protection features**

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query 'Features[*].[Name,Status]' \
  --output table
```

**Finding availability**

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION"
```

### Diagnostic Questions

- Was the suspicious activity actually detected?
- Is the finding type supported?
- Is the necessary protection feature enabled?
- Is the affected resource covered?
- Is the correct account selected?
- Is the correct Region selected?
- Are findings archived?
- Are query criteria excluding the finding?
- Is the finding not yet available?
- Are permissions preventing the API request?

### Important

AWS sample findings validate synthetic finding generation.

They do not prove that a real malicious activity detection pipeline observed or classified a particular incident.

---

## 23. CloudTrail Investigation and Evidence Collection

### Step 1 — Query CreateSampleFindings

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=CreateSampleFindings \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-create-sample.json
```

### Step 2 — Inspect Sample Generation Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-create-sample.json |
jq -c '{
  eventTime,
  eventName,
  userIdentity: .userIdentity.arn,
  requestParameters,
  errorCode
}'
```

### Step 3 — Query UpdateDetector Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=UpdateDetector \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-update-detector.json
```

### Step 4 — Inspect Detector Changes

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-update-detector.json |
jq -c '{
  eventTime,
  eventName,
  userIdentity: .userIdentity.arn,
  requestParameters,
  errorCode
}'
```

### CloudTrail Limitations

- Events may take time to appear.
- Management events are Region-specific in Event history.
- Logging configuration can affect availability.
- CloudTrail is not a substitute for retrieving GuardDuty findings directly.
- Query mistakes in the lab do not necessarily generate GuardDuty configuration-change events.

### Evidence Matrix

| Evidence | Purpose |
|---|---|
| `aws-identity.json` | Confirm account |
| `detectors-initial.json` | Discover detector |
| `detector-baseline.json` | Verify monitoring status |
| `findings-before.json` | Record initial findings |
| `filter-correct.json` | Correct search criteria |
| `findings-matching-type.json` | Healthy finding search |
| `finding-baseline.json` | Original finding details |
| `filter-wrong.json` | Faulty search criteria |
| `findings-wrong-filter.json` | Incorrect-filter response |
| `detector-during-fault.json` | Confirm monitoring unchanged |
| `finding-direct-retrieval.json` | Prove finding exists |
| `detectors-wrong-region.json` | Regional investigation |
| `wrong-region-error.txt` | Detector retrieval error |
| `findings-archived.json` | Archived-finding investigation |
| `guardduty-filters.json` | Suppression configuration |
| `cloudtrail-create-sample.json` | Sample-generation audit |
| `finding-recovered.json` | Recovery verification |

---

## 24. Root Cause Analysis — Five Whys

### Incident 1 — Incorrect Filter

**Why 1 — Why was the finding not visible?**

The query did not return the expected finding ID.

**Why 2 — Why was the finding excluded?**

The query filtered for a different finding type.

**Why 3 — Why was the wrong filter used?**

The simulated investigation used incorrect search criteria.

**Why 4 — Why was it mistaken for a monitoring problem?**

The analyst assumed an empty filtered result meant GuardDuty had failed to generate the finding.

**Why 5 — How can it be prevented?**

Validate detector status, inspect filtering criteria, and retrieve known finding IDs directly before modifying security monitoring.

### Incident 2 — Wrong Region

**Why 1 — Why could the detector not be retrieved?**

The request went to the wrong AWS Region.

**Why 2 — Why did the wrong Region matter?**

GuardDuty detectors and findings are regional.

**Why 3 — Why was the wrong Region selected?**

The investigation used an incorrect regional endpoint.

**Why 4 — Why was the error interpreted as a missing detector?**

The engineer assumed the detector ID could be used across Regions.

**Why 5 — How can it be prevented?**

Verify the AWS account, Region, and detector ID at the beginning of every investigation.

### Root Cause Summary

| Incident | Root Cause | Remediation |
|---|---|---|
| Wrong filter | Finding type does not match query | Restore correct criteria |
| Wrong Region | Request sent to incorrect endpoint | Use correct Region |

### Conclusion

Both failures involved investigation configuration rather than a disabled GuardDuty detector.

---

## 25. Final Recovery Verification

### Step 1 — Restore Correct Region

```bash
export AWS_REGION="us-east-1"

export AWS_DEFAULT_REGION="$AWS_REGION"
```

### Step 2 — Verify Detector Status

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-recovered.json
```

```bash
jq -e '.Status == "ENABLED"' \
  evidence/detector-recovered.json
```

Expected:

```text
true
```

### Step 3 — Restore Correct Finding Query

```bash
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria file://evidence/filter-correct.json \
  --region "$AWS_REGION" \
  > evidence/findings-recovered.json
```

### Step 4 — Verify Original Finding ID

```bash
jq -e \
  --arg id "$FINDING_ID" '
  (.FindingIds | index($id)) != null
' evidence/findings-recovered.json
```

Expected:

```text
true
```

### Step 5 — Retrieve Original Finding

```bash
aws guardduty get-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-ids "$FINDING_ID" \
  --region "$AWS_REGION" \
  > evidence/finding-recovered.json
```

### Step 6 — Verify Finding Details

```bash
jq -e \
  --arg id "$FINDING_ID" \
  --arg type "$SAMPLE_TYPE" \
  --arg region "$AWS_REGION" '
  .Findings | any(
    .Id == $id
    and .Type == $type
    and .Region == $region
  )
' evidence/finding-recovered.json
```

Expected:

```text
true
```

### Final Verification Matrix

| Test | Baseline | Fault | Recovery |
|---|---|---|---|
| Detector enabled | Yes | Yes | Yes |
| Sample finding exists | Yes | Yes | Yes |
| Correct filter | Yes | No | Yes |
| Correct Region | Yes | No in Fault 2 | Yes |
| Original finding returned | Yes | No through faulty query | Yes |
| GuardDuty configuration | Unchanged | Unchanged | Unchanged |

### Recovery Conclusion

The original finding is retrievable using the correct search criteria and regional endpoint.

No detector configuration change was required.

---

## 26. Cloud Security Engineering and Prevention

### Verify Before Changing

Always verify the account, Region, detector status, and actual finding details before changing security monitoring.

### Standardize Finding Queries

Maintain reviewed query examples for common investigation scenarios.

### Archive Awareness

Make sure investigators know how to view both archived and unarchived findings.

### Suppression Governance

Require appropriate review of suppression rules because they can affect finding visibility and downstream integrations.

### IAM Least Privilege

Grant investigators the read permissions required to retrieve findings without unnecessarily granting detector-management permissions.

### EventBridge Monitoring

For production alerting pipelines, verify that relevant findings are published and that rules match the expected GuardDuty event structure.

### Incident Documentation

Preserve the actual error, filter criteria, finding ID, Region, and timestamps.

### Prevention Matrix

| Control | Purpose |
|---|---|
| Regional verification | Prevent endpoint mistakes |
| Detector status checks | Verify monitoring |
| Reviewed search criteria | Prevent false missing-finding conclusions |
| Direct finding retrieval | Validate existence |
| Suppression rule review | Reduce hidden findings |
| CloudTrail | Audit administrative actions |
| Least-privilege IAM | Protect monitoring configuration |
| Incident runbooks | Standardize investigations |

---

## 27. Cost Management and Safe Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Existing GuardDuty detector | Monitoring usage charges |
| Optional protection plans | Additional usage charges |
| Sample finding exercise | No EC2/EKS infrastructure required |
| CloudTrail | Applicable logging charges |

### Step 1 — Inspect Protection Plans

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  --query 'Features[*].[Name,Status]' \
  --output table
```

### Step 2 — Save Resource Identifiers

```bash
cat > lab02-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export DETECTOR_ID="$DETECTOR_ID"
export SAMPLE_TYPE="$SAMPLE_TYPE"
export FINDING_ID="$FINDING_ID"
EOF

chmod 600 lab02-resources.env
```

To restore them in a new terminal:

```bash
source lab02-resources.env
```

### Step 3 — Verify Detector Status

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

### Step 4 — Verify Detector Still Exists

```bash
aws guardduty list-detectors \
  --region "$AWS_REGION"
```

### Step 5 — Confirm No Mutation Was Performed

This lab did not:

- Disable the detector.
- Delete the detector.
- Modify GuardDuty protection plans.
- Modify IAM policies.
- Create or delete suppression rules.
- Archive existing findings.
- Create EC2 or EKS resources.

### Step 6 — Preserve Private Evidence

Keep the `evidence/` directory excluded from Git.

### Cleanup Matrix

| Resource | Expected State |
|---|---|
| GuardDuty detector | Retained |
| Monitoring | ENABLED |
| Sample finding | Retained unless managed separately |
| Finding filters | No permanent changes |
| Suppression rules | Unmodified |
| IAM policies | Unmodified |
| Protection plans | Unmodified |
| Local evidence | Private |

### Important

Since the detector predates Lab 02, do not delete it as part of this lab's cleanup.

If it was originally created in Lab 01 and you later want to remove it, follow the ownership and deletion safeguards documented in Lab 01.

---

## 28. Interview Preparation — Questions and Answers

### Q1. What should you check first when a GuardDuty finding is missing?

Verify the AWS account, Region, detector ID, and detector status.

### Q2. What is the difference between ListFindings and GetFindings?

ListFindings returns finding IDs matching search criteria. GetFindings retrieves detailed records for known IDs.

### Q3. Does an empty ListFindings result mean GuardDuty failed?

No. The query may use incorrect criteria, the finding may be archived, or no relevant detection may have occurred.

### Q4. Why does the AWS Region matter?

GuardDuty detectors and findings are regional.

### Q5. What is a GuardDuty sample finding?

Synthetic security finding data generated by AWS for testing.

### Q6. Can sample findings confirm a real compromise?

No. They are examples, not evidence of malicious activity.

### Q7. What is FindingCriteria?

A structured set of conditions used to filter GuardDuty findings.

### Q8. What does Criterion.type.Eq mean?

It searches for findings with a Type value matching one of the supplied values.

### Q9. Can an incorrect filter hide an existing finding from search results?

Yes.

### Q10. How do you prove that a finding exists?

Retrieve it directly through GetFindings using its known ID and the correct detector.

### Q11. What is an archived GuardDuty finding?

A finding marked as archived, which can still be investigated through appropriate queries.

### Q12. What is a suppression rule?

A GuardDuty filter that automatically archives matching findings.

### Q13. Can suppression rules affect EventBridge delivery?

Yes. Automatically suppressed findings are not normally sent through the GuardDuty EventBridge findings integration.

### Q14. Does a disabled detector generate new threat findings?

No. Monitoring is suspended.

### Q15. Does an enabled detector always have findings?

No. There may be no detected suspicious activity.

### Q16. What should you investigate if the finding type is expected but never generated?

Review the relevant activity, supported detection types, protection plans, resource coverage, and available evidence.

### Q17. How can CloudTrail help?

It can show relevant administrative actions such as sample finding generation and detector updates.

### Q18. What IAM permissions does a finding investigator need?

Typically the appropriate GuardDuty read permissions, such as ListDetectors, GetDetector, ListFindings, and GetFindings.

### Q19. Should you change GuardDuty detector settings to fix a query mistake?

No. Fix the investigation query.

### Q20. What is the biggest lesson from this lab?

A missing search result does not automatically indicate a detection failure.

### Q21. Why inspect archived findings?

The expected finding may be stored but absent from the current unarchived view.

### Q22. Why avoid deleting the detector during cleanup?

It was not created by this lab and may provide important security monitoring.

### Q23. What causes GuardDuty costs?

Enabled monitoring and protection plans based on applicable AWS pricing and usage.

### Q24. How would you prevent this incident in production?

Use standard investigation runbooks, verify account and Region, review filters, and train analysts to retrieve known findings directly.

### Q25. How would you explain this lab in an interview?

I investigated an Amazon GuardDuty issue where an expected security finding appeared to be missing.

First, I verified the AWS account, Region, detector ID, and enabled monitoring status.

I generated an AWS sample finding and retrieved its ID and details to establish a healthy baseline.

Next, I deliberately applied an incorrect finding-type filter and reproduced the missing result.

I compared the filtering criteria and confirmed that the original finding was still available through direct retrieval.

I then tested a Region mismatch by querying the original detector ID in a different AWS Region.

I demonstrated that GuardDuty detectors and findings are Region-specific.

I also investigated archived findings, suppression rules, and relevant CloudTrail management events.

Finally, I restored the correct Region and finding filter, retrieved the original finding, and verified that GuardDuty monitoring remained enabled.

This lab demonstrated practical GuardDuty finding investigation, AWS CLI troubleshooting, root cause analysis, and secure incident response practices.

---

## 29. Evidence and Repository Structure

### Lab Folder Structure

```text
02-expected-finding-missing/
│
├── README.md
├── .gitignore
├── lab02-resources.env
│
└── evidence/
    ├── aws-identity.json
    ├── detectors-initial.json
    ├── detector-baseline.json
    ├── findings-before.json
    ├── sample-generated-at.txt
    ├── filter-correct.json
    ├── findings-matching-type.json
    ├── finding-baseline.json
    ├── filter-wrong.json
    ├── fault1-start.txt
    ├── findings-wrong-filter.json
    ├── detector-during-fault.json
    ├── finding-direct-retrieval.json
    ├── findings-corrected.json
    ├── finding-after-filter-correction.json
    ├── fault2-start.txt
    ├── detectors-wrong-region.json
    ├── wrong-region-response.json
    ├── wrong-region-error.txt
    ├── detector-correct-region.json
    ├── finding-correct-region.json
    ├── filter-archived.json
    ├── findings-archived.json
    ├── filter-unarchived.json
    ├── findings-unarchived.json
    ├── guardduty-filters.json
    ├── cloudtrail-create-sample.json
    ├── cloudtrail-update-detector.json
    ├── detector-recovered.json
    ├── findings-recovered.json
    └── finding-recovered.json
```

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
│   ├── README.md
│   └── .gitignore
│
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

```text
02-expected-finding-missing/
├── README.md
└── .gitignore
```

Generated evidence, account identifiers, and resource references should remain private.

### Skills Demonstrated

- Amazon GuardDuty.
- Regional detector investigation.
- Finding search and retrieval.
- AWS-provided sample findings.
- Finding criteria.
- JSON filtering.
- Archived findings.
- Suppression rule investigation.
- AWS CLI v2.
- Linux Bash.
- jq.
- CloudTrail auditing.
- Controlled fault injection.
- Root cause analysis.
- Query remediation.
- Recovery verification.
- Least-privilege security operations.
- Cost-aware cleanup.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates that an expected GuardDuty finding can appear missing even when GuardDuty is enabled and the finding exists.

We verified an existing regional detector and established a healthy baseline using an AWS-generated sample finding.

We retrieved the finding ID and inspected its details.

Next, we reproduced a visibility failure using an incorrect finding-type filter.

We showed that the expected finding was excluded from the query while remaining available through direct retrieval.

We then investigated a second fault by requesting the original detector through an incorrect AWS Region.

The investigation demonstrated that GuardDuty detectors and findings are regional resources.

We also reviewed archived findings, suppression rules, and relevant CloudTrail events.

Finally, we restored the correct search criteria and Region and verified the original finding was retrievable.

The GuardDuty detector remained enabled throughout the exercise.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-002 |
| Scenario | Expected Finding Missing |
| AWS Region | us-east-1 |
| Detector | Existing enabled detector |
| Sample finding | Generated |
| Fault 1 | Incorrect finding filter |
| Fault 2 | Wrong AWS Region |
| Root Cause 1 | Finding-type mismatch |
| Root Cause 2 | Regional endpoint mismatch |
| Finding recovery | Successful |
| Detector configuration | Unchanged |
| Suppression rules | Investigated, not modified |
| IAM policies | Unchanged |
| Cleanup | Existing detector retained |
| Incident Status | Resolved after verification |

### Final Conclusion

Amazon GuardDuty findings must be investigated using the correct account, Region, detector, and search criteria.

An empty finding search does not necessarily indicate that GuardDuty has stopped detecting threats.

Cloud Security Engineers should distinguish a true monitoring or detection failure from a visibility problem caused by filters, archived findings, or regional mismatches.

**Key Takeaway: Before assuming that GuardDuty missed a security event, verify detector health, finding existence, search criteria, archived status, and the AWS Region.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [Generating GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [Filtering GuardDuty Findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_filter-findings.html)
- [GuardDuty Suppression Rules](https://docs.aws.amazon.com/guardduty/latest/ug/findings_suppression-rule.html)
- [GuardDuty Finding Format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)
- [AWS CLI — ListDetectors](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-detectors.html)
- [AWS CLI — GetDetector](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-detector.html)
- [AWS CLI — CreateSampleFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/create-sample-findings.html)
- [AWS CLI — ListFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-findings.html)
- [AWS CLI — GetFindings](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-findings.html)
- [AWS CLI — ListFilters](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-filters.html)
- [AWS CLI — GetFilter](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-filter.html)
- [Amazon GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)