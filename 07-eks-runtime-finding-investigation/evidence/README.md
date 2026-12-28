# Lab 07 — Amazon GuardDuty EKS Runtime Finding Investigation

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate suspicious container runtime activity in Amazon Elastic Kubernetes Service (EKS) using Amazon GuardDuty Runtime Monitoring, AWS CLI, Linux Bash, jq, Kubernetes investigation techniques, and AWS CloudTrail.

Amazon EKS is a managed Kubernetes service used to deploy, operate, and scale containerized applications.

Although Kubernetes provides orchestration and workload management, containers can still be exposed to security threats such as malicious code execution, vulnerable application dependencies, unauthorized processes, container privilege escalation, and suspicious network communication.

Amazon GuardDuty Runtime Monitoring helps detect certain suspicious activities occurring inside supported AWS workloads.

It uses the GuardDuty security agent to collect runtime telemetry, including process execution, file activity, and network connections.

In this lab, we investigate the following GuardDuty finding:

`Execution:Runtime/NewBinaryExecuted`

This Medium-severity finding indicates that a newly created or recently modified executable was run inside a container.

Such behavior may be suspicious because production containers are generally expected to run software included in their approved container images.

However, legitimate applications can also create or execute files during runtime. Therefore, the finding requires investigation before compromise can be confirmed.

We begin by verifying the GuardDuty detector and inspecting Runtime Monitoring configuration.

Next, we investigate available EKS Runtime Monitoring coverage, including security agent status and cluster coverage information.

We generate an AWS-provided sample finding and analyze its severity, affected resource, runtime process metadata, executable path, parent process, modifying process, and timestamps.

We also review optional read-only EKS and Kubernetes commands for examining a real cluster, pod, container image, and workload security context.

To practice analyzing process activity without creating a costly EKS cluster, we create a separate synthetic runtime dataset.

This dataset simulates a container creating an unexpected executable, running the new binary, and initiating an outbound network connection.

After collecting evidence, we perform root cause analysis, prepare a controlled production containment plan, document the incident, and verify that no AWS resources were modified.

**Primary Learning Outcome:** Learn how to investigate container runtime threats, validate GuardDuty EKS coverage, analyze process execution evidence, and develop safe Kubernetes incident response procedures.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-GD-007` |
| Lab | 07 — EKS Runtime Finding Investigation |
| Difficulty | Intermediate–Advanced |
| Incident Category | Container Runtime Threat Investigation |
| Primary Service | Amazon GuardDuty |
| Supporting Services | EKS, IAM, CloudTrail |
| AWS Region | `us-east-1` |
| AWS Account | Authorized sandbox |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq, optional kubectl |
| GuardDuty Detector | Existing enabled detector |
| Monitoring Feature | `RUNTIME_MONITORING` |
| Legacy Feature | `EKS_RUNTIME_MONITORING` |
| Finding Type | `Execution:Runtime/NewBinaryExecuted` |
| Default Severity | Medium |
| Resource Category | Container or EKS workload |
| Potential Threat | Unexpected executable execution |
| Sample Source | AWS-generated GuardDuty finding |
| Local Event Dataset | Synthetic |
| Investigation | Runtime process, container, coverage, EKS |
| Remediation | Authorized workload containment plan |
| Actual EKS Cluster Required | No |
| Actual Attack Executed | No |
| Infrastructure Changes | None |
| Cleanup | Preserve existing GuardDuty infrastructure |

### Simulated Incident Severity

**Medium — Suspicious container runtime activity**

### Potential Business Impact of a Real Incident

- Unauthorized code execution inside containers.
- Container compromise.
- Malware execution.
- Theft of application secrets.
- Unauthorized network communication.
- Abuse of Kubernetes service account permissions.
- Compromised AWS IAM role credentials.
- Lateral movement between workloads.
- Privilege escalation.
- Container escape attempts.
- Application disruption.
- Security and compliance incidents.

### Expected Outcome

A structured investigation of a GuardDuty Runtime Monitoring sample finding, including the affected workload, runtime activity, available security evidence, and appropriate containment procedures.

---

## 02. Learning Objectives

This lab covers:

1. Amazon GuardDuty Runtime Monitoring.
2. Amazon EKS security architecture.
3. Runtime Monitoring configuration.
4. EKS Audit Log Monitoring versus Runtime Monitoring.
5. GuardDuty security agents.
6. Automated and manual agent management.
7. Runtime coverage statistics.
8. EKS coverage health.
9. GuardDuty runtime finding types.
10. New binary execution findings.
11. Finding severity assessment.
12. AWS sample finding generation.
13. EKS resource identification.
14. Kubernetes pod metadata.
15. Container metadata.
16. Process execution evidence.
17. Executable paths.
18. Parent process relationships.
19. Modifying process context.
20. Runtime event timelines.
21. Container image investigation.
22. Kubernetes security contexts.
23. Kubernetes RBAC and service accounts.
24. CloudTrail EKS administrative events.
25. Synthetic runtime telemetry analysis.
26. Linux jq troubleshooting.
27. Root cause analysis.
28. Container containment planning.
29. Verification and safe cleanup.
30. Cloud Security Engineering interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company deploys its customer-facing application as several microservices running on Amazon EKS.

The environment includes:

- A production EKS cluster.
- Multiple Kubernetes namespaces.
- Application deployments.
- Worker nodes.
- Container images stored in Amazon ECR.
- Kubernetes service accounts.
- AWS IAM permissions for workload access.
- GuardDuty Runtime Monitoring.

One day, GuardDuty reports:

```text
Execution:Runtime/NewBinaryExecuted
```

The finding indicates that an executable created or modified during container runtime was executed.

The security team wants to determine whether an attacker introduced malicious software into the container.

### Investigation Questions

- Which EKS cluster is affected?
- Which namespace contains the workload?
- Which pod and container were involved?
- What executable ran?
- Where was the executable located?
- Which process started it?
- Was the executable part of the original image?
- Did the container modify the executable?
- Did the process establish suspicious network connections?
- Does the container have elevated privileges?
- Is the GuardDuty security agent healthy?
- Is the workload actually covered?
- Is the activity legitimate?
- Should the workload be contained?

### Simulation Scope

We investigate an AWS sample finding and create a separate synthetic event dataset.

No real vulnerable application, malicious executable, or compromised EKS cluster is created.

---

## 04. Healthy EKS Runtime Security Architecture

```text
                       AWS ACCOUNT
                            |
                            v
                       Amazon EKS
                            |
                     EKS Cluster
                            |
              +-------------+-------------+
              |                           |
              v                           v
          Worker Nodes               Kubernetes API
              |                           |
              v                           v
          Application Pods            Audit Events
              |
              v
          Containers
              |
              v
      GuardDuty Security Agent
              |
              v
       Runtime Telemetry
              |
       +------+------+ 
       |      |      |
       v      v      v
    Process  Files  Network
       |      |      |
       +------+------+
              |
              v
        Amazon GuardDuty
              |
              v
        Threat Detection
```

### Healthy Security Baseline

| Component | Expected |
|---|---|
| EKS cluster | Authorized workloads |
| Container images | Approved and trusted |
| Kubernetes service accounts | Least privilege |
| Container security context | Hardened |
| GuardDuty detector | ENABLED |
| Runtime Monitoring | Configured as intended |
| GuardDuty security agent | Healthy where deployed |
| EKS runtime coverage | HEALTHY for protected resources |
| Unexpected processes | Investigated |
| Security response | Documented and controlled |

### Important

GuardDuty monitoring status alone does not establish that every Kubernetes workload is covered.

The security agent and runtime coverage must also be verified.

---

## 05. Suspicious Runtime Execution Architecture

```text
                      Amazon EKS
                          |
                          v
                    Application Pod
                          |
                          v
                   Application Container
                          |
                          v
                  New Executable Created
                          |
                          v
                    Executable Runs
                          |
                          v
                  Runtime Security Event
                          |
                          v
                 GuardDuty Security Agent
                          |
                          v
                 GuardDuty Runtime Monitoring
                          |
                          v
             Execution:Runtime/NewBinaryExecuted
                          |
                          v
                   Security Investigation
                          |
              +-----------+-----------+
              |           |           |
              v           v           v
           Process      Container    EKS Coverage
              |           |           |
              +-----------+-----------+
                          |
                          v
                  Root Cause Assessment
                          |
                          v
                  Authorized Containment
```

### Why This Matters

Containers are commonly built from immutable application images.

When a running container creates or executes a new binary, the behavior may indicate:

- Legitimate application initialization.
- Dynamic software installation.
- Package management.
- Temporary executable generation.
- Application compromise.
- Malicious code execution.

The engineer must determine which explanation is supported by evidence.

---

## 06. Understanding GuardDuty Runtime Monitoring

Amazon GuardDuty Runtime Monitoring provides threat detection for supported workloads including:

- Amazon EKS.
- Amazon EC2.
- Amazon ECS on Fargate.

The GuardDuty security agent collects supported operating-system-level runtime telemetry.

### Common Telemetry Categories

| Telemetry | Investigation Purpose |
|---|---|
| Process execution | Detect unexpected executables |
| File access | Identify suspicious file operations |
| Network connections | Investigate unexpected communication |
| Process lineage | Understand parent-child relationships |
| Executable metadata | Identify running software |
| Runtime context | Explain suspicious behavior |

### Important

Runtime Monitoring differs from traditional infrastructure configuration monitoring.

It helps security engineers understand what is occurring during application execution.

---

## 07. Runtime Monitoring Versus EKS Audit Log Monitoring

| Feature | Primary Focus |
|---|---|
| GuardDuty EKS Audit Log Monitoring | Kubernetes API requests |
| GuardDuty Runtime Monitoring | Process, file, and network runtime activity |
| AWS CloudTrail | Supported AWS API operations |
| Kubernetes Events | Workload lifecycle activity |
| Application logs | Application behavior |

### Example — Audit Log Monitoring

A user attempts to create a privileged Kubernetes workload through the Kubernetes API.

### Example — Runtime Monitoring

An unexpected executable runs inside an existing container.

### Key Difference

Kubernetes API activity and container operating-system activity are different security evidence sources.

Both can be important during an EKS security investigation.

---

## 08. Understanding the Finding Type

### Finding

```text
Execution:Runtime/NewBinaryExecuted
```

### Default Severity

```text
MEDIUM
```

### Meaning

GuardDuty observed execution of a binary created or modified during a container's runtime.

### Potential Security Causes

- Malicious software downloaded into a container.
- Unauthorized command execution.
- A vulnerable web application executing an unexpected program.
- A compromised runtime environment.
- Legitimate package installation.
- Approved application behavior that generates executables.

### Why New Binaries Are Important

Unexpected binaries can indicate software that was not part of the original trusted container image.

### Production Investigation

The security engineer should identify:

1. The executable.
2. Its path.
3. Its parent process.
4. The process that created or modified it, when available.
5. The container image.
6. The workload owner.
7. The expected application behavior.
8. Related file and network activity.

### Important

New binary execution is not automatically malicious.

A complete investigation requires runtime and application context.

---

## 09. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- Existing GuardDuty detector.

### Optional Tools

- kubectl.
- Existing authorized EKS cluster.
- Read-only EKS permissions.
- Kubernetes read-only permissions.

### Required AWS Permissions

```text
sts:GetCallerIdentity

guardduty:ListDetectors
guardduty:GetDetector
guardduty:CreateSampleFindings
guardduty:ListFindings
guardduty:GetFindings
guardduty:ListCoverage
guardduty:GetCoverageStatistics

cloudtrail:LookupEvents
```

Optional EKS read permissions:

```text
eks:ListClusters
eks:DescribeCluster
eks:DescribeAddon
```

### Safety Requirements

1. Use an authorized AWS account.
2. Confirm the intended Region.
3. Preserve the existing GuardDuty detector.
4. Do not enable new billable features without approval.
5. Do not create an EKS cluster for this exercise.
6. Do not deploy malicious containers.
7. Do not execute suspicious commands in production pods.
8. Do not modify Kubernetes RBAC.
9. Do not alter real IAM credentials.
10. Do not terminate worker nodes.
11. Keep incident evidence private.
12. Distinguish sample data from actual security evidence.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-guardduty-troubleshooting-labs
```

### Step 2 — Create Lab Folder

```bash
mkdir -p 07-eks-runtime-finding-investigation

cd 07-eks-runtime-finding-investigation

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

Install jq if necessary:

```bash
sudo apt update
sudo apt install -y jq
```

### Step 5 — Verify AWS Identity

```bash
aws sts get-caller-identity
```

### Step 6 — Configure Environment

```bash
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""

export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)

export INCIDENT_ID="INC-GD-007"

export FINDING_TYPE="Execution:Runtime/NewBinaryExecuted"
```

### Step 7 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private security investigation evidence
evidence/

# Local resource references
lab07-resources.env

# Sensitive files
.env
.env.*
*.pem
*.key
*.log
*.tmp
EOF
```

### Step 8 — Save AWS Identity

```bash
aws sts get-caller-identity \
  > evidence/aws-identity.json
```

### Step 9 — Verify Variables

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

### Step 3 — Validate Detector Exists

```bash
test -n "$DETECTOR_ID" \
  || {
    echo "STOP: No GuardDuty detector found"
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

### Step 6 — Inspect Detector Features

```bash
jq '{
  Status,
  CreatedAt,
  UpdatedAt,
  Features
}' evidence/detector-baseline.json
```

### Healthy Baseline Matrix

| Component | Expected |
|---|---|
| AWS account | Correct sandbox |
| AWS Region | us-east-1 |
| Detector | Exists |
| Detector status | ENABLED |
| Runtime Monitoring | Inspected separately |
| EKS coverage | Inspected separately |

---

## 12. Investigate Runtime Monitoring Configuration

### Step 1 — Inspect Runtime Features

```bash
jq '
  .Features[]?
  | select(
      .Name == "RUNTIME_MONITORING"
      or .Name == "EKS_RUNTIME_MONITORING"
    )
' evidence/detector-baseline.json
```

### Step 2 — Extract Feature Status and Configuration

```bash
jq '[
  .Features[]?
  | select(
      .Name == "RUNTIME_MONITORING"
      or .Name == "EKS_RUNTIME_MONITORING"
    )
  | {
      Name,
      Status,
      AdditionalConfiguration
    }
]' evidence/detector-baseline.json \
  > evidence/runtime-feature-baseline.json
```

### Step 3 — Inspect Saved Configuration

```bash
jq . evidence/runtime-feature-baseline.json
```

### Step 4 — Identify EKS Agent Management

```bash
jq '
  .Features[]?
  | select(
      .Name == "RUNTIME_MONITORING"
      or .Name == "EKS_RUNTIME_MONITORING"
    )
  | .AdditionalConfiguration[]?
  | select(.Name == "EKS_ADDON_MANAGEMENT")
' evidence/detector-baseline.json
```

### Feature Interpretation

| Feature | Meaning |
|---|---|
| `RUNTIME_MONITORING` | General Runtime Monitoring feature |
| `EKS_RUNTIME_MONITORING` | Older EKS-specific feature |
| `EKS_ADDON_MANAGEMENT` | EKS security agent management setting |
| ENABLED | Configured as active |
| DISABLED | Not currently enabled |

### Important

The newer general Runtime Monitoring feature and older EKS-specific feature are separate configuration names.

Do not enable both simultaneously for the same detector.

### Lab Safety

We will not modify Runtime Monitoring configuration in this exercise.

---

## 13. Investigate EKS Runtime Coverage

### Objective

Determine whether GuardDuty reports healthy runtime protection for existing supported resources.

### Step 1 — Retrieve Coverage Statistics

```bash
aws guardduty get-coverage-statistics \
  --detector-id "$DETECTOR_ID" \
  --statistics-type COUNT_BY_COVERAGE_STATUS \
  --region "$AWS_REGION" \
  > evidence/coverage-statistics.json
```

### Step 2 — Inspect Statistics

```bash
jq . evidence/coverage-statistics.json
```

### Step 3 — Retrieve Resource Coverage

```bash
aws guardduty list-coverage \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/runtime-coverage.json
```

### Step 4 — Inspect Returned Resources

```bash
jq '.Resources[]?' \
  evidence/runtime-coverage.json
```

### Step 5 — Filter for EKS Clusters

```bash
jq '
  .Resources[]?
  | select(.ResourceDetails.ResourceType == "EKS")
' evidence/runtime-coverage.json
```

### Step 6 — Extract EKS Coverage Information

```bash
jq '
  .Resources[]?
  | select(.ResourceDetails.ResourceType == "EKS")
  | {
      ResourceId,
      AccountId,
      CoverageStatus,
      Issue,
      UpdatedAt,
      EksClusterDetails: .ResourceDetails.EksClusterDetails
    }
' evidence/runtime-coverage.json \
  > evidence/eks-coverage-analysis.json
```

### Step 7 — Inspect Coverage Analysis

```bash
jq . evidence/eks-coverage-analysis.json
```

### Coverage Interpretation

| Status | Meaning |
|---|---|
| HEALTHY | GuardDuty reports healthy coverage |
| UNHEALTHY | Coverage issue requires investigation |
| No EKS resources | No EKS coverage records returned |
| API access denied | Required permissions unavailable |
| Feature disabled | Runtime coverage may not be available |

### Important

Coverage information may be unavailable when Runtime Monitoring is disabled or no resources are enrolled.

Do not create an EKS cluster or enable monitoring solely to populate coverage results.

### Production Investigation

For unhealthy EKS coverage, investigate:

- Security agent deployment.
- Agent health.
- Cluster compatibility.
- Cluster node coverage.
- Agent version.
- Automatic versus manual management.
- Required network connectivity.
- Relevant deployment errors.

---

## 14. Generate the GuardDuty Runtime Sample Finding

### Step 1 — Generate Sample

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

### Step 4 — Search Findings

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

If GuardDuty has not returned the sample yet, repeat the search when it becomes available.

### Step 8 — Retrieve Finding JSON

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

A synthetic GuardDuty runtime finding is available for investigation.

---

## 15. Confirm the Finding Is Synthetic

### Step 1 — Inspect Additional Information

```bash
jq '.Findings[0].Service.AdditionalInfo' \
  evidence/finding-raw.json
```

### Step 2 — Decode the Sample Marker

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

### Step 3 — Verify the Marker

```bash
jq -e '.sample == true' \
  evidence/additional-info.json
```

Expected:

```text
true
```

### Security Interpretation

The finding is AWS-generated training data.

It does not indicate that a real EKS workload was compromised.

### Important

Sample resource identifiers may not correspond to actual resources in the AWS account.

Do not attempt containment or remediation against sample IDs.

---

## 16. Analyze Finding Metadata and Severity

### Step 1 — Extract Finding Metadata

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

### Step 2 — Inspect Metadata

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

Expected default classification:

```text
MEDIUM
```

### Severity Matrix

| Level | Score |
|---|---|
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 1.0–3.9 |

### Production Interpretation

A Medium-severity runtime finding should be investigated promptly.

The response priority may increase when the affected workload has:

- Privileged container access.
- Sensitive IAM permissions.
- Customer data.
- Internet exposure.
- Host filesystem mounts.
- Signs of additional malicious behavior.

### Important

Finding severity alone does not justify automatically deleting a container or terminating an EKS node.

---

## 17. Identify the Affected EKS Resource

### Step 1 — Inspect Resource Object

```bash
jq '.Findings[0].Resource' \
  evidence/finding-raw.json
```

### Step 2 — Extract Resource Type

```bash
jq -r '.Findings[0].Resource.ResourceType' \
  evidence/finding-raw.json
```

### Step 3 — Extract EKS Information

```bash
jq '
  .Findings[0].Resource
  | {
      ResourceType,
      EksClusterDetails,
      ContainerDetails,
      KubernetesDetails
    }
' evidence/finding-raw.json \
  > evidence/eks-resource.json
```

### Step 4 — Inspect Saved Resource Data

```bash
jq . evidence/eks-resource.json
```

### Step 5 — Extract Cluster ARN If Present

```bash
export SAMPLE_CLUSTER_ARN=$(jq -r '
  .Findings[0].Resource.EksClusterDetails.Arn // empty
' evidence/finding-raw.json)
```

### Step 6 — Display Cluster ARN

```bash
echo "$SAMPLE_CLUSTER_ARN"
```

### Important Resource Fields

| Field | Purpose |
|---|---|
| Cluster | Identifies the EKS environment |
| Namespace | Identifies workload grouping |
| Pod | Affected Kubernetes workload |
| Container | Specific runtime environment |
| Container image | Deployed software |
| Image digest | Exact image artifact |
| Node | Underlying compute environment |
| Service account | Workload identity context |

### Important

Some finding types identify resources differently.

Always inspect the actual JSON before assuming that every field is present.

---

## 18. Investigate Runtime Process Metadata

### Objective

Determine what executable or process triggered the finding.

### Step 1 — Inspect Runtime Details

```bash
jq '.Findings[0].Service.RuntimeDetails' \
  evidence/finding-raw.json
```

### Step 2 — Save Runtime Details

```bash
jq '.Findings[0].Service.RuntimeDetails // {}' \
  evidence/finding-raw.json \
  > evidence/runtime-details.json
```

### Step 3 — Inspect Process Metadata

```bash
jq '.Process // {}' \
  evidence/runtime-details.json
```

### Step 4 — Inspect Runtime Context

```bash
jq '.Context // {}' \
  evidence/runtime-details.json
```

### Step 5 — Inspect Modifying Process

```bash
jq '.Context.ModifyingProcess // {}' \
  evidence/runtime-details.json
```

### Step 6 — Extract Important Information

```bash
jq '{
  ProcessName: .Process.Name,
  ExecutablePath: .Process.ExecutablePath,
  Pid: .Process.Pid,
  ParentProcess: .Process.ParentProcess,
  ModifyingProcess: .Context.ModifyingProcess
}' evidence/runtime-details.json
```

### Runtime Field Interpretation

| Field | Security Meaning |
|---|---|
| Process.Name | Executed program |
| Process.ExecutablePath | Executable location |
| Process.Pid | Process ID |
| ParentProcess | Process that launched it |
| ModifyingProcess | Process associated with file modification |
| Context | Additional detection context |

### Example Investigation Questions

1. What executable was launched?
2. Was the executable present in the approved image?
3. Was it created after the container started?
4. Is its path unusual?
5. Which process launched it?
6. Does the modifying process match application behavior?
7. Did it initiate unexpected network activity?
8. Does the process run with unnecessary privileges?

### Important

Not every GuardDuty runtime finding includes every process attribute.

Missing fields must be recorded as unavailable rather than invented.

---

## 19. Investigate the Runtime Timeline

### Step 1 — Extract Timestamps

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

### Step 2 — Inspect Timeline

```bash
jq . evidence/incident-timeline.json
```

### Timeline Fields

| Field | Meaning |
|---|---|
| CreatedAt | Finding creation |
| UpdatedAt | Last update |
| EventFirstSeen | First observed activity |
| EventLastSeen | Last observed activity |
| Count | Aggregated occurrences |

### Production Investigation

Correlate the finding's timeline with:

- Pod creation time.
- Deployment rollout time.
- Image changes.
- Container restarts.
- Application logs.
- Kubernetes audit events.
- Network activity.

### Important

The timestamps from this sample finding do not establish actual execution inside a real cluster.

---

## 20. Optional EKS Cluster Investigation

Only perform these commands if you have an existing authorized EKS cluster.

### Step 1 — List Clusters

```bash
aws eks list-clusters \
  --region "$AWS_REGION" \
  > evidence/eks-clusters.json
```

### Step 2 — Inspect Clusters

```bash
jq . evidence/eks-clusters.json
```

### Step 3 — Select an Existing Cluster

```bash
export REAL_CLUSTER="YOUR_AUTHORIZED_CLUSTER_NAME"
```

### Step 4 — Describe Cluster

```bash
aws eks describe-cluster \
  --name "$REAL_CLUSTER" \
  --region "$AWS_REGION" \
  > evidence/real-cluster-details.json
```

### Step 5 — Inspect Cluster Security Configuration

```bash
jq '.cluster | {
  name,
  status,
  version,
  resourcesVpcConfig,
  logging,
  accessConfig
}' evidence/real-cluster-details.json
```

### Step 6 — Inspect GuardDuty EKS Add-on

```bash
aws eks describe-addon \
  --cluster-name "$REAL_CLUSTER" \
  --addon-name aws-guardduty-agent \
  --region "$AWS_REGION" \
  > evidence/guardduty-addon.json
```

If the add-on does not exist, AWS may return `ResourceNotFoundException`.

### Step 7 — Inspect Add-on Health

```bash
jq '.addon | {
  addonName,
  addonVersion,
  status,
  health
}' evidence/guardduty-addon.json
```

### Important

A missing EKS add-on should be investigated together with the configured management mode and GuardDuty coverage.

Do not install the agent or enable paid protection as part of this sample-only lab.

---

## 21. Optional Kubernetes Workload Investigation

Only use these commands with an authorized Kubernetes context.

### Step 1 — Verify Cluster Context

```bash
kubectl config current-context
```

### Step 2 — Inspect Namespaces

```bash
kubectl get namespaces
```

### Step 3 — Inspect Pods

```bash
kubectl get pods -A -o wide
```

### Step 4 — Inspect Agent Pods

```bash
kubectl get pods -n amazon-guardduty
```

If the namespace is absent, investigate the installed agent configuration rather than assuming compromise.

### Step 5 — Describe an Authorized Pod

```bash
kubectl describe pod REAL_POD_NAME \
  -n REAL_NAMESPACE
```

### Step 6 — Inspect Container Images and Security Context

```bash
kubectl get pod REAL_POD_NAME \
  -n REAL_NAMESPACE \
  -o json |
jq '.spec.containers[] | {
  name,
  image,
  securityContext
}'
```

### Step 7 — Inspect Pod Security Configuration

```bash
kubectl get pod REAL_POD_NAME \
  -n REAL_NAMESPACE \
  -o json |
jq '.spec | {
  securityContext,
  hostNetwork,
  hostPID,
  hostIPC
}'
```

### Step 8 — Inspect Workload Logs

```bash
kubectl logs REAL_POD_NAME \
  -n REAL_NAMESPACE \
  --tail=100
```

### Security Checks

| Setting | Security Concern |
|---|---|
| privileged | Potential elevated host access |
| runAsUser | Container process identity |
| allowPrivilegeEscalation | Permission escalation behavior |
| readOnlyRootFilesystem | Protection against runtime writes |
| hostPID | Host process namespace sharing |
| hostNetwork | Host networking access |
| volumeMounts | Sensitive file access |
| serviceAccountName | Workload identity and permissions |

### Important

The sample finding does not correspond to a verified real pod.

Do not delete, restart, or modify a production workload based on sample data.

---

## 22. Controlled Fault Simulation — Synthetic Runtime Events

### Objective

Practice reconstructing suspicious executable behavior without creating an EKS cluster or executing a malicious binary.

### Step 1 — Create Synthetic Dataset

```bash
cat > evidence/simulated-runtime-events.json <<'EOF'
[
  {
    "timestamp": "2026-12-28T10:00:00Z",
    "cluster": "eks-demo-cluster",
    "namespace": "production",
    "pod": "web-api-example",
    "container": "web-api",
    "event": "ProcessExecuted",
    "process": "/usr/bin/python3",
    "parent": "/usr/bin/container-entrypoint",
    "classification": "Expected application process"
  },
  {
    "timestamp": "2026-12-28T10:02:00Z",
    "cluster": "eks-demo-cluster",
    "namespace": "production",
    "pod": "web-api-example",
    "container": "web-api",
    "event": "FileCreated",
    "process": "/usr/bin/python3",
    "file": "/tmp/runtime-helper",
    "classification": "Unexpected file creation"
  },
  {
    "timestamp": "2026-12-28T10:02:05Z",
    "cluster": "eks-demo-cluster",
    "namespace": "production",
    "pod": "web-api-example",
    "container": "web-api",
    "event": "ProcessExecuted",
    "process": "/tmp/runtime-helper",
    "parent": "/usr/bin/python3",
    "classification": "Suspicious new executable"
  },
  {
    "timestamp": "2026-12-28T10:03:00Z",
    "cluster": "eks-demo-cluster",
    "namespace": "production",
    "pod": "web-api-example",
    "container": "web-api",
    "event": "NetworkConnection",
    "process": "/tmp/runtime-helper",
    "destinationIp": "198.51.100.45",
    "destinationPort": 443,
    "classification": "Unexpected outbound connection"
  }
]
EOF
```

### Step 2 — Validate the JSON

```bash
jq empty evidence/simulated-runtime-events.json \
  && echo "SYNTHETIC DATA VALID"
```

### Step 3 — Inspect All Events

```bash
jq . evidence/simulated-runtime-events.json
```

### Step 4 — Display Timeline

```bash
jq -r '
  sort_by(.timestamp)[]
  | [
      .timestamp,
      .event,
      .process,
      .classification
    ]
  | @tsv
' evidence/simulated-runtime-events.json
```

### Expected Sequence

```text
10:00:00  Expected application process
10:02:00  Unexpected file creation
10:02:05  Suspicious new executable
10:03:00  Unexpected outbound connection
```

### Important

This dataset is fictional and independent of the AWS GuardDuty sample.

The external IP belongs to a documentation address range.

No actual suspicious process or network connection was generated.

---

## 23. Analyze Synthetic Runtime Evidence with jq

### Investigation A — Identify New Executable

```bash
jq '
  .[]
  | select(
      .classification == "Suspicious new executable"
    )
' evidence/simulated-runtime-events.json
```

### Investigation B — Identify Temporary Directory Execution

```bash
jq '
  .[]
  | select(
      .event == "ProcessExecuted"
      and (.process | startswith("/tmp/"))
    )
' evidence/simulated-runtime-events.json
```

### Investigation C — Identify File Creation

```bash
jq '
  .[]
  | select(.event == "FileCreated")
  | {
      timestamp,
      process,
      file
    }
' evidence/simulated-runtime-events.json
```

### Investigation D — Identify Network Connections

```bash
jq '
  .[]
  | select(.event == "NetworkConnection")
  | {
      timestamp,
      process,
      destinationIp,
      destinationPort
    }
' evidence/simulated-runtime-events.json
```

### Investigation E — Count Event Types

```bash
jq -r '
  sort_by(.event)
  | group_by(.event)[]
  | "\(.[0].event): \(length)"
' evidence/simulated-runtime-events.json
```

Expected:

```text
FileCreated: 1
NetworkConnection: 1
ProcessExecuted: 2
```

### Investigation F — Identify Suspicious Activity

```bash
jq '
  .[]
  | select(
      .classification == "Suspicious new executable"
      or .classification == "Unexpected outbound connection"
    )
' evidence/simulated-runtime-events.json
```

### Investigation G — Generate Runtime Analysis Summary

```bash
jq '{
  Dataset: "SYNTHETIC_EKS_RUNTIME_EVENTS",
  EventCount: length,
  Cluster: .[0].cluster,
  Namespace: .[0].namespace,
  Pod: .[0].pod,
  UnexpectedExecutables: [
    .[]
    | select(
        .classification == "Suspicious new executable"
      )
    | .process
  ],
  NetworkDestinations: [
    .[]
    | select(.event == "NetworkConnection")
    | {
        ip: .destinationIp,
        port: .destinationPort
      }
  ],
  ConfirmedRealCompromise: false
}' evidence/simulated-runtime-events.json \
  > evidence/runtime-event-analysis.json
```

### Step — Inspect Summary

```bash
jq . evidence/runtime-event-analysis.json
```

### Investigation Interpretation

| Observation | Security Meaning |
|---|---|
| Application process | Normal runtime baseline |
| File created in /tmp | Potentially unexpected modification |
| Executable run from /tmp | Suspicious execution indicator |
| Outbound connection | Possible follow-on activity |
| Same container | Related workload context |
| Synthetic source | No real compromise established |

### Security Lesson

Process creation, executable modification, and network communication become more meaningful when correlated.

However, the presence of these events does not automatically establish malicious intent.

---

## 24. Investigate CloudTrail and EKS Audit Evidence

### Step 1 — Query EKS Management Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventSource,AttributeValue=eks.amazonaws.com \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/eks-cloudtrail.json
```

### Step 2 — Inspect Event Summary

```bash
jq '.Events[] | {
  EventTime,
  EventName,
  Username,
  EventId
}' evidence/eks-cloudtrail.json
```

### Step 3 — Inspect Detailed Records

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/eks-cloudtrail.json |
jq -c '{
  eventTime,
  eventName,
  userIdentity: .userIdentity.arn,
  sourceIPAddress,
  errorCode
}'
```

### Relevant Production Evidence

| Evidence Source | Investigation Purpose |
|---|---|
| GuardDuty runtime finding | Suspicious process activity |
| Runtime agent telemetry | Process, file, and network context |
| CloudTrail | AWS administrative API history |
| Kubernetes audit logs | Kubernetes API activity |
| Kubernetes Events | Pod lifecycle and scheduling |
| Application logs | Workload behavior |
| EKS deployment history | Approved releases |
| ECR image digest | Exact deployed artifact |
| Kubernetes RBAC | Workload access scope |

### Important

CloudTrail does not record every Linux process execution inside an EKS container.

The sample finding also does not create matching EKS administrative activity.

An empty CloudTrail result is therefore not evidence of a failed investigation.

---

## 25. Root Cause Analysis — Five Whys

### Why 1 — Why did GuardDuty generate a runtime finding?

An AWS sample finding was intentionally generated to represent suspicious new binary execution.

### Why 2 — Why is this behavior suspicious?

New binaries created during a container's lifetime may indicate unexpected software installation or unauthorized code execution.

### Why 3 — What could cause this in production?

Potential causes include vulnerable applications, compromised workloads, malicious dependencies, unauthorized processes, or legitimate runtime software generation.

### Why 4 — Can the lab confirm an actual EKS compromise?

No.

Both the GuardDuty finding and local runtime event dataset are synthetic.

### Why 5 — What evidence would determine the real root cause?

The engineer would need verified workload information, process lineage, image contents, runtime telemetry, deployment records, application logs, and security context.

### Root Cause Matrix

| Component | Conclusion |
|---|---|
| Incident | INC-GD-007 |
| Finding | Execution:Runtime/NewBinaryExecuted |
| Default severity | Medium |
| Finding origin | AWS sample |
| Runtime dataset | Fabricated |
| Real EKS compromise | Not established |
| Actual cause of sample | Intentional generation |
| Production root cause | Undetermined |
| Further investigation | Required for genuine findings |

### Root Cause Conclusion

The lab demonstrates investigation of suspicious runtime behavior without claiming that an actual EKS workload was compromised.

---

## 26. Production Remediation and Containment

### Phase 1 — Validate Workload Identity

Confirm the EKS cluster, namespace, pod, container, node, and deployed image.

### Phase 2 — Investigate Runtime Activity

Determine what process executed, where the executable came from, and whether the activity matches application behavior.

### Phase 3 — Preserve Evidence

Retain available GuardDuty findings, runtime evidence, application logs, Kubernetes audit records, and image metadata.

### Phase 4 — Assess Security Impact

Investigate:

- Container privileges.
- Service account permissions.
- AWS IAM permissions.
- Host access.
- Network destinations.
- Mounted secrets.
- Potential lateral movement.

### Phase 5 — Authorized Containment

If genuine compromise is supported by evidence, approved actions might include:

- Restricting workload network access.
- Isolating the affected workload.
- Suspending unauthorized processes.
- Removing compromised workloads through controlled procedures.
- Restricting exposed service account permissions.
- Rotating confirmed compromised credentials.

### Phase 6 — Remediate

Depending on the verified cause:

- Fix vulnerable applications.
- Rebuild from trusted images.
- Remove malicious dependencies.
- Pin container image digests.
- Apply least-privilege Kubernetes RBAC.
- Harden container security contexts.
- Restrict unnecessary capabilities.
- Use read-only root filesystems where appropriate.

### Phase 7 — Verify Recovery

Confirm suspicious runtime behavior has stopped and security monitoring remains healthy.

### Phase 8 — Document Incident

Record the evidence, root cause, response actions, and preventive improvements.

### Important

Do not delete pods or terminate nodes solely based on a sample finding.

Destructive actions can disrupt services and destroy investigative evidence.

---

## 27. Final Verification, Cost Management, and Cleanup

### Step 1 — Verify GuardDuty Detector

```bash
aws guardduty get-detector \
  --detector-id "$DETECTOR_ID" \
  --region "$AWS_REGION" \
  > evidence/detector-final.json
```

### Step 2 — Verify Enabled Status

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

### Step 5 — Generate Incident Summary

```bash
jq '
  .Findings[0] |
  {
    IncidentId: "INC-GD-007",
    Scenario: "EKS Runtime Finding Investigation",
    FindingId: .Id,
    FindingType: .Type,
    Severity: .Severity,
    AccountId: .AccountId,
    Region: .Region,
    ResourceType: .Resource.ResourceType,
    ClusterArn: .Resource.EksClusterDetails.Arn,
    RuntimeDetails: .Service.RuntimeDetails,
    FirstSeen: .Service.EventFirstSeen,
    LastSeen: .Service.EventLastSeen,
    Classification: "AWS-generated sample",
    ConfirmedCompromise: false,
    InfrastructureModified: false
  }
' evidence/finding-raw.json \
  > evidence/incident-summary.json
```

### Step 6 — Verify Report

```bash
jq -e \
  --arg type "$FINDING_TYPE" '
  .FindingType == $type
  and .FindingId != null
  and .ConfirmedCompromise == false
  and .InfrastructureModified == false
' evidence/incident-summary.json
```

Expected:

```text
true
```

### Step 7 — Create Human-Readable Conclusion

```bash
cat > evidence/investigation-conclusion.txt <<'EOF'
Incident: INC-GD-007
Scenario: EKS Runtime Finding Investigation

Finding:
Execution:Runtime/NewBinaryExecuted

Classification:
AWS-generated synthetic GuardDuty finding.

Investigation:
Verified GuardDuty detector configuration.
Inspected Runtime Monitoring feature status.
Reviewed available EKS coverage.
Analyzed finding and process metadata.
Reviewed optional EKS and Kubernetes investigation.
Analyzed separate synthetic runtime event records.
Reviewed relevant CloudTrail events.

Assessment:
No actual EKS compromise was established.

Production Recommendation:
Validate real process and workload evidence,
assess runtime privileges and access,
and perform authorized containment if warranted.

Outcome:
Investigation documented.
Existing AWS resources preserved.
EOF
```

### Step 8 — Record Completion Time

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/investigation-completed.txt
```

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Existing GuardDuty detector | Ongoing monitoring charges |
| Runtime Monitoring | Usage-based charges if enabled |
| Existing EKS clusters | Normal cluster charges |
| Existing worker nodes | Compute charges |
| Security agent infrastructure | Possible associated resource charges |
| New EKS cluster | None created |
| Synthetic JSON files | Local only |

### Step 9 — Save Lab Variables

```bash
cat > lab07-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export DETECTOR_ID="$DETECTOR_ID"
export FINDING_ID="$FINDING_ID"
export FINDING_TYPE="$FINDING_TYPE"
EOF

chmod 600 lab07-resources.env
```

### Step 10 — Confirm Detector Status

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
| Detector monitoring | ENABLED |
| Runtime Monitoring | Original configuration |
| EKS clusters | Unmodified |
| Kubernetes workloads | Unmodified |
| GuardDuty security agent | Unmodified |
| IAM permissions | Unmodified |
| CloudTrail | Read-only |
| Synthetic dataset | Local private evidence |
| Public GitHub | Documentation only |

### Important

The GuardDuty detector will be reused for Lab 08.

Do not delete it during cleanup.

---

## 28. Interview Preparation — Questions and Answers

### Q1. What is GuardDuty EKS Runtime Monitoring?

A GuardDuty capability that detects suspicious activity using runtime telemetry collected from supported EKS workloads.

### Q2. What does the GuardDuty security agent do?

It collects supported process execution, file, and network telemetry.

### Q3. What is the difference between EKS Audit Log Monitoring and Runtime Monitoring?

Audit Log Monitoring analyzes Kubernetes API activity. Runtime Monitoring analyzes operating-system-level workload behavior.

### Q4. What does Execution:Runtime/NewBinaryExecuted indicate?

A newly created or modified executable was executed inside a container.

### Q5. What is its default severity?

Medium.

### Q6. Does the finding automatically mean malware?

No. Legitimate application behavior can produce similar activity.

### Q7. How do you identify the affected Kubernetes workload?

Inspect the GuardDuty finding's resource details and corroborate with the actual EKS cluster and Kubernetes resources.

### Q8. What is process lineage?

The relationship between processes, including which process launched another process.

### Q9. Why inspect the executable path?

Unexpected executable locations can provide useful clues about malicious or unauthorized software.

### Q10. Why investigate the modifying process?

It helps determine which process may have created or modified the executable.

### Q11. Why is an executable in /tmp potentially suspicious?

Temporary directories may be used to store dynamically generated or downloaded executables.

However, that behavior can also be legitimate.

### Q12. What is a GuardDuty coverage status?

An indication of whether GuardDuty is receiving supported runtime telemetry from a covered resource.

### Q13. Does enabling Runtime Monitoring guarantee healthy coverage?

No. Coverage and security-agent status must be independently verified.

### Q14. What does EKS_ADDON_MANAGEMENT control?

GuardDuty's management of the EKS security agent add-on.

### Q15. Why examine the container image?

To determine whether the executed software matches the trusted deployed artifact.

### Q16. Why examine the pod security context?

To evaluate privileges that could increase the impact of a compromised container.

### Q17. What is the risk of a privileged container?

It can have elevated access to host capabilities and increase potential compromise impact.

### Q18. Why inspect Kubernetes service accounts?

They determine Kubernetes identity and may be associated with AWS workload permissions.

### Q19. Can CloudTrail tell you every process that runs inside a container?

No. Runtime or host telemetry is needed.

### Q20. Why preserve evidence before deleting a pod?

Pod deletion may destroy volatile process information and other useful evidence.

### Q21. Should a security engineer immediately terminate an EKS node?

Not automatically. The decision requires appropriate evidence, authorization, and consideration of production impact.

### Q22. Why use immutable container images?

They reduce unexpected runtime changes and make deviations from approved software easier to detect.

### Q23. What can a new binary followed by an outbound connection indicate?

Potentially suspicious execution followed by external communication, although additional context is needed.

### Q24. What is the main lesson from this lab?

EKS runtime investigations require combining process evidence, workload identity, agent coverage, image integrity, and application context.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I investigated an Amazon GuardDuty EKS Runtime Monitoring scenario using AWS CLI, Linux, and Kubernetes security concepts.

First, I verified the GuardDuty detector and inspected Runtime Monitoring configuration.

I checked available runtime coverage information to understand whether EKS resources were protected by the GuardDuty security agent.

Next, I generated an AWS sample finding representing execution of a new binary inside a container.

I retrieved the finding JSON and analyzed its severity, resource metadata, runtime process details, executable path, parent process, modifying process, and timestamps.

I also reviewed optional read-only EKS and Kubernetes commands to understand how to inspect actual pod configurations, container images, security contexts, and agent health.

To practice runtime investigation without creating an EKS cluster, I analyzed a separate synthetic dataset representing unexpected file creation, process execution, and outbound network communication.

I used jq to reconstruct the event sequence and identify suspicious indicators.

Finally, I completed root cause analysis, documented a safe production containment plan, and verified that GuardDuty monitoring remained enabled without modifying real infrastructure.

This lab demonstrated GuardDuty Runtime Monitoring, Kubernetes workload investigation, process-level threat analysis, EKS security coverage assessment, and incident response planning.

---

## 29. Evidence and Repository Structure

### Lab Directory

```text
07-eks-runtime-finding-investigation/
│
├── README.md
├── .gitignore
├── lab07-resources.env
│
└── evidence/
    ├── aws-identity.json
    ├── detectors.json
    ├── detector-baseline.json
    ├── runtime-feature-baseline.json
    ├── coverage-statistics.json
    ├── runtime-coverage.json
    ├── eks-coverage-analysis.json
    ├── investigation-start.txt
    ├── finding-filter.json
    ├── finding-search.json
    ├── finding-raw.json
    ├── additional-info.json
    ├── finding-triage.json
    ├── eks-resource.json
    ├── runtime-details.json
    ├── incident-timeline.json
    ├── eks-clusters.json
    ├── real-cluster-details.json
    ├── guardduty-addon.json
    ├── simulated-runtime-events.json
    ├── runtime-event-analysis.json
    ├── eks-cloudtrail.json
    ├── incident-summary.json
    ├── investigation-conclusion.txt
    ├── detector-final.json
    ├── finding-final.json
    └── investigation-completed.txt
```

Optional evidence files are generated only when the corresponding investigation steps are available and completed.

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
│   ├── README.md
│   └── .gitignore
│
├── 08-guardduty-to-eventbridge-failure/
├── 09-guardduty-findings-not-reaching-sns/
└── 10-automated-finding-response-workflow/
```

### Recommended Public GitHub Folder

```text
07-eks-runtime-finding-investigation/
├── README.md
└── .gitignore
```

### Skills Demonstrated

- Amazon GuardDuty Runtime Monitoring.
- Amazon EKS security.
- GuardDuty security agent architecture.
- Runtime Monitoring configuration.
- EKS coverage investigation.
- Container runtime threat detection.
- Process execution analysis.
- Parent process investigation.
- Container image security.
- Kubernetes security contexts.
- Read-only EKS investigation.
- CloudTrail correlation.
- Linux Bash.
- jq JSON analysis.
- Incident evidence preservation.
- Root cause assessment.
- Container containment planning.
- Cloud Security Engineering incident reporting.

---

## 30. Lessons Learned and Final Outcome

### Lessons Learned

This lab demonstrates how Cloud Security Engineers investigate suspicious runtime behavior in Amazon EKS using GuardDuty Runtime Monitoring.

We first verified the GuardDuty detector and investigated the status of Runtime Monitoring.

We checked available runtime coverage information and learned that enabling a detector does not automatically mean every workload is protected.

We generated an AWS sample finding representing suspicious execution of a newly created or modified binary inside a container.

We retrieved the finding JSON and examined its severity, reported EKS resource, process details, executable path, parent process, modifying process, and timestamps.

We also reviewed optional EKS and Kubernetes investigation procedures to understand how to validate a real cluster, pod, container image, and security context.

To practice incident analysis without deploying an EKS cluster, we created a separate synthetic runtime dataset.

We used jq to identify file creation, new executable execution, and an unexpected outbound network connection.

We learned how process lineage, file activity, and network behavior can strengthen an investigation when they are correlated.

We also reviewed CloudTrail EKS administrative activity and distinguished it from process-level runtime telemetry.

Finally, we documented possible root causes, prepared a safe production containment plan, and verified that GuardDuty monitoring remained enabled.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-GD-007 |
| Scenario | EKS Runtime Finding Investigation |
| Region | us-east-1 |
| GuardDuty Detector | Existing enabled detector |
| Finding Type | Execution:Runtime/NewBinaryExecuted |
| Severity | Medium |
| Runtime Monitoring | Configuration inspected |
| EKS Coverage | Inspected when available |
| Sample Finding | Generated |
| Finding Metadata | Analyzed |
| EKS Resource | Investigated |
| Runtime Process | Analyzed |
| Executable Path | Inspected |
| Parent Process | Inspected |
| Modifying Process | Inspected when available |
| Synthetic Runtime Events | Analyzed |
| CloudTrail | Reviewed |
| Root Cause | Assessed |
| Containment Plan | Documented |
| Actual Compromise | Not established |
| Infrastructure Changes | None |
| GuardDuty Detector | Retained |
| Incident Status | Investigation completed |

### Final Conclusion

Amazon GuardDuty Runtime Monitoring provides security visibility into potentially suspicious behavior occurring inside supported AWS workloads.

For EKS environments, a reliable runtime investigation requires understanding not only the GuardDuty finding but also the affected cluster, container image, process lineage, workload permissions, runtime coverage, and supporting telemetry.

A newly executed binary should be investigated carefully, but its presence alone does not prove malicious activity.

**Key Takeaway: Effective EKS runtime security depends on healthy monitoring coverage, trusted container images, process-level investigation, least-privilege workloads, and evidence-based incident response.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [GuardDuty Runtime Monitoring](https://docs.aws.amazon.com/guardduty/latest/ug/runtime-monitoring.html)
- [How Runtime Monitoring Works](https://docs.aws.amazon.com/guardduty/latest/ug/how-does-runtime-monitoring-work.html)
- [EKS Runtime Monitoring](https://docs.aws.amazon.com/guardduty/latest/ug/eks-runtime-monitoring-guardduty.html)
- [Runtime Monitoring Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/findings-runtime-monitoring.html)
- [GuardDuty Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [EKS Runtime Coverage](https://docs.aws.amazon.com/guardduty/latest/ug/eks-runtime-monitoring-coverage.html)
- [AWS CLI — ListCoverage](https://docs.aws.amazon.com/cli/latest/reference/guardduty/list-coverage.html)
- [AWS CLI — GetCoverageStatistics](https://docs.aws.amazon.com/cli/latest/reference/guardduty/get-coverage-statistics.html)
- [Remediating Runtime Monitoring Findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-remediate-runtime-monitoring.html)
- [Amazon EKS and GuardDuty](https://docs.aws.amazon.com/eks/latest/userguide/integration-guardduty.html)
- [GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)