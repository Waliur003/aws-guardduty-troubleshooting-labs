# Amazon GuardDuty Troubleshooting Labs

**10 Production-Style AWS Threat Detection, Investigation, and Incident Response Labs**

## Overview

This repository contains 10 hands-on Amazon GuardDuty troubleshooting labs designed to demonstrate practical AWS Cloud Engineering and Cloud Security Engineering skills.

Amazon GuardDuty is an AWS threat detection service that continuously analyzes supported AWS activity and data sources to identify potentially malicious, suspicious, or unauthorized behavior.

GuardDuty helps security teams detect threats involving AWS accounts, IAM credentials, Amazon EC2, Amazon S3, Amazon EKS, and other supported resources and workloads.

However, configuring GuardDuty is only one part of managing a production cloud security environment.

Cloud Security Engineers must also understand how to troubleshoot missing findings, disabled monitoring, suspicious resource behavior, notification failures, and automated incident response systems.

This repository focuses on those real-world operational challenges.

Each lab simulates a specific production incident, investigates its root cause using AWS CLI and Linux, applies a security-focused remediation, verifies the outcome, and safely cleans up temporary AWS resources.

**Primary Goal:** Develop practical Amazon GuardDuty troubleshooting, threat investigation, event-driven security automation, and AWS incident response skills.

---

## 01. Technologies and Tools

### AWS Services

- Amazon GuardDuty
- AWS Identity and Access Management (IAM)
- Amazon EC2
- Amazon S3
- Amazon EKS
- Amazon EventBridge
- Amazon SNS
- AWS Lambda
- AWS CloudTrail
- Amazon CloudWatch
- AWS Systems Manager
- AWS Security Hub (optional integration)

### Engineering Tools

- AWS CLI v2
- WSL2 Ubuntu
- Linux Bash
- jq
- JSON
- Git
- GitHub

### Security Concepts

- Cloud threat detection
- Continuous security monitoring
- GuardDuty detectors
- GuardDuty findings
- Finding severity
- Suspicious EC2 activity
- IAM credential compromise
- S3 security monitoring
- Kubernetes runtime security
- Event-driven security automation
- Security alerting
- Incident response
- Least-privilege IAM
- Root cause analysis
- Security evidence collection

---

## 02. Repository Objectives

The primary objectives of this project are to:

1. Understand Amazon GuardDuty architecture.
2. Configure and verify GuardDuty detectors.
3. Troubleshoot disabled monitoring.
4. Investigate missing security findings.
5. Analyze GuardDuty finding details.
6. Investigate suspicious EC2 activity.
7. Identify suspicious IAM credential activity.
8. Investigate S3 security findings.
9. Understand EKS Runtime Monitoring.
10. Troubleshoot EventBridge integrations.
11. Troubleshoot SNS security notifications.
12. Build automated incident response workflows.
13. Analyze AWS CloudTrail evidence.
14. Apply least-privilege security remediation.
15. Practice production-style troubleshooting.
16. Develop interview-ready incident investigation skills.

---

## 03. Amazon GuardDuty Architecture

```text
                        AWS ACCOUNT
                             |
                             v
                  AWS Activity Sources
                             |
          +------------------+------------------+
          |                  |                  |
          v                  v                  v
    CloudTrail Events   Network/DNS Data   Protection Plans
          |                  |                  |
          |                  |           +------+------+
          |                  |           |             |
          |                  |           v             v
          |                  |          S3            EKS
          |                  |          and           Runtime
          |                  |          others        Monitoring
          |                  |           |             |
          +------------------+-----------+-------------+
                             |
                             v
                      Amazon GuardDuty
                             |
                             v
                      Threat Detection
                             |
                             v
                      Security Findings
                             |
                +------------+------------+
                |                         |
                v                         v
          AWS Console                EventBridge
                                          |
                             +------------+------------+
                             |                         |
                             v                         v
                         Amazon SNS                AWS Lambda
                             |                         |
                             v                         v
                       Notifications           Automated Response
```

### Key Architectural Concepts

**Detector:** Regional GuardDuty resource used to configure monitoring.

**Finding:** Security observation describing suspicious or potentially malicious activity.

**Severity:** Indicates the estimated security significance of a finding.

**Protection Plan:** Additional GuardDuty coverage for supported AWS services and workloads.

**EventBridge:** Routes matching GuardDuty finding events to configured targets.

**SNS:** Delivers notifications to approved subscribers.

**Lambda:** Executes controlled automated investigation or remediation actions.

### Important

GuardDuty is Region-specific. A detector enabled in one AWS Region does not automatically enable GuardDuty in every other Region.

Some protection plans require additional configuration, agents, or supported resources.

---

## 04. Troubleshooting Labs

| Lab | Troubleshooting Scenario | Primary Focus | Difficulty |
|---|---|---|---|
| 01 | GuardDuty Not Enabled | Detector configuration and activation | Beginner |
| 02 | Expected Finding Missing | Sample findings, monitoring, and finding visibility | Beginner |
| 03 | GuardDuty Finding Investigation | Finding metadata, severity, resources, and evidence | Intermediate |
| 04 | Suspicious EC2 Network Activity | EC2 threat detection and network investigation | Intermediate |
| 05 | Suspicious IAM Credential Activity | Unusual API activity and credential investigation | Intermediate |
| 06 | S3 Protection Finding Investigation | S3 protection and suspicious object activity | Intermediate |
| 07 | EKS Runtime Finding Investigation | Runtime monitoring and Kubernetes threat investigation | Advanced |
| 08 | GuardDuty to EventBridge Failure | Event patterns, rules, targets, and permissions | Advanced |
| 09 | GuardDuty Findings Not Reaching SNS | EventBridge-to-SNS notification troubleshooting | Advanced |
| 10 | Automated Finding Response Workflow | GuardDuty, EventBridge, Lambda, and controlled remediation | Advanced |

All ten labs follow an increasing difficulty progression, from detector troubleshooting to automated cloud security incident response.

---

## 05. Detailed Lab Descriptions

### Lab 01 — GuardDuty Not Enabled

**Incident ID:** `INC-GD-001`

**Scenario:** A security team discovers that GuardDuty is not enabled in a required AWS Region.

**Troubleshooting Goals:**

- Verify the active AWS account and Region.
- Inspect GuardDuty detectors.
- Identify missing or disabled GuardDuty monitoring.
- Enable the appropriate detector.
- Confirm the monitoring configuration.
- Generate a safe sample finding for verification.
- Review regional and cost implications.

**Primary AWS CLI Commands:**

```bash
aws guardduty list-detectors

aws guardduty create-detector

aws guardduty get-detector

aws guardduty update-detector
```

**Expected Outcome:** GuardDuty monitoring is enabled and its configuration is verified in the intended Region.

### Lab 02 — Expected Finding Missing

**Incident ID:** `INC-GD-002`

**Scenario:** A security engineer expects a GuardDuty finding, but it is not visible.

**Troubleshooting Goals:**

- Verify detector status.
- Inspect finding filters.
- Understand finding-generation behavior.
- Generate documented sample findings.
- Compare findings with configured filters.
- Investigate finding visibility and publication behavior.
- Verify that the expected sample finding is available.

**Primary AWS CLI Commands:**

```bash
aws guardduty list-findings

aws guardduty get-findings

aws guardduty create-sample-findings

aws guardduty list-filters
```

**Expected Outcome:** The engineer identifies why the expected finding is not visible and verifies finding-generation behavior.

### Lab 03 — GuardDuty Finding Investigation

**Incident ID:** `INC-GD-003`

**Scenario:** A GuardDuty security finding appears, and an engineer must determine its meaning and potential impact.

**Troubleshooting Goals:**

- Retrieve finding details.
- Examine finding types.
- Evaluate severity.
- Identify affected AWS resources.
- Inspect timestamps and activity details.
- Review available related CloudTrail evidence.
- Distinguish sample findings from real detections.
- Recommend appropriate investigation and remediation steps.

**Primary AWS CLI Commands:**

```bash
aws guardduty list-findings

aws guardduty get-findings

aws cloudtrail lookup-events
```

**Expected Outcome:** A structured finding investigation identifies the affected resource, available evidence, potential threat, and recommended next steps.

### Lab 04 — Suspicious EC2 Network Activity

**Incident ID:** `INC-GD-004`

**Scenario:** GuardDuty reports potentially suspicious network-related behavior involving an EC2 instance.

**Troubleshooting Goals:**

- Investigate a safe sample EC2 finding.
- Identify the affected instance.
- Review finding network metadata.
- Inspect security groups.
- Investigate VPC networking configuration.
- Correlate available logs.
- Evaluate containment options.
- Verify security remediation without disrupting unrelated workloads.

**Related Services:**

- Amazon EC2
- Amazon VPC
- Security Groups
- AWS Systems Manager
- Amazon GuardDuty

**Expected Outcome:** The engineer can analyze a suspicious EC2 network finding and develop an evidence-based containment and remediation plan.

### Lab 05 — Suspicious IAM Credential Activity

**Incident ID:** `INC-GD-005`

**Scenario:** GuardDuty reports unusual AWS API activity or possible credential misuse.

**Troubleshooting Goals:**

- Identify the affected IAM principal.
- Inspect finding metadata.
- Analyze API activity.
- Investigate source IP information.
- Review CloudTrail records.
- Identify unusual access patterns.
- Evaluate credential containment.
- Apply least-privilege security remediation when justified.

**Related Services:**

- AWS IAM
- AWS STS
- AWS CloudTrail
- Amazon GuardDuty

**Expected Outcome:** The engineer identifies the suspicious identity activity and documents an appropriate incident response.

### Lab 06 — S3 Protection Finding Investigation

**Incident ID:** `INC-GD-006`

**Scenario:** GuardDuty reports suspicious activity affecting an Amazon S3 resource.

**Troubleshooting Goals:**

- Verify S3 Protection status.
- Inspect supported S3-related findings.
- Identify the affected bucket or resource.
- Review relevant access behavior.
- Analyze IAM and bucket permissions.
- Investigate available CloudTrail evidence.
- Identify security misconfigurations.
- Recommend controlled remediation.

**Related Services:**

- Amazon S3
- Amazon GuardDuty
- AWS IAM
- AWS CloudTrail

**Expected Outcome:** The engineer can investigate S3-related GuardDuty findings and distinguish unauthorized activity from misconfiguration.

### Lab 07 — EKS Runtime Finding Investigation

**Incident ID:** `INC-GD-007`

**Scenario:** A Kubernetes workload generates or is represented by a GuardDuty Runtime Monitoring finding.

**Troubleshooting Goals:**

- Understand GuardDuty Runtime Monitoring.
- Verify supported EKS monitoring configuration.
- Investigate runtime finding metadata.
- Identify affected Kubernetes resources.
- Review pod and container information.
- Understand GuardDuty security-agent requirements.
- Analyze suspicious workload behavior.
- Recommend Kubernetes containment and remediation.

**Related Services:**

- Amazon EKS
- Amazon GuardDuty
- Kubernetes
- IAM
- CloudWatch

**Expected Outcome:** The engineer understands how to investigate EKS runtime findings and troubleshoot missing runtime coverage.

**Cost/Safety Note:** A live EKS cluster can be expensive. Use supported sample findings for initial investigation and create actual EKS infrastructure only when necessary.

### Lab 08 — GuardDuty to EventBridge Failure

**Incident ID:** `INC-GD-008`

**Scenario:** GuardDuty findings exist, but the configured EventBridge rule or target is not processing the expected events.

**Troubleshooting Goals:**

- Verify GuardDuty finding events.
- Inspect EventBridge rules.
- Analyze event patterns.
- Verify event-bus configuration.
- Investigate target configuration.
- Inspect target permissions.
- Review EventBridge metrics.
- Identify event-matching and invocation failures.
- Restore event delivery.

**Related Services:**

- Amazon GuardDuty
- Amazon EventBridge
- AWS IAM
- Amazon CloudWatch

**Expected Outcome:** GuardDuty finding events are successfully matched by the intended EventBridge rule and delivered to the configured target.

### Lab 09 — GuardDuty Findings Not Reaching SNS

**Incident ID:** `INC-GD-009`

**Scenario:** A GuardDuty finding is routed through EventBridge, but no SNS notification reaches the expected subscriber.

**Troubleshooting Goals:**

- Verify GuardDuty finding availability.
- Inspect EventBridge rule patterns.
- Check SNS topic configuration.
- Investigate SNS topic resource policies.
- Verify EventBridge delivery authorization.
- Inspect subscription confirmation status.
- Review delivery failures and metrics.
- Restore end-to-end notification delivery.

**Related Services:**

- Amazon GuardDuty
- Amazon EventBridge
- Amazon SNS
- AWS IAM
- Amazon CloudWatch

**Expected Outcome:** Approved subscribers receive the expected notifications from the GuardDuty-to-EventBridge-to-SNS workflow.

### Lab 10 — Automated Finding Response Workflow

**Incident ID:** `INC-GD-010`

**Scenario:** A security team wants to automate safe responses to selected GuardDuty findings, but an event-driven remediation workflow fails or behaves incorrectly.

**Troubleshooting Goals:**

- Configure controlled GuardDuty finding events.
- Create EventBridge event patterns.
- Invoke an AWS Lambda response function.
- Inspect Lambda permissions.
- Analyze invocation errors.
- Verify remediation logic.
- Apply least-privilege IAM.
- Prevent unintended or repeated remediation.
- Implement audit logging.
- Test the full event-driven response workflow.

**Related Services:**

- Amazon GuardDuty
- Amazon EventBridge
- AWS Lambda
- AWS IAM
- Amazon CloudWatch
- Amazon SNS

**Expected Outcome:** A controlled sample finding triggers an authorized Lambda workflow that performs a safe, verified response.

**Safety Note:** Automated response must not disable resources, revoke credentials, or quarantine production systems without appropriate authorization and safeguards.

---

## 06. Standard Troubleshooting Methodology

Every lab follows the same production-style investigation workflow.

```text
Incident Reported
       |
       v
Verify AWS Account and Region
       |
       v
Identify Affected AWS Resource
       |
       v
Establish Healthy Baseline
       |
       v
Inject Controlled Fault
       |
       v
Reproduce Incident
       |
       v
Collect CLI and Log Evidence
       |
       v
Investigate Root Cause
       |
       v
Apply Least-Privilege Remediation
       |
       v
Verify Recovery
       |
       v
Perform Safe Cleanup
       |
       v
Document Findings
```

### Investigation Principles

**Verify the account and Region.** GuardDuty detector status and findings are regional.

**Identify the exact failure.** Determine whether the problem involves monitoring, finding visibility, resource activity, event routing, or notification delivery.

**Preserve evidence.** Save relevant API responses and sanitized logs.

**Confirm the root cause.** Avoid changing unrelated AWS configurations.

**Use safe test data.** Prefer documented sample findings for testing event-driven integrations.

**Verify remediation.** Confirm the expected service behavior after the fix.

**Clean up resources.** Remove temporary infrastructure while preserving legitimate security monitoring.

---

## 07. Repository Structure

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
    └── README.md
```

Individual lab README files are created sequentially after completing the corresponding practical exercises.

Each lab directory will document the incident, commands, investigation evidence, remediation, verification, and cleanup.

---

## 08. Lab Environment

### Operating System

```text
WSL2 Ubuntu
```

### AWS Region

```bash
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""
```

### Verify AWS CLI

```bash
aws --version
```

### Verify IAM Identity

```bash
aws sts get-caller-identity
```

### Install jq if Needed

```bash
sudo apt update
sudo apt install -y jq
```

### Verify jq

```bash
jq --version
```

### Core AWS CLI Commands

```bash
aws guardduty list-detectors
aws guardduty get-detector
aws guardduty list-findings
aws guardduty get-findings
aws guardduty create-sample-findings
```

GuardDuty commands that require a detector ID must use the actual detector identifier returned for the intended account and Region.

### Safety Note

Do not use `create-detector` blindly in an account where GuardDuty is already enabled.

Inspect the existing detector first.

Do not delete or disable existing organizational GuardDuty monitoring merely to reproduce a lab.

---

## 09. Understanding GuardDuty Findings

A GuardDuty finding contains structured information describing the suspicious activity detected.

Common finding fields include:

| Field | Purpose |
|---|---|
| `id` | Unique finding identifier |
| `type` | Threat or activity classification |
| `severity` | Estimated severity |
| `title` | Finding summary |
| `description` | Description of the observed activity |
| `resource` | Affected resource details |
| `service` | Additional detection information |
| `createdAt` | Finding creation time |
| `updatedAt` | Latest update time |
| `accountId` | AWS account associated with the finding |
| `region` | AWS Region |

### Finding Severity

GuardDuty findings include severity scores that help prioritize investigations.

Higher-severity findings generally require faster review, but severity alone does not establish that compromise has occurred.

### Sample Findings

AWS provides sample findings that can be generated using:

```bash
aws guardduty create-sample-findings \
  --detector-id DETECTOR_ID \
  --finding-types FINDING_TYPE
```

These findings are simulated examples intended for testing and learning.

**Sample findings are not proof of a real compromise.**

### Important

GuardDuty finding types and fields can evolve.

Always inspect the actual finding JSON instead of assuming every type provides identical metadata.

---

## 10. GuardDuty Protection Plans

GuardDuty includes foundational threat detection and additional protection plans.

Depending on the plan and supported AWS Region, GuardDuty can analyze activity related to:

- AWS accounts and IAM.
- Amazon EC2.
- Amazon S3.
- Amazon EKS.
- Runtime activity across supported compute workloads.
- Amazon RDS.
- AWS Lambda.
- Other supported AWS services.

### Protection Plan Considerations

| Protection Area | Investigation Focus |
|---|---|
| Foundational threat detection | AWS account, API, and network activity |
| S3 Protection | Suspicious S3-related activity |
| EKS Protection | Kubernetes audit activity |
| Runtime Monitoring | Operating system and workload runtime events |
| RDS Protection | Suspicious database login activity |
| Lambda Protection | Suspicious Lambda network activity |

Some protection plans are enabled automatically when GuardDuty is first activated, while Runtime Monitoring requires separate configuration.

Availability and billing depend on the plan, account, Region, and current AWS service configuration.

### EKS Runtime Monitoring

Runtime Monitoring requires supported workloads and appropriate monitoring setup, which can include deploying or managing the GuardDuty security agent.

A detector alone does not guarantee that an EKS workload is covered by Runtime Monitoring.

---

## 11. Security and Production Best Practices

### Principle of Least Privilege

Grant only the IAM permissions required for each security workflow.

### Multi-Region Coverage

Verify GuardDuty coverage in the AWS Regions that need monitoring.

### Centralized Monitoring

For organizations using multiple AWS accounts, consider delegated administrator and centralized GuardDuty management.

### Finding Investigation

Do not treat every finding as confirmed malicious activity.

Correlate the finding with additional evidence before taking disruptive actions.

### Event-Driven Automation

Use EventBridge to route selected findings to approved targets.

### Notification Security

Restrict SNS topics and subscriber access.

### Controlled Remediation

Prefer safe, reversible, and auditable security actions.

### Avoid False Claims

Do not report sample findings as real security incidents.

### Evidence Protection

Do not publish account identifiers, private log contents, credentials, or sensitive incident information unnecessarily.

---

## 12. Cost Management

Amazon GuardDuty is a paid security service.

Charges depend on the AWS data sources and protection plans used.

Some eligible protection plans offer a 30-day free trial. Runtime Monitoring and certain other protection capabilities may have different billing behavior.

### Potential Charges

| Resource or Service | Cost Consideration |
|---|---|
| GuardDuty foundational monitoring | Usage-based billing |
| S3 Protection | Applicable usage charges |
| EKS Runtime Monitoring | Applicable runtime monitoring charges |
| Amazon EKS | Cluster and resource charges |
| Amazon EC2 | Instance and related charges |
| EventBridge | Applicable event processing charges |
| Amazon SNS | Applicable messaging charges |
| AWS Lambda | Invocations and execution usage |
| CloudWatch | Applicable metrics and logs charges |

### Cost-Control Principles

- Use a dedicated sandbox account.
- Prefer sample findings.
- Avoid unnecessary EC2 or EKS infrastructure.
- Review protection-plan billing.
- Delete temporary EventBridge, SNS, Lambda, and compute resources.
- Preserve GuardDuty monitoring that predates the lab.
- Review AWS billing after practical exercises.

**Do not assume all GuardDuty usage is free.**

---

## 13. Evidence Collection Standards

Each lab will use an `evidence/` directory to retain troubleshooting data privately.

Typical evidence includes:

```text
evidence/
├── detector-baseline.json
├── detector-during-fault.json
├── finding-details.json
├── cloudtrail-events.json
├── eventbridge-rule.json
├── target-permissions.json
├── cloudwatch-metrics.json
├── remediation-response.json
└── recovery-verification.json
```

The actual files will depend on the lab.

### Evidence Rules

1. Save the healthy configuration.
2. Save the faulty configuration.
3. Preserve relevant error messages.
4. Record the investigation findings.
5. Document the root cause.
6. Save the remediation result.
7. Verify the recovery state.
8. Remove or redact sensitive information before publication.

Do not commit temporary credentials or confidential logs.

---

## 14. Root Cause Analysis Method

Each troubleshooting lab will include a Five Whys analysis.

### Example — Missing GuardDuty Finding

**Why 1:** Why was the expected finding not visible?

The expected finding was not returned by the investigation query.

**Why 2:** Why was it not returned?

The query might use the wrong Region, detector, or criteria.

**Why 3:** Why was the wrong configuration used?

The investigation relied on an incorrect environment assumption.

**Why 4:** Why was the assumption not verified?

The workflow did not begin by checking account, Region, and detector identity.

**Why 5:** How can the issue be prevented?

Use a standard investigation procedure that verifies detector identity and query configuration before analyzing findings.

The actual root cause in each lab must be established from its collected evidence.

---

## 15. Security Incident Response Workflow

```text
GuardDuty Finding
       |
       v
Validate Finding
       |
       v
Identify Resource and Account
       |
       v
Assess Severity and Scope
       |
       v
Investigate Related Evidence
       |
       v
Determine Whether Activity Is Suspicious
       |
       v
Choose Appropriate Response
       |
       v
Apply Approved Remediation
       |
       v
Verify Outcome
       |
       v
Document Incident
```

### Important

GuardDuty is a threat detection service, not a replacement for incident investigation or authorization to perform disruptive remediation.

Automatic response workflows must be designed with appropriate safety controls.

---

## 16. Interview Preparation Topics

The labs prepare for interview questions such as:

1. What is Amazon GuardDuty?
2. How does GuardDuty detect threats?
3. What is a GuardDuty detector?
4. Why can GuardDuty be enabled in one Region but not another?
5. What information does a GuardDuty finding contain?
6. How do you investigate a missing finding?
7. What is the difference between sample findings and real findings?
8. How do you investigate suspicious EC2 activity?
9. How do you investigate potentially compromised IAM credentials?
10. How does GuardDuty S3 Protection work?
11. What is EKS Runtime Monitoring?
12. Why might EKS Runtime Monitoring not produce expected findings?
13. How do GuardDuty findings integrate with EventBridge?
14. Why might an EventBridge rule not match a finding?
15. Why might GuardDuty-related SNS notifications fail?
16. How can AWS Lambda automate safe incident response?
17. How would you contain a potentially compromised EC2 instance?
18. How do CloudTrail and GuardDuty complement each other?
19. What causes GuardDuty-related charges?
20. How do you prevent automated remediation from disrupting production?

Each individual lab README will include additional scenario-specific questions and answers.

---

## 17. Skills Demonstrated

### AWS Cloud Engineering

- AWS CLI administration.
- Regional service configuration.
- Event-driven architecture.
- CloudWatch monitoring.
- IAM role and policy troubleshooting.
- Linux Bash automation.
- AWS service integrations.
- Production incident investigation.

### AWS Cloud Security Engineering

- Cloud threat detection.
- GuardDuty finding analysis.
- Suspicious activity investigation.
- IAM security.
- EC2 security.
- S3 security.
- Kubernetes security.
- Security alerting.
- Incident response automation.
- Least-privilege remediation.
- Evidence collection.
- Root cause analysis.

### Production Operations

- Healthy baseline establishment.
- Controlled fault injection.
- Error reproduction.
- CLI evidence collection.
- Configuration comparison.
- Root cause identification.
- Recovery verification.
- Cost-aware resource cleanup.

---

## 18. Repository Development Approach

This project is organized into ten independent troubleshooting labs.

Each lab follows the sequence:

**Architecture → Healthy Baseline → Fault Injection → Investigation → Root Cause → Remediation → Verification → Cleanup**

Individual lab documentation will contain:

- Incident metadata.
- Production scenario.
- AWS architecture.
- Required prerequisites.
- AWS CLI commands.
- Healthy baseline.
- Controlled fault injection.
- Investigation commands.
- Saved evidence.
- Root cause analysis.
- Remediation procedure.
- Recovery verification.
- Security considerations.
- Cost considerations.
- Cleanup procedures.
- Interview questions and answers.

Each lab remains independently reproducible when its prerequisites are satisfied.

---

## 19. Safety and Responsible Testing

This repository is intended for authorized security engineering practice.

The practical exercises will avoid unauthorized testing of external infrastructure.

### Approved Testing Methods

- AWS sandbox accounts.
- AWS-provided sample findings.
- Synthetic event payloads.
- Fabricated resource identifiers.
- Temporary disposable resources.
- Controlled local or AWS test environments.

### Avoid

- Generating malicious traffic against third-party systems.
- Testing unauthorized AWS resources.
- Exposing real credentials.
- Publishing sensitive findings.
- Revoking production access without approval.
- Automating destructive production actions.
- Disabling organizational security monitoring.

### Important

A sample finding is suitable for testing a finding-processing workflow, but it does not validate every part of a real-world threat detection pipeline.

---

## 20. Project Outcome

By completing all ten labs, this repository is intended to demonstrate practical experience investigating and resolving common Amazon GuardDuty operational and security incidents.

The progression moves from basic detector configuration to complex event-driven incident response.

### Expected Capabilities

| Area | Expected Skill |
|---|---|
| GuardDuty configuration | Verify detector and monitoring status |
| Finding visibility | Investigate missing findings |
| Threat investigation | Analyze finding metadata and evidence |
| EC2 | Investigate suspicious network behavior |
| IAM | Investigate suspicious credential activity |
| S3 | Investigate S3 protection findings |
| EKS | Understand runtime finding investigation |
| EventBridge | Troubleshoot event routing |
| SNS | Troubleshoot alert delivery |
| Lambda | Investigate automated response workflows |

### Final Conclusion

Amazon GuardDuty is an important part of AWS threat detection and cloud security operations.

Cloud Security Engineers need more than knowledge of GuardDuty's features. They must understand how to investigate security findings, validate monitoring coverage, diagnose event-delivery failures, and perform safe incident response.

This repository provides a structured practical learning path focused on those operational skills.

**Key Takeaway: Effective GuardDuty troubleshooting requires verifying the detector, investigating the finding, correlating evidence, identifying the root cause, and confirming that the remediation works without weakening security.**

---

## Official AWS Documentation

- [Amazon GuardDuty User Guide](https://docs.aws.amazon.com/guardduty/latest/ug/what-is-guardduty.html)
- [Getting Started with GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_settingup.html)
- [GuardDuty Protection Plans](https://docs.aws.amazon.com/guardduty/latest/ug/protection-plans-overview.html)
- [GuardDuty Finding Types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html)
- [GuardDuty Finding Format](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html)
- [Generating Sample Findings](https://docs.aws.amazon.com/guardduty/latest/ug/sample_findings.html)
- [GuardDuty S3 Protection](https://docs.aws.amazon.com/guardduty/latest/ug/s3-protection.html)
- [GuardDuty Runtime Monitoring](https://docs.aws.amazon.com/guardduty/latest/ug/how-does-runtime-monitoring-work.html)
- [GuardDuty Pricing](https://aws.amazon.com/guardduty/pricing/)
- [AWS CLI GuardDuty Commands](https://docs.aws.amazon.com/cli/latest/reference/guardduty/)
