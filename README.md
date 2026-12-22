# Azure Landing Zone Security Baseline

[![IaC Security Pipeline](https://github.com/<blessingmo>/azure-landing-zone-security-baseline/actions/workflows/iac-security.yml/badge.svg)](https://github.com/<blessingmo>/azure-landing-zone-security-baseline/actions/workflows/iac-security.yml)
![Terraform](https://img.shields.io/badge/IaC-Terraform-7B42BC?logo=terraform&logoColor=white)
![OPA](https://img.shields.io/badge/Policy--as--Code-OPA%20Rego-007ACC)
![Cloud](https://img.shields.io/badge/Cloud-Azure%20%7C%20AWS%20Parity-0078D4)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A production-inspired, secure-by-default **Azure Landing Zone** built with Terraform, Open Policy Agent (OPA), and automated CI/CD security guardrails. Designed to eliminate common cloud misconfigurations before deployment while documenting architecture trade-offs, threat modeling, and cross-cloud (AWS) control parity.

---

## 1. Business Problem

Organisations scaling workloads into Azure frequently hit the same three operational blockers:

* **Inconsistent Security Postures:** Teams manually click through the portal, leaving Storage Accounts publicly exposed, omitting encryption or diagnostics, and creating unmanaged shadow IT.
* **Over-Privileged Identity Sprawl:** Broad `Owner` or `Contributor` assignments at the subscription level turn minor credential compromises into full-tenant incidents.
* **Late-Stage Security Bottlenecks:** Security reviews happen *after* deployment instead of inside pull requests, slowing delivery and driving up remediation costs.

### Solution Approach
This baseline codifies **preventive, detective, and governance controls** into repeatable Infrastructure as Code (IaC). Every pull request is automatically linted, scanned for misconfigurations, and evaluated against custom OPA policies before code can merge—shifting cloud security left without blocking engineering velocity.

---

## 2. Architecture & Trust Boundaries

The design uses a **Hub-and-Spoke topology** with zero public access to PaaS data services, centralised logging to Microsoft Sentinel, and least-privilege access enforced via Entra ID and Managed Identities. Note: • Pros: Simpler connection management than a full mesh, centralised policy/logging, easier onboarding of new branches or workloads, and shared gateway costs.
• Cons: The hub can become a single point of failure, bandwidth bottleneck, or extra latency hop if not designed with redundancy and regional scaling

```mermaid
flowchart TB
    subgraph CI["CI/CD Security Gate (GitHub Actions)"]
        PR["Pull Request"] --> Lint["terraform validate & tflint"]
        Lint --> Scan["Checkov / Trivy IaC Scan"]
        Scan --> OPA["OPA Rego Policy Check"]
    end

    subgraph Gov["Trust Boundary 1: Identity & Governance Plane"]
        Entra["Entra ID + Conditional Access + Custom RBAC"]
        AzPol["Azure Policy Guardrails"]
        Purview["Microsoft Purview DLP & Sensitivity Labels"]
    end

    subgraph Hub["Trust Boundary 2: Hub VNet (10.0.0.0/16)"]
        NetCtrl["Hub Network & NSG Baseline"]
        SIEM["Log Analytics + Microsoft Sentinel"]
    end

    subgraph Spoke["Trust Boundary 3: Spoke VNet (10.1.0.0/16)"]
        App["Workload Subnet (Managed Identity)"]
        PE["Private Endpoint Subnet"]
    end

    subgraph Data["Trust Boundary 4: PaaS Data Plane (No Public Access)"]
        KV["Azure Key Vault"]
        SA["Azure Storage Account"]
    end

    OPA -->|"1. Approved IaC Merge"| Gov
    Entra -->|"2. Least-Privilege Auth"| App
    AzPol -.->|"3. Deny/Audit Policies"| Spoke
    App <-->|"4. VNet Peering & Filtered Traffic"| NetCtrl
    App -->|"5. Private Link Resolution"| PE
    PE -->|"6. Encrypted Private Traffic"| KV
    PE -->|"6. Encrypted Private Traffic"| SA
    NetCtrl -->|"7. Flow & Security Logs"| SIEM
    Data -->|"7. Diagnostic & Audit Logs"| SIEM
    Purview -.->|"8. Classification & DLP Policy"| SA

    style CI stroke-dasharray: 5 5,fill:none
    style Gov stroke-dasharray: 5 5,fill:none
    style Hub stroke-dasharray: 5 5,fill:none
    style Spoke stroke-dasharray: 5 5,fill:none
    style Data stroke-dasharray: 5 5,fill:none
```

> **Note:** A high-resolution visual diagram with detailed subnet CIDRs and data classification labels is also maintained in [`docs/architecture-diagram.png`](docs/architecture-diagram.png).

### Key Traffic & Control Flows
1. **Shift-Left Guardrails:** Every Terraform change passes static analysis (`tflint`, Checkov/Trivy) and custom OPA rules before deployment.
2. **Identity-First Access:** Workloads authenticate to Key Vault and Storage via **Managed Identities**—zero hardcoded secrets or SAS tokens.
3. **Private-Only Data Plane:** Key Vault and Storage disable public network access entirely and are reachable only through **Private Endpoints**.
4. **Centralised Visibility:** All NSG flow logs, Azure Activity logs, and Key Vault audit events stream into **Log Analytics / Microsoft Sentinel**.

---

## 3. Repository Map (Reviewer Guide)

| Path | Purpose |
| :--- | :--- |
| [`SECURITY_REQUIREMENTS.md`](SECURITY_REQUIREMENTS.md) | Numbered security requirements (e.g., `REQ-IAM-01`) mapped directly to Terraform resources and policy tests. |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | STRIDE threat analysis across trust boundaries, mitigations, and documented residual risks. |
| [`DECISIONS.md`](DECISIONS.md) | Architecture Decision Records (ADRs), cost/security trade-offs, and real issues resolved during implementation. |
| [`docs/purview-dlp-baseline.md`](docs/purview-dlp-baseline.md) | Data classification tiers, sensitivity labels, and Microsoft Purview DLP policy design. |
| [`docs/azure-vs-aws-mapping.md`](docs/azure-vs-aws-mapping.md) | Cross-cloud control parity mapping (Entra ID vs. IAM, Key Vault vs. KMS, Sentinel vs. CloudTrail/GuardDuty). |
| [`terraform/azure/`](terraform/azure/) | Core Landing Zone IaC: Hub-and-Spoke VNets, Entra ID RBAC, Key Vault, Private Endpoints, and Azure Policies. |
| [`terraform/aws-parity-review/`](terraform/aws-parity-review/) | Intentionally misconfigured AWS module (S3, IAM wildcard, CloudTrail) with Checkov before/after remediation. |
| [`policy-as-code/opa/`](policy-as-code/opa/) | Custom Rego policies enforcing security invariants (e.g., deny public storage, enforce mandatory cost/owner tags). |
| [`.github/workflows/iac-security.yml`](.github/workflows/iac-security.yml) | Automated CI pipeline executing validation, linting, IaC scanning, and OPA policy checks on every PR. |

---

## 4. Control Traceability Snapshot

| Domain | Requirement ID | Control Implemented | Enforced In |
| :--- | :--- | :--- | :--- |
| **Identity** | `REQ-IAM-01` | Custom least-privilege RBAC & Managed Identity (no static keys) | `terraform/azure/identity.tf` |
| **Network** | `REQ-NET-01` | Hub-and-Spoke VNet segmentation with explicit default-deny NSGs | `terraform/azure/main.tf` |
| **Data** | `REQ-DAT-01` | Public network access disabled on Storage & Key Vault; Private Endpoints only | `terraform/azure/data_security.tf` |
| **Governance** | `REQ-GOV-01` | OPA Rego blocks non-compliant plans missing required tags or exposing storage | `policy-as-code/opa/` |
| **Detection** | `REQ-LOG-01` | Centralized diagnostics routed to Log Analytics & Microsoft Sentinel | `terraform/azure/main.tf` |

---

## 5. Validation Steps

You can verify the security controls **without an active Azure subscription** using local static validation, or inspect the automated CI pipeline results under the **Actions** tab.

### Prerequisites
Install the following CLI tools locally:
* [Terraform](https://developer.hashicorp.com/terraform/downloads) (`>= 1.6`)
* [TFLint](https://github.com/terraform-linters/tflint)
* [Checkov](https://www.checkov.io/) or [Trivy](https://trivy.dev/)
* [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) (`opa` CLI)

### Step 1: Validate Terraform Syntax & Formatting
```bash
cd terraform/azure
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
```

### Step 2: Run Static Security & Best-Practice Scans
```bash
# Lint Azure provider configurations
tflint --init
tflint

# Scan Azure Landing Zone for CIS / Azure security misconfigurations
checkov -d terraform/azure --framework terraform

# Compare against the AWS parity review (see gap-analysis.md for before/after results)
checkov -d terraform/aws-parity-review --framework terraform
```

### Step 3: Test Policy-as-Code (OPA Rego Rules)
Run unit tests against the custom Rego rules to confirm non-compliant configurations are actively blocked:
```bash
opa test policy-as-code/opa/ -v
```
**Expected Outcome:** All policy unit tests pass (`PASS`), proving that simulated plans with `public_network_access_enabled = true` or missing mandatory tags (`Environment`, `Owner`, `DataClassification`) are denied.

### Step 4: Verify Automated CI/CD Enforcement
1. Open a pull request introducing an intentional misconfiguration (e.g., enabling public blob access in `terraform/azure/data_security.tf`).
2. Navigate to the **Actions** tab and inspect the **IaC Security Pipeline** run.
3. Confirm the workflow fails at the **Checkov/Trivy** and **OPA Policy Gate** steps, blocking the merge.

---

## 6. Design Trade-Offs & Scope Boundaries

* **Cost Optimisation for Lab Environments:** Azure Firewall Premium and DDoS Protection Standard are documented in `DECISIONS.md` as production requirements, while the deployable lab module uses NSG baselines to keep sandbox costs minimal.
* **Static Plan Evaluation:** CI runs static analysis and OPA policy tests without storing live Azure credentials in GitHub Secrets, reducing supply-chain risk in a public reference repository.
