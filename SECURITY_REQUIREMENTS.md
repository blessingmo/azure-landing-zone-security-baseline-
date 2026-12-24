# Security Requirements Traceability Matrix

This document defines the mandatory security controls for the Azure Landing Zone baseline. Every requirement is mapped to an industry standard (**CIS Microsoft Azure Foundations Benchmark** / **Microsoft Cloud Security Benchmark**), linked directly to its Infrastructure as Code (IaC) implementation, and tied to an automated verification check.

---

## 1. Identity & Access Management (IAM)

| Req ID | Security Requirement | Risk Mitigated | Framework Alignment | Implementation | Automated Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-IAM-01** | Workloads must authenticate to Azure PaaS services using **Managed Identities** and **custom least-privilege RBAC roles**; zero static access keys or broad `Owner`/`Contributor` assignments. | Credential theft, hardcoded secrets, and full-subscription blast radius. | MCSB IM-1, PA-7 / CIS 1.23 | `terraform/azure/identity.tf` | Checkov (`CKV_AZURE_*`), Manual RBAC JSON review |
| **REQ-IAM-02** | Privileged and user access must enforce **MFA**, block legacy authentication protocols, and require compliant/trusted sessions via Conditional Access policies. | Password spray, phishing, and credential-stuffing attacks. | MCSB IM-6 / CIS 1.1.1, 1.1.3 | `terraform/azure/policies/` (Conditional Access JSON) | JSON schema & policy review |
| **REQ-IAM-03** | RBAC permissions must be assigned to **Entra ID security groups**, never directly to individual user accounts. | Orphaned permissions and privilege creep during role changes. | MCSB PA-1 / CIS 1.21 | `terraform/azure/identity.tf` | `terraform validate` & peer review |

---

## 2. Network Security (NET)

| Req ID | Security Requirement | Risk Mitigated | Framework Alignment | Implementation | Automated Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-NET-01** | Network architecture must follow a **Hub-and-Spoke VNet topology** with explicit **default-deny Network Security Groups (NSGs)** attached to every workload subnet. | Unrestricted lateral movement and accidental internet exposure. | MCSB NS-1, NS-2 / CIS 6.1–6.4 | `terraform/azure/main.tf` | Checkov (`CKV_AZURE_9`, `CKV_AZURE_10`, `CKV_AZURE_160`) |
| **REQ-NET-02** | Management ports (`SSH 22`, `RDP 3389`) must never be exposed to `0.0.0.0/0` or the `Internet` service tag. | Automated brute-force attacks and initial foothold compromise. | MCSB NS-2 / CIS 6.1, 6.2 | `terraform/azure/main.tf` | Checkov / Trivy IaC scan in CI |

---

## 3. Data Protection & Cryptography (DAT)

| Req ID | Security Requirement | Risk Mitigated | Framework Alignment | Implementation | Automated Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-DAT-01** | Azure Storage Accounts and Key Vaults must set **`public_network_access_enabled = false`** and route all traffic exclusively through **Private Endpoints** and Private DNS Zones. | Public data exposure, bucket/blob enumeration, and internet-facing attacks. | MCSB NS-2, DP-1 / CIS 3.7, 8.6 | `terraform/azure/data_security.tf` | Checkov (`CKV_AZURE_35`, `CKV_AZURE_109`), OPA Rego (`deny_public_storage`) |
| **REQ-DAT-02** | Data in transit must enforce **TLS 1.2 minimum** (`https_traffic_only_enabled = true`); Key Vault must enforce **RBAC authorisation**, **soft-delete**, and **purge protection**. | Traffic interception, downgrade attacks, and destructive ransomware key wiping. | MCSB DP-3, DP-8 / CIS 3.1, 3.15, 8.4, 8.5 | `terraform/azure/data_security.tf` | Checkov (`CKV_AZURE_3`, `CKV_AZURE_44`, `CKV_AZURE_110`) |
| **REQ-DAT-03** | Sensitive data stored in Azure and M365 workloads must follow defined **classification tiers** (`Public`, `Internal`, `Confidential`, `Restricted`) governed by **Microsoft Purview DLP** rules. | Uncontrolled data exfiltration and regulatory non-compliance. | MCSB DP-1, DP-2 | `docs/purview-dlp-baseline.md` | Governance design & policy spec review |

---

## 4. Governance & Policy-as-Code (GOV)

| Req ID | Security Requirement | Risk Mitigated | Framework Alignment | Implementation | Automated Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-GOV-01** | Custom **OPA Rego policies** must block Terraform plans that enable public Storage access or omit mandatory governance tags (`Environment`, `Owner`, `DataClassification`). | Shadow IT, unowned cloud resources, and security drift. | MCSB GS-2, AM-1 | `policy-as-code/opa/` | `opa test policy-as-code/opa/ -v` in CI |
| **REQ-GOV-02** | **Azure Policy definitions** must enforce subscription-level guardrails (allowed deployment regions, mandatory HTTPS transfer, audit diagnostic settings) as defense-in-depth behind CI checks. | Portal click-ops bypassing Terraform CI/CD controls. | MCSB GS-2, GS-6 / CIS 2.x | `terraform/azure/policies/` | `terraform validate` & Azure Policy compliance state |
| **REQ-GOV-03** | Every Pull Request must pass automated **static validation (`terraform validate`, `tflint`), security scanning (Checkov/Trivy), and OPA evaluation** before merge. | Late-stage misconfigurations reaching production environments. | MCSB DS-4, DS-6 | `.github/workflows/iac-security.yml` | GitHub Actions required status checks |

---

## 5. Logging, Monitoring & Detection (LOG)

| Req ID | Security Requirement | Risk Mitigated | Framework Alignment | Implementation | Automated Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-LOG-01** | Diagnostic logs from Key Vault, Storage, NSGs, and Activity Logs must stream centrally to a **Log Analytics Workspace** onboarded to **Microsoft Sentinel** with **>= 90 days retention**. | Blind spots during incident response and inability to detect privilege abuse. | MCSB LT-3, LT-4, LT-6 / CIS 5.1.1–5.1.5 | `terraform/azure/main.tf`, `terraform/azure/data_security.tf` | Checkov (`CKV_AZURE_42`, `CKV_AZURE_65`) |

---

## 6. Requirement Compliance Summary

* **Preventive Controls (Shift-Left):** `REQ-GOV-01`, `REQ-GOV-03`, `REQ-DAT-01`, `REQ-IAM-01`
* **Preventive Controls (Runtime Cloud):** `REQ-IAM-02`, `REQ-NET-01`, `REQ-NET-02`, `REQ-DAT-02`, `REQ-GOV-02`
* **Detective Controls:** `REQ-LOG-01`, `REQ-DAT-03`