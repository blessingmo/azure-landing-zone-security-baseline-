# Threat Model — Azure Landing Zone Security Baseline

## 1. Scope & Methodology

This threat model applies the **STRIDE** methodology to the Azure Landing Zone architecture defined in [`README.md`](README.md). It evaluates threats crossing trust boundaries from the CI/CD delivery pipeline down to the Azure PaaS data plane.

### High-Value Assets Protected
1. **Secrets & Cryptographic Material** stored in Azure Key Vault.
2. **Workload & Customer Data** stored in Azure Storage Accounts.
3. **Cloud Control Plane Identities** (Entra ID groups, custom RBAC roles, Managed Identities).
4. **Security Telemetry** ingested into Log Analytics & Microsoft Sentinel. Which can then be ingested in other Security monitoring tool.
5. **Infrastructure as Code (IaC)** definitions and CI/CD pipeline integrity.

---

## 2. Trust Boundaries

| Boundary ID | Name | Description & Security Assumption |
| :--- | :--- | :--- |
| **TB-0** | **CI/CD Security Gate (GitHub Actions)** | Untrusted developer pull requests enter here. Code cannot be trusted until `tflint`, Checkov/Trivy, and OPA Rego gates pass. |
| **TB-1** | **Identity & Governance Plane** | Entra ID, Conditional Access, Azure Policy, and Purview. Compromising TB-1 grants control-plane power across all spokes. |
| **TB-2** | **Hub VNet (`10.0.0.0/16`)** | Shared inspection, routing, and centralised SIEM (Log Analytics / Sentinel). Isolated from direct internet ingress. |
| **TB-3** | **Spoke VNet (`10.1.0.0/16`)** | Application workload subnet and Private Endpoint subnet. Assumed *breach* if an application vulnerability exists. |
| **TB-4** | **PaaS Data Plane** | Azure Key Vault and Storage Account. Zero public network access; reachable only via authenticated Private Link from TB-3. |

---

## 3. STRIDE Threat Analysis

| Threat ID | STRIDE Category | Trust Boundary | Attack Scenario | Severity | Mitigating Controls | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TM-01** | **Spoofing** | TB-1 → TB-4 | Attacker steals hardcoded storage access keys or SAS tokens from source code or app config to read blobs from outside Azure. | **Critical** | Shared key access disabled; workloads authenticate exclusively via **Managed Identities** (`REQ-IAM-01`); Conditional Access enforces MFA for humans (`REQ-IAM-02`). | Mitigated |
| **TM-02** | **Tampering** | TB-0 → TB-1 | A developer (or compromised contributor account) submits a PR enabling public blob access or adding wildcard `*` RBAC permissions. | **High** | GitHub Actions pipeline runs **Checkov/Trivy** and custom **OPA Rego** rules (`REQ-GOV-01`, `REQ-GOV-03`) to fail the build; **Azure Policy** enforces runtime guardrails (`REQ-GOV-02`). | Mitigated |
| **TM-03** | **Repudiation** | TB-1 → TB-2 | Malicious insider or attacker deletes Key Vault secrets, alters NSG rules, or modifies RBAC roles and attempts to erase audit trails. | **High** | Diagnostic settings route Activity Logs, Key Vault AuditEvents, and NSG logs to centralised **Log Analytics / Sentinel** with >= 90-day retention (`REQ-LOG-01`); Key Vault **soft-delete & purge protection** prevent immediate destruction (`REQ-DAT-02`). | Mitigated |
| **TM-04** | **Information Disclosure** | TB-3 → TB-4 | Misconfigured Storage Account or Key Vault exposes sensitive customer files over the public internet or over unencrypted HTTP. | **Critical** | `public_network_access_enabled = false`, **Private Endpoints + Private DNS Zones** (`REQ-DAT-01`), **TLS 1.2 minimum / HTTPS-only** (`REQ-DAT-02`), and **Purview DLP** classification baseline (`REQ-DAT-03`). | Mitigated |
| **TM-05** | **Denial of Service** | Internet → TB-2/TB-3 | External attacker launches volumetric network flood or brute-force campaign against exposed management ports (`22`/`3389`). | **Medium** | Explicit default-deny NSGs block inbound `22`/`3389` from `Internet` (`REQ-NET-01`, `REQ-NET-02`); PaaS public endpoints disabled (`REQ-DAT-01`). *Volumetric L3/L4 DDoS remains a documented residual risk (see R-02).* | Partially Mitigated |
| **TM-06** | **Elevation of Privilege** | TB-3 → TB-1 | Attacker exploits a compromised spoke workload and attempts to use its Managed Identity to pivot into the Hub VNet or escalate to subscription `Owner`. | **Critical** | Managed Identity is bound only to a **custom least-privilege RBAC role** scoped to specific data-plane resources (`REQ-IAM-01`); Hub/Spoke NSGs restrict cross-subnet traffic (`REQ-NET-01`). | Mitigated |

---

## 4. Residual Risks & Accepted Trade-Offs

A credible security baseline explicitly documents what is **out of scope** for a cost-constrained reference lab versus what is required in production. See [`DECISIONS.md`](DECISIONS.md) for the full Architecture Decision Records (ADRs).

| Risk ID | Residual Risk | Why Accepted in Lab Baseline | Production Remediation Path |
| :--- | :--- | :--- | :--- |
| **R-01** | **No L7 Egress Inspection / TLS Decryption** | NSGs filter at L3/L4 only; deploying **Azure Firewall Premium** costs ~$1,000+/month in a personal lab. | Deploy Azure Firewall Premium in the Hub VNet with UDRs forcing `0.0.0.0/0` spoke egress through the firewall (`ADR-002`). |
| **R-02** | **No Volumetric DDoS Protection Standard** | Azure DDoS Network Protection carries a high fixed monthly fee (~$2,944/month). | Enable Azure DDoS Network Protection Plan on the Hub VNet and place public web tiers behind Azure Front Door + WAF. |
| **R-03** | **Terraform State & CI/CD Secret Handling** | This public reference repo runs static IaC validation only without storing live Azure credentials in GitHub. | Use a private Azure Storage remote backend (Private Endpoint + state locking) authenticated via **GitHub OIDC Workload Identity Federation** (zero long-lived client secrets). |
| **R-04** | **Licensing-Dependent Controls (Purview & CA)** | Conditional Access and Microsoft Purview DLP require Entra ID P1/P2 and M365 E5/Compliance add-ons. | Codified as reviewable JSON templates (`terraform/azure/policies/`) and policy specs (`docs/purview-dlp-baseline.md`) ready for tenant import. |
| **R-05** | **Container / Workload Runtime Threats** | Baseline secures the Azure Landing Zone foundation, not application code vulnerabilities inside spoke workloads. | Onboard spoke subscriptions to **Microsoft Defender for Cloud** (Defender for Storage, Key Vault, and Containers) and integrate SAST/DAST into app pipelines. |

---

## 5. Review Cadence
This threat model should be re-evaluated whenever:
* A new spoke workload or external data ingress/egress path is introduced.
* Network topology changes (e.g., adding ExpressRoute, VPN Gateway, or Azure Firewall).
* A high/critical finding emerges from Checkov, Trivy, or Microsoft Defender for Cloud.