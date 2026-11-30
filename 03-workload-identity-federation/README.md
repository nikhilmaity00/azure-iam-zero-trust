# Zero-Secret CI/CD with Workload Identity Federation (WIF)

Infrastructure-as-Code codification of **Workload Identity Federation (WIF)** between **GitHub Actions** and **Microsoft Entra ID** using OpenID Connect (OIDC).

---

## 1. Threat Model & Architectural Rationale

Legacy CI/CD pipelines store static, long-lived client secrets (passwords) inside repository secrets stores:
- **Risk 1 (Credential Exfiltration):** Compromised or poorly scoped pipelines risk printing secrets into execution logs or exposing them to untrusted PRs.
- **Risk 2 (Operational Overhead & Outages):** Secrets expire (typically 90 to 180 days), resulting in unexpected CI/CD outages when manual rotation fails.
- **Risk 3 (Lack of Origin Attestation):** Any party with the secret string can authenticate from anywhere in the world; Entra ID cannot verify *where* the request originated.

### The Zero-Secret Solution:
With Workload Identity Federation:
1. **Zero Secrets are Stored:** No passwords, certificates, or client secrets exist in GitHub Secrets.
2. **Short-Lived Ephemeral Tokens:** GitHub generates an OIDC token valid for minutes; Entra ID trades it for a 1-hour Azure access token.
3. **Cryptographic Provenance:** Entra ID validates the `sub` (Subject) claim, verifying the exact repository, branch, or environment before minting tokens.

---

## 2. Token Exchange Sequence Diagram

```
[GitHub Actions Runner]                  [Entra ID STS]                [Azure RM / API]
         │                                      │                               │
         │ 1. Request OIDC Token                │                               │
         │    Runner calls GitHub OIDC Provider │                               │
         │    Receives JWT signed by GitHub     │                               │
         │                                      │                               │
         │ 2. Exchange Token via OIDC ─────────▶│                               │
         │    "Here is my GitHub JWT.           │                               │
         │     Give me an Azure Access Token."  │                               │
         │                                      │                               │
         │                             Entra ID verifies:                       │
         │                             a) Is GitHub's signature valid?          │
         │                             b) Does 'sub' match the configured       │
         │                                Federated Credential?                 │
         │                                                                      │
         │ 3. Issues Temporary Access Token ◀───┤                               │
         │    (Short-lived, e.g. 1 hour)        │                               │
         │                                                                      │
         │ 4. Deploys Terraform / Manages Cloud ───────────────────────────────▶│
         │    Uses temporary Azure token        │                               │
```

---

## 3. Terraform Resource Breakdown

| Resource Type | Resource Name | Purpose |
| :--- | :--- | :--- |
| `azuread_application_registration` | `github_ci` | Represents the application object in Entra ID. |
| `azuread_service_principal` | `github_ci_sp` | The local security principal in the tenant that holds RBAC roles. |
| `azuread_application_federated_identity_credential` | `github_main_branch` | The cryptographic trust bridge specifying Issuer, Audience, and Subject filter. |

---

## 4. GitHub Actions Workflow Configuration

To consume this identity in a GitHub Actions workflow, add the following to `.github/workflows/deploy.yml`:

```yaml
name: "Zero-Secret Azure Login"

on:
  push:
    branches:
      - main

# REQUIRED: Grant the GitHub runner permission to request OIDC JWT tokens
permissions:
  id-token: write # Needed to request the OIDC token from GitHub
  contents: read  # Needed to check out code

jobs:
  azure-login:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Log in to Azure via OIDC
        uses: azure/login@v2
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}       # Application (Client) ID (Public)
          tenant-id: ${{ vars.AZURE_TENANT_ID }}       # Entra Tenant ID (Public)
          subscription-id: ${{ vars.AZURE_SUB_ID }}   # Subscription ID (Public)

      - name: Run Read-Only Azure CLI Test
        run: |
          az account show
```
