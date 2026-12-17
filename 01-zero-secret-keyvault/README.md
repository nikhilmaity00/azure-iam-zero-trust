# Zero-Secret Azure Key Vault (Managed Identity + Data-Plane RBAC)

Production-hardened Terraform baseline eliminating hardcoded service principal secrets ("Secret Zero") by pairing a **User-Assigned Managed Identity** with **Azure RBAC data-plane authorization** on Azure Key Vault.

## Architecture Flow

```text
Azure VM / Container (with id-workload-kv-reader attached)
  │
  ├── 1. Calls local IMDS (169.254.169.254) for https://vault.azure.net token
  │      (No client secret or certificate stored in code or env vars)
  │
  └── 2. Presents Entra JWT to Key Vault
         └── Azure RBAC verifies `Key Vault Secrets User` on vault/secret scope
             (Control-plane `Contributor` alone is denied secret read)
```

## Security Controls Implemented

| Control | Setting | Why It Matters |
| :--- | :--- | :--- |
| **Secretless Auth** | `azurerm_user_assigned_identity` | IMDS issues tokens strictly to attached compute hosts—no static secrets to leak or rotate. |
| **Data-Plane RBAC** | `rbac_authorization_enabled = true` | Replaces legacy Access Policies; supports secret-level scoping, Azure Resource PIM, and unified audits. |
| **Least Privilege** | `Key Vault Secrets User` | Grants read-only secret values (`secrets/getSecret/action`). Cannot modify, delete, or purge secrets. |
| **Anti-Destruction** | `purge_protection_enabled = true` + `90d` soft delete | Blocks immediate permanent wipe even if a higher-privileged account deletes secrets. |
| **Network Isolation** | `public_network_access_enabled = false` + `default_action = "Deny"` | Blocks public internet access to the vault data plane (Private Endpoint deferred to VNet hub module). |
| **Audit Telemetry** | `azurerm_monitor_diagnostic_setting` (`AuditEvent`) | Streams every secret read, `403` access denial, and vault change to Log Analytics (`law-*`). |

## Usage (Validation & Plan)

```bash
cd 01-zero-secret-keyvault
terraform init
terraform fmt -check
terraform validate
terraform plan
```

> **Note on Secret-Level Granularity:** Assigning `Key Vault Secrets User` at `azurerm_key_vault.this.id` grants read access to all secrets in this dedicated vault. For shared multi-team vaults, change `scope` to `${azurerm_key_vault.this.id}/secrets/<secret-name>` so microservices cannot read peer secrets.
