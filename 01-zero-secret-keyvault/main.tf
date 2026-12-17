data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "this" {
  name     = var.resource_group_name
  location = var.location
  tags     = var.tags
}

# Secretless workload identity: Azure IMDS (169.254.169.254) issues short-lived
# Entra tokens only to hosts where this identity is explicitly attached.
resource "azurerm_user_assigned_identity" "workload" {
  name                = var.managed_identity_name
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = var.tags
}

resource "azurerm_log_analytics_workspace" "kv_audit" {
  name                = "law-${var.key_vault_name}"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags                = var.tags
}

resource "azurerm_key_vault" "this" {
  #checkov:skip=CKV2_AZURE_32:Standalone IAM lab omits VNet/Private DNS hub topology; public_network_access_enabled=false is enforced.
  name                = var.key_vault_name
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"

  # Modern unified data-plane RBAC instead of legacy Vault Access Policies.
  # Control-plane roles (Contributor / Key Vault Contributor) still cannot read secrets.
  rbac_authorization_enabled = true

  # Prevent irreversible deletion/purge before the retention window expires.
  soft_delete_retention_days    = var.soft_delete_retention_days
  purge_protection_enabled      = true
  public_network_access_enabled = false

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }

  tags = var.tags
}

# Route Key Vault AuditEvent logs (secret reads, 403 denials, RBAC updates) to Log Analytics.
resource "azurerm_monitor_diagnostic_setting" "kv_audit" {
  name                       = "diag-kv-auditevent"
  target_resource_id         = azurerm_key_vault.this.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.kv_audit.id

  enabled_log {
    category = "AuditEvent"
  }
}

# Least-privilege data-plane read only: can read secret values, cannot create/delete
# secrets (Secrets Officer) or modify vault RBAC/purge settings (Administrator).
resource "azurerm_role_assignment" "kv_secrets_user" {
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.workload.principal_id
}
