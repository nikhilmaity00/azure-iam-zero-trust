output "key_vault_id" {
  description = "Resource ID of the RBAC-enabled Key Vault"
  value       = azurerm_key_vault.this.id
}

output "key_vault_uri" {
  description = "Vault URI targeted by workloads using DefaultAzureCredential"
  value       = azurerm_key_vault.this.vault_uri
}

output "managed_identity_client_id" {
  description = "Client ID passed to Azure SDK / IMDS when multiple identities are attached"
  value       = azurerm_user_assigned_identity.workload.client_id
}

output "managed_identity_principal_id" {
  description = "Entra Service Principal Object ID granted Key Vault Secrets User"
  value       = azurerm_user_assigned_identity.workload.principal_id
}
