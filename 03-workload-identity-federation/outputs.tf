output "azure_client_id" {
  description = "The Application (Client) ID to configure in GitHub Actions (client-id)"
  value       = azuread_application_registration.github_ci.client_id
}

output "azure_service_principal_object_id" {
  description = "The Object ID of the Service Principal (used for granting Azure RBAC roles)"
  value       = azuread_service_principal.github_ci_sp.object_id
}

output "federated_credential_subject" {
  description = "The configured subject claim constraint in Entra ID"
  value       = azuread_application_federated_identity_credential.github_main_branch.subject
}
