# ---------------------------------------------------------------------------------------------------------------------
# Entra ID Application Registration (The Application Object)
# ---------------------------------------------------------------------------------------------------------------------
resource "azuread_application_registration" "github_ci" {
  display_name     = var.application_display_name
  description      = "Workload Identity Federation for keyless GitHub Actions CI/CD (Zero Secrets)"
  sign_in_audience = "AzureADMyOrg"
}

# ---------------------------------------------------------------------------------------------------------------------
# Entra ID Service Principal (The Local Identity / Security Principal in the Tenant)
# ---------------------------------------------------------------------------------------------------------------------
resource "azuread_service_principal" "github_ci_sp" {
  client_id                    = azuread_application_registration.github_ci.client_id
  app_role_assignment_required = false
  description                  = "Enterprise Application / Service Principal for GitHub Actions WIF"
}

# ---------------------------------------------------------------------------------------------------------------------
# Federated Identity Credential (The Cryptographic Trust Bridge with GitHub Actions)
# ---------------------------------------------------------------------------------------------------------------------
resource "azuread_application_federated_identity_credential" "github_main_branch" {
  application_id = azuread_application_registration.github_ci.id
  display_name   = "github-actions-${var.target_branch}-branch"
  description    = "Trusts GitHub OIDC tokens originating from ${var.github_organization}/${var.github_repository} on ${var.target_branch} branch"

  # Standard Microsoft Entra ID token exchange audience
  audiences = ["api://AzureADTokenExchange"]

  # Official GitHub Actions OIDC Token Issuer
  issuer = "https://token.actions.githubusercontent.com"

  # The exact Subject claim boundary: restricts token redemption strictly to the designated repository and branch
  subject = "repo:${var.github_organization}/${var.github_repository}:ref:refs/heads/${var.target_branch}"
}
