variable "github_organization" {
  type        = string
  description = "The GitHub username or organization (e.g. nikhilmaity00)"
  default     = "nikhilmaity00"
}

variable "github_repository" {
  type        = string
  description = "The GitHub repository name (e.g. azure-iam-zero-trust)"
  default     = "azure-iam-zero-trust"
}

variable "target_branch" {
  type        = string
  description = "The target Git branch authorized to assume this workload identity"
  default     = "main"
}

variable "application_display_name" {
  type        = string
  description = "Display name for the Entra ID Application Registration"
  default     = "app-github-actions-wif"
}
