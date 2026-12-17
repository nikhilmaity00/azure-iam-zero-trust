variable "resource_group_name" {
  type        = string
  description = "Resource Group name hosting the zero-secret Key Vault lab"
  default     = "rg-iam-zerotrust-kv"
}

variable "location" {
  type        = string
  description = "Azure region for deployment"
  default     = "southeastasia"
}

variable "key_vault_name" {
  type        = string
  description = "Globally unique Key Vault name (3-24 alphanumeric characters or hyphens)"
  default     = "kv-iam-zerotrust-dev01"

  validation {
    condition     = can(regex("^[a-zA-Z0-9-]{3,24}$", var.key_vault_name))
    error_message = "key_vault_name must be 3-24 alphanumeric characters or hyphens."
  }
}

variable "managed_identity_name" {
  type        = string
  description = "Name of the User-Assigned Managed Identity for secretless workload auth"
  default     = "id-workload-kv-reader"
}

variable "soft_delete_retention_days" {
  type        = number
  description = "Days soft-deleted secrets/keys remain recoverable before purge"
  default     = 90
}

variable "tags" {
  type        = map(string)
  description = "Standard governance tags applied to all resources"
  default = {
    Environment = "lab"
    ManagedBy   = "Terraform"
    Security    = "ZeroTrust-IAM"
  }
}
