variable "tenancy_ocid" {
  description = "Tenancy OCID used to authenticate the provider."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.tenancy\\.", var.tenancy_ocid))
    error_message = "tenancy_ocid must be an OCI tenancy OCID."
  }
}

variable "region" {
  description = "Region the provider talks to. Tag namespaces are tenancy-wide but the provider still needs a region."
  type        = string
  default     = "ap-mumbai-1"
}

variable "compartment_id" {
  description = "Compartment that owns the tag namespace and receives the tag default."
  type        = string

  validation {
    condition     = can(regex("^ocid1\\.(tenancy|compartment)\\.", var.compartment_id))
    error_message = "compartment_id must be an OCI tenancy or compartment OCID."
  }
}

variable "namespace_name" {
  description = "Tag namespace that holds the standard's key definitions."
  type        = string
  default     = "Operations"

  validation {
    condition     = can(regex("^[A-Za-z][A-Za-z0-9_]{1,99}$", var.namespace_name))
    error_message = "namespace_name must start with a letter and contain only letters, digits and underscores (2-100 characters)."
  }
}

variable "namespace_description" {
  description = "Description shown in the console for the tag namespace."
  type        = string
  default     = "Shared tagging standard used for cost attribution and ownership review."
}

variable "cost_center_values" {
  description = "Allowed chargeback codes for the CostCenter tag."
  type        = list(string)
  default     = ["CC-100", "CC-200", "CC-300"]

  validation {
    condition     = length(var.cost_center_values) > 0 && alltrue([for value in var.cost_center_values : length(trimspace(value)) > 0])
    error_message = "cost_center_values must contain at least one non-empty value."
  }
}

variable "default_cost_center" {
  description = "Value the tag default applies to new resources in the compartment."
  type        = string
  default     = "CC-100"

  validation {
    condition     = contains(var.cost_center_values, var.default_cost_center)
    error_message = "default_cost_center must be one of cost_center_values."
  }
}

variable "require_cost_center" {
  description = "When true, resource creation in the compartment is blocked until a CostCenter value is set."
  type        = bool
  default     = true
}
