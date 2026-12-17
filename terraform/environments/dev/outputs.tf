output "namespace_id" {
  description = "OCID of the tag namespace."
  value       = module.tag_standard.namespace_id
}

output "namespace_name" {
  description = "Name of the tag namespace."
  value       = module.tag_standard.namespace_name
}

output "cost_center_tag_name" {
  description = "Name of the CostCenter tag definition."
  value       = module.tag_standard.cost_center_tag_name
}

output "cost_center_validator_values" {
  description = "Allowed values enforced by the CostCenter enum validator."
  value       = module.tag_standard.cost_center_validator_values
}

output "owner_validator_type" {
  description = "Validator type on the Owner tag definition."
  value       = module.tag_standard.owner_validator_type
}

output "tag_default_value" {
  description = "Value the tag default applies to new resources."
  value       = module.tag_standard.tag_default_value
}

output "tag_default_is_required" {
  description = "Whether the tag default blocks resource creation without a value."
  value       = module.tag_standard.tag_default_is_required
}
