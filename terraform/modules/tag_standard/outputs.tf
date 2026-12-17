output "namespace_id" {
  description = "OCID of the tag namespace."
  value       = oci_identity_tag_namespace.this.id
}

output "namespace_name" {
  description = "Name of the tag namespace."
  value       = oci_identity_tag_namespace.this.name
}

output "cost_center_tag_id" {
  description = "OCID of the CostCenter tag definition."
  value       = oci_identity_tag.cost_center.id
}

output "cost_center_tag_name" {
  description = "Name of the CostCenter tag definition."
  value       = oci_identity_tag.cost_center.name
}

output "cost_center_validator_values" {
  description = "Allowed values enforced by the CostCenter enum validator."
  value       = oci_identity_tag.cost_center.validator[0].values
}

output "owner_tag_id" {
  description = "OCID of the Owner tag definition."
  value       = oci_identity_tag.owner.id
}

output "owner_validator_type" {
  description = "Validator type on the Owner tag definition."
  value       = oci_identity_tag.owner.validator[0].validator_type
}

output "tag_default_id" {
  description = "OCID of the CostCenter tag default."
  value       = oci_identity_tag_default.cost_center.id
}

output "tag_default_value" {
  description = "Value the tag default applies to new resources."
  value       = oci_identity_tag_default.cost_center.value
}

output "tag_default_is_required" {
  description = "Whether the tag default blocks resource creation without a value."
  value       = oci_identity_tag_default.cost_center.is_required
}
