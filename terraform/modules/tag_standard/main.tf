resource "oci_identity_tag_namespace" "this" {
  compartment_id = var.compartment_id
  name           = var.namespace_name
  description    = var.namespace_description
  freeform_tags  = var.freeform_tags
  is_retired     = false
}

resource "oci_identity_tag" "cost_center" {
  tag_namespace_id = oci_identity_tag_namespace.this.id
  name             = "CostCenter"
  description      = "Chargeback code the cost reporting pipeline groups spend by."
  is_cost_tracking = true
  is_retired       = false

  validator {
    validator_type = "ENUM"
    values         = var.cost_center_values
  }
}

resource "oci_identity_tag" "owner" {
  tag_namespace_id = oci_identity_tag_namespace.this.id
  name             = "Owner"
  description      = "Team that answers for the resource. Free text, reviewed quarterly."
  is_retired       = false

  validator {
    validator_type = "DEFAULT"
  }
}

resource "oci_identity_tag_default" "cost_center" {
  compartment_id    = var.compartment_id
  tag_definition_id = oci_identity_tag.cost_center.id
  value             = var.default_cost_center
  is_required       = var.require_cost_center
}
