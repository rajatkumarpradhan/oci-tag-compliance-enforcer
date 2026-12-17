module "tag_standard" {
  source = "../../modules/tag_standard"

  compartment_id        = var.compartment_id
  namespace_name        = var.namespace_name
  namespace_description = var.namespace_description
  cost_center_values    = var.cost_center_values
  default_cost_center   = var.default_cost_center
  require_cost_center   = var.require_cost_center
}
