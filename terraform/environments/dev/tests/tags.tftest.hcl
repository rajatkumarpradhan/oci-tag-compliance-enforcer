# Unit tests for the tag standard. They run against a mocked OCI provider, so
# nothing is created in a tenancy and no credentials are needed.
mock_provider "oci" {}

variables {
  tenancy_ocid   = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  region         = "ap-mumbai-1"
  compartment_id = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

run "plans_the_default_standard" {
  command = plan

  assert {
    condition     = module.tag_standard.namespace_name == "Operations"
    error_message = "the namespace should default to Operations."
  }

  assert {
    condition     = module.tag_standard.cost_center_tag_name == "CostCenter"
    error_message = "the cost tracking tag must be named CostCenter."
  }

  assert {
    condition     = module.tag_standard.cost_center_validator_values == tolist(["CC-100", "CC-200", "CC-300"])
    error_message = "the CostCenter enum validator should carry the default chargeback codes."
  }

  assert {
    condition     = module.tag_standard.tag_default_value == "CC-100" && module.tag_standard.tag_default_is_required == true
    error_message = "the tag default should apply CC-100 and block resources that omit it."
  }

  assert {
    condition     = module.tag_standard.owner_validator_type == "DEFAULT"
    error_message = "the Owner tag is free text, so it uses the default validator."
  }
}

run "honours_a_relaxed_standard" {
  command = plan

  variables {
    cost_center_values  = ["CC-100", "CC-200", "CC-300", "CC-400"]
    default_cost_center = "CC-400"
    require_cost_center = false
  }

  assert {
    condition     = module.tag_standard.tag_default_value == "CC-400" && module.tag_standard.tag_default_is_required == false
    error_message = "an optional tag default should apply the configured code without blocking creation."
  }

  assert {
    condition     = module.tag_standard.cost_center_validator_values == tolist(["CC-100", "CC-200", "CC-300", "CC-400"])
    error_message = "the validator should accept the extended code list."
  }
}

run "rejects_an_unknown_default_cost_center" {
  command = plan

  variables {
    default_cost_center = "CC-999"
  }

  expect_failures = [var.default_cost_center]
}

run "rejects_a_namespace_name_with_a_space" {
  command = plan

  variables {
    namespace_name = "Operations Standard"
  }

  expect_failures = [var.namespace_name]
}
