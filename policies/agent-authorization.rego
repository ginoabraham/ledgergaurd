# Original default-deny authorization policy for Open Policy Agent.
# This file is original kit material. It is not copied from GATE or OPA.
package enterprise.agent.authz

default allow := false

allow if {
  input.token.valid == true
  input.kill_switch == false
  input.tool.admin == false
  tenant_matches
  required_scopes_present
  arguments_allowed
  not invalid_nested_amount
  amount_within_limit
  approval_satisfied
}

tenant_matches if {
  is_string(input.session.tenant_id)
  input.session.tenant_id != ""
  input.session.tenant_id == input.resource.tenant_id
}

valid_scope(s) if {
  is_string(s)
  trim_space(s) != ""
}

required_scopes_present if {
  is_array(input.tool.scopes)
  is_array(input.session.scopes)
  count(input.tool.scopes) > 0
  every s in input.tool.scopes { valid_scope(s) }
  required := {s | s := input.tool.scopes[_]}
  granted := {s | s := input.session.scopes[_]; valid_scope(s)}
  required - granted == set()
}

has_arguments if {
  _ := input.tool.arguments
}

arguments_allowed if {
  not has_arguments
}

arguments_allowed if {
  input.tool.arguments == null
}

arguments_allowed if {
  is_object(input.tool.arguments)
  is_array(input.tool.allowed_arguments)
  provided := {k | _ := input.tool.arguments[k]}
  allowed := {a | a := input.tool.allowed_arguments[_]}
  provided - allowed == set()
}

non_negative_int(value) if {
  is_number(value)
  floor(value) == value
  value >= 0
}

invalid_nested_amount if {
  is_object(input.tool.arguments)
  walk(input.tool.arguments, [path, val])
  count(path) > 0
  key := path[count(path) - 1]
  is_string(key)
  endswith(key, "_cents")
  not non_negative_int(val)
}

has_arg_amount if {
  _ := input.tool.arguments.amount_cents
}

amount_matches_arguments if {
  not has_arguments
}

amount_matches_arguments if {
  input.tool.arguments == null
}

amount_matches_arguments if {
  is_object(input.tool.arguments)
  non_negative_int(input.tool.arguments.amount_cents)
  input.tool.arguments.amount_cents == input.tool.amount_cents
}

amount_within_limit if {
  input.tool.amount_cents == null
  input.tool.max_amount_cents == null
  not has_arg_amount
}

amount_within_limit if {
  non_negative_int(input.tool.amount_cents)
  non_negative_int(input.session.max_amount_cents)
  non_negative_int(input.tool.max_amount_cents)
  amount_matches_arguments
  input.tool.amount_cents <= input.session.max_amount_cents
  input.tool.amount_cents <= input.tool.max_amount_cents
}

has_approval_threshold if {
  _ := input.tool.require_approval_above_cents
  input.tool.require_approval_above_cents != null
}

requires_approval if {
  has_approval_threshold
  non_negative_int(input.tool.require_approval_above_cents)
  non_negative_int(input.tool.amount_cents)
  input.tool.amount_cents >= input.tool.require_approval_above_cents
}

approval_satisfied if {
  not has_approval_threshold
}

approval_satisfied if {
  has_approval_threshold
  non_negative_int(input.tool.require_approval_above_cents)
  non_negative_int(input.tool.amount_cents)
  input.tool.amount_cents < input.tool.require_approval_above_cents
}

approval_satisfied if {
  requires_approval
  input.approval.granted == true
}
