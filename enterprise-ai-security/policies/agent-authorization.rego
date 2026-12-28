# Original default-deny authorization policy for Open Policy Agent.
# This file is original kit material. It is not copied from GATE or OPA.
package enterprise.agent.authz

default allow := false

allow if {
  input.token.valid == true
  input.tool.admin == false
  required_scopes_present
  amount_within_limit
}

required_scopes_present if {
  required := {s | s := input.tool.scopes[_]}
  granted := {s | s := input.session.scopes[_]}
  required - granted == set()
}

amount_within_limit if {
  not input.tool.amount_cents
}

amount_within_limit if {
  is_number(input.tool.amount_cents)
  input.tool.amount_cents <= input.session.max_amount_cents
  input.tool.amount_cents <= input.tool.max_amount_cents
}
