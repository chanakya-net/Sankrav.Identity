"""Check saved OpenTofu plan JSON via stdin. Never print plan data or secret values."""
import json
import sys

DOMAIN = "azurerm_container_app_custom_domain.issuer[0]"
CERT = "azurerm_container_app_environment_managed_certificate.issuer[0]"
CLEANUP = "azapi_resource_action.unbind_issuer[0]"
BINDING = "azapi_update_resource.issuer_tls[0]"
RESOURCES = (DOMAIN, CERT, CLEANUP, BINDING)


class UnsafeReplacement(ValueError):
    pass


def check(plan, rotation=False):
    if plan.get("errored") or "resource_changes" not in plan:
        raise ValueError("Expected a successful OpenTofu plan with resource changes")
    changes = {item["address"]: item for item in plan["resource_changes"]}
    actions = [changes.get(key, {}).get("change", {}).get("actions", []) for key in RESOURCES]
    if rotation or any("delete" in action for action in actions):
        expected = ["delete", "create"] if rotation or any("create" in action for action in actions) else ["delete"]
        if not all(action == expected for action in actions):
            raise UnsafeReplacement("Replace or remove the issuer hostname, certificate, cleanup action and binding together")
    if rotation:
        for key in (CLEANUP, BINDING):
            if changes[key].get("action_reason") != "replace_by_triggers":
                raise ValueError(f"Expected lifecycle-triggered replacement of {key}")


def check_tests(lines):
    plans = {}
    for event in map(json.loads, lines):
        if event["type"] == "test_plan" and event["@testfile"] == "tests/runtime.tftest.hcl":
            plans[event["@testrun"]] = event["test_plan"]
    check(plans["issuer_rotation_plan"], rotation=True)
    try:
        check(plans["issuer_certificate_only_plan"])
    except UnsafeReplacement:
        return
    raise ValueError("Expected the isolated certificate replacement to be rejected")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--tests"]:
            check_tests(sys.stdin)
        elif len(sys.argv) == 1:
            check(json.load(sys.stdin))
        else:
            raise ValueError("Only --tests or no arguments are supported")
    except (KeyError, ValueError) as error:
        raise SystemExit(str(error)) from None
    print("Issuer lifecycle checks passed")
