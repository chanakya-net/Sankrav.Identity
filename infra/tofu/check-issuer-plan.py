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


def issuer_changes(plan):
    if not isinstance(plan, dict) or plan.get("errored") or not isinstance(plan.get("resource_changes"), list):
        raise ValueError("Expected a successful OpenTofu plan with resource changes")
    changes = {}
    for item in plan["resource_changes"]:
        if not isinstance(item, dict) or not isinstance(item.get("address"), str) or not item["address"]:
            raise ValueError("Malformed resource change address")
        address = item["address"]
        change = item.get("change")
        if not isinstance(change, dict) or not isinstance(change.get("actions"), list) or not change["actions"]:
            raise ValueError("Missing resource change actions")
        if not all(isinstance(action, str) for action in change["actions"]):
            raise ValueError("Malformed resource change actions")
        if address not in RESOURCES:
            continue
        if address in changes or item.get("deposed") is not None:
            raise UnsafeReplacement("Duplicate or deposed issuer resource. Reconcile state before continuing")
        if change["actions"] not in (["no-op"], ["create"], ["update"], ["delete"], ["delete", "create"]):
            raise UnsafeReplacement("Unsupported issuer lifecycle action")
        changes[address] = item
    return changes


def check_saved_cleanup(before):
    # A destroy action sends the previous state even when the planned replacement has the correct body.
    ingress = {
        "external": True, "allowInsecure": False, "targetPort": 8080, "transport": "auto",
        "traffic": [{"weight": 100, "latestRevision": True}], "customDomains": [],
    }
    expected = {"properties": {"configuration": {"ingress": ingress}}}
    if (not isinstance(before, dict) or before.get("when") != "destroy" or before.get("method") != "PATCH"
            or json.dumps(before.get("body"), sort_keys=True) != json.dumps(expected, sort_keys=True)):
        raise UnsafeReplacement("Unsafe saved issuer cleanup. Apply the ingress update with the issuer unchanged first")


def check(plan, rotation=False):
    changes = issuer_changes(plan)
    actions = [changes.get(key, {}).get("change", {}).get("actions", []) for key in RESOURCES]
    if rotation or any("delete" in action for action in actions):
        expected = ["delete", "create"] if rotation or any("create" in action for action in actions) else ["delete"]
        if not all(action == expected for action in actions):
            raise UnsafeReplacement("Replace or remove the issuer hostname, certificate, cleanup action and binding together")
        check_saved_cleanup(changes[CLEANUP]["change"].get("before"))
    if rotation:
        for key in (CLEANUP, BINDING):
            if changes[key].get("action_reason") != "replace_by_triggers":
                raise ValueError(f"Expected lifecycle-triggered replacement of {key}")


def check_tests(lines):
    plans = {}
    for event in map(json.loads, lines):
        if not isinstance(event, dict):
            raise ValueError("Malformed OpenTofu test event")
        if event.get("type") == "test_plan" and event.get("@testfile") == "tests/runtime.tftest.hcl":
            name = event.get("@testrun")
            if not isinstance(name, str) or name in plans:
                raise ValueError("Missing or duplicate OpenTofu test run")
            plans[name] = event["test_plan"]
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
    except (json.JSONDecodeError, RecursionError):
        raise SystemExit("Invalid OpenTofu JSON") from None
    except (KeyError, ValueError) as error:
        raise SystemExit(str(error)) from None
    print("Issuer lifecycle checks passed")
