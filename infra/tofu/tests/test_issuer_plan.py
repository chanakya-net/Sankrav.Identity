"""Exercise the same saved-plan CLI that operators run, using synthetic OpenTofu JSON."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

CHECKER = Path(__file__).resolve().parents[1] / "check-issuer-plan.py"
ADDRESSES = (
    "azurerm_container_app_custom_domain.issuer[0]",
    "azurerm_container_app_environment_managed_certificate.issuer[0]",
    "azapi_resource_action.unbind_issuer[0]",
    "azapi_update_resource.issuer_tls[0]",
)


def plan(actions):
    changes = [{"address": address, "change": {"actions": actions}} for address in ADDRESSES]
    ingress = {"external": True, "targetPort": 8080, "allowInsecure": False, "transport": "auto",
               "customDomains": [], "traffic": [{"weight": 100, "latestRevision": True}]}
    changes[2]["change"]["before"] = {
        "method": "PATCH", "when": "destroy",
        "body": {"properties": {"configuration": {"ingress": ingress}}},
    }
    return {"resource_changes": changes}


class IssuerPlanTests(unittest.TestCase):
    def verify(self, data, success=False):
        result = subprocess.run([sys.executable, str(CHECKER)], input=data if isinstance(data, str) else json.dumps(data),
                                text=True, capture_output=True, timeout=10)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("private-marker", result.stdout + result.stderr)
        self.assertEqual(0 if success else 1, result.returncode, result.stdout + result.stderr)
        if not success:
            self.assertTrue(result.stderr.strip())

    def test_valid_rotation_destroy_and_empty_plan(self):
        self.verify(plan(["delete", "create"]), success=True)
        self.verify(plan(["delete"]), success=True)
        self.verify({"resource_changes": []}, success=True)

    def test_saved_body_must_be_upgraded_separately_before_cleanup(self):
        for actions in (["delete"], ["delete", "create"]):
            data = plan(actions)
            cleanup = data["resource_changes"][2]["change"]
            cleanup["after"] = cleanup["before"]
            cleanup["before"] = {"method": "PATCH", "when": "destroy",
                                 "body": {"properties": {"configuration": {"ingress": {"customDomains": []}}}}}
            self.verify(data)
            cleanup["before"] = None
            self.verify(data)
            cleanup["actions"] = ["update"]
            self.verify({"resource_changes": [data["resource_changes"][2]]}, success=True)

    def test_unsafe_saved_ingress_values_are_rejected(self):
        for key, value in (("external", False), ("allowInsecure", True), ("targetPort", 80), ("transport", "tcp"),
                           ("traffic", [{"latestRevision": True, "weight": 80}]), ("customDomains", ["private-marker"])):
            with self.subTest(field=key):
                data = plan(["delete"])
                before = data["resource_changes"][2]["change"]["before"]
                before["body"]["properties"]["configuration"]["ingress"][key] = value
                self.verify(data)

    def test_cleanup_must_be_a_destroy_time_patch(self):
        for key, value in (("method", "PUT"), ("when", "apply"), ("body", "private-marker")):
            with self.subTest(field=key):
                data = plan(["delete", "create"])
                data["resource_changes"][2]["change"]["before"][key] = value
                self.verify(data)

    def test_rejects_ambiguous_and_unpaired_lifecycle_changes(self):
        data = plan(["delete"])
        data["resource_changes"][0]["deposed"] = "previous"
        self.verify(data)
        data["resource_changes"].append({"address": ADDRESSES[0], "change": {"actions": ["delete"]}})
        self.verify(data)
        data["resource_changes"][0].pop("deposed")
        self.verify(data)
        self.verify({"resource_changes": [data["resource_changes"][1]]})

    def test_malformed_plans_fail_cleanly(self):
        for invalid in ("{", "null", '"private-marker"', [], {}, {"resource_changes": None},
                        {"resource_changes": {}}, {"resource_changes": [None]}, {"resource_changes": [{}]},
                        {"resource_changes": [{"address": ADDRESSES[2], "change": None}]},
                        plan([]), plan("delete"), plan(["private-marker"]), plan([{}])):
            with self.subTest(plan=invalid):
                self.verify(invalid)
