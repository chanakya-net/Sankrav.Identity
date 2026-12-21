#!/usr/bin/env python3
"""Review a local server request with the independent directory credential."""
import argparse
from http.client import HTTPSConnection, HTTPException
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys
from uuid import UUID


class ReviewError(Exception):
    pass


class Cancelled(Exception):
    pass


PROBLEMS = {
    "certificate": "Have the server contact /binding with its own workload certificate, then retry within five minutes.",
    "dns": "Have the network owner correct the public and private DNS records and retry.",
    "network": "Check that all public and private addresses are in the designated networks, then retry.",
    "expiry": ("Renewal cannot extend this approval. Withdraw the request and retry within 30 days of expiry. "
               "If the certificate expires with the approval, ask the platform owner to rotate it first."),
    "addresses": ("DNS no longer matches the approved address sets. Ask the network owner to restore them "
                  "or request an infrastructure change before renewal."),
    "invalid": "Check the requested server identity, domains and evidence reference.",
}


class Directory:
    def __init__(self, root):
        ports = re.findall(r"^GUIDED_BINDING=([0-9]+)$", (root / "compose.env").read_text(), re.MULTILINE)
        if len(ports) != 1 or not 1024 <= int(ports[0]) <= 65535:
            raise ReviewError("Check the Identity publishing port in compose.env.")
        self.port = int(ports[0])
        self.leaf = ssl.PEM_cert_to_DER_cert((root / "tls.pem").read_text())
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.load_verify_locations(cafile=str(root / "ca.pem"))
        self.tls.load_cert_chain(root / "directory.pem", root / "directory.key")

    def request(self, request_id=None, decision=None):
        path = "/directory/requests"
        if request_id is not None:
            path += "/" + str(UUID(request_id))
        connection = HTTPSConnection("127.0.0.1", self.port, timeout=15, context=self.tls)
        try:
            connection.connect()
            if connection.sock.getpeercert(binary_form=True) != self.leaf:
                raise ReviewError("Unexpected local publisher certificate. Check the selected installation.")
            if decision is None:
                connection.request("GET", path)
            else:
                connection.request("POST", path, json.dumps(decision), {"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status == 409:
                raise ReviewError("The request or its authorization changed. Refresh Servers and review again.")
            if response.status in (401, 403):
                raise ReviewError("Check the directory certificate for this installation.")
            if response.status == 422:
                field = json.loads(response.read(4096)).get("field")
                raise ReviewError(PROBLEMS.get(field, PROBLEMS["invalid"]))
            if response.status != 200:
                raise ReviewError(f"Publisher returned HTTP {response.status}. Refresh Servers before retrying.")
            if decision is None:
                return json.loads(response.read(2_000_000))
        finally:
            connection.close()


# Pass all request data as text over stdin. Only fixed scripts go into osascript arguments.
DIALOG = """use framework "Foundation"
use scripting additions
set rawData to current application's NSFileHandle's fileHandleWithStandardInput()'s readDataToEndOfFile()
set payload to (current application's NSString's alloc()'s initWithData:rawData encoding:4) as text
set AppleScript's text item delimiters to character id 30
set promptText to text item 1 of payload
set optionsList to text items 2 thru -1 of payload
set titleText to "Identity · Server review"
activate
try
"""
END_DIALOG = """
on error number -128
    return ""
end try"""
CHOOSE = """set chosen to choose from list optionsList with title titleText with prompt promptText
if chosen is false then return ""
return item 1 of chosen"""
DECIDE = """set buttonsList to {"Cancel"} & optionsList
return button returned of (display dialog promptText with title titleText ¬
    buttons buttonsList cancel button "Cancel" default button "Cancel")"""
EVIDENCE = """return text returned of (display dialog promptText with title titleText default answer "" ¬
    buttons {"Cancel", "Continue"} cancel button "Cancel" default button "Continue")"""
MESSAGE = """display dialog promptText with title titleText buttons {"OK"} default button "OK"
return "OK" """


def dialog(script, prompt, *options):
    output = subprocess.run(
        ["/usr/bin/osascript", "-e", DIALOG + script + END_DIALOG],
        input="\x1e".join((prompt, *options)), capture_output=True, text=True, check=True,
    ).stdout.strip()
    if not output:
        raise Cancelled()
    return output


class Interface:
    def __init__(self, graphical):
        self.graphical = graphical

    def message(self, prompt):
        if self.graphical:
            dialog(MESSAGE, prompt, "OK")
        else:
            print(prompt)

    def choose(self, prompt, options, *, decision=False):
        if self.graphical:
            result = dialog(DECIDE if decision else CHOOSE, prompt, *options)
            return options.index(result)
        print(prompt)
        for number, option in enumerate(options, 1):
            print(f"  {number}  {option}")
        choice = input("Select a number or press Return to cancel  ").strip()
        if not choice.isdecimal() or not 1 <= int(choice) <= len(options):
            raise Cancelled()
        return int(choice) - 1

    def evidence(self):
        prompt = ("Enter an independent inventory or ticket reference. Use 4–120 letters, digits, dots, "
                  "underscores or hyphens. Keep secrets and personal data out of this record.")
        value = dialog(EVIDENCE, prompt, "Continue") if self.graphical else input(prompt + "\n")
        if not value.strip():
            raise Cancelled()
        if not re.fullmatch(r"[a-zA-Z0-9._-]{4,120}", value.strip()):
            raise ReviewError("Invalid evidence reference. Start the review again with a valid reference.")
        return value.strip()


def validate(item):
    UUID(item["id"])
    for field in ("workload", "owner", "environment", "publicOrigin", "receiverOrigin"):
        if not re.fullmatch(r"[ -~]{1,300}", item[field]):
            raise ReviewError("Unexpected server details. Refresh Servers and check the request.")
    if not re.fullmatch(r"[0-9A-F]{64}", item["certificate"]) or type(item["seen"]) is not bool:
        raise ReviewError("Unexpected certificate details. Check the request.")


def addresses(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 32:
        raise ReviewError(PROBLEMS["network"])
    return [str(IPv4Address(value)) for value in values]


def review(directory, ui, requests):
    if not requests:
        ui.message("There are no pending requests. Start in Identity Admin → Servers.")
        return
    for item in requests:
        validate(item)
    choices = [f"{i}. {r['workload']} · {r['owner']} · {r['environment']}" for i, r in enumerate(requests, 1)]
    item = requests[ui.choose("Select a server request to review.", choices)]
    identity = (f"Server   {item['workload']}\nOwner   {item['owner']}\nEnvironment   {item['environment']}\n"
                f"Public   {item['publicOrigin']}\nPrivate   {item['receiverOrigin']}\n"
                f"Certificate SHA-256\n{item['certificate'][:32]}\n{item['certificate'][32:]}")
    prompt = "Verify the team, both domains and the full certificate fingerprint against independent records."
    choices = ["Reject"]
    if item["seen"]:
        choices.append("Verified")
    else:
        prompt = PROBLEMS["certificate"] + " Cancel to keep this request pending."
    approve = ui.choose(f"{identity}\n\n{prompt}", choices, decision=True) == 1
    public, private = [], []
    if approve:
        resolved = directory.request(item["id"])
        public = addresses(resolved["publicAddresses"])
        private = addresses(resolved["approvedAddresses"])
        prompt = (f"Compare all addresses for {item['workload']} with the independent network inventory.\n"
                  f"Public   {', '.join(public)}\nPrivate   {', '.join(private)}")
        approve = ui.choose(prompt, ["Reject", "Verified"], decision=True) == 1
    evidence = ui.evidence()
    action = "Approve" if approve else "Reject"
    prompt = f"{action} {item['workload']} for {item['owner']} in {item['environment']}?\nRecord   {evidence}"
    if approve:
        prompt += "\nApproval lasts up to 30 days. Application publication is a separate step."
    ui.choose(prompt, [action], decision=True)
    directory.request(item["id"], {
        "approve": approve,
        "evidence": evidence,
        "publicAddresses": public if approve else [],
        "approvedAddresses": private if approve else [],
    })
    ui.message("Decision recorded. Refresh Servers in Identity Admin.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Path to the private local Identity installation")
    parser.add_argument("--check", action="store_true", help="Report only the number of pending requests")
    parser.add_argument("--terminal", action="store_true", help="Use interactive text prompts on macOS")
    args = parser.parse_args()
    ui = Interface(sys.platform == "darwin" and not (args.terminal or args.check))
    try:
        directory = Directory(args.root)
        pending = directory.request()
        if not isinstance(pending, list):
            raise ReviewError("Unexpected response from the publisher.")
        if args.check:
            print(f"{len(pending)} pending server requests")
        else:
            review(directory, ui, pending)
        return 0
    except (Cancelled, EOFError, KeyboardInterrupt):
        return 0
    except ReviewError as error:
        message = str(error)
    except (OSError, HTTPException, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        message = ("Unable to confirm review status. Check the local publisher, certificates and network, "
                   "then refresh Servers before retrying.")
    try:
        ui.message(message)
    except (OSError, subprocess.SubprocessError, Cancelled):
        print(message, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
