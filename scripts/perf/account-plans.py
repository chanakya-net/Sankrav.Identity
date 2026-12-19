"""Explain the account store's actual statement templates with synthetic parameters, inside a rolled-back transaction."""
import re
import subprocess
import textwrap
from pathlib import Path

root = Path("src/backend/sankrav-identity/Sankrav.Identity.Infrastructure")
fragments = {}
for name in ("Accounts/AccountLimits", "Accounts/CredentialWriter", "Accounts/AccountStore",
             "Accounts/AccountCleanup", "Delivery/AccountDelivery", "Accounts/ProofIssuer"):
    source = (root / (name + ".cs")).read_text()
    for match in re.finditer(r'const string (\w+) = (.*?);\n', source, re.S):
        parts = []
        for piece in re.split(r'("""[\s\S]*?""")', match[2]):
            if piece.startswith('"""'):
                parts.append(textwrap.dedent(piece[3:-3]).strip("\n"))
            elif piece.strip(" +"):
                parts.extend(fragments[key.split(".")[-1]] for key in piece.strip(" +").split(" + "))
        fragments[match[1]] = "".join(parts)

queries = {
    "Resolve": fragments["Resolve"],
    "Password": fragments["PasswordOutcome"],
    "Enrollment": fragments["NewAccount"] + fragments["InsertContact"] + " RETURNING id,actor)," + fragments["Write"],
    "Issue": fragments["Existing"] + fragments["Write"],
    "Change": fragments["Change"] + fragments["NewContact"] + fragments["Write"],
    "Confirm": "".join(fragments[k] for k in ("Consume", "Confirm", "Consequences", "VerificationResult")),
    "PasswordChange": fragments["sql"],
    "Claim": fragments["Claim"], "Finish": fragments["Finish"], "Cleanup": fragments["Cleanup"],
}
actor = "'30000000-0000-0000-0000-000000000001'::uuid"
proof = "'40000000-0000-0000-0000-000000000001'::uuid"
params = dict(cap="100", tomorrow="now()+interval '1 day'", actor=actor, contact=actor, id=proof, owner=actor, lease=proof, ids="ARRAY["+proof+"]",
              events="ARRAY['ContactChanged']", done="ARRAY[true]", kind="'email'", value="'VOL-1@SANKRAV.TEST'",
              smsKey="NULL::text", nextSend="now()+interval '1 minute'", purpose="'Change'", state="'verified'",
              status="'active'", sms="false", smsOn="true", rotate="true", valid="true", upgrade="NULL::text",
              duration="interval '5 minutes'", size="50", rev="1", revision="1", threshold="5", max="5")
for name in "clientMax networkMax accountMax hourMax smsMax".split():
    params[name] = "60"
for name in "day minute hour until expires codeUntil noticeUntil retry".split():
    params[name] = "now()+interval '1 hour'"
params["now"] = "now()"
for name in "digest link payload notice".split():
    params[name] = "'synthetic'::bytea"
for name in "client network destination cooldown hourKey original stamp hash language name username".split():
    params[name] = "'synthetic-" + name + "'::text"
sql = """
BEGIN;
INSERT INTO account_challenge(id,actor,contact,purpose,revision,digest,code_until,expires,issued)
SELECT ('40000000-0000-0000-0000-'||lpad(to_hex(n),12,'0'))::uuid,a,a,'Change',1,'x',now(),now()+interval '1 hour',now()
FROM (SELECT n,('30000000-0000-0000-0000-'||lpad(to_hex(n),12,'0'))::uuid a FROM generate_series(1,50000) n) t;
INSERT INTO account_delivery(id,challenge,actor,sms,payload,due,expires)
SELECT id,id,actor,false,'x',now(),expires FROM account_challenge WHERE id::text LIKE '40000000-%';
INSERT INTO account_limit SELECT 'fixture-'||i,now()+interval '30 minutes',1 FROM generate_series(1,50000)i;
INSERT INTO account_quarantine
SELECT 'email','entry-'||i,'30000000-0000-0000-0000-000000000001','30000000-0000-0000-0000-000000000002',now()
FROM generate_series(1,10000)i;
ANALYZE account_quarantine;
ANALYZE account_delivery;
ANALYZE account_challenge;
ANALYZE account_limit;
"""
for label, query in queries.items():
    sql += f"\\echo -- {label}\nEXPLAIN (COSTS OFF) " + re.sub(r"@(\w+)", lambda m: params[m[1]], query) + ";\n"
sql += "ROLLBACK;\n"
result = subprocess.run(["docker", "compose", "-p", "sankrav-account-local", "exec", "-T", "identity-postgres",
                         "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "sankrav_identity"],
                        input=sql, text=True, check=True, stdout=subprocess.PIPE)
print(result.stdout.rstrip())
if re.search(r"Seq Scan on (account_(?:contact|challenge|delivery|limit|quarantine)|\"AspNetUsers\")", result.stdout):
    raise SystemExit("Unexpected scan on a growing table")
