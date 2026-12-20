"""Render transactional SQL for deployment-owned initial operator provisioning.

Usage: python3 scripts/db/bootstrap-operator-pair.py Production < protected-pair.json | psql -v ON_ERROR_STOP=1 ...
The input contains Environment and two Operators with Name, Version, PasswordHash, Secret, Grants.
Run as identity_deployer on the explicitly selected database. Keep the pipe and input out of logs.
"""
import json
import sys
import uuid

from operator_material import validate_factor


def literal(value):
    return "'" + value.replace("'", "''") + "'"


def array(values):
    return "ARRAY[" + ",".join(literal(value) for value in values) + "]::text[]"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"Local", "Test", "Staging", "Production"}:
        raise SystemExit("Select Local, Test, Staging or Production.")
    document = json.load(sys.stdin)
    environment = sys.argv[1]
    operators = document["Operators"]
    mandatory = {"operators.read", "operators.recover", "roles.read", "roles.propose", "roles.approve"}
    if document.get("Environment") != environment or len(operators) != 2:
        raise SystemExit("Environment and exactly two reviewed operators are required.")
    if any(not mandatory <= set(operator["Grants"]) for operator in operators):
        raise SystemExit("Both operators need recovery quorum grants.")
    for key in ("Name", "PasswordHash", "Secret", "Version"):
        if len({operator[key] for operator in operators}) != 2:
            raise SystemExit("Separate operator names, factors and versions are required.")
    for operator in operators:
        if not 1 <= len(operator["Name"]) <= 50 or uuid.UUID(operator["Version"]).int == 0:
            raise SystemExit("Invalid operator identity material.")
        if environment != "Local" and not 1 <= len(operator.get("VerifiedEnrollmentRef", "")) <= 100:
            raise SystemExit("Independent enrollment evidence is required.")
        validate_factor(operator["PasswordHash"], operator["Secret"])
    database = literal(document["DatabaseName"])
    print("\\set ON_ERROR_STOP on")
    print("BEGIN; SET LOCAL standard_conforming_strings=on;")
    print(f"SELECT current_database()={database} AS correct_database \\gset")
    print("\\if :correct_database")
    print("\\else")
    print("ROLLBACK;")
    print("SELECT 1/0 AS deployment_guard_failed;")
    print("\\endif")
    print("SELECT pg_advisory_xact_lock(hashtextextended('identity.operator.governance',0));")
    # Never reset, replace or create extra operators on a repeat bootstrap.
    print("CREATE TEMP TABLE bootstrap_gate ON COMMIT DROP AS SELECT NOT EXISTS "
          "(SELECT 1 FROM admin.operator_account) AS available, "
          "(SELECT count(*) FROM admin.operator_account WHERE protected)>=2 "
          "AND (SELECT count(*) FROM admin.operator_account o JOIN admin.operator_factor f ON f.operator_id=o.id "
          "WHERE o.state='active' AND '*'=ANY(o.product_scopes) "
          "AND ARRAY['operators.read','operators.recover','roles.read','roles.propose','roles.approve']::text[] <@ o.grants)>=2 AS viable;")
    print("SELECT available OR viable AS bootstrap_ok FROM bootstrap_gate \\gset")
    print("\\if :bootstrap_ok")
    print("\\else")
    print("ROLLBACK;")
    print("\\echo Existing operator authority requires incident reconciliation.")
    print("SELECT 1/0 AS deployment_guard_failed;")
    print("\\endif")
    for operator in operators:
        principal = literal(str(uuid.uuid4()))
        version = literal(str(uuid.UUID(operator["Version"])))
        name = literal(operator["Name"])
        print("INSERT INTO admin.operator_account(id,name,version,state,protected,grants,product_scopes) "
              f"SELECT {principal},{name},{version},'active',true,{array(operator['Grants'])},ARRAY['*'] "
              "FROM bootstrap_gate WHERE available;")
        print("INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret) "
              f"SELECT {principal},{literal(operator['PasswordHash'])},{literal(operator['Secret'])} "
              "FROM bootstrap_gate WHERE available;")
        print("SELECT pg_advisory_xact_lock(7412631085432);")
        print("INSERT INTO admin.audit(operator_name,action,detail,actor_id,outcome) "
              f"SELECT {name},'operator.bootstrap',{literal(environment)},{principal},'recorded' "
              "FROM bootstrap_gate WHERE available;")
    print("COMMIT;")


if __name__ == "__main__":
    main()
