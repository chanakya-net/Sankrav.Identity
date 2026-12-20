"""Deployment-only enrollment after documented identity and factor verification.

Run with reviewed credential JSON on STDIN and pipe the output to psql as identity_deployer.
The operator starts with no grants; a separate two-person grant proposal is required.
"""
import json
import sys
import uuid

from operator_material import validate_factor


def literal(value):
    return "'" + value.replace("'", "''") + "'"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"Local", "Test", "Staging", "Production"}:
        raise SystemExit("Select the environment.")
    doc = json.load(sys.stdin)
    if doc["Environment"] != sys.argv[1] or not doc.get("VerifiedEnrollmentRef"):
        raise SystemExit("An environment-matched verified enrollment reference is required.")
    invite = literal(str(uuid.UUID(doc["InvitationId"])))
    password = doc["PasswordHash"]
    secret = doc["Secret"]
    reference = doc["VerifiedEnrollmentRef"]
    if not 1 <= len(reference) <= 100:
        raise SystemExit("Invalid enrollment reference.")
    validate_factor(password, secret)
    database = literal(doc["DatabaseName"])
    print("\\set ON_ERROR_STOP on")
    print("BEGIN; SET LOCAL standard_conforming_strings=on;")
    print(f"SELECT current_database()={database} AS correct_database \\gset")
    print("\\if :correct_database")
    print("\\else")
    print("ROLLBACK;")
    print("SELECT 1/0 AS deployment_guard_failed;")
    print("\\endif")
    print("SELECT pg_advisory_xact_lock(hashtextextended('identity.operator.governance',0));")
    print("SELECT id FROM admin.operator_account ORDER BY id FOR UPDATE;")
    print("CREATE TEMP TABLE enrollment ON COMMIT DROP AS "
          "SELECT o.id,o.name FROM admin.operator_invitation i "
          "JOIN admin.operator_account o ON o.id=i.operator_id "
          "JOIN admin.operator_account p ON p.id=i.proposer AND p.version=i.proposer_version "
          "JOIN admin.operator_account r ON r.id=i.reviewer AND r.version=i.reviewer_version "
          f"WHERE i.id={invite} AND i.cancelled IS NULL AND i.expires>now() AND i.reviewed IS NOT NULL "
          "AND i.proposer<>i.reviewer AND o.state='invited' AND p.state='active' AND r.state='active' "
          "AND 'operators.invite'=ANY(p.grants) AND 'roles.approve'=ANY(r.grants);")
    print("SELECT count(*)=1 AS enrollment_ok FROM enrollment \\gset")
    print("\\if :enrollment_ok")
    print("INSERT INTO admin.operator_factor(operator_id,password_hash,totp_secret) "
          f"SELECT id,{literal(password)},{literal(secret)} FROM enrollment;")
    print("UPDATE admin.operator_account SET state='active',version=gen_random_uuid() WHERE id IN (SELECT id FROM enrollment);")
    print("SELECT pg_advisory_xact_lock(7412631085432);")
    print("INSERT INTO admin.audit(operator_name,action,detail,actor_id,outcome) "
          f"SELECT name,'operator.enroll',{literal(reference)},id,'recorded' FROM enrollment;")
    print("COMMIT;")
    print("\\else")
    print("ROLLBACK;")
    print("\\echo Invitation unavailable or review stale.")
    print("SELECT 1/0 AS deployment_guard_failed;")
    print("\\endif")


if __name__ == "__main__":
    main()
