"""Render deployment-owned recovery SQL after independent review.

Read a protected JSON document on STDIN and use a private pipe to psql -v ON_ERROR_STOP=1.
Select an environment and either notice (verified prior-channel receipt) or activate (new factors).
Ordinary Admin roles cannot run either operation.
"""
import json
import sys
import uuid

from operator_material import validate_factor


def literal(value):
    return "'" + value.replace("'", "''") + "'"


def finish():
    print("COMMIT;")
    print("\\else")
    print("ROLLBACK;")
    print("\\echo Recovery unavailable, stale, or required delay incomplete.")
    print("SELECT 1/0 AS deployment_guard_failed;")
    print("\\endif")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in {"Local", "Test", "Staging", "Production"}:
        raise SystemExit("Select environment and notice or activate.")
    document = json.load(sys.stdin)
    operation = sys.argv[2]
    if document["Environment"] != sys.argv[1] or operation not in {"notice", "activate"}:
        raise SystemExit("Environment or operation mismatch.")
    recovery = literal(str(uuid.UUID(document["RecoveryId"])))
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
    print("SELECT id FROM admin.operator_account ORDER BY id FOR UPDATE;")
    print("CREATE TEMP TABLE recovery_target ON COMMIT DROP AS "
          "SELECT t.id,t.name,r.notice_at,r.notice_ref FROM admin.operator_recovery r "
          "JOIN admin.operator_account t ON t.id=r.target AND t.version=r.target_version "
          "JOIN admin.operator_account p ON p.id=r.proposer AND p.version=r.proposer_version "
          "JOIN admin.operator_account v ON v.id=r.reviewer AND v.version=r.reviewer_version "
          f"WHERE r.id={recovery} AND t.state='recovery_pending' AND p.state='active' AND v.state='active' "
          "AND r.reviewed IS NOT NULL AND r.reviewed>now()-interval '7 days' "
          "AND r.cancelled IS NULL AND r.activated IS NULL AND 'operators.recover'=ANY(p.grants) "
          "AND 'roles.approve'=ANY(v.grants) "
          "AND (SELECT count(*) FROM admin.operator_account WHERE state='active' AND '*'=ANY(product_scopes) "
          "AND ARRAY['operators.read','operators.recover','roles.read','roles.propose','roles.approve']::text[] <@ grants)>=2;")
    if operation == "notice":
        notice = document["VerifiedNoticeRef"]
        if not 1 <= len(notice) <= 100:
            raise SystemExit("Verified prior-channel notice reference required.")
        print("SELECT count(*)=1 AS eligible FROM recovery_target WHERE notice_at IS NULL \\gset")
        print("\\if :eligible")
        print(f"UPDATE admin.operator_recovery SET notice_ref={literal(notice)},notice_at=now() WHERE id={recovery};")
        print("SELECT pg_advisory_xact_lock(7412631085432);")
        print("INSERT INTO admin.audit(operator_name,action,detail,actor_id,outcome) "
              f"SELECT name,'operator.recovery.notice',{recovery},id,'recorded' FROM recovery_target;")
        finish()
        return
    password = document["PasswordHash"]
    secret = document["Secret"]
    enrollment = document["VerifiedEnrollmentRef"]
    if not 1 <= len(enrollment) <= 100:
        raise SystemExit("New verified factor enrollment required.")
    validate_factor(password, secret)
    print("SELECT count(*)=1 AS eligible FROM recovery_target WHERE notice_ref IS NOT NULL "
          "AND notice_at<=now()-interval '24 hours' \\gset")
    print("\\if :eligible")
    print("UPDATE admin.operator_factor f SET "
          f"password_hash={literal(password)},totp_secret={literal(secret)} FROM recovery_target t WHERE f.operator_id=t.id;")
    print("UPDATE admin.operator_account o SET version=gen_random_uuid(),state='active' FROM recovery_target t WHERE o.id=t.id;")
    print("UPDATE admin.session s SET revoked=now() FROM recovery_target t WHERE s.operator_id=t.id AND s.revoked IS NULL;")
    print("DELETE FROM admin.last_factor f USING recovery_target t WHERE f.operator_name=t.name;")
    print(f"UPDATE admin.operator_recovery SET activated=now() WHERE id={recovery};")
    print("SELECT pg_advisory_xact_lock(7412631085432);")
    print("INSERT INTO admin.audit(operator_name,action,detail,actor_id,outcome) "
          f"SELECT name,'operator.recovery.activate',{literal(enrollment)},id,'recorded' FROM recovery_target;")
    finish()


if __name__ == "__main__":
    main()
