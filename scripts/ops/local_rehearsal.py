"""Guided local maintenance. Only read the source. Every write targets a fresh, isolated cluster."""
from contextlib import ExitStack
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
DB = "sankrav_identity"
PROJECTS = {"sankrav-identity", "guided-local", "guided-lab"}
INFO = "SELECT max(\"MigrationId\") FROM public.\"__EFMigrationsHistory\";"
# Compare durable state before any restored service has booted. Runtime heartbeats are intentionally excluded.
CHECK = r"""
SET TIME ZONE 'UTC';
SELECT format('SELECT %L,count(*),coalesce(sum(hashtextextended(to_jsonb(t)::text,1)),0) FROM %I.%I t',
              schemaname||'.'||tablename,schemaname,tablename)
FROM pg_tables WHERE (schemaname='admin' AND tablename IN
 ('operator_account','operator_factor','operator_invitation','audit','operator_proposal','operator_recovery','case_custody_log'))
 OR (schemaname='public' AND tablename IN ('DataProtectionKeys','AspNetUsers','identity_cases',
 'identity_case_evidence','identity_session_tombstones','identity_client_registrations','identity_workload_directory',
 'identity_case_decisions','identity_case_authorizations','identity_registration_drafts','identity_effective_credentials',
 'identity_product_stream_counters','identity_feature_switches'))
ORDER BY schemaname,tablename
\gexec
"""


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _run(*argv, data=b"", extra=None, timeout=120):
    env = dict(os.environ, **(extra or {}))
    result = subprocess.run(argv, cwd=ROOT, input=data, capture_output=True, timeout=timeout, env=env)
    if result.returncode:
        # Do not expose SQL, credentials or application logs via diagnostics.
        raise RuntimeError("Local rehearsal command failed. Check Docker and the selected installation.")
    return result.stdout


def _docker(*args, **kwargs):
    return _run("docker", *args, **kwargs)


def _check(folder, password):
    _require(folder.is_absolute() and folder.is_dir() and not folder.is_symlink()
             and folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077,
             "Choose an existing private output directory.")
    _require(len(password) >= 20 and not any(c in password for c in "\x00\r\n"), "Use a passphrase of at least 20 characters.")


def _installation(project):
    _require(project in PROJECTS, "Unsupported local installation.")
    services = {}
    for name in ("postgres", "host", "worker"):
        ids = _docker("ps", "-q", "--no-trunc", "--filter", "label=com.docker.compose.project=" + project,
                      "--filter", "label=com.docker.compose.service=identity-" + name,
                      "--filter", "label=com.docker.compose.oneoff=False").decode().split()
        count = 2 if project == "guided-lab" and name != "postgres" else 1
        _require(len(ids) == count and all(re.fullmatch("[a-f0-9]{64}", i) for i in ids),
                 "Missing or ambiguous Identity services.")
        if name != "postgres":
            for cid in ids:
                _require(_docker("exec", cid, "printenv", "ASPNETCORE_ENVIRONMENT").strip() == b"Local",
                         "Only a Local installation can be rehearsed.")
        services[name] = ids[0]
    return services


def _backup(pg, folder, password):
    # A distinct directory per operation prevents collisions and existing output symlinks.
    output = Path(tempfile.mkdtemp(prefix="identity-backup-", dir=folder))
    try:
        name = _run("bash", str(ROOT / "scripts/ops/backup.sh"), str(output), timeout=600,
                    extra={"IDENTITY_PG_CONTAINER": pg, "IDENTITY_BACKUP_PASSPHRASE": password})
        path = Path(os.fsdecode(name.rstrip(b"\n")))
        _require(path.parent == output and path.is_file() and not path.is_symlink(), "Backup creation failed.")
        _verify(path, password)
        return path
    except Exception:
        shutil.rmtree(output)
        raise


def backup(project: str, folder: Path, passphrase: str) -> Path:
    _check(folder, passphrase)
    return _backup(_installation(project)["postgres"], folder, passphrase)


def _verify(path, password):
    tag = Path(str(path) + ".hmac")
    _require(not tag.is_symlink() and not path.is_symlink(), "Invalid backup location.")
    parts = tag.read_text(encoding="ascii").strip().split(":")
    _require(len(parts) == 4 and parts[:2] == ["v2", "200000"] and len(parts[2]) == 32, "Invalid backup descriptor.")
    key = hashlib.pbkdf2_hmac("sha256", password.encode() + b":mac-v2", bytes.fromhex(parts[2]), 200000)
    digest = hmac.new(key, bytes.fromhex(parts[2]), "sha256")
    with path.open("rb") as encrypted:
        for block in iter(lambda: encrypted.read(65536), b""):
            digest.update(block)
    _require(hmac.compare_digest(digest.hexdigest(), parts[3]), "Backup integrity check failed.")


def _seal(key, plaintext):
    # Independent key-store envelope, never stored alongside the database backup.
    salt = secrets.token_bytes(16)
    payload = _run("openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-salt",
                   "-pass", "env:KEY_PASSWORD", extra={"KEY_PASSWORD": key}, data=plaintext)
    secret = hashlib.pbkdf2_hmac("sha256", key.encode() + b":key-archive-v1", salt, 200000)
    return salt + hmac.digest(secret, salt + payload, "sha256") + payload


def _unseal(key, envelope):
    salt, tag, payload = envelope[:16], envelope[16:48], envelope[48:]
    secret = hashlib.pbkdf2_hmac("sha256", key.encode() + b":key-archive-v1", salt, 200000)
    _require(hmac.compare_digest(tag, hmac.digest(secret, salt + payload, "sha256")), "Key archive integrity check failed.")
    return _run("openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-pass", "env:KEY_PASSWORD",
                extra={"KEY_PASSWORD": key}, data=payload)


def _key_copy(cid, kind, password):
    path = f"/{kind}-secrets/{kind}-secrets.json"
    material = _docker("exec", cid, "cat", path)
    _require(isinstance(json.loads(material), dict), "Invalid local key store.")
    return _seal(password, material)


def _sql(pg, query, user="postgres"):
    return _docker("exec", "-i", pg, "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", DB,
                   data=query.encode())


def _wait(check, expected, label):
    for _ in range(60):
        try:
            if check().strip() == expected:
                return
        except RuntimeError:
            pass
        time.sleep(0.5)
    raise RuntimeError("Isolated verification failed at " + label)


def _image(cid):
    image = _docker("inspect", "--format", "{{.Image}}", cid).decode().strip()
    _require(re.fullmatch("sha256:[a-f0-9]{64}", image), "Local service image unavailable.")
    return image


def _start(stack, network, image, args, *, command=(), env=None):
    # Register cleanup only for IDs returned by our own create call, never by a pre-existing name.
    cid = _docker("create", "--pull", "never", "--network", network, "--log-driver", "none", *args,
                  image, *command, extra=env).decode().strip()
    _require(re.fullmatch("[a-f0-9]{64}", cid), "Could not create a temporary service.")
    stack.callback(_docker, "rm", "-f", "-v", cid)
    _docker("start", cid)
    return cid


def _postgres(stack, network, image, password):
    pg = _start(stack, network, image,
                ["--network-alias", "db", "--tmpfs", "/var/lib/postgresql/data:rw,nosuid,nodev",
                 "-e", "POSTGRES_DB=" + DB, "-e", "POSTGRES_PASSWORD"],
                env={"POSTGRES_PASSWORD": secrets.token_hex(32)})
    _wait(lambda: _docker("exec", pg, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres"), b"", "temporary database")
    variables = "".join(f"\\set {role}_password {password}\n" for role in ("deployer", "worker", "host", "ops"))
    _sql(pg, variables + (ROOT / "scripts/db/bootstrap-roles.sql").read_text())
    _sql(pg, "\n".join("CREATE ROLE " + role + " NOLOGIN NOINHERIT;" for role in (
        "identity_admin_runtime", "identity_operator_auth", "identity_publisher", "identity_case_custody", "identity_enrollment")))
    return pg


def _import(pg, path, password):
    _verify(path, password)
    command = ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000",
               "-pass", "env:DB_PASSWORD", "-in", str(path)]
    with subprocess.Popen(command, env=dict(os.environ, DB_PASSWORD=password),
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as decode:
        try:
            loaded = subprocess.run(["docker", "exec", "-i", pg, "psql", "-Xq", "-U", "postgres",
                                     "-v", "ON_ERROR_STOP=1", "-d", DB], stdin=decode.stdout, timeout=600,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            decode.stdout.close()
        _require(decode.wait(timeout=10) == 0 and loaded.returncode == 0, "Restoring the isolated database failed.")
    _sql(pg, (ROOT / "scripts/db/post-migration-grants.sql").read_text(), "identity_deployer")


def _probe(cid, kind, path):
    port = "8080" if kind == "host" else "8081"
    return _docker("exec", cid, "curl", "--max-time", "5", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                   "http://127.0.0.1:" + port + path)


class _Rehearsal:
    def __init__(self, stack, source, key_password):
        self.stack = stack
        self.key_password = key_password
        self.images = {name: _image(cid) for name, cid in source.items()}
        self.keys = {name: _key_copy(source[name], name, key_password) for name in ("host", "worker")}
        self.migration = _sql(source["postgres"], INFO).decode().strip()
        _require(re.fullmatch("[A-Za-z0-9_]{1,128}", self.migration), "Unexpected migration identifier.")
        self.password = secrets.token_hex(32)
        self.issuer = _docker("exec", source["host"], "printenv", "IdentityPlatform__IssuerUri").decode().strip()
        _require(self.issuer in ("https://accounts.sankrav.test:8443", "https://accounts-lab.sankrav.test:18443"),
                 "Unexpected local issuer.")
        self.host_options = []
        for purpose in ("Signing", "Encryption", "DataProtection"):
            setting = "SecretStore__Active" + purpose + "KeyId"
            value = _docker("exec", source["host"], "printenv", setting).decode().strip()
            _require(re.fullmatch("[A-Za-z0-9_-]{1,64}", value), "Unexpected local key ID.")
            self.host_options.extend(["-e", setting + "=" + value])
        self.network = "identity-rehearsal-" + secrets.token_hex(16)
        net_id = _docker("network", "create", "--internal", self.network).decode().strip()
        _require(re.fullmatch("[a-f0-9]{64}", net_id), "Could not create the isolated network.")
        stack.callback(_docker, "network", "rm", net_id)
        self.pg = _postgres(stack, self.network, self.images["postgres"], self.password)

    def boot(self, name, failed=False):
        kind = name.capitalize()
        migration = "20991231235959_UnappliedMigration" if failed else self.migration
        connection = f"Host=db;Database={DB};Username=identity_{name}_runtime;Password={self.password}"
        cid = _start(self.stack, self.network, self.images[name], [
            "--tmpfs", "/private:size=8m,uid=1654,gid=1654,mode=0700,noexec,nosuid,nodev",
            "--entrypoint", "sh", "-e", "ASPNETCORE_ENVIRONMENT=Local", "-e", "ConnectionStrings__IdentityDb",
            "-e", "IdentityPlatform__DatabaseSslMode=Prefer", "-e", "IdentityPlatform__ExpectedMigrationId=" + migration,
            "-e", "IdentityPlatform__IssuerUri=" + self.issuer,
            *(self.host_options if name == "host" else []),
            "-e", "SecretStore__Provider=LocalFile", "-e", "SecretStore__LocalStorePath=/private/store.json",
            "-e", "Delivery__ForwardToExternalSinks=false", "-e", "IdentityPlatform__ExposeInternalEndpoints=false",
        ], command=["-ec", "until [ -s /private/store.json ]; do sleep .1; done; exec dotnet /app/Sankrav.Identity." + kind + ".dll"],
                     env={"ConnectionStrings__IdentityDb": connection})
        _docker("exec", "-i", cid, "sh", "-ec", "umask 077; cat >/private/sealed; mv /private/sealed /private/store.json",
                data=_unseal(self.key_password, self.keys[name]))
        _wait(lambda: _probe(cid, name, "/health/ready"), b"503" if failed else b"200", name + " readiness")
        _require(_probe(cid, name, "/health/live") == b"200", "Isolated service liveness failed.")
        return cid

    def canary(self, host):
        def verify(mode, payload):
            return _docker("exec", host, "dotnet", "/app/Sankrav.Identity.Host.dll",
                           "verify-keyring", mode, payload).decode().splitlines()[-1]
        value = secrets.token_hex(16)
        _require(verify("unprotect", verify("protect", value)) == value, "Restored key ring could not be reopened.")

    def rollback(self, host, worker):
        _sql(self.pg, """
            ALTER TABLE public.identity_feature_switches ADD COLUMN rehearsal_note varchar(120);
            INSERT INTO public."__EFMigrationsHistory" ("MigrationId","ProductVersion")
            VALUES ('20990101000001_ForwardCompatibleRehearsal','11.0.1');
            """, "identity_deployer")
        time.sleep(6)
        for name, cid in (("host", host), ("worker", worker)):
            _require(_probe(cid, name, "/health/ready") == b"200", "Existing release failed the additive migration.")
            self.boot(name, failed=True)
            fresh = self.boot(name)
            if name == "host":
                discovery = _docker("exec", fresh, "curl", "-fsS", "http://127.0.0.1:8080/.well-known/openid-configuration")
                _require(json.loads(discovery)["issuer"] == self.issuer, "Discovery mismatch.")


def _exercise(project, folder, password, key_password, test_rollback):
    _check(folder, password)
    _check(folder, key_password)
    _require(password != key_password, "Use independent passphrases.")
    source = _installation(project)
    pg = source["postgres"]
    summary = _sql(pg, CHECK)
    with ExitStack() as stack:
        output = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=folder))) if test_rollback else folder
        path = _backup(pg, output, password)
        trial = _Rehearsal(stack, source, key_password)
        _import(trial.pg, path, password)
        _require(_sql(trial.pg, CHECK) == summary and _sql(trial.pg, INFO).decode().strip() == trial.migration,
                 "Snapshot changed. Retry during a quiet period.")
        host = trial.boot("host")
        worker = trial.boot("worker")
        trial.canary(host)
        if test_rollback:
            trial.rollback(host, worker)


def restore(project: str, folder: Path, passphrase: str, key_passphrase: str) -> None:
    _exercise(project, folder, passphrase, key_passphrase, False)


def rollback(project: str, folder: Path) -> None:
    _exercise(project, folder, secrets.token_hex(32), secrets.token_hex(32), True)
