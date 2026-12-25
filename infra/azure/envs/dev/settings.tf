# The apps' own settings are in deploy/k3s. Only what the vault and the database need to know is here.
locals {
  # Same secret names as IntelliBill's vault. Each one is also the file name inside the Worker mount.
  smtp_secrets = {
    host     = "dotplus-smtp-host"
    username = "dotplus-smtp-username"
    password = "dotplus-smtp-password"
    from     = "dotplus-smtp-from-email"
  }
  smtp_secret_names     = values(local.smtp_secrets)
  telemetry_secret_name = "otlp-headers"

  # Each PostgreSQL role is linked to the Azure identity that uses it, so none has a password.
  database_logins = {
    admin         = "identity_admin_runtime"
    host          = "identity_host_runtime"
    migrator      = "identity_deployer"
    operator-auth = "identity_operator_auth"
    publisher     = "identity_publisher"
    worker        = "identity_worker_runtime"
  }
}
