# Local Stack & Companion Product Commands

Sankrav Identity runs completely independently of Retail and Garage, with its own isolated PostgreSQL instance, Mailpit mail sink, and database-backed SMS simulator.

## Standalone Identity (no product running)

```sh
bash scripts/dev/attach-product-stack.sh standalone
curl -fsS http://127.0.0.1:5100/health/ready
curl -fsS http://127.0.0.1:5101/health/ready
curl -fsS http://127.0.0.1:5100/.well-known/openid-configuration
```

## Identity + Garage only (Retail stopped)

```sh
bash scripts/dev/attach-product-stack.sh garage
```

Seeded Garage client registrations (`garage-web-local`, `garage-native-local`) use deterministic local redirects (`https://garage.sankrav.test/...`). Retail does not need to run.

## Identity + Retail only (Garage stopped)

```sh
bash scripts/dev/attach-product-stack.sh retail
```

Seeded Retail client registrations (`retail-web-local`, `retail-native-local`) use deterministic local redirects (`https://retail.sankrav.test/...`). Garage does not need to run. In Phase 1, `Sankrav.Retail/scripts/dev/start-registration-stack.sh` is left untouched; integrating it is Phase 2 work.

## Drop and recreate clean database

```sh
bash scripts/dev/drop-recreate-db.sh
```
