# SSH Honeypot and SOC Dashboard

A containerized Cowrie honeypot with a Python ingestion pipeline and Streamlit dashboard for defensive security labs. The project collects SSH session telemetry, enriches source addresses, and maps observed activity to MITRE ATT&CK techniques.

## Features

- Cowrie SSH emulation with structured event logs.
- SQLite storage and event ingestion.
- IP reputation and geolocation enrichment, including AbuseIPDB integration.
- Rule-based MITRE ATT&CK classification.
- Streamlit views for session review, activity visualization, and evidence export.

## Architecture

```text
Cowrie SSH honeypot
    -> Shared event logs
    -> Python ingestion and enrichment
    -> SQLite event database
    -> Streamlit SOC dashboard
```

## Deployment

Use a dedicated Linux lab host with Docker and Docker Compose. Review the [student lab guide](docs/student_lab_guide.md), [environment template](.env.example), and [Compose configuration](docker-compose.yml) before deployment.

```bash
git clone https://github.com/venkatvellapalem/ssh-honeypot.git
cd ssh-honeypot
```

The host setup script changes the management SSH port to `22222` and installs Docker. Review it before running:

```bash
sudo bash scripts/setup_host.sh
```

Keep the current connection open and verify management access from a second terminal before proceeding. Restrict management SSH and dashboard access to trusted addresses.

After reviewing environment settings and network exposure, deploy with:

```bash
./deploy.sh
```

The dashboard uses port `8501`. Cloud deployments also require suitable firewall rules and access controls.

## Repository guide

| Path | Purpose |
| --- | --- |
| `config/` | Cowrie configuration and lab accounts |
| `src/` | Dashboard, database, ingestion, enrichment, and mapping |
| `scripts/` | Host setup and optional AWS deployment tooling |
| `docs/` | Student lab documentation |
| `docker-compose.yml` | Container orchestration |

## Stop the lab

```bash
docker compose down
```

Stop or terminate any cloud instance separately to end compute charges. Reputation services have their own credentials and usage limits. Technique mappings are rule-based classifications and require analyst review.
