<div align="center">

# SSH Honeypot and SOC Dashboard

A Cowrie SSH honeypot that records attacker sessions, enriches them, and shows them in a live dashboard.

[![Last commit](https://img.shields.io/github/last-commit/venkatvellapalem/ssh-honeypot?style=flat-square&color=2463EB)](https://github.com/venkatvellapalem/ssh-honeypot/commits/main)

![Cowrie](https://img.shields.io/badge/Cowrie-5B4636?style=flat-square) ![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white) ![Streamlit](https://img.shields.io/badge/Streamlit-D93A3A?style=flat-square&logo=streamlit&logoColor=white) ![Plotly](https://img.shields.io/badge/Plotly-3F4F75?style=flat-square&logo=plotly&logoColor=white) ![SQLite](https://img.shields.io/badge/SQLite-0F5E8C?style=flat-square&logo=sqlite&logoColor=white) ![Docker](https://img.shields.io/badge/Docker-1D7FC4?style=flat-square&logo=docker&logoColor=white) ![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-A3341F?style=flat-square)

<a href="#deployment"><img src="https://img.shields.io/badge/Deployment-2463EB?style=for-the-badge" alt="Deployment" height="28"></a>
<a href="docs/student_lab_guide.md"><img src="https://img.shields.io/badge/Student%20lab%20guide-14243D?style=for-the-badge" alt="Student lab guide" height="28"></a>

</div>

## Features

- Cowrie SSH emulation with structured event logs.
- SQLite storage and event ingestion.
- IP reputation and geolocation enrichment, including AbuseIPDB integration.
- Rule-based MITRE ATT&CK classification.
- Streamlit views for session review, activity visualization, and evidence export.

## Architecture

```mermaid
flowchart LR
  A["Attacker"] --> C["Cowrie SSH honeypot"]
  C --> L["Event logs"]
  L --> P["Ingestion and enrichment"]
  P --> D[("SQLite")]
  D --> S["Streamlit dashboard"]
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

The dashboard uses port `8501`. Set `EXCLUDED_IPS` to hide your own public addresses from it. The optional AWS script reads your security group, subnet, and Elastic IP from `AWS_*` environment variables, listed at the top of [`aws_deploy.py`](scripts/aws_deploy.py). Cloud deployments also require suitable firewall rules and access controls.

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
