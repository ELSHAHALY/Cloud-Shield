<div align="center">

# CloudShield

**Automated DevSecOps and Cloud Incident Response (SOAR) Platform on AWS**

DEPI AWS Cloud Security Capstone · Fall 2026

![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900?logo=amazonwebservices&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-%E2%89%A51.10-7B42BC?logo=terraform&logoColor=white)
![Python](https://img.shields.io/badge/Python-SOAR-3776AB?logo=python&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-24-339933?logo=nodedotjs&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![GitHub Actions](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)

</div>

---

## Table of contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Key capabilities](#key-capabilities)
- [Technology stack](#technology-stack)
- [Repository structure](#repository-structure)
- [Getting started](#getting-started)
- [Local development](#local-development)
- [Testing and verification](#testing-and-verification)
- [Measuring MTTC](#measuring-mttc)
- [Cost estimates](#cost-estimates)
- [Design decisions and known limitations](#design-decisions-and-known-limitations)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [Team](#team)

---

## Overview

CloudShield protects a multi-tenant document API on AWS with two complementary defensive loops:

| Loop | What it does |
|---|---|
| **Shift-left (prevention)** | A GitHub Actions pipeline with six security gates (secrets, SAST, SCA, IaC, container image, DAST) plus `soar` and `app` correctness gates. Insecure code, dependencies, infrastructure and images are stopped before they reach `main`. |
| **Shift-right (response)** | GuardDuty → EventBridge → Step Functions (`cs-ir-router`) → Lambda playbooks. Incidents are contained automatically and forensic evidence is captured afterwards. Containment is automated; eradication remains human-approved. |

**Target:** contain an incident in under **60 seconds** (Mean Time to Contain, defined in [ADR-0002 §3](docs/adr/0002-module-map-and-scaffold-strategy.md)).

> [!NOTE]
> MTTC has not yet been measured on AWS, because the infrastructure has not been applied yet. See [Measuring MTTC](#measuring-mttc).

**Deployment profile:** Region `us-east-1` · `PROJECT_NAME=cloudshield` · single-account build ([ADR-0001](docs/adr/0001-single-account-first.md)) · module map and feature flags ([ADR-0002](docs/adr/0002-module-map-and-scaffold-strategy.md)).

> [!TIP]
> **New to the project?** Start with the [project handoff guide](docs/HANDOFF.md).

---

## Architecture

```mermaid
flowchart LR
    subgraph SL["Shift-left: CI/CD"]
        DEV[Developer PR] --> GATES["Security gates<br/>secrets · SAST · SCA · IaC · image · DAST"]
        GATES --> MAIN[main branch]
    end

    subgraph APP["Protected workload"]
        USER[Users] --> EDGE["CloudFront + WAF<br/>API Gateway + Cognito"]
        EDGE --> API["docs-api on ECS Fargate"]
        API --> DATA[("DynamoDB + S3<br/>KMS-encrypted")]
    end

    subgraph SR["Shift-right: SOAR"]
        GD[GuardDuty] --> EB[EventBridge]
        EB --> SFN["Step Functions<br/>cs-ir-router"]
        SFN --> GUARD{Safety guard}
        GUARD -->|allowed| PB["Playbooks<br/>PB-01 … PB-05"]
        GUARD -->|refused| SNS[SNS / ChatOps]
        PB --> EVID[("Evidence bucket<br/>Object Lock")]
        PB --> SNS
    end

    MAIN -. deploys .-> APP
    APP -. telemetry .-> GD
```

### Trust boundaries

| Boundary | Zone | Implemented in |
|---|---|---|
| TB0 | Internet (untrusted): users, adversaries | — |
| TB1 | AWS edge (semi-trusted): WAF, CloudFront, API Gateway, Cognito | `edge` (behind `enable_edge`), `identity` · [ADR-0004](docs/adr/0004-edge-identity-waf.md) |
| TB2 | VPC private subnets (trusted compute): docs-api task, report-worker EC2 | `network`, `compute` |
| TB3 | AWS data plane (data at rest): DynamoDB, S3 documents | `data` |
| TB4 | Supply chain: npm registry, GitHub repository and Actions, ECR | `.github/`, `compute` (ECR) |
| TB5 | Security zone (highest trust): SOAR and evidence | `soar`, `log-archive`, `detection` |

---

## Key capabilities

### Automated response playbooks

| Playbook | Trigger | Containment action |
|---|---|---|
| **PB-01** EC2 isolation | Compromised instance, credential exfiltration | Quarantine security group, deny-all NACL entries (cuts established connections, [ADR-0003](docs/adr/0003-pb01-nacl-quarantine.md)), role session revocation, EBS snapshot |
| **PB-02** IAM key revocation | Leaked or abused access key | Revoke sessions and deactivate the key, with read-back verification |
| **PB-03** S3 exposure | Public bucket exposure | Restore Block Public Access and capture evidence |
| **PB-04** ECS task containment | Runtime threat in a Fargate task | Contain the in-scope service task ([ADR-0005](docs/adr/0005-pb04-pb05-edge-and-ecs-containment.md)) |
| **PB-05** WAF IP block | Edge abuse corroborated by the WAF rate rule | Time-limited IP block with automatic expiry and a never-block list |

### Safety by design

- **Fail-closed router:** a playbook runs only when the safety guard returns a boolean `allowed == true`, and acts only when `dry_run == false`.
- **Scope enforcement:** every playbook re-checks the scope tag against live resource state; tags embedded in a finding are never trusted.
- **Dry-run by default:** nothing changes in the account until an operator turns dry-run off.
- **Least privilege:** SOAR can attach IAM policies only to principals carrying the `soar-target-boundary`.
- **Tamper-evident evidence:** optional GOVERNANCE-mode Object Lock on the evidence bucket.

### Application and SOC

- Contract-first REST API (OpenAPI) with tenant isolation, an audit trail and a decoy route.
- React SPA with a customer portal, a SecOps SOC dashboard and a regional GRC hub (EG / EU / SA).
- IR reports with MITRE ATT&CK triage, impact analysis and remediation snippets.

---

## Technology stack

| Layer | Technologies |
|---|---|
| Infrastructure as Code | Terraform ≥ 1.10 (CI uses 1.16.5), S3 remote state with native locking, `terraform test` |
| Cloud | AWS VPC, ECS Fargate, EC2, ECR, DynamoDB, S3, KMS, Cognito, API Gateway, CloudFront, WAF, Lambda, Step Functions, EventBridge, SNS, GuardDuty, CloudTrail, Config, Athena, Glue |
| Application | Node.js 24, Express 5, TypeScript, React 19 |
| SOAR | Python, pytest, ruff |
| CI/CD and security | GitHub Actions with OIDC, gitleaks, Semgrep, Trivy, Checkov, hadolint, OWASP ZAP, pre-commit |
| Local stack | Docker Compose, moto, a development-only identity provider |

---

## Repository structure

```text
.github/
  workflows/ci.yml          8 gate jobs (6 security + soar + app), optional app-smoke, terraform plan via OIDC
  CODEOWNERS · pull_request_template.md
infra/terraform/
  bootstrap/                one-time: state bucket, GitHub OIDC + plan role, budget, guardrails
  modules/                  one module per trust boundary
    network/       TB2      VPC 10.20.0.0/16, 4 subnet tiers, NAT, gateway endpoints, flow logs, security groups
    compute/       TB4+TB2  ECR (immutable, scan-on-push), ECS cluster, roles; [flag] NLB + Fargate, EC2 worker
    data/          TB3      DynamoDB documents + audit (conditional writes, stream, PITR), documents bucket, KMS
    log-archive/   TB5      KMS-encrypted log archive
    soar/          TB5      SNS, incidents table, evidence bucket, dry-run switch, GuardDuty rule;
                            [flag] guard, PB-01..05, cs-ir-router, PB-05 edge bus + harvester, ChatOps notifier
    identity/      TB1      Cognito user pool (TOTP MFA, immutable tenant claim), SPA client, 4 groups
    edge/          TB1      [flag] CloudFront + SPA bucket, WAF (CloudFront + regional), REST API + VPC Link
    detection/     TB5      GuardDuty, CloudTrail, Config, Athena/Glue
    lab-targets/   TB5      [flag] scenario B/C targets: honeytoken IAM user, lab exposure bucket
    */tests/                offline `terraform test` suites (mocked AWS provider)
  environments/dev/         composes the modules
app/
  openapi.yaml              contract-first API specification
  docs-api/                 Express 5 / TypeScript API: auth, documents, audit, decoy, SOC, GRC
  spa/                      React SPA: customer portal, SOC dashboard, GRC hub
  grc/                      GRC rules as data (EG / EU / SA), DPA and SLA templates
  local-dev/                development only: local IdP, moto seed, smoke checks
soar/                       safety guard, playbooks, attack simulations, IR report tooling
detection/                  Athena threat-hunting queries
attack-sim/                 safety rules for attack simulations
scripts/                    gate self-test and full local verification
docs/                       ADRs, runbooks, reports, handoff guide
docker-compose.local.yml    local stack (http://localhost:3000)
```

### Feature flags

Resources that depend on built artifacts are fully defined but **disabled by default** until the artifact exists (ADR-0002 §2). All variables live in `environments/dev`.

| Variable | Default | Enabling it creates |
|---|---|---|
| `container_image` | `null` | Internal NLB, task definition and Fargate service. The image **must** be digest-pinned (`…@sha256:`). |
| `enable_report_worker` | `false` | EC2 forensic target carrying the SOAR scope tag |
| `soar_playbook_package` | `null` | Safety guard, PB-01/02/03 Lambdas and the `cs-ir-router` state machine. Until set, GuardDuty findings go **directly to SNS email**. PB-04, PB-05 and the notifier also require it. |
| `soar_dry_run` | `true` | When `false`, playbooks take real action |
| `evidence_object_lock_days` | `0` | GOVERNANCE Object Lock on the evidence bucket for N days. See the warning below. |
| `enable_edge` | `false` | CloudFront, WAFs (≈ US$20/month), SPA bucket and WAF logging; the REST API when `container_image` is set; **PB-05** when the playbook package is set. **Requires `aws_region = us-east-1`** ([ADR-0004](docs/adr/0004-edge-identity-waf.md)). |
| `soar_scope_app_service` | `false` | SOAR scope tag on the docs-api ECS service. **PB-04** also needs a container image and `guardduty_runtime_monitoring = true` (paid) ([ADR-0005](docs/adr/0005-pb04-pb05-edge-and-ecs-containment.md)). |
| `chatops_webhook_param_name` | `""` | ChatOps notifier on the incidents topic. Reference an SSM SecureString encrypted with the SOAR key ([runbook](docs/runbooks/chatops-setup.md)); the URL never enters Terraform. |
| `allow_worker_lab_scan` | `false` | **Lab only:** worker egress to all VPC ports, for scenario A |
| `enable_decoy_route` | `false` | Unauthenticated `ANY /api/admin` and `/api/admin/{proxy+}` routed to the docs-api decoy (static 403 + audit). Requires `enable_edge` and `container_image`. |
| `enable_decoy_publisher` | `false` | Publishes decoy hits as `CloudShield:IPAddress/DecoyRouteHit` to the edge bus; SOAR records and **notifies, never blocks**. Requires `enable_edge`, `container_image` and `soar_playbook_package`. |

> [!WARNING]
> Set `evidence_object_lock_days` **before the first apply**: Object Lock can only be configured when the bucket is created, and locked versions block teardown for N days. Changing it later is expected to **replace the evidence bucket and delete its contents**. Confirm with `terraform plan` that `module.soar.aws_s3_bucket.evidence` is not being replaced.

---

## Getting started

### Prerequisites

- Terraform ≥ 1.10 (CI uses 1.16.5)
- AWS CLI v2
- Docker
- gitleaks, Semgrep, Trivy and Checkov

Install the pre-commit hooks (gitleaks and `terraform fmt` on every commit):

```bash
pip install pre-commit && pre-commit install
```

### 1. Bootstrap the AWS account (one time, platform owner)

```bash
aws sts get-caller-identity                    # confirm you are in the correct account

cd infra/terraform/bootstrap
cp terraform.tfvars.example terraform.tfvars   # set the team's email addresses
terraform init
terraform apply
terraform output                               # record state_bucket, state_kms_key_arn, gha_plan_role_arn
```

`bootstrap/` uses **local** state on purpose, because it creates the remote-state bucket itself. Back up its `terraform.tfstate` somewhere private; `.gitignore` already prevents it from being committed.

Confirm the AWS Budgets subscription emails, or budget alerts will not be delivered.

### 2. Deploy the dev environment

```bash
cd ../environments/dev
cp backend.hcl.example backend.hcl             # paste the bucket and KMS ARN from step 1
cp terraform.tfvars.example terraform.tfvars   # add analyst email addresses
terraform init -backend-config=backend.hcl
terraform plan -out=tfplan
terraform apply tfplan
```

With every flag at its default, this creates the network, log archive, ECR repository, an empty ECS cluster, data tables and bucket, the Cognito user pool, the SOAR baseline and the detection baseline (GuardDuty, multi-region CloudTrail with S3 data events, AWS Config with two rules, an Athena workgroup and the Glue catalog). **No** service, EC2 instance, Lambda function or state machine is created.

> [!IMPORTANT]
> `modules/detection` manages the GuardDuty detector (`manage_guardduty_detector = true`). A region can hold only one detector: if the account already has one, import it or set the flag to `false` before the first apply ([details](detection/README.md#guardduty-one-detector-per-region)). Do not run `aws guardduty create-detector` beforehand, or `terraform apply` will fail.

Destroy the environment when not in use (leave `bootstrap/` in place; it costs cents):

```bash
terraform destroy
```

### 3. Configure GitHub (repository admin)

1. **Collaborators:** invite team members with **Write** access, otherwise CODEOWNERS ignores their entries.
2. **Settings → Secrets and variables → Actions → Variables.** No secrets are required, because CI authenticates through OIDC.

   | Variable | Value |
   |---|---|
   | `AWS_PLAN_ROLE_ARN` | `gha_plan_role_arn` output |
   | `TF_STATE_BUCKET` | `state_bucket` output |
   | `TF_STATE_KMS_KEY_ARN` | `state_kms_key_arn` output |
   | `AWS_REGION` | `us-east-1` |
   | `ENFORCE_GATES` | leave **unset** initially, then set to `true` |
   | `STAGING_URL` | set once the app is deployed; enables the DAST gate |

3. **Settings → Branches → add a protection rule for `main`:**
   - Require a pull request with **2 approvals** and **Code Owner review**. A CODEOWNERS line with several owners needs approval from only *one* of them; the second approval makes the review two-person.
   - Require these status checks: `gate: secrets (gitleaks)`, `gate: sast (semgrep)`, `gate: sca (trivy fs)`, `gate: iac (terraform + checkov)`, `gate: soar (ruff + pytest)`, `gate: app (lint + typecheck + test + build)`, `gate: image (trivy image + sbom)`.
   - Block force pushes and deletions, and include administrators.
   - Enable protection only **after** the open PR stack is merged; see [final-merge-and-cutover.md](docs/runbooks/final-merge-and-cutover.md).

### Gate enforcement

Security gates start in **fail-open** mode: findings appear as warnings and in the job summary but do not block merges. Set `ENFORCE_GATES=true` **no later than the end of Sprint 1**; from then on any finding fails the job (FR-5).

The following checks always hard-fail: `terraform fmt`, `terraform validate` (every root and module), `terraform test`, `gate: soar` and `gate: app`.

---

## Local development

No AWS account is required. moto emulates DynamoDB, S3, EventBridge and SSM, and a development-only identity provider replaces Cognito ([runbook](docs/runbooks/local-dev.md)).

```bash
make local-up       # build and start moto, local-idp, seed, docs-api and the SPA
make local-smoke    # health, tenant isolation, decoy → audit + bus, scenario C chain check
make local-down
```

Open <http://localhost:3000> and pick one of the seeded demo users. There is no password or MFA; this screen never exists in a deployed build.

| User | Tenant | Role | What to try |
|---|---|---|---|
| `alice` | Acme (EU + EG) | admin | Documents, audit trail, GRC assessment |
| `mallory` | Nile (EG) | member | Open an Acme document URL: the API answers **404**, so another tenant's data is invisible |
| `dina` | Nile (EG, CBE-regulated) | admin | **GRC hub** → download the Compliance Readiness Pack |
| `sam` | SecOps | secops-analyst | **SOC** dashboard, incident timelines, **Verify evidence** |

### Guided tour (about 5 minutes)

1. **Tenant isolation:** as `mallory`, open `http://localhost:3000/documents/0192b3c4-0000-7000-8000-00000000a001` (an Acme document). It is not found.
2. **Automated containment:** replay the stolen-EC2-credentials scenario against emulated AWS. The playbook output lists seven verified checks, including `roleSessionsRevoked: true`:

   ```bash
   cd soar && python -m pytest tests/test_sims.py -k replay_local_scenario_a_contains -s -q
   ```

3. **Chain of custody:** as `sam`, open **SOC** → incident `local-a-cred-exfil` → **Verify evidence** (*intact*), then `local-c-public-bucket` → **Verify evidence** (*BROKEN*: the seed deliberately tampers with one evidence object).

All data on the local stack is seeded; MTTC figures shown there are not measurements.

docs-api runs its **production image** with `CLOUDSHIELD_ENV=local`, which the configuration validator accepts only alongside a local emulator endpoint. The same image refuses to start in `aws` mode if any local or endpoint-override variable is set.

---

## Testing and verification

| Check | Command | Runs in |
|---|---|---|
| **Full local verification** | `make verify-all` (or `scripts/verify-all.sh soar spa` for a subset) | Locally, before pushing |
| Formatting | `make fmt` | CI `iac` job |
| Validate every root and module | `make validate` | CI `iac` job |
| Module unit tests (mocked AWS, no credentials) | `make test` | CI `iac` job |
| IaC policy | `checkov -d infra/terraform --framework terraform` | CI `iac` job |
| **Gate self-test** | `scripts/gate-selftest.sh all` | Locally, before enforcing gates |
| App lint, typecheck and OpenAPI drift | `make app-lint` | CI `app` job |
| App tests (Jest on moto, Vitest) | `make local-moto && make app-test` | CI `app` job |
| Dockerfiles | `make dockerlint` (hadolint + Checkov) | CI `app` / `iac` jobs |
| Local end-to-end | `make local-up local-smoke local-down` | CI `app-smoke` (optional) |

<details>
<summary><strong><code>make verify-all</code> requirements and exit codes</strong></summary>

Requires Terraform, Python with `soar/requirements-dev.txt`, Node 24, Docker with Compose ≥ 2.20, Checkov, gitleaks, a full clone and free ports 3000 and 5000. Semgrep, Trivy and ZAP are left to CI.

| Exit code | Meaning |
|---|---|
| `0` | All checks passed |
| `1` | A check failed |
| `2` | A prerequisite is missing |
| `3` | The working tree changed |

`VERIFY_ALLOW_SKIP=1` skips a domain whose tool is missing (result: INCOMPLETE). `NO_COLOR=1` produces plain output.

</details>

**Module tests assert the safety defaults:**

- No Lambda, state machine or service exists by default.
- Dry-run is enabled.
- GuardDuty findings go only to SNS until the router exists.
- The router records the MTTC start time (`$.time`) first, and every playbook sits behind the safety guard.
- Container images must be digest-pinned and cannot run as root.
- The worker requires IMDSv2 and carries the scope tag.

**Gate self-test seeds** (`scripts/gate-selftest.sh`) prove that each gate actually fails on bad input:

| Gate | Seeded violation |
|---|---|
| secrets | A runtime-generated fake GitHub PAT |
| sast | Express SQL built by string concatenation |
| sca | lodash 4.17.4 (CVE-2019-10744) |
| iac | SSH open to `0.0.0.0/0` |
| dockerfile | `FROM node:latest` + `USER root` (hadolint DL3007, Checkov CKV_DOCKER_7/8) |
| image | `node:14` |
| dast | A server without security headers |

> [!NOTE]
> The ZAP baseline scan is passive and does not detect SQL injection. Semgrep is the gate for the seeded SQL injection case (KPI §2.4).

---

## Measuring MTTC

MTTC is calculated as `containedAt − eventTime` on each incident record in the SOAR incidents table:

- **`eventTime`** is the EventBridge event `time`. The metric therefore measures SOAR latency and excludes GuardDuty's detection and delivery delay. GuardDuty's own `findingCreatedAt` is stored alongside it for audit.
- **`containedAt`** is the moment the state machine enters `MarkContained`. EBS snapshots and the evidence manifest run **afterwards**, so they never count against MTTC.
- **Dry-run executions** end as `WOULD_CONTAIN_DRY_RUN` and are excluded.

See ADR-0002 §3 for the full definition.

---

## Cost estimates

**Baseline (all flags at defaults):** about **US$33/month** for the NAT gateway plus about **US$5/month** for the five default KMS keys (compute, data, log archive, SOAR, Athena results), plus small log and S3 charges. Edge adds one more key when enabled, and bootstrap has its own state key.

<details>
<summary><strong>Phase D: edge, identity and advanced playbooks</strong></summary>

| Item | Approximate cost | Default |
|---|---|---|
| WAF: 2 web ACLs ($5 each) + 10 rules ($1 each) + $0.60 per million requests | **≈ $20/month** with no traffic | off (`enable_edge`) |
| CloudFront / REST API / WAF logs / edge KMS key | free tier / $3.50 per million calls / cents / $1 per month | with `enable_edge` |
| CloudWatch alarm (PB-05 harvester) | $0.10/month | with PB-05 |
| Edge bus; PB-04, PB-05, harvester, sweeper and notifier Lambdas; sighting table | free tier at lab volume | flags |
| GuardDuty Runtime Monitoring (PB-04 prerequisite) | per vCPU-hour after the trial | **off** |
| Cognito Essentials (TOTP) | free tier for lab MAU | **on** |

</details>

<details>
<summary><strong>Phase E: application, SOC and GRC (≈ $0/month on top of Phase D)</strong></summary>

| Item | Approximate cost | Default |
|---|---|---|
| IAM policies; API Gateway decoy resources | free | decoy off |
| EventBridge custom events (decoy publishing) | $1.00 per million | with `enable_decoy_publisher` |
| DynamoDB reads for SOC polling; S3 GETs for evidence; KMS requests | cents per month | with the service |
| ECR `DescribeImageScanFindings` | free | with the service |
| Local stack (moto, Apache-2.0) | $0, no LocalStack licence | local |

</details>

---

## Design decisions and known limitations

| # | Finding | Resolution |
|---|---|---|
| 1 | Terraform state location was not specified in the plan. | S3 + KMS with S3-native locking. |
| 2 | A literal deny-all NACL on the forensics subnet would also lock out the analyst. | The NACL allows intra-subnet traffic only. **Open decision:** SSM endpoints inside that subnet, or offline analysis. |
| 3 | Hive-partitioned flow logs break the documented bucket-policy pattern, silently dropping every log. | Handled in `log-archive`. |
| 4 | Open-source Checkov has no severity data, so "fail on HIGH" is not possible. | Fails on any failed check; every skip carries an inline justification. |
| 5 | Interface endpoints would cost about US$100/month. | Disabled by default. |
| 6 | Account-level S3 Block Public Access would prevent scenario C from ever firing. | Deliberately not set; every bucket blocks public access individually. |
| 7 | A single account provides weaker isolation than a dedicated security account. | Accepted ([ADR-0001](docs/adr/0001-single-account-first.md)). |
| 8 | The plan role uses `ReadOnlyAccess`. | Accepted for now; to be narrowed in Sprint 3. |
| 9 | No apply role exists yet. | Deliberate; to be added behind a GitHub Environment with required reviewers. |
| 10 | The PB-01 security-group swap does not cut established connections (security groups are stateful). | Deny-all entries on the dedicated worker-tier NACL ([ADR-0003](docs/adr/0003-pb01-nacl-quarantine.md)). Residual risk: DNS via the Resolver is not filtered (follow-up: DNS Firewall). |
| 11 | Tenant isolation is enforced in the API, not by IAM. | Accepted. Stretch goal: STS session tags with `dynamodb:LeadingKeys` (ADR-0002 §5). |
| 12 | PB-03 is scoped by bucket-name prefix, not tag, because S3 bucket actions do not reliably support tag conditions. | Accepted. The scenario C bucket must be named `cloudshield-dev-*`. |
| 13 | Synthetic GuardDuty sample findings conflict with the safety guard. | They pass only in dry-run; real MTTC comes from scenarios A–C. |
| 14 | The ZAP gate could never fail (it ran with `-I` and had no FAIL rules). | Security-header rules are now FAIL. |
| 15 | The audit table is insert-only by convention, because IAM cannot force `attribute_not_exists` on PutItem. | Mitigated: no Update or Delete permission, conditional writes, a table stream as tamper evidence, and PITR. |
| 16 | No S3 access logs on the documents and evidence buckets. | CloudTrail S3 data events on both buckets (`modules/detection/cloudtrail.tf`). Delivery not yet verified on AWS. |
| 17 | New accounts (Lambda concurrency limit 10) reject reserved concurrency. | Unreserved by default; set to 5 once `get-account-settings` shows ≥ 120. |

### Security review (8 October 2026)

A security review of commit `ea39d48` returned **PASS WITH FIXES** (10 major and 10 minor findings). All major findings were addressed in the following commit:

- **Fail-closed router:** the guard proceeds only on a boolean `allowed == true`; real action happens only on a boolean `dry_run == false`; CONTAINED is recorded only when the playbook returns `contained: true`.
- **PB-01 reachable in scenario A:** `InstanceCredentialExfiltration*` routes to PB-01, and scenario A and C finding types bypass `min_severity`.
- **No IAM escalation through SOAR:** `iam:Put*Policy` is allowed only on principals carrying `soar-target-boundary`.
- **Safe re-runs:** a finding that FAILED or ran in dry-run can be processed again when GuardDuty re-delivers it.
- **Lambda trust policy:** removed an `aws:SourceAccount` condition that Lambda does not populate.
- **KMS:** added the Step Functions log-delivery grant to the key policy.
- **Documents bucket:** now denies the SSE-S3 header.
- **Gate self-test:** now requires the seeded finding to appear in the tool output.
- **Documentation:** corrected the CODEOWNERS any-one-owner semantics and the audit table's insert-only guarantee.

---

## Documentation

| Resource | Description |
|---|---|
| [Handoff guide](docs/HANDOFF.md) | Onboarding, current state and next actions |
| [Architecture decision records](docs/adr/) | ADR-0001 to ADR-0006 |
| [Runbooks](docs/runbooks/) | Local development, live demo, ChatOps, WAF demo, SPA deployment, tenant provisioning, recovery, cutover |
| [Project reports](docs/reports/) | Charter, literature review, architecture, pipeline, application, SOAR engine, verification |
| [SOAR engine](soar/README.md) | Handler contract, safety guard rules and playbook notes |
| [Detection](detection/README.md) | GuardDuty, CloudTrail, Config and Athena hunting |

---

## Roadmap

- [ ] **Governance:** written ministry waiver for the three-person team (risk R1, rated High × High).
- [ ] **Platform:** apply `bootstrap/` and `environments/dev`, invite collaborators, configure variables and branch protection, run `scripts/gate-selftest.sh`, then set `ENFORCE_GATES=true`.
- [x] **Platform:** `edge` module: REST API Gateway + VPC Link, WAF ×2, CloudFront and the ECR push role (OIDC, `main` only, push by digest). Verify-on-apply items are listed in ADR-0004.
- [x] **Application:** OpenAPI specification, docs-api, SPA (portal, SOC dashboard, GRC hub) and the local Compose stack. Verify-on-apply items are listed in ADR-0006 and HANDOFF §13.
- [x] **SecOps:** test-first safety guard, then PB-01 to PB-05 (HANDOFF §10–§12).
- [ ] **SecOps (first lab apply):** build the playbook package, set `soar_playbook_package` with `soar_dry_run=true`, run scenario A, then disable dry-run.
- [x] **SecOps:** `detection` module: GuardDuty, CloudTrail with S3 data events, Glue tables, an Athena workgroup with a scan cap, and Config rules (HANDOFF §11).

---

## Team

| Role | Member | Responsibilities |
|---|---|---|
| **S1** Platform, Infrastructure and CI/CD | [@ELSHAHALY](https://github.com/ELSHAHALY) | `infra/` (bootstrap, network, compute, edge), `.github/` |
| **S2** Application, Identity and Data | [@YasseenAbdelghany](https://github.com/YasseenAbdelghany) | `app/`, `modules/data`, `modules/identity` |
| **S3** SecOps, SOAR and Forensics | [@ahklsfg](https://github.com/ahklsfg) | `soar/`, `detection/`, `attack-sim/`, `modules/soar`, `modules/log-archive` |

Ownership is enforced through [CODEOWNERS](.github/CODEOWNERS). Cross-domain, security-critical paths (the pipeline, the environment composition, the quarantine security group and the forensic worker) require review from two owners.

---

<div align="center">

Built for the **Digital Egypt Pioneers Initiative (DEPI)** AWS Cloud Security track.

</div>
