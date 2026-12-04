# CloudShield

**Automated DevSecOps & Cloud Incident Response (SOAR) platform** — DEPI AWS Cloud Security capstone, Fall 2026.

A multi-tenant document API on AWS has two defensive loops around it:

- **Shift-left:** a GitHub Actions pipeline with six security gates (secrets, SAST, SCA, IaC, image, DAST) plus the `soar` and `app` correctness gates.
- **Shift-right:** GuardDuty → EventBridge → Step Functions `cs-ir-router` → Lambda playbooks. These are designed to contain an incident automatically within a 60 s target (MTTC, defined in [ADR-0002 §3](docs/adr/0002-module-map-and-scaffold-strategy.md); **not yet measured on AWS**, because nothing has been applied yet) and capture forensic evidence afterwards. Containment is automated; eradication stays human-gated.

> **New here? Start with [docs/HANDOFF.md](docs/HANDOFF.md).**
>
> Region `us-east-1` · `PROJECT_NAME=cloudshield` · Single-account build ([ADR-0001](docs/adr/0001-single-account-first.md)) · Module map and feature flags ([ADR-0002](docs/adr/0002-module-map-and-scaffold-strategy.md))

---

## Team

| Role | Owner | Owns |
|---|---|---|
| **S1** Platform / Infra / CI-CD | [@ELSHAHALY](https://github.com/ELSHAHALY) | `infra/` (bootstrap, network, compute, edge), `.github/` |
| **S2** App / Identity / Data | [@YasseenAbdelghany](https://github.com/YasseenAbdelghany) | `app/`, `modules/data`, `modules/identity` |
| **S3** SecOps / SOAR / Forensics | [@ahklsfg](https://github.com/ahklsfg) | `soar/`, `detection/`, `attack-sim/`, `modules/soar`, `modules/log-archive` |

[CODEOWNERS](.github/CODEOWNERS) enforces this. Cross-domain, security-critical paths need two owners: the pipeline, the environment composition, the quarantine security group and the forensic worker.

---

## Repository layout

```
.github/
  workflows/ci.yml               8 gate jobs (6 security + soar + app), optional app-smoke, terraform plan via OIDC
  CODEOWNERS · dependabot.yml · pull_request_template.md
infra/terraform/
  bootstrap/                     run once: state bucket, GitHub OIDC + plan role, budget, guardrails
  modules/                       (each one = one trust boundary, Fig. 7.1)
    network/       TB2           VPC 10.20.0.0/16, 4 subnet tiers, 1 NAT, gateway endpoints,
                                 flow logs, NLB/app/worker/QUARANTINE security groups
    compute/       TB4 + TB2     ECR (immutable, scan-on-push), ECS cluster, roles
                                 [flag] internal NLB + Fargate service · [flag] EC2 report-worker
    data/          TB3           DynamoDB documents + insert-only-by-convention audit (conditional writes, stream, PITR), documents bucket, KMS
    log-archive/   TB5           KMS-encrypted log archive (flow-log delivery wired)
    soar/          TB5           SNS, incidents table, evidence bucket, dry-run switch, GuardDuty rule
                                 [flag] guard + PB-01..05 Lambdas + Step Functions cs-ir-router,
                                 PB-05 edge bus + harvester, ChatOps notifier
    identity/      TB1           Cognito user pool (TOTP MFA, immutable tenant claim), SPA client, 4 groups
    edge/          TB1           [flag] CloudFront + SPA bucket, CloudFront and regional WAF,
                                 PB-05 IP sets, REST API + VPC Link + Cognito authorizer
    detection/     TB5           GuardDuty, CloudTrail, Config, Athena/Glue (+ waf_logs)
    lab-targets/   TB5           [flag] scenario B/C targets: honeytoken IAM user, *-lab-exposure bucket
    */tests/                     offline `terraform test` suites (mocked AWS provider)
  environments/dev/              composes the modules — one banner per owner
app/            S2 — Phase E application (ADR-0006)
  openapi.yaml                   contract-first API spec (request validator; types for both packages)
  docs-api/                      Express 5 / TypeScript API: auth, documents, audit, decoy, SOC, GRC
  spa/                           React SPA: customer portal, SecOps SOC dashboard, Regional GRC hub
  grc/                           GRC rules as data (EG / EU / SA), matrix, DPA + SLA templates
  local-dev/                     DEV ONLY: local IdP + moto seed + smoke checks
docker-compose.local.yml         local stack: moto, local IdP, seed, docs-api, SPA (http://localhost:3000)
soar/           S3 — safety guard + playbook code (handler contract in soar/README.md)
detection/      S3 — Athena hunt queries
attack-sim/     S3 — R4 safety rules for the sims (the sims live in soar/sims/)
scripts/gate-selftest.sh         proves each CI gate trips on a seeded bad input
docs/adr/       architecture decision records
```

### Trust boundaries (from plan Figure 7.1)

| Boundary | Zone | Lives in |
|---|---|---|
| TB0 | Internet (untrusted): users, adversary | — |
| TB1 | AWS edge (semi-trusted): WAF + CloudFront / API Gateway, Cognito | `edge` (built, behind `enable_edge`), `identity` (built) · [ADR-0004](docs/adr/0004-edge-identity-waf.md) |
| TB2 | VPC private subnets (trusted compute): docs-api task, report-worker EC2 | `network`, `compute` |
| TB3 | AWS data plane (data at rest): DynamoDB, S3 docs | `data` |
| TB4 | Supply chain: npm registry, GitHub repo + Actions, ECR | `.github/`, `compute` (ECR) |
| TB5 | Security account (highest trust): SOAR + evidence | `soar`, `log-archive`, `detection` |

### Feature flags: what exists by default

Code-dependent resources are written in full but **off** until their artifact exists (ADR-0002 §2).

| Variable (`environments/dev`) | Default | Turning it on creates |
|---|---|---|
| `container_image` | `null` | Internal NLB, task definition, Fargate service (image **must** be `…@sha256:` digest-pinned) |
| `enable_report_worker` | `false` | EC2 forensic target carrying the SOAR scope tag |
| `soar_playbook_package` | `null` | Safety guard + PB-01/02/03 Lambdas and the `cs-ir-router` state machine. Until then GuardDuty findings go **straight to SNS email**. PB-04, PB-05 and the notifier also need it. |
| `soar_dry_run` | `true` | `false` = playbooks really act |
| `evidence_object_lock_days` | `0` | Phase F: GOVERNANCE Object Lock on the SOAR evidence bucket for N days. **Set before the first apply** (only settable at bucket creation); locked versions block teardown for N days. Changing it after the first apply is expected to **replace the evidence bucket and delete its contents** (`evidence_force_destroy = true`) [verify with `terraform plan`]: check the plan shows no replacement of `module.soar.aws_s3_bucket.evidence`. |
| `enable_edge` | `false` | CloudFront, the CloudFront and regional WAFs (≈ US$20/month), the SPA bucket and WAF logging; the REST API too when `container_image` is set; and **PB-05** (edge bus, harvester + sighting table, never-block list, auto-expiry sweeper) when the package is set. **Requires `aws_region = us-east-1`** ([ADR-0004](docs/adr/0004-edge-identity-waf.md)). |
| `soar_scope_app_service` | `false` | The SOAR scope tag on the docs-api ECS service and its tasks. **PB-04** exists only with this, a container image and `guardduty_runtime_monitoring = true` (paid) ([ADR-0005](docs/adr/0005-pb04-pb05-edge-and-ecs-containment.md)). |
| `chatops_webhook_param_name` | `""` | The ChatOps notifier, subscribed to the incidents topic. Name an SSM SecureString you created with the SOAR key ([runbook](docs/runbooks/chatops-setup.md)); the URL never enters Terraform. |
| `allow_worker_lab_scan` | `false` | LAB ONLY: worker egress to all VPC ports, for scenario A |
| `enable_decoy_route` | `false` | Phase E: unauthenticated `ANY /api/admin` and `/api/admin/{proxy+}` routed to the docs-api decoy (static 403 + `_platform` audit). Needs `enable_edge` and `container_image`. Without it the decoy still sees authenticated callers. |
| `enable_decoy_publisher` | `false` | Phase E: decoy hits are published as `CloudShield:IPAddress/DecoyRouteHit` on the edge bus; SOAR records and **notifies, never blocks** (the guard refuses the type). Needs `enable_edge`, `container_image` and `soar_playbook_package` (the bus exists only with PB-05). |

---

## Getting started

### 0. Tools

Install Terraform ≥ 1.10 (CI uses 1.16.5), AWS CLI v2, Docker, gitleaks, semgrep, trivy and checkov. Then:

```bash
pip install pre-commit && pre-commit install   # gitleaks + terraform fmt on every commit
```

### 1. Bootstrap the account (S1, once)

```bash
aws sts get-caller-identity          # confirm you are in the RIGHT account first

cd infra/terraform/bootstrap
cp terraform.tfvars.example terraform.tfvars   # set the team's emails
terraform init
terraform apply
terraform output                     # note: state_bucket, state_kms_key_arn, gha_plan_role_arn
```

`bootstrap/` keeps **local** state on purpose, because it creates the remote-state bucket itself. Back up its `terraform.tfstate` somewhere private. Never commit it; `.gitignore` already blocks it.

Confirm the AWS Budgets subscription emails, or the alerts never arrive.

### 2. Deploy the dev baseline

```bash
cd ../environments/dev
cp backend.hcl.example backend.hcl            # paste bucket + KMS ARN from step 1
cp terraform.tfvars.example terraform.tfvars  # add analyst emails
terraform init -backend-config=backend.hcl
terraform plan -out=tfplan
terraform apply tfplan
```

With every flag at its default, this creates the network, log archive, ECR repository, empty ECS cluster, data tables and bucket, the Cognito user pool, the SOAR baseline and the `detection` baseline (GuardDuty detector, multi-region CloudTrail with S3 data events, AWS Config with two rules, the Athena workgroup and Glue catalog). **No** service, EC2 instance, Lambda or state machine is created.

Steady-state cost is about **US$33/month for the NAT gateway plus about US$5/month for the 5 KMS keys created by default** (compute, data, log archive, SOAR, Athena results; edge adds one more when enabled, and bootstrap has its own state key), with small log and S3 charges on top. Destroy the environment when you're not working:

```bash
terraform destroy
```

Leave `bootstrap/` up: it costs cents.

**Phase D costs** (lab, us-east-1, plan §8):

| Item | Approximate cost | Default |
|---|---|---|
| WAF: 2 web ACLs ($5 each) + 10 rules ($1 each, incl. the `/api/*` PB-05 rate rule) + $0.60 per million requests; IP sets have no listed charge [inferred] | **≈ $20/month** with no traffic | off (`enable_edge`) |
| CloudFront / REST API / WAF logs / edge KMS key | free tier / $3.50 per million calls / cents / $1 per month | with `enable_edge` |
| CloudWatch alarm (PB-05 harvester) | $0.10/month | with PB-05 |
| Dedicated edge bus; PB-04, PB-05, harvester, sweeper and notifier Lambdas; the on-demand sighting table | free tier at lab volume | flags |
| GuardDuty Runtime Monitoring (PB-04 prerequisite) | per vCPU-hour after the trial | **off** |
| Cognito Essentials (TOTP) | free tier for lab MAU | **on** |
| LLM summary in the IR report | provider-billed, per run, opt-in only | off |

**Phase E costs** (ADR-0006, plan §15): about **$0/month** on top of Phase D.

| Item | Approximate cost | Default |
|---|---|---|
| New IAM policies; API Gateway decoy resources | free | decoy off |
| EventBridge custom events (decoy publish) | $1.00 per million | with `enable_decoy_publisher` |
| DynamoDB reads for SOC polling (6 queries per 15 s per open dashboard, cached 10 s server-side); S3 GETs for evidence checks and downloads; KMS requests | cents per month | with the service |
| ECR `DescribeImageScanFindings` | free | with the service |
| Local stack (moto, Apache-2.0) | $0, no LocalStack licence | local |

**GuardDuty** is enabled by `modules/detection` (`manage_guardduty_detector = true`), and the SOAR rule receives its findings. A region holds only one detector: if the account already has one, import it or set the flag to `false` before the first apply ([detection/README.md](detection/README.md#guardduty-one-detector-per-region)). Do not run `aws guardduty create-detector` first, or `terraform apply` fails.

### 3. Wire up GitHub (repo admin)

1. **Collaborators:** invite `@YasseenAbdelghany` and `@ahklsfg` with **Write** access. Without it, CODEOWNERS ignores their lines.
2. **Settings → Secrets and variables → Actions → Variables.** None of these are secrets, because OIDC removes the need for any.

| Variable | Value |
|---|---|
| `AWS_PLAN_ROLE_ARN` | `gha_plan_role_arn` output |
| `TF_STATE_BUCKET` | `state_bucket` output |
| `TF_STATE_KMS_KEY_ARN` | `state_kms_key_arn` output |
| `AWS_REGION` | `us-east-1` |
| `ENFORCE_GATES` | leave **unset** at first, then set `true` |
| `STAGING_URL` | set once the app is deployed; this enables the DAST gate |

3. **Settings → Branches → add a rule for `main`:**
   - Require a PR with **2 approvals** and **Code Owner review**. CODEOWNERS lines with several owners need only *one* of them; the second approval is what makes review two-person.
   - Require these 7 status checks: `gate: secrets (gitleaks)`, `gate: sast (semgrep)`, `gate: sca (trivy fs)`, `gate: iac (terraform + checkov)`, `gate: soar (ruff + pytest)`, `gate: app (lint + typecheck + test + build)`, `gate: image (trivy image + sbom)`.
   - Apply protection only **after** the PR stack is merged: the order and the exact commands are in [final-merge-and-cutover.md](docs/runbooks/final-merge-and-cutover.md).
   - Block force pushes and deletions. Include administrators.

### Fail-open → enforced

Gates start **fail-open**: findings show as warnings and in the job summary but don't block a merge. Set `ENFORCE_GATES=true` **no later than the end of Sprint 1**; from then on, any finding fails the job (FR-5).

These always hard-fail regardless: `terraform fmt`, `terraform validate` (every root **and** module), `terraform test`, `gate: soar` and `gate: app`.

---

## Local development (Phase E)

No AWS account needed: moto stands in for DynamoDB, S3, EventBridge and SSM, and a dev-only IdP replaces Cognito ([runbook](docs/runbooks/local-dev.md)).

```bash
make local-up       # builds and starts moto, local-idp, seed, docs-api, spa
open http://localhost:3000   # pick a seeded demo user (alice, mallory, sam, ...)
make local-smoke    # healthz, tenant isolation, decoy -> audit + bus, BROKEN chain on scenario C
make local-down
```

docs-api runs its **production image** in `CLOUDSHIELD_ENV=local`, which its config validator accepts only next to a local emulator endpoint; the same image refuses to start in `aws` mode if any local or endpoint-override variable is set.

## Testing

| What | Command | Where |
|---|---|---|
| **Everything local, in sequence** | `make verify-all` (or `scripts/verify-all.sh soar spa` for a subset). Needs terraform, Python + `soar/requirements-dev.txt`, Node 24, Docker + Compose ≥ 2.20, checkov, gitleaks, a full clone and free ports 3000/5000. Exit 0 pass, 1 check failed, 2 prerequisite missing, 3 tree changed. `VERIFY_ALLOW_SKIP=1` skips a domain whose tool is missing (RESULT: INCOMPLETE); `NO_COLOR=1` for plain output. Semgrep, Trivy and ZAP are left to CI. | local, before you push |
| Format | `make fmt` / `terraform fmt -check -recursive infra/terraform` | CI `iac` job |
| Validate every root + module | `make validate` | CI `iac` job |
| Module unit tests (mocked AWS, no creds) | `make test` | CI `iac` job |
| IaC policy | `checkov -d infra/terraform --framework terraform` | CI `iac` job |
| **Gates actually trip** | `scripts/gate-selftest.sh all` | local, before enforcing |
| App lint + typecheck + OpenAPI drift | `make app-lint` | CI `app` job |
| App tests (Jest on moto, Vitest) | `make local-moto && make app-test` | CI `app` job |
| Dockerfiles | `make dockerlint` (hadolint + Checkov) | CI `app` / `iac` jobs |
| Local stack end to end | `make local-up local-smoke local-down` | CI `app-smoke` (optional) |

The module tests check the safety defaults:

- No Lambda, state machine or service exists by default.
- Dry-run is on.
- GuardDuty findings go to SNS only until the router exists.
- The router records the MTTC start (`$.time`) first and puts every playbook behind the safety guard.
- Images must be digest-pinned, and containers cannot run as root.
- The worker requires IMDSv2 and carries the scope tag.

`gate-selftest.sh` seeds:

| Gate | Seed |
|---|---|
| secrets | A runtime-generated fake GitHub PAT |
| sast | Express SQL built by string concatenation |
| sca | lodash 4.17.4 (CVE-2019-10744) |
| iac | SSH open to 0.0.0.0/0 |
| dockerfile | `FROM node:latest` + `USER root` (hadolint DL3007, Checkov CKV_DOCKER_7/8) |
| image | `node:14` |
| dast | A server with no security headers |

**Note:** ZAP baseline is passive and does not find SQLi. Semgrep is the gate for seeded SQLi (KPI §2.4).

---

## MTTC (how the < 60 s KPI is measured)

MTTC = `containedAt − eventTime` on the incident row (`soar` incidents table):

- `eventTime` is the EventBridge event `time`, so it measures SOAR latency and excludes GuardDuty's detection and delivery delay. GuardDuty's own `findingCreatedAt` is stored alongside it for audit.
- `containedAt` is the moment the state machine enters `MarkContained`. The EBS snapshot and evidence manifest run **after** that, so they never count against MTTC.
- Dry-run executions end as `WOULD_CONTAIN_DRY_RUN` and are excluded.

Details are in ADR-0002 §3.

---

## Design notes and gaps found while implementing

| # | Finding | Status |
|---|---|---|
| 1 | Terraform state location was not specified in the plan. | Handled: S3 + KMS with S3-native locking. |
| 2 | A literal "deny-all" NACL on the forensics subnet would also lock out the analyst. | Handled: the NACL allows intra-subnet traffic only. **Decide:** SSM endpoints inside that subnet, or offline analysis. |
| 3 | Hive-partitioned flow logs break the bucket-policy pattern from the AWS docs, so every log would be silently dropped. | Handled in `log-archive`. |
| 4 | Open-source Checkov has no severity data, so "fail on HIGH" isn't possible. | Fails on any failed check. Every skip has an inline reason. |
| 5 | Interface endpoints would cost about US$100/month. | Off by default. |
| 6 | Account-level S3 Block Public Access would stop scenario C from ever firing. | Deliberately not set. Every bucket blocks public access itself. |
| 7 | One account has weaker isolation than the designed Security account. | Accepted (ADR-0001). |
| 8 | The plan role uses `ReadOnlyAccess`. | Accepted for now. Replace it in Sprint 3. |
| 9 | There is no apply role yet. | Deliberate. Add one behind a GitHub Environment with reviewers. |
| 10 | **The PB-01 security-group swap does not cut connections that are already open** (security groups are stateful). | Handled (ADR-0003): a deny-all on the dedicated worker-tier NACL. Residual: DNS through the Resolver is not filtered (follow-up: DNS Firewall). |
| 11 | **Tenant isolation is enforced in the API, not by IAM.** | Accepted. Stretch goal: STS session tags with `dynamodb:LeadingKeys` (ADR-0002 §5). |
| 12 | **PB-03 is bounded by bucket-name prefix, not tag**, because S3 bucket actions don't reliably support tag conditions. | Accepted. The scenario C bucket must be named `cloudshield-dev-*`. |
| 13 | **Synthetic GuardDuty sample findings conflict with the safety guard.** | Resolved: they pass only in dry-run. Real MTTC comes from scenarios A–C. |
| 14 | **The ZAP gate could never fail** (it ran with `-I` and had no FAIL rules). | Fixed: security-header rules are now FAIL. |
| 15 | **The audit table is insert-only by convention only**, because IAM can't force `attribute_not_exists` on PutItem. | Mitigated: no Update or Delete permission, the app's conditional write, the table stream as tamper evidence, and PITR. |
| 16 | **No S3 access logs** on the documents and evidence buckets. | Handled (Phase C): CloudTrail S3 data events on both buckets (`modules/detection/cloudtrail.tf`). Delivery not yet verified on AWS. |
| 17 | **Account Lambda quota.** New accounts (limit 10) reject reserved concurrency. | Default is unreserved; set 5 once `get-account-settings` shows ≥ 120. |

### Independent audit (8 Oct 2026)

An independent review agent audited commit `ea39d48` and returned **PASS WITH FIXES**: 10 major and 10 minor findings. Fixed in the next commit:

- **The router now fails closed:**
  - The safety guard proceeds only on a boolean `allowed == true`.
  - Real action happens only on a boolean `dry_run == false`.
  - CONTAINED is recorded only when the playbook returns `contained: true`.
- **PB-01 is reachable in scenario A.** `InstanceCredentialExfiltration*` routes to PB-01, and the scenario A and C finding types bypass `min_severity`.
- **SOAR can't escalate IAM.** `iam:Put*Policy` is allowed only on principals carrying `soar-target-boundary`.
- **Re-runs work.** A finding that FAILED or ran in dry-run can run again when GuardDuty re-delivers it.
- **Lambda trust policy:** removed an `aws:SourceAccount` condition that Lambda does not populate.
- **KMS:** added the Step Functions log-delivery grant to the key policy.
- **Documents bucket** now denies the SSE-S3 header.
- **Gate self-test** now requires the seeded finding to appear in the tool's output.
- **Corrected claims:** the CODEOWNERS any-one-owner semantics, and the audit table being insert-only by convention.

---

## Next steps

- [ ] **G1:** written ministry waiver for the 3-person team (risk R1, rated H×H).
- [ ] **S1:** apply `bootstrap/` and `environments/dev`, invite collaborators, set variables and branch protection, run `scripts/gate-selftest.sh`, then set `ENFORCE_GATES=true`.
- [x] **S1:** `edge` module: REST API Gateway + VPC Link → `module.compute.nlb_arn`, WAF ×2, CloudFront. ECR push role (OIDC, `main` only, push by digest). Phase D; verify-on-apply items in ADR-0004.
- [x] **S2:** `app/openapi.yaml`, `app/docs-api/`, `app/spa/` (portal, SOC dashboard, GRC hub) and the local compose stack. Phase E; verify-on-apply items in ADR-0006 and HANDOFF §13.
- [x] **S3:** `soar/safety_guard` with pytest **first**, then PB-01…PB-05 (HANDOFF §10–§12).
- [ ] **S3 (first lab apply):** build the zip, set `soar_playbook_package` with `soar_dry_run=true`, run scenario A, then flip dry-run off.
- [x] **S3:** `detection` module: GuardDuty detector, CloudTrail with S3 data events, Glue tables, an Athena workgroup with a scan cap, and Config rules (HANDOFF §11).
