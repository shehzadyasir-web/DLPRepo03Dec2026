# Deploying on any cloud

The same container image and Kubernetes manifests run on **AWS, Microsoft Azure, Google Cloud, Alibaba Cloud**
and any other CNCF-conformant Kubernetes (Oracle OKE, DigitalOcean, Linode, on-premises, k3s, OpenShift).
A single VM with Docker Compose works anywhere too.

```
                 Users (browser) ──HTTPS──► Cloud load balancer / Ingress (TLS, WAF/Armor, private by default)
                                                     │
                     ┌───────────────────────────────▼────────────────────────────────┐
  Kubernetes ns dlp  │  Deployment dlp (2-10 pods, HPA, PDB, non-root, read-only FS)   │
                     │  CronJob dlp-maintenance (retention purge + audit verification) │
                     │  NetworkPolicy: default deny; egress DNS / 5432 / 443 only      │
                     └──────┬──────────────────────────────┬──────────────────────────┘
                            │ TLS                          │ Secret dlp-secrets / dlp-users
                Managed PostgreSQL (private)      External Secrets Operator ◄── cloud secret manager
                (RDS / Flexible Server /           (workload identity, no stored credentials)
                 Cloud SQL / ApsaraDB RDS)
  Identity: OIDC SSO with your IdP (Keycloak, Entra ID, Okta, Cognito, Google, Alibaba IDaaS)
```

| | AWS | Azure | Google Cloud | Alibaba Cloud | Any Kubernetes |
|---|---|---|---|---|---|
| Kubernetes | EKS | AKS | GKE Autopilot | ACK Pro | any |
| PostgreSQL 16 | RDS (Multi-AZ, KMS, `rds.force_ssl`) | Flexible Server (VNet, zone-redundant HA) | Cloud SQL (private IP, HA, TLS-only) | ApsaraDB RDS (VPC, HA) | any PostgreSQL 14+ |
| Registry | ECR (immutable, scan on push) | ACR | Artifact Registry | Container Registry | any |
| Secrets | Secrets Manager + KMS | Key Vault (RBAC) | Secret Manager | KMS Secrets Manager | local files / any ESO provider |
| Workload identity | IRSA | Entra Workload ID | GKE Workload Identity | RRSA | n/a |
| Ingress | ALB (ACM cert, internal) | App routing (managed NGINX, Key Vault cert) | GCE LB + managed cert + Cloud Armor + IAP | ALB Ingress (intranet) | ingress-nginx + cert-manager |
| Files | `deploy/terraform/aws`, `deploy/k8s/overlays/aws` | `.../azure` | `.../gcp` | `.../alibaba` | `deploy/k8s/overlays/generic` |

## 1. Build and push the image (all clouds)

```bash
docker build -t <registry>/dlp:0.3.0 .          # registry from the Terraform output
docker push <registry>/dlp:0.3.0
```

The image runs gunicorn as UID 10001 and needs only `/tmp` writable. It refuses to start in production
without PostgreSQL, an evidence key and an authentication method, and with dev mode on.

## 2. Provision the cloud (Terraform)

```bash
cd deploy/terraform/<aws|azure|gcp|alibaba>
cp terraform.tfvars.example terraform.tfvars      # region, admin CIDRs, ...
terraform init && terraform plan -out plan && terraform apply plan
```

Each stack creates a private network, a managed Kubernetes cluster, private TLS-only PostgreSQL 16 with backups,
a registry, a secret store holding `DLP_DATABASE_URL` and a freshly generated `DLP_EVIDENCE_KEYS`, and an
identity that lets External Secrets read only those secrets. Configure a remote state backend (commented in
`versions.tf`) before real use. State contains the generated secrets, so encrypt it and restrict access.

## 3. Cluster add-ons (once per cluster)

```bash
helm repo add external-secrets https://charts.external-secrets.io
helm install external-secrets external-secrets/external-secrets -n external-secrets --create-namespace
```

| Cloud | Also install |
|---|---|
| AWS | AWS Load Balancer Controller, service account annotated with the `lb_controller_role_arn` output |
| Azure | nothing extra: app routing is enabled by Terraform (`web_app_routing`) |
| Google Cloud | nothing extra (GCE ingress is built in). Create the `dlp-iap-oauth` secret if you keep IAP enabled |
| Alibaba Cloud | ALB Ingress controller and pod-identity webhook are ACK add-ons enabled by Terraform. Enable RRSA token injection for the `external-secrets` controller pod, then `kubectl apply -k deploy/k8s/overlays/alibaba/cluster` |
| Generic | ingress-nginx and cert-manager (with a `letsencrypt-prod` ClusterIssuer, or change the annotation) |

## 4. Fill in the overlay and deploy

Replace the UPPER_CASE placeholders in `deploy/k8s/overlays/<cloud>/` with Terraform outputs.
`python3 scripts/validate_deploy.py` lists the placeholders left in each overlay.

```bash
kubectl create configmap dlp-db-ca -n dlp --from-file=ca.pem=<your DB CA bundle>   # for sslmode=verify-full
kubectl apply -k deploy/k8s/overlays/<cloud>
kubectl -n dlp rollout status deploy/dlp
```

Database CA bundle: AWS `rds_ca_bundle_url` output, Azure DigiCert Global Root G2 and Microsoft RSA Root 2017,
GCP `db_server_ca_cert` output, Alibaba the RDS console's SSL CA. On Alibaba, enable SSL on the instance and then
switch the URL from `sslmode=require` to `verify-full`.

Schema migrations run automatically at pod start (idempotent, PostgreSQL advisory lock), so rolling updates
and several replicas starting together are safe. To run them as a separate step instead, set
`DLP_MIGRATE_ON_START=0` and run `dlp-entrypoint migrate` as a Job.

## 5. Single sign-on (recommended for every cloud)

Create a **public** OIDC client (Authorization Code + PKCE, no client secret) with redirect URI
`https://<your-console-host>/` and allowed web origin `https://<your-console-host>`. Then set in
`deploy/k8s/base/configmap.yaml` (or the overlay):

**MFA is mandatory**: the console only accepts SSO tokens that prove MFA through `amr` or `acr` (see
docs/OPERATIONS.md section 4). Built-in console accounts (password + authenticator app) remain available
alongside SSO, e.g. for break-glass admins.

| IdP | DLP_OIDC_ISSUER | DLP_OIDC_ROLES_CLAIM | How the token proves MFA | Notes |
|---|---|---|---|---|
| Keycloak | `https://<host>/realms/<realm>` | `realm_access.roles` | step-up flow with LoA: `DLP_OIDC_ACR_VALUES=2`, `DLP_OIDC_MFA_ACR=2` (or an `amr` mapper) | add an *audience* mapper so access tokens carry `aud = <client id>` |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant>/v2.0` | `roles` | Conditional Access "require MFA" puts `mfa` in `amr` | expose an API, set `DLP_OIDC_AUDIENCE` to its Application ID URI, define app roles |
| Okta | `https://<org>.okta.com/oauth2/default` | `groups` | sign-on policy requiring MFA: `amr` contains `mfa` | add a groups claim to the access token |
| Amazon Cognito | `https://cognito-idp.<region>.amazonaws.com/<pool>` | `cognito:groups` | user pool "MFA required" + a pre-token-generation Lambda adding `amr: ["mfa"]` (Cognito does not emit `amr` itself) | access tokens carry `client_id`, not `aud`: use ID-token-as-bearer or a resource server |
| Google | `https://accounts.google.com` | (none) | Google tokens have no roles or `amr`: use built-in console accounts, or front the console with IAP + enforced 2-Step Verification | |
| Alibaba Cloud IDaaS | your IDaaS OIDC issuer | per app config | enable MFA in the application's sign-in policy; map its `amr`/`acr` value | |

`DLP_OIDC_ROLE_MAP='{"dlp-analyst":["analyst"],"dlp-investigator":["investigator"],"dlp-policy-approver":["policy_approver"],"dlp-auditor":["auditor"],"dlp-admin":["admin"]}'`
Unmapped IdP roles grant nothing. `DLP_OIDC_CHANNELS_CLAIM` can restrict a user to channels. Keep a static
token in `users.yaml` only for the `ingest_service` accounts used by collectors.

## 6. Single VM (any cloud or on-premises)

```bash
cp deploy/compose.env.example .env   # fill POSTGRES_PASSWORD, DLP_EVIDENCE_KEYS (python -m dlp.cli gen-key)
docker compose up -d                 # app on 127.0.0.1:8080; put Caddy/NGINX/a cloud LB with TLS in front
```

## OpenShift

The `restricted-v2` SCC assigns a random UID. Remove `runAsUser`, `runAsGroup` and `fsGroup` from the
Deployment and CronJob (a JSON6902 patch in your overlay), and use a Route instead of the Ingress. The app runs
under any UID because it only writes to `/tmp`.

## Security checklist before go-live

- [ ] Console reachable only from corporate networks or VPN (internal LB, IP allow-list, IAP or Cloud Armor)
- [ ] MFA proven for every console user: SSO tokens carry `amr`/`acr`, local accounts enrolled (Users tab shows "enrolled"). First admin created with `dlp-entrypoint create-user`, plus a second break-glass admin
- [ ] Static tokens only for ingest service accounts, rotated
- [ ] `DLP_EVIDENCE_KEYS` generated and held only in the cloud secret manager; rotation rehearsed (`dlp-entrypoint rotate-evidence`)
- [ ] Database private, TLS `verify-full`, automated backups, deletion protection, least-privilege app role (Terraform uses the admin role for the prototype)
- [ ] Logs shipped to your SIEM (stdout JSON). Alerts on failed `dlp-maintenance` Jobs (audit-chain verification)
- [ ] Image scanned and signed; immutable tags; `kubectl kustomize` output reviewed in change control
- [ ] Approvals in docs/INTEGRATIONS.md obtained before connecting any production data source or enabling enforcement

## What was verified, and what was not

Verified in the build environment: the image builds and runs read-only as UID 10001 against PostgreSQL 16,
passes its healthcheck, emits JSON logs, and refuses unsafe production configs. All five overlays render and
pass the deployment checks in `scripts/validate_deploy.py` (security context, PSS-restricted, probes against
real app routes, selectors, secret wiring, namespaces, image rules). The checks are mutation-tested. All four
Terraform stacks pass `scripts/validate_terraform.py` (references, required variables, consistency with the
overlays), also mutation-tested.

**Not** verified here, because there was no cloud account and no network access to registries: `terraform
validate/plan/apply`, provider schema conformance, and a real deployment on each cloud. Run
`terraform validate` and a staging deployment first. Provider argument names drift between versions, and the
`~>` version pins in `versions.tf` are where to look if `validate` complains.
