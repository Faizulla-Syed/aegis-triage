# Terraform module

Deploys the aegis-triage CronJob into an existing GKE cluster with Workload
Identity wired up.

## Requirements

- GKE cluster with Workload Identity enabled.
- Namespace `security` (or override with `-var=namespace=...`) already exists.
- Cluster credentials configured on the machine running `terraform apply`
  (`gcloud container clusters get-credentials ...`).

## Usage

```bash
terraform init
terraform apply -var-file=example.tfvars
```

After apply, populate the Secret with real API keys:

```bash
kubectl -n security create secret generic aegis-triage-secrets \
  --from-literal=ANTHROPIC_API_KEY=... \
  --from-literal=GITHUB_TOKEN=... \
  --dry-run=client -o yaml | kubectl apply -f -
```
