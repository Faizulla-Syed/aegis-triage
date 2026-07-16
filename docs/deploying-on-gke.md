# Deploying on GKE

The Helm chart and Terraform module in `deploy/` are what run this in prod
for me. Steps:

## 1. Prereqs

- GKE cluster with **Workload Identity** enabled.
- A `security` namespace (or your choice; adjust `-var=namespace`).
- Cluster credentials available locally.

## 2. Apply Terraform

```bash
cd deploy/terraform
terraform init
terraform apply -var-file=example.tfvars
```

This creates:

- A dedicated GCP service account (`aegis-triage-sa`).
- A Kubernetes Secret placeholder (`aegis-triage-secrets`).
- The Helm release, which stands up the CronJob and its ServiceAccount
  wired to the GSA via Workload Identity.

## 3. Populate the Secret

```bash
kubectl -n security create secret generic aegis-triage-secrets \
  --from-literal=ANTHROPIC_API_KEY=sk-ant-... \
  --from-literal=GITHUB_TOKEN=ghp_... \
  --dry-run=client -o yaml | kubectl apply -f -
```

## 4. Trigger a manual run

```bash
kubectl -n security create job manual-run-$(date +%s) \
  --from=cronjob/aegis-triage
```

Watch it:

```bash
kubectl -n security logs -f -l app.kubernetes.io/name=aegis-triage
```

## Cost notes

The chart defaults to scheduling on `cloud.google.com/gke-spot` nodes since
scans are retryable. On a small (2 vCPU, 4 GiB) spot node the weekly run
costs a few cents. LLM calls dominate the budget - use the
`min_confidence_for_pr` knob and the `batch_size` knob to keep tokens down.
