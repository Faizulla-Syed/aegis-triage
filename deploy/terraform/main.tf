terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.30"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.30"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.13"
    }
  }
}

# Service account the CronJob assumes via Workload Identity.
resource "google_service_account" "aegis" {
  project      = var.project_id
  account_id   = "${var.name}-sa"
  display_name = "aegis-triage runner"
}

# Allow the aegis GSA to be impersonated by the k8s SA in the chart.
resource "google_service_account_iam_binding" "workload_identity" {
  service_account_id = google_service_account.aegis.name
  role               = "roles/iam.workloadIdentityUser"
  members = [
    "serviceAccount:${var.project_id}.svc.id.goog[${var.namespace}/${var.name}]",
  ]
}

# Secret containing ANTHROPIC_API_KEY and GITHUB_TOKEN. Populate out-of-band.
resource "kubernetes_secret" "aegis" {
  metadata {
    name      = "${var.name}-secrets"
    namespace = var.namespace
  }
  type = "Opaque"
  # We create the shell; values are pushed via `kubectl patch` or Secret Manager sync.
  data = {
    ANTHROPIC_API_KEY = ""
    GITHUB_TOKEN      = ""
  }
  lifecycle {
    ignore_changes = [data]
  }
}

resource "helm_release" "aegis" {
  name       = var.name
  namespace  = var.namespace
  repository = var.chart_repository
  chart      = "aegis-triage"
  version    = var.chart_version

  values = [
    yamlencode({
      image = {
        repository = var.image_repository
        tag        = var.image_tag
      }
      schedule       = var.schedule
      existingSecret = kubernetes_secret.aegis.metadata[0].name
      serviceAccount = {
        create = true
        annotations = {
          "iam.gke.io/gcp-service-account" = google_service_account.aegis.email
        }
      }
      targetRepo = var.target_repo
    })
  ]

  depends_on = [kubernetes_secret.aegis]
}
