variable "project_id" {
  description = "GCP project ID."
  type        = string
}

variable "name" {
  description = "Release name and prefix for k8s objects."
  type        = string
  default     = "aegis-triage"
}

variable "namespace" {
  description = "Kubernetes namespace to deploy into. Must exist."
  type        = string
  default     = "security"
}

variable "schedule" {
  description = "Cron schedule for the periodic scan."
  type        = string
  default     = "17 6 * * 1"
}

variable "image_repository" {
  type    = string
  default = "ghcr.io/faizulla-syed/aegis-triage"
}

variable "image_tag" {
  type    = string
  default = "0.4.2"
}

variable "chart_repository" {
  type    = string
  default = "oci://ghcr.io/faizulla-syed/charts"
}

variable "chart_version" {
  type    = string
  default = "0.4.2"
}

variable "target_repo" {
  description = "The repository aegis-triage should scan."
  type = object({
    cloneUrl = string
    ref      = string
  })
}
