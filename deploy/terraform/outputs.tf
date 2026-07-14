output "service_account_email" {
  value       = google_service_account.aegis.email
  description = "GSA to grant scan-target permissions to."
}

output "namespace" {
  value = var.namespace
}
