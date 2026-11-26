output "container_name" {
  description = "Terraform-managed Flask container"
  value       = docker_container.flask_app.name
}

output "application_url" {
  description = "Local Flask application URL"
  value       = "http://127.0.0.1:${var.external_port}"
}

output "health_check_url" {
  description = "Application health endpoint"
  value       = "http://127.0.0.1:${var.external_port}/health"
}

output "network_name" {
  description = "Docker network name"
  value       = docker_network.flask_network.name
}

output "volume_name" {
  description = "Persistent Docker volume"
  value       = docker_volume.flask_data.name
}