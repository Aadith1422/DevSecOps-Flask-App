variable "image_name" {
  description = "Existing Flask application Docker image"
  type        = string
  default     = "devsecops-flask-app:30"
}

variable "container_name" {
  description = "Name of the Terraform-managed container"
  type        = string
  default     = "devsecops-terraform-test"
}

variable "external_port" {
  description = "Local port for the Flask application"
  type        = number
  default     = 5052

  validation {
    condition     = var.external_port >= 1024 && var.external_port <= 65535
    error_message = "Port must be between 1024 and 65535."
  }
}

variable "secret_key" {
  description = "Flask application secret key"
  type        = string
  sensitive   = true
  nullable    = false

  validation {
    condition     = length(var.secret_key) >= 32
    error_message = "Secret key must contain at least 32 characters."
  }
}

variable "enable_container_log_rotation" {
  description = "Enable required container log limits; false is only for read-only legacy baseline plans"
  type        = bool
  default     = true
  nullable    = false
}
