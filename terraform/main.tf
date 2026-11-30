# Dedicated Docker network

resource "docker_network" "flask_network" {

  lifecycle {
    prevent_destroy = true
  }

  name   = "devsecops-terraform-network"
  driver = "bridge"
}

# Persistent database volume

resource "docker_volume" "flask_data" {

  lifecycle {
    prevent_destroy = true
  }

  name = "devsecops-terraform-data"
}

# Reference existing Docker image

data "docker_image" "flask_image" {
  name = var.image_name
}

# Flask application container

resource "docker_container" "flask_app" {
  name  = var.container_name
  image = data.docker_image.flask_image.id

  log_driver = "json-file"
  log_opts = var.enable_container_log_rotation ? {
    "max-size" = "10m"
    "max-file" = "3"
  } : null

  restart    = "unless-stopped"
  privileged = false
  user       = "appuser"

  security_opts = [
    "no-new-privileges:true"
  ]

  capabilities {
    drop = ["ALL"]
  }

  ports {
    internal = 5000
    external = var.external_port
    ip       = "127.0.0.1"
    protocol = "tcp"
  }

  networks_advanced {
    name = docker_network.flask_network.name
  }

  volumes {
    volume_name    = docker_volume.flask_data.name
    container_path = "/app/instance"
    read_only      = false
  }

  env = [
    "SECRET_KEY=${var.secret_key}"
  ]

  healthcheck {
    test = [
      "CMD",
      "python",
      "-c",
      "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)"
    ]

    interval     = "30s"
    timeout      = "5s"
    retries      = 3
    start_period = "30s"
  }

  memory      = 512
  memory_swap = 1024
  cpu_shares  = 512

  labels {
    label = "managed-by"
    value = "terraform"
  }

  labels {
    label = "environment"
    value = "test"
  }
}