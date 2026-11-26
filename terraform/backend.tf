terraform {
  backend "local" {
    path = "/var/lib/jenkins/terraform-state/devsecops-flask/terraform.tfstate"
  }
}