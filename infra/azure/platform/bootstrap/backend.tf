terraform {
  backend "azurerm" {
    container_name   = "tfstate"
    key              = "platform-bootstrap.tfstate"
    use_azuread_auth = true
  }
}
