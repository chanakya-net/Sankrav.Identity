locals {
  # Releases change images outside OpenTofu. Reading the live image keeps an infrastructure change from rolling a release back.
  live_images = {
    for item in concat(data.azapi_resource_list.apps.output.items, data.azapi_resource_list.jobs.output.items) :
    lower(item.name) => item.images[0]
  }

  images = {
    admin     = lookup(local.live_images, local.app_names.admin, var.initial_images.admin)
    host      = lookup(local.live_images, local.app_names.host, var.initial_images.host)
    publisher = lookup(local.live_images, local.app_names.publisher, var.initial_images.publisher)
    worker    = lookup(local.live_images, local.app_names.worker, var.initial_images.worker)
    migrate   = lookup(local.live_images, local.job_names.migrate, var.initial_images.migrations)
    switches  = lookup(local.live_images, local.job_names.switches, var.initial_images.migrations)
  }
}

data "azapi_resource_list" "apps" {
  type      = "Microsoft.App/containerApps@2025-07-01"
  parent_id = data.azurerm_resource_group.identity.id
  response_export_values = {
    items = "value[].{name:name,images:properties.template.containers[].image}"
  }
}

data "azapi_resource_list" "jobs" {
  type      = "Microsoft.App/jobs@2025-07-01"
  parent_id = data.azurerm_resource_group.identity.id
  response_export_values = {
    items = "value[].{name:name,images:properties.template.containers[].image}"
  }
}
