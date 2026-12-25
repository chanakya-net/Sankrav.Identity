locals {
  # Azure measures these from outside the VM, so nothing needs to be installed on it. It cannot see how full a disk is.
  alerts = {
    availability = {
      metric      = "VmAvailabilityMetric", operator = "LessThan", threshold = 0.5
      description = "The VM was down for most of the last 15 minutes. All products are affected."
    }
    cpu = {
      metric      = "Percentage CPU", operator = "GreaterThan", threshold = 80
      description = "The VM is short of CPU."
    }
    memory = {
      metric      = "Available Memory Percentage", operator = "LessThan", threshold = 15
      description = "The VM is short of memory."
    }
    os-disk = {
      metric      = "OS Disk IOPS Consumed Percentage", operator = "GreaterThan", threshold = 90
      description = "The system disk is at its speed limit."
    }
    data-disk = {
      metric      = "Data Disk IOPS Consumed Percentage", operator = "GreaterThan", threshold = 90
      description = "The data disk is at its speed limit."
    }
  }
}

resource "azurerm_monitor_action_group" "operators" {
  name                = "ag-sankrav-platform-dev"
  resource_group_name = data.azurerm_resource_group.platform.name
  short_name          = "platform-dev"

  email_receiver {
    name                    = "operators"
    email_address           = var.alert_email
    use_common_alert_schema = true
  }
}

resource "azurerm_monitor_metric_alert" "vm" {
  for_each = local.alerts

  name                = "platform-dev-${each.key}"
  resource_group_name = data.azurerm_resource_group.platform.name
  scopes              = [azurerm_linux_virtual_machine.platform.id]
  description         = each.value.description
  severity            = each.key == "availability" ? 1 : 2
  frequency           = "PT5M"
  window_size         = "PT15M"

  criteria {
    metric_namespace = "Microsoft.Compute/virtualMachines"
    metric_name      = each.value.metric
    aggregation      = "Average"
    operator         = each.value.operator
    threshold        = each.value.threshold
  }

  action {
    action_group_id = azurerm_monitor_action_group.operators.id
  }
}
