# One managed identity per user a Limen role names (ADR-0057).
resource "azurerm_user_assigned_identity" "this" {
  for_each = var.identities

  name                = each.value
  resource_group_name = var.resource_group_name
  location            = var.location
  tags                = var.tags
}

# AKS: the workers' Kubernetes service accounts may act as each of them.
resource "azurerm_federated_identity_credential" "workers" {
  for_each = var.aks == null ? {} : {
    for p in setproduct(keys(var.identities), var.aks.service_accounts) : "${p[0]}/${p[1]}" => { user = p[0], account = p[1] }
  }

  name                      = replace(each.value.account, ":", "-")
  user_assigned_identity_id = azurerm_user_assigned_identity.this[each.value.user].id
  issuer                    = var.aks.oidc_issuer_url
  audience                  = ["api://AzureADTokenExchange"]
  subject                   = "system:serviceaccount:${each.value.account}"
}
