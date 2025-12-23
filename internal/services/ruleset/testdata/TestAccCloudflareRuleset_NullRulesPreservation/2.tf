variable "zone_id" {}

resource "cloudflare_ruleset" "my_ruleset" {
  zone_id     = var.zone_id
  name        = "Updated Name"
  phase       = "http_request_firewall_custom"
  kind        = "zone"
  description = "Updated description"
  # Note: NO rules specified - should preserve null rules from creation
}

data "cloudflare_ruleset" "my_ruleset" {
  zone_id = var.zone_id
  id      = cloudflare_ruleset.my_ruleset.id
}
