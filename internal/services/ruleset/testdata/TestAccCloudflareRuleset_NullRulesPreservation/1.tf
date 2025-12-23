variable "zone_id" {}

resource "cloudflare_ruleset" "my_ruleset" {
  zone_id     = var.zone_id
  name        = "Initial Name"
  phase       = "http_request_firewall_custom"
  kind        = "zone"
  description = "Initial description"
  # Note: NO rules specified - this is the key!
}

data "cloudflare_ruleset" "my_ruleset" {
  zone_id = var.zone_id
  id      = cloudflare_ruleset.my_ruleset.id
}
