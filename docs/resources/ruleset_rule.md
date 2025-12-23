---
page_title: "cloudflare_ruleset_rule Resource - Cloudflare"
subcategory: ""
description: |-
  Manages individual rules within a Cloudflare ruleset.
---

# cloudflare_ruleset_rule (Resource)

Manages individual rules within a Cloudflare ruleset. This resource allows you to manage rules independently from the ruleset itself, enabling better modularity and avoiding conflicts when multiple resources manage the same ruleset.

## Important: Avoid Intermixing with cloudflare_ruleset

⚠️ **WARNING**: Do not intermix `cloudflare_ruleset` and `cloudflare_ruleset_rule` resources managing the same ruleset. Choose one approach:

- **Option A**: Use `cloudflare_ruleset` to manage the entire ruleset including all rules
- **Option B**: Use `cloudflare_ruleset` to create the ruleset WITHOUT `rules`, then use `cloudflare_ruleset_rule` to manage individual rules

If you need to use both, see the coexistence guidelines below.

### Recommended Pattern (Option B - Preferred)

```terraform
# Create ruleset WITHOUT rules - allows rule management via cloudflare_ruleset_rule
resource "cloudflare_ruleset" "firewall" {
  zone_id     = var.zone_id
  name        = "My Firewall Ruleset"
  kind        = "zone"
  phase       = "http_request_firewall_custom"
  description = "Ruleset for firewall rules"
  # Note: NO rules specified here - this is key!
}

# Manage individual rules with cloudflare_ruleset_rule
resource "cloudflare_ruleset_rule" "block_bots" {
  zone_id    = var.zone_id
  ruleset_id = cloudflare_ruleset.firewall.id

  action      = "block"
  expression  = "(cf.threat_score > 50)"
  description = "Block requests with high threat score"
  enabled     = true
  ref         = "block_high_threat"
}

resource "cloudflare_ruleset_rule" "allow_known" {
  zone_id    = var.zone_id
  ruleset_id = cloudflare_ruleset.firewall.id

  action      = "skip"
  expression  = "(ip.src in $known_good_ips)"
  description = "Allow requests from known IPs"
  ref         = "allow_known_ips"

  # Position this rule before the block rule
  before_rule_ref = cloudflare_ruleset_rule.block_bots.ref
}
```

## Coexistence Guidelines (Advanced)

If you must use both resources with the same ruleset:

1. Create the ruleset with `cloudflare_ruleset` **WITHOUT** specifying `rules`
2. Use `cloudflare_ruleset_rule` resources to manage individual rules
3. Never add `rules` to the `cloudflare_ruleset` resource after creating it
4. If the ruleset rules need updating, use only `cloudflare_ruleset_rule` resources

**Example of safe coexistence:**

```terraform
resource "cloudflare_ruleset" "firewall" {
  zone_id     = var.zone_id
  name        = "My Ruleset"
  kind        = "zone"
  phase       = "http_request_firewall_custom"
  # No rules specified - critical for coexistence!
}

# All rules managed here
resource "cloudflare_ruleset_rule" "rule1" {
  zone_id    = var.zone_id
  ruleset_id = cloudflare_ruleset.firewall.id
  action     = "block"
  expression = "true"
  ref        = "rule1"
}
```

## Example Usage - Basic Rule

```terraform
resource "cloudflare_ruleset_rule" "example" {
  zone_id    = var.zone_id
  ruleset_id = cloudflare_ruleset.my_ruleset.id

  action      = "block"
  expression  = "(cf.threat_score > 50)"
  description = "Block high threat requests"
  enabled     = true
  ref         = "block_high_threat"
}
```

## Example Usage - With Positioning

```terraform
# Position rules relative to each other using ref
resource "cloudflare_ruleset_rule" "allow_rule" {
  zone_id    = var.zone_id
  ruleset_id = cloudflare_ruleset.my_ruleset.id

  action     = "skip"
  expression = "(ip.src in $internal_ips)"
  ref        = "allow_internal"
}

resource "cloudflare_ruleset_rule" "block_rule" {
  zone_id    = var.zone_id
  ruleset_id = cloudflare_ruleset.my_ruleset.id

  action      = "block"
  expression  = "(cf.threat_score > 50)"
  ref         = "block_threats"

  # Position this rule after the allow rule
  after_rule_ref = cloudflare_ruleset_rule.allow_rule.ref
}
```

## Example Usage - Complex Action Parameters

```terraform
resource "cloudflare_ruleset_rule" "redirect_rule" {
  zone_id    = var.zone_id
  ruleset_id = cloudflare_ruleset.my_ruleset.id

  action      = "redirect"
  expression  = "(http.request.uri.path matches \"^/old/.*\")"
  description = "Redirect old URLs to new location"
  ref         = "redirect_old_urls"

  action_parameters {
    from_value {
      status_code             = 301
      preserve_query_string   = true
      target_url {
        expression = "concat(\"https://example.com/new\", substring(http.request.uri.path, 4))"
      }
    }
  }
}
```

## Rule References (ref)

The `ref` field is a required user-provided identifier for the rule. It is used to:
- Identify and track the rule in Terraform
- Position rules relative to each other: `after_rule_ref = cloudflare_ruleset_rule.other_rule.ref`
- Make your Terraform configuration explicit and maintainable

```hcl
resource "cloudflare_ruleset_rule" "example" {
  zone_id    = var.zone_id
  ruleset_id = cloudflare_ruleset.firewall.id
  action     = "block"
  expression = "(cf.threat_score > 50)"
  ref        = "block_high_threat"  # Required
}
```

## Importing Existing Rules

You can import existing rules into Terraform using the composite ID format:

```bash
terraform import cloudflare_ruleset_rule.example zones/zone-id/ruleset-id/rule-id
# or for account-level rulesets:
terraform import cloudflare_ruleset_rule.example accounts/account-id/ruleset-id/rule-id
```

<!-- schema generated by tfplugindocs -->
## Schema

### Required

- `action` (String) The action to perform when the rule matches.
Available values: "block", "challenge", "compress_response", "ddos_dynamic", "execute", "force_connection_close", "js_challenge", "log", "log_custom_field", "managed_challenge", "redirect", "rewrite", "route", "score", "serve_error", "set_cache_settings", "set_config", "skip".
- `expression` (String) The expression defining which traffic will match the rule.
- `ruleset_id` (String) The unique ID of the ruleset to add this rule to.

### Optional

- `account_id` (String) The unique ID of the account where the ruleset is located. Either `account_id` or `zone_id` must be provided.
- `after_rule_ref` (String) The `ref` of the rule to insert this rule after. Use this for ordering. Cannot be used with `before_rule_ref`.
- `before_rule_ref` (String) The `ref` of the rule to insert this rule before. Use this for ordering. Cannot be used with `after_rule_ref`.
- `description` (String) An informative description of the rule.
- `enabled` (Boolean) Whether the rule is enabled or disabled.
- `exposed_credential_check` (Attributes) Parameters for exposed credential checking. (see [below for nested schema](#nestedatt--exposed_credential_check))
- `logging` (Attributes) Parameters for logging the rule. (see [below for nested schema](#nestedatt--logging))
- `ratelimit` (Attributes) Parameters for rate limiting. (see [below for nested schema](#nestedatt--ratelimit))
- `ref` (String) A user-provided reference for the rule. Recommended for reliable rule matching and positioning.
- `zone_id` (String) The unique ID of the zone where the ruleset is located. Either `account_id` or `zone_id` must be provided.
- `action_parameters` (Attributes) The parameters configuring the rule's action. (see [below for nested schema](#nestedatt--action_parameters))

### Read-Only

- `id` (String) The composite ID in the format `{accounts|zones}/{account_id|zone_id}/{ruleset_id}/{rule_id}`.
- `position` (Number) The current position (0-indexed) of the rule in the ruleset.
- `rule_id` (String) The unique ID of the rule assigned by Cloudflare.
