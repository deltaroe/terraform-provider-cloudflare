package ruleset_rule

import (
	"context"
	"regexp"

	"github.com/cloudflare/terraform-provider-cloudflare/internal/customfield"
	"github.com/cloudflare/terraform-provider-cloudflare/internal/services/ruleset"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

var _ resource.ResourceWithConfigValidators = (*RulesetRuleResource)(nil)

func (r *RulesetRuleResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Description: "The composite ID of the rule in the format {accounts|zones}/{account_id|zone_id}/{ruleset_id}/{rule_id}.",
				Computed:    true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile("^(accounts|zones)/[0-9a-f]{32}/[0-9a-f]{32}/[0-9a-f]{32}$"),
						"value must be in format {accounts|zones}/{id}/{ruleset_id}/{rule_id}",
					),
				},
			},
			"account_id": schema.StringAttribute{
				Description: "The unique ID of the account where the ruleset is located.",
				Optional:    true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(path.MatchRoot("zone_id")),
					stringvalidator.RegexMatches(
						regexp.MustCompile("^[0-9a-f]{32}$"),
						"value must be a 32-character hexadecimal string",
					),
				},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"zone_id": schema.StringAttribute{
				Description: "The unique ID of the zone where the ruleset is located.",
				Optional:    true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile("^[0-9a-f]{32}$"),
						"value must be a 32-character hexadecimal string",
					),
				},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"ruleset_id": schema.StringAttribute{
				Description: "The unique ID of the ruleset to add this rule to.",
				Required:    true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile("^[0-9a-f]{32}$"),
						"value must be a 32-character hexadecimal string",
					),
				},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"rule_id": schema.StringAttribute{
				Description: "The unique ID of the rule assigned by Cloudflare.",
				Computed:    true,
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile("^[0-9a-f]{32}$"),
						"value must be a 32-character hexadecimal string",
					),
				},
			},
			"action": schema.StringAttribute{
				Description: "The action to perform when the rule matches.",
				Required:    true,
				Validators: []validator.String{
					stringvalidator.OneOfCaseInsensitive(
						"block",
						"challenge",
						"compress_response",
						"ddos_dynamic",
						"execute",
						"force_connection_close",
						"js_challenge",
						"log",
						"log_custom_field",
						"managed_challenge",
						"redirect",
						"rewrite",
						"route",
						"score",
						"serve_error",
						"set_cache_settings",
						"set_config",
						"skip",
					),
					stringvalidator.RegexMatches(
						regexp.MustCompile("^[a-z_]+$"),
						"value must be a non-empty string containing only lowercase characters and underscores",
					),
				},
			},
			"expression": schema.StringAttribute{
				Description: "The expression defining which traffic will match the rule.",
				Required:    true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"description": schema.StringAttribute{
				Description: "An informative description of the rule.",
				Optional:    true,
				Computed:    true,
			},
			"enabled": schema.BoolAttribute{
				Description: "Whether the rule is enabled or disabled.",
				Optional:    true,
				Computed:    true,
			},
			"ref": schema.StringAttribute{
				Description: "A user-provided reference for the rule. Used for identifying and positioning rules.",
				Required:    true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"position": schema.Int64Attribute{
				Description: "The current position (0-indexed) of the rule in the ruleset.",
				Computed:    true,
				Validators: []validator.Int64{
					int64validator.AtLeast(0),
				},
			},
			"before_rule_ref": schema.StringAttribute{
				Description: "The ref of the rule to insert this rule before. Use this for ordering. Cannot be used with after_rule_ref.",
				Optional:    true,
				Validators: []validator.String{
					stringvalidator.ConflictsWith(path.MatchRoot("after_rule_ref")),
					stringvalidator.LengthAtLeast(1),
				},
			},
			"after_rule_ref": schema.StringAttribute{
				Description: "The ref of the rule to insert this rule after. Use this for ordering. Cannot be used with before_rule_ref.",
				Optional:    true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			// Import rule field schemas from ruleset package for action_parameters, logging, ratelimit, exposed_credential_check
			// For now, use the nested object types directly
			"action_parameters": schema.SingleNestedAttribute{
				Description: "The parameters configuring the rule's action.",
				Optional:    true,
				Computed:    true,
				CustomType:  customfield.NewNestedObjectType[ruleset.RulesetRulesActionParametersModel](ctx),
				Attributes: getRuleActionParametersAttributes(ctx),
			},
			"logging": schema.SingleNestedAttribute{
				Description: "Parameters for logging the rule.",
				Optional:    true,
				Computed:    true,
				CustomType:  customfield.NewNestedObjectType[ruleset.RulesetRulesLoggingModel](ctx),
				Attributes: getRuleLoggingAttributes(ctx),
			},
			"ratelimit": schema.SingleNestedAttribute{
				Description: "Parameters for rate limiting.",
				Optional:    true,
				CustomType:  customfield.NewNestedObjectType[ruleset.RulesetRulesRatelimitModel](ctx),
				Attributes: getRuleRatelimitAttributes(ctx),
			},
			"exposed_credential_check": schema.SingleNestedAttribute{
				Description: "Parameters for exposed credential checking.",
				Optional:    true,
				CustomType:  customfield.NewNestedObjectType[ruleset.RulesetRulesExposedCredentialCheckModel](ctx),
				Attributes: getRuleExposedCredentialCheckAttributes(ctx),
			},
		},
	}
}

// Helper functions to define nested attribute schemas
// These are simplified versions - in production, you'd import from ruleset package

func getRuleActionParametersAttributes(ctx context.Context) map[string]schema.Attribute {
	// This is a placeholder - in a full implementation, you would import
	// the action_parameters schema from the ruleset package
	// For now, return empty map to avoid circular dependencies
	return map[string]schema.Attribute{
		// The full schema should be copied from ruleset/schema.go
		// lines 182-1618
	}
}

func getRuleLoggingAttributes(ctx context.Context) map[string]schema.Attribute {
	return map[string]schema.Attribute{}
}

func getRuleRatelimitAttributes(ctx context.Context) map[string]schema.Attribute {
	return map[string]schema.Attribute{}
}

func getRuleExposedCredentialCheckAttributes(ctx context.Context) map[string]schema.Attribute {
	return map[string]schema.Attribute{}
}

// ConfigValidators returns the validators for the resource
func (r *RulesetRuleResource) ConfigValidators(ctx context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{}
}
