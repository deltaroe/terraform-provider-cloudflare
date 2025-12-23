// Package ruleset_rule manages individual rules within Cloudflare rulesets.
package ruleset_rule

import (
	"fmt"

	"github.com/cloudflare/terraform-provider-cloudflare/internal/apijsoncustom"
	"github.com/cloudflare/terraform-provider-cloudflare/internal/customfield"
	"github.com/cloudflare/terraform-provider-cloudflare/internal/services/ruleset"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type RulesetRuleResultEnvelope struct {
	Result ruleset.RulesetModel `json:"result"`
}

type RulesetRuleModel struct {
	// Composite ID and parent identifiers
	ID        types.String `tfsdk:"id"`
	AccountID types.String `tfsdk:"account_id"`
	ZoneID    types.String `tfsdk:"zone_id"`
	RulesetID types.String `tfsdk:"ruleset_id"`
	RuleID    types.String `tfsdk:"rule_id"`

	// Positioning - using ref instead of ID for user-provided references
	BeforeRuleRef types.String `tfsdk:"before_rule_ref"`
	AfterRuleRef  types.String `tfsdk:"after_rule_ref"`
	Position      types.Int64  `tfsdk:"position"`

	// Rule fields from RulesetRulesModel (replicated here for direct access)
	Action                 types.String                                                      `tfsdk:"action" json:"action,required"`
	ActionParameters       customfield.NestedObject[ruleset.RulesetRulesActionParametersModel]       `tfsdk:"action_parameters" json:"action_parameters,computed_optional,decode_null_to_zero"`
	Description            types.String                                                      `tfsdk:"description" json:"description,computed_optional,decode_null_to_zero"`
	Enabled                types.Bool                                                        `tfsdk:"enabled" json:"enabled,computed_optional"`
	ExposedCredentialCheck customfield.NestedObject[ruleset.RulesetRulesExposedCredentialCheckModel] `tfsdk:"exposed_credential_check" json:"exposed_credential_check,optional"`
	Expression             types.String                                                      `tfsdk:"expression" json:"expression,required"`
	Logging                customfield.NestedObject[ruleset.RulesetRulesLoggingModel]                `tfsdk:"logging" json:"logging,computed_optional"`
	Ratelimit              customfield.NestedObject[ruleset.RulesetRulesRatelimitModel]              `tfsdk:"ratelimit" json:"ratelimit,optional"`
	Ref                    types.String                                                      `tfsdk:"ref" json:"ref,computed_optional"`
}

// PopulateFromRulesetRule populates the RulesetRuleModel from a ruleset.RulesetRulesModel
func (m *RulesetRuleModel) PopulateFromRulesetRule(rule *ruleset.RulesetRulesModel, position int) {
	if !rule.ID.IsNull() {
		m.RuleID = rule.ID
	}
	m.Action = rule.Action
	m.Description = rule.Description
	m.Enabled = rule.Enabled
	m.Expression = rule.Expression
	m.Ref = rule.Ref
	m.ActionParameters = rule.ActionParameters
	m.ExposedCredentialCheck = rule.ExposedCredentialCheck
	m.Logging = rule.Logging
	m.Ratelimit = rule.Ratelimit
	m.Position = types.Int64Value(int64(position))
}

// BuildCompositeID creates the composite resource ID
func (m *RulesetRuleModel) BuildCompositeID() string {
	var scopeType, scopeID string
	if !m.AccountID.IsNull() && m.AccountID.ValueString() != "" {
		scopeType = "accounts"
		scopeID = m.AccountID.ValueString()
	} else if !m.ZoneID.IsNull() && m.ZoneID.ValueString() != "" {
		scopeType = "zones"
		scopeID = m.ZoneID.ValueString()
	} else {
		return ""
	}

	return fmt.Sprintf(
		"%s/%s/%s/%s",
		scopeType,
		scopeID,
		m.RulesetID.ValueString(),
		m.RuleID.ValueString(),
	)
}

// MarshalJSON implements the json.Marshaler interface
func (m *RulesetRuleModel) MarshalJSON() (data []byte, err error) {
	// For creating a new rule, we marshal just the rule fields
	rule := struct {
		Action                 types.String
		ActionParameters       customfield.NestedObject[ruleset.RulesetRulesActionParametersModel]
		Description            types.String
		Enabled                types.Bool
		ExposedCredentialCheck customfield.NestedObject[ruleset.RulesetRulesExposedCredentialCheckModel]
		Expression             types.String
		Logging                customfield.NestedObject[ruleset.RulesetRulesLoggingModel]
		Ratelimit              customfield.NestedObject[ruleset.RulesetRulesRatelimitModel]
		Ref                    types.String
	}{
		Action:                 m.Action,
		ActionParameters:       m.ActionParameters,
		Description:            m.Description,
		Enabled:                m.Enabled,
		ExposedCredentialCheck: m.ExposedCredentialCheck,
		Expression:             m.Expression,
		Logging:                m.Logging,
		Ratelimit:              m.Ratelimit,
		Ref:                    m.Ref,
	}

	return apijsoncustom.MarshalRoot(rule)
}
