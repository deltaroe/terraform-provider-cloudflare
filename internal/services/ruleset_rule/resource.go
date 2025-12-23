package ruleset_rule

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/cloudflare/cloudflare-go/v6"
	"github.com/cloudflare/cloudflare-go/v6/option"
	"github.com/cloudflare/cloudflare-go/v6/rulesets"
	"github.com/cloudflare/terraform-provider-cloudflare/internal/apijsoncustom"
	"github.com/cloudflare/terraform-provider-cloudflare/internal/customfield"
	"github.com/cloudflare/terraform-provider-cloudflare/internal/logging"
	"github.com/cloudflare/terraform-provider-cloudflare/internal/services/ruleset"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Ensure provider defined types fully satisfy framework interfaces.
var _ resource.ResourceWithConfigure = (*RulesetRuleResource)(nil)
var _ resource.ResourceWithImportState = (*RulesetRuleResource)(nil)

func NewResource() resource.Resource {
	return &RulesetRuleResource{}
}

// RulesetRuleResource defines the resource implementation.
type RulesetRuleResource struct {
	client *cloudflare.Client
}

func (r *RulesetRuleResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ruleset_rule"
}

func (r *RulesetRuleResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	client, ok := req.ProviderData.(*cloudflare.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"unexpected resource configure type",
			fmt.Sprintf("Expected *cloudflare.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}

	r.client = client
}

func (r *RulesetRuleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan *RulesetRuleModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Step 1: Read the entire ruleset
	rulesetModel, err := r.readRuleset(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("failed to read ruleset", err.Error())
		return
	}

	// Step 2: Get current rules from ruleset
	rules, diags := rulesetModel.Rules.AsStructSliceT(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Step 3: Calculate insert position
	insertPosition := r.calculateInsertPosition(rules, plan)
	if insertPosition < 0 {
		resp.Diagnostics.AddError("invalid position", "before_rule_id or after_rule_id not found in ruleset")
		return
	}

	// Step 4: Create new rule from plan
	newRule := ruleset.RulesetRulesModel{
		Action:                 plan.Action,
		ActionParameters:       plan.ActionParameters,
		Description:            plan.Description,
		Enabled:                plan.Enabled,
		ExposedCredentialCheck: plan.ExposedCredentialCheck,
		Expression:             plan.Expression,
		Logging:                plan.Logging,
		Ratelimit:              plan.Ratelimit,
		Ref:                    plan.Ref,
	}

	// Step 5: Insert rule at position
	updatedRules := r.insertRuleAtPosition(rules, newRule, insertPosition)

	// Step 6: Update ruleset with new rules array
	rulesetModel.Rules, diags = customfield.NewObjectList(ctx, updatedRules)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Step 7: Marshal ruleset for API call
	rulesetBytes, err := rulesetModel.MarshalJSONForUpdate(*rulesetModel)
	if err != nil {
		resp.Diagnostics.AddError("failed to serialize ruleset", err.Error())
		return
	}

	// Step 8: Call API to update ruleset
	params := r.buildRulesetParams(plan)
	res := new(http.Response)
	env := ruleset.RulesetResultEnvelope{*rulesetModel}

	_, err = r.client.Rulesets.Update(
		ctx,
		plan.RulesetID.ValueString(),
		params,
		option.WithRequestBody("application/json", rulesetBytes),
		option.WithResponseBodyInto(&res),
		option.WithMiddleware(logging.Middleware(ctx)),
	)
	if err != nil {
		resp.Diagnostics.AddError("failed to update ruleset", err.Error())
		return
	}

	// Step 9: Deserialize response
	bytes, _ := io.ReadAll(res.Body)
	err = apijsoncustom.UnmarshalComputed(bytes, &env)
	if err != nil {
		resp.Diagnostics.AddError("failed to deserialize response", err.Error())
		return
	}

	// Step 10: Find the created rule in response
	updatedRulesList, diags := env.Result.Rules.AsStructSliceT(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	matchedRule, matchedPosition := r.findMatchingRule(updatedRulesList, plan)
	if matchedRule == nil {
		resp.Diagnostics.AddError("rule not found in response",
			"The rule was created but could not be located in the API response. Consider using the 'ref' field for reliable matching.")
		return
	}

	// Step 11: Populate state with matched rule
	plan.PopulateFromRulesetRule(matchedRule, matchedPosition)
	plan.ID = types.StringValue(plan.BuildCompositeID())

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *RulesetRuleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state *RulesetRuleModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Step 1: Read the entire ruleset
	rulesetModel, err := r.readRuleset(ctx, state)
	if err != nil {
		if isNotFoundError(err) {
			resp.Diagnostics.AddWarning("Ruleset not found",
				"The ruleset was not found and will be removed from state")
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("failed to read ruleset", err.Error())
		return
	}

	// Step 2: Find the specific rule by ID
	rules, diags := rulesetModel.Rules.AsStructSliceT(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	ruleID := state.RuleID.ValueString()
	var matchedRule *ruleset.RulesetRulesModel
	var position int

	for i, rule := range rules {
		if rule.ID.ValueString() == ruleID {
			matchedRule = &rules[i]
			position = i
			break
		}
	}

	// Step 3: Handle rule not found
	if matchedRule == nil {
		resp.Diagnostics.AddWarning("Rule not found in ruleset",
			"The rule was not found in the ruleset and will be removed from state")
		resp.State.RemoveResource(ctx)
		return
	}

	// Step 4: Update state with current rule values
	state.PopulateFromRulesetRule(matchedRule, position)

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *RulesetRuleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan *RulesetRuleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var state *RulesetRuleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Step 1: Read current ruleset
	rulesetModel, err := r.readRuleset(ctx, plan)
	if err != nil {
		resp.Diagnostics.AddError("failed to read ruleset", err.Error())
		return
	}

	// Step 2: Get current rules
	rules, diags := rulesetModel.Rules.AsStructSliceT(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Step 3: Find the rule to update
	ruleID := state.RuleID.ValueString()
	ruleIndex := -1
	for i, rule := range rules {
		if rule.ID.ValueString() == ruleID {
			ruleIndex = i
			break
		}
	}

	if ruleIndex < 0 {
		resp.Diagnostics.AddError("rule not found",
			"The rule to update was not found in the ruleset")
		return
	}

	// Step 4: Create updated rule (preserve ID)
	updatedRule := ruleset.RulesetRulesModel{
		ID:                     state.RuleID,
		Action:                 plan.Action,
		ActionParameters:       plan.ActionParameters,
		Description:            plan.Description,
		Enabled:                plan.Enabled,
		ExposedCredentialCheck: plan.ExposedCredentialCheck,
		Expression:             plan.Expression,
		Logging:                plan.Logging,
		Ratelimit:              plan.Ratelimit,
		Ref:                    plan.Ref,
	}

	// Step 5: Handle positioning changes
	currentPosition := ruleIndex
	desiredPosition := r.calculateInsertPosition(rules, plan)

	if desiredPosition >= 0 && desiredPosition != currentPosition {
		// Remove from current position
		rules = append(rules[:currentPosition], rules[currentPosition+1:]...)

		// Adjust desired position if removing from before it
		if currentPosition < desiredPosition {
			desiredPosition--
		}

		// Insert at new position
		rules = r.insertRuleAtPosition(rules, updatedRule, desiredPosition)
	} else {
		// Update in place
		rules[ruleIndex] = updatedRule
	}

	// Step 6: Update ruleset
	rulesetModel.Rules, diags = customfield.NewObjectList(ctx, rules)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	rulesetBytes, err := rulesetModel.MarshalJSONForUpdate(*rulesetModel)
	if err != nil {
		resp.Diagnostics.AddError("failed to serialize ruleset", err.Error())
		return
	}

	// Step 7: Call API
	params := r.buildRulesetParams(plan)
	res := new(http.Response)
	env := ruleset.RulesetResultEnvelope{*rulesetModel}

	_, err = r.client.Rulesets.Update(
		ctx,
		plan.RulesetID.ValueString(),
		params,
		option.WithRequestBody("application/json", rulesetBytes),
		option.WithResponseBodyInto(&res),
		option.WithMiddleware(logging.Middleware(ctx)),
	)
	if err != nil {
		resp.Diagnostics.AddError("failed to update ruleset", err.Error())
		return
	}

	// Step 8: Parse response and find updated rule
	bytes, _ := io.ReadAll(res.Body)
	err = apijsoncustom.UnmarshalComputed(bytes, &env)
	if err != nil {
		resp.Diagnostics.AddError("failed to deserialize response", err.Error())
		return
	}

	updatedRules, diags := env.Result.Rules.AsStructSliceT(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Find by ID
	var finalRule *ruleset.RulesetRulesModel
	var finalPosition int
	for i, rule := range updatedRules {
		if rule.ID.ValueString() == state.RuleID.ValueString() {
			finalRule = &updatedRules[i]
			finalPosition = i
			break
		}
	}

	if finalRule == nil {
		resp.Diagnostics.AddError("rule not found after update",
			"Could not locate the rule in the updated ruleset")
		return
	}

	// Step 9: Update state
	plan.PopulateFromRulesetRule(finalRule, finalPosition)
	plan.ID = types.StringValue(plan.BuildCompositeID())

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *RulesetRuleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state *RulesetRuleModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Step 1: Read current ruleset
	rulesetModel, err := r.readRuleset(ctx, state)
	if err != nil {
		if isNotFoundError(err) {
			// Ruleset already deleted - success
			return
		}
		resp.Diagnostics.AddError("failed to read ruleset", err.Error())
		return
	}

	// Step 2: Find and remove the rule
	rules, diags := rulesetModel.Rules.AsStructSliceT(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	ruleID := state.RuleID.ValueString()
	ruleIndex := -1
	for i, rule := range rules {
		if rule.ID.ValueString() == ruleID {
			ruleIndex = i
			break
		}
	}

	if ruleIndex < 0 {
		// Rule already deleted - success
		return
	}

	// Remove rule from slice
	updatedRules := append(rules[:ruleIndex], rules[ruleIndex+1:]...)

	// Step 3: Update ruleset
	rulesetModel.Rules, diags = customfield.NewObjectList(ctx, updatedRules)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	rulesetBytes, err := rulesetModel.MarshalJSONForUpdate(*rulesetModel)
	if err != nil {
		resp.Diagnostics.AddError("failed to serialize ruleset", err.Error())
		return
	}

	params := r.buildRulesetParams(state)

	_, err = r.client.Rulesets.Update(
		ctx,
		state.RulesetID.ValueString(),
		params,
		option.WithRequestBody("application/json", rulesetBytes),
		option.WithMiddleware(logging.Middleware(ctx)),
	)
	if err != nil {
		resp.Diagnostics.AddError("failed to update ruleset", err.Error())
		return
	}

	// Success - Terraform will remove from state
}

func (r *RulesetRuleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	var data *RulesetRuleModel = new(RulesetRuleModel)

	// Parse import ID: {accounts|zones}/{account_id|zone_id}/{ruleset_id}/{rule_id}
	parts := strings.Split(req.ID, "/")
	if len(parts) != 4 {
		resp.Diagnostics.AddError("invalid import ID format",
			fmt.Sprintf("expected {accounts|zones}/{id}/{ruleset_id}/{rule_id}, got %s", req.ID))
		return
	}

	scopeType := parts[0]
	scopeID := parts[1]
	rulesetID := parts[2]
	ruleID := parts[3]

	// Validate format
	if (scopeType != "accounts" && scopeType != "zones") || len(scopeID) != 32 || len(rulesetID) != 32 || len(ruleID) != 32 {
		resp.Diagnostics.AddError("invalid import ID format",
			fmt.Sprintf("invalid ID components, got %s", req.ID))
		return
	}

	// Set identifiers based on scope type
	switch scopeType {
	case "accounts":
		data.AccountID = types.StringValue(scopeID)
	case "zones":
		data.ZoneID = types.StringValue(scopeID)
	}

	data.RulesetID = types.StringValue(rulesetID)
	data.RuleID = types.StringValue(ruleID)

	// Read the ruleset and find the rule
	rulesetModel, err := r.readRuleset(ctx, data)
	if err != nil {
		resp.Diagnostics.AddError("failed to read ruleset", err.Error())
		return
	}

	rules, diags := rulesetModel.Rules.AsStructSliceT(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	var matchedRule *ruleset.RulesetRulesModel
	var position int
	for i, rule := range rules {
		if rule.ID.ValueString() == ruleID {
			matchedRule = &rules[i]
			position = i
			break
		}
	}

	if matchedRule == nil {
		resp.Diagnostics.AddError("rule not found",
			"The specified rule was not found in the ruleset")
		return
	}

	// Populate state
	data.PopulateFromRulesetRule(matchedRule, position)
	data.ID = types.StringValue(data.BuildCompositeID())

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Helper functions

// readRuleset fetches the complete ruleset
func (r *RulesetRuleResource) readRuleset(ctx context.Context, data *RulesetRuleModel) (*ruleset.RulesetModel, error) {
	params := rulesets.RulesetGetParams{}
	if !data.AccountID.IsNull() && data.AccountID.ValueString() != "" {
		params.AccountID = cloudflare.F(data.AccountID.ValueString())
	} else if !data.ZoneID.IsNull() && data.ZoneID.ValueString() != "" {
		params.ZoneID = cloudflare.F(data.ZoneID.ValueString())
	}

	res := new(http.Response)
	env := ruleset.RulesetResultEnvelope{}

	_, err := r.client.Rulesets.Get(
		ctx,
		data.RulesetID.ValueString(),
		params,
		option.WithResponseBodyInto(&res),
		option.WithMiddleware(logging.Middleware(ctx)),
	)
	if err != nil {
		return nil, err
	}

	bytes, _ := io.ReadAll(res.Body)
	err = apijsoncustom.Unmarshal(bytes, &env)
	if err != nil {
		return nil, err
	}

	return &env.Result, nil
}

// buildRulesetParams creates params with account_id or zone_id
func (r *RulesetRuleResource) buildRulesetParams(data *RulesetRuleModel) rulesets.RulesetUpdateParams {
	params := rulesets.RulesetUpdateParams{}
	if !data.AccountID.IsNull() && data.AccountID.ValueString() != "" {
		params.AccountID = cloudflare.F(data.AccountID.ValueString())
	} else if !data.ZoneID.IsNull() && data.ZoneID.ValueString() != "" {
		params.ZoneID = cloudflare.F(data.ZoneID.ValueString())
	}
	return params
}

// calculateInsertPosition determines where to insert the rule
func (r *RulesetRuleResource) calculateInsertPosition(rules []ruleset.RulesetRulesModel, data *RulesetRuleModel) int {
	// If before_rule_ref specified
	if !data.BeforeRuleRef.IsNull() && data.BeforeRuleRef.ValueString() != "" {
		targetRef := data.BeforeRuleRef.ValueString()
		for i, rule := range rules {
			if rule.Ref.ValueString() == targetRef {
				return i // Insert before this position
			}
		}
		return -1 // Not found - error
	}

	// If after_rule_ref specified
	if !data.AfterRuleRef.IsNull() && data.AfterRuleRef.ValueString() != "" {
		targetRef := data.AfterRuleRef.ValueString()
		for i, rule := range rules {
			if rule.Ref.ValueString() == targetRef {
				return i + 1 // Insert after this position
			}
		}
		return -1 // Not found - error
	}

	// No positioning specified - append to end
	return len(rules)
}

// insertRuleAtPosition inserts a rule into the slice at the specified position
func (r *RulesetRuleResource) insertRuleAtPosition(rules []ruleset.RulesetRulesModel, newRule ruleset.RulesetRulesModel, position int) []ruleset.RulesetRulesModel {
	if position > len(rules) {
		position = len(rules)
	}
	result := make([]ruleset.RulesetRulesModel, 0, len(rules)+1)
	result = append(result, rules[:position]...)
	result = append(result, newRule)
	result = append(result, rules[position:]...)
	return result
}

// findMatchingRule locates the created rule by ref
func (r *RulesetRuleResource) findMatchingRule(rules []ruleset.RulesetRulesModel, data *RulesetRuleModel) (*ruleset.RulesetRulesModel, int) {
	// Match by ref (required field)
	ref := data.Ref.ValueString()
	for i, rule := range rules {
		if rule.Ref.ValueString() == ref {
			return &rules[i], i
		}
	}
	return nil, -1
}

// isNotFoundError checks if an error indicates a 404 not found
func isNotFoundError(err error) bool {
	// Check if error is a 404
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "not found")
}
