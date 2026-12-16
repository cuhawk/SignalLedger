package ingest

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

func normalize(v Vendor, raw json.RawMessage) ([]Event, error) {
	switch v {
	case EntraSignIn, EntraAudit:
		return entra(v, raw)
	case Workspace, Calendar:
		return google(v, raw)
	case Notion:
		return notion(raw)
	case MCPAudit:
		return mcpAudit(raw)
	default:
		return nil, errors.New("unknown vendor")
	}
}

func entra(v Vendor, raw json.RawMessage) ([]Event, error) {
	var x struct {
		ID, UserID, UserPrincipalName, IPAddress, CreatedDateTime, ActivityDateTime, ActivityDisplayName, Result, UniqueTokenIdentifier string
		AutonomousSystemNumber                                                                                                          json.Number
		Status                                                                                                                          *struct{ ErrorCode *int }
		Location                                                                                                                        struct {
			CountryOrRegion string
			GeoCoordinates  struct{ Latitude, Longitude *float64 }
		}
		DeviceDetail struct{ DeviceID string }
		InitiatedBy  struct {
			User struct{ ID, UserPrincipalName, IPAddress string }
			App  struct{ AppID string }
		}
		AuthenticationDetails []struct {
			AuthenticationMethod, AuthenticationStepResultDetail string
			Succeeded                                            bool
		}
		TargetResources []struct {
			ModifiedProperties []struct{ DisplayName, NewValue string }
		}
	}
	if err := json.Unmarshal(raw, &x); err != nil {
		return nil, err
	}
	src := Endpoint{IP: x.IPAddress, ASN: x.AutonomousSystemNumber.String(), Device: x.DeviceDetail.DeviceID, Country: x.Location.CountryOrRegion, Latitude: x.Location.GeoCoordinates.Latitude, Longitude: x.Location.GeoCoordinates.Longitude}
	var events []Event
	add := func(id, actor, ts string, class int, d Details) error {
		event, err := newEvent(v, raw, id, actor, ts, class, src, d)
		if err == nil {
			events = append(events, event)
		}
		return err
	}
	if v == EntraSignIn {
		user := x.UserID
		if user == "" {
			user = x.UserPrincipalName
		}
		d := Details{Kind: "login", Token: x.UniqueTokenIdentifier}
		if x.Status != nil && x.Status.ErrorCode != nil {
			switch *x.Status.ErrorCode {
			case 0:
				d.Outcome = "success"
			case 50126, 50034:
				d.Outcome = "failure"
			}
		}
		if err := add(x.ID, user, x.CreatedDateTime, 3002, d); err != nil {
			return nil, err
		}
		for i, step := range x.AuthenticationDetails {
			method := strings.ToLower(step.AuthenticationMethod)
			if !strings.Contains(method, "notification") && !strings.Contains(method, "push") {
				continue
			}
			outcome := "accept"
			if !step.Succeeded {
				result := strings.ToLower(step.AuthenticationStepResultDetail)
				if !strings.Contains(result, "denied") && !strings.Contains(result, "declined") {
					continue
				}
				outcome = "deny"
			}
			if err := add(x.ID+"/mfa/"+strconv.Itoa(i), user, x.CreatedDateTime, 3002, Details{Kind: "mfa_push", Outcome: outcome}); err != nil {
				return nil, err
			}
		}
		return events, nil
	}
	user := x.InitiatedBy.User.ID
	if user == "" {
		user = x.InitiatedBy.User.UserPrincipalName
	}
	if user == "" {
		user = x.InitiatedBy.App.AppID
	}
	src.IP = x.InitiatedBy.User.IPAddress
	d := Details{Kind: "account_change", Outcome: strings.ToLower(x.Result)}
	class := 3001
	name := strings.ToLower(x.ActivityDisplayName)
	if strings.Contains(name, "consent") || strings.Contains(name, "delegated permission") || strings.Contains(name, "app role assignment") {
		d.Kind = "oauth_grant"
		class = 6003
		var scopes []string
		for _, target := range x.TargetResources {
			for _, p := range target.ModifiedProperties {
				scopes = append(scopes, p.NewValue)
			}
		}
		d.Scope = strings.Join(scopes, " ")
	}
	if err := add(x.ID, user, x.ActivityDateTime, class, d); err != nil {
		return nil, err
	}
	return events, nil
}

func google(v Vendor, raw json.RawMessage) ([]Event, error) {
	var x struct {
		ID        struct{ Time, UniqueQualifier, CustomerID, ApplicationName string }
		Actor     struct{ Email, ProfileID string }
		IPAddress string
		Events    []struct {
			Name, Type string
			Parameters []struct {
				Name, Value string
				MultiValue  []string
			}
		}
	}
	if err := json.Unmarshal(raw, &x); err != nil {
		return nil, err
	}
	if x.ID.UniqueQualifier == "" || len(x.Events) == 0 {
		return nil, errors.New("missing Google event identity")
	}
	var events []Event
	user := x.Actor.ProfileID
	if user == "" {
		user = x.Actor.Email
	}
	for i, e := range x.Events {
		class := 6003
		name := strings.ToLower(e.Name)
		d := Details{Kind: name}
		var shareType string
		src := Endpoint{IP: x.IPAddress}
		for _, p := range e.Parameters {
			switch strings.ToLower(p.Name) {
			case "scope", "scopes":
				d.Scope = strings.Join(append([]string{p.Value}, p.MultiValue...), " ")
			case "scope_type", "acl_scope_type", "acl_scope", "calendar_acl_scope", "grantee_type", "visibility":
				shareType = strings.ToLower(p.Value)
			case "token_id":
				d.Token = p.Value
			case "asn":
				src.ASN = p.Value
			case "device_id":
				src.Device = p.Value
			}
		}
		switch name {
		case "login_success", "login_failure":
			class, d.Kind, d.Outcome = 3002, "login", "success"
			if name == "login_failure" {
				d.Outcome = "failure"
			}
		case "authorize", "grant", "oauth_grant":
			d.Kind, d.Outcome = "oauth_grant", "success"
		case "change_calendar_acl", "change_calendar_acls", "change_calendar_acl_rule", "calendar_share":
			d.Kind, d.Outcome = "share", "success"
			if shareType == "default" || shareType == "public" || shareType == "anyone" {
				d.Scope = strings.TrimSpace(d.Scope + " public_share")
			}
		case "create_user", "delete_user", "suspend_user", "unsuspend_user":
			class, d.Kind = 3001, "account_change"
		}
		id := strings.Join([]string{x.ID.CustomerID, x.ID.ApplicationName, x.ID.UniqueQualifier, strconv.Itoa(i)}, "/")
		event, err := newEvent(v, raw, id, user, x.ID.Time, class, src, d)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, nil
}

func notion(raw json.RawMessage) ([]Event, error) {
	var x struct {
		ID, Timestamp, Action string
		Actor                 struct{ ID string }
		IP                    string `json:"ip_address"`
		Details               struct {
			Scopes     []string
			Visibility string
			Public     bool
		}
	}
	if err := json.Unmarshal(raw, &x); err != nil {
		return nil, err
	}
	d := Details{Kind: x.Action, Scope: strings.Join(x.Details.Scopes, " ")}
	switch x.Action {
	case "oauth_grant", "integration.connected", "integration.scope_updated":
		d.Kind, d.Outcome = "oauth_grant", "success"
	case "page.shared", "share.created":
		d.Kind, d.Outcome = "share", "success"
		if x.Details.Public || strings.EqualFold(x.Details.Visibility, "public") || strings.EqualFold(x.Details.Visibility, "anyone") {
			d.Scope = strings.TrimSpace(d.Scope + " public_share")
		}
	case "page.exported", "workspace.exported":
		d.Kind, d.Scope, d.Outcome = "export", "bulk_export", "success"
	}
	event, err := newEvent(Notion, raw, x.ID, x.Actor.ID, x.Timestamp, 6003, Endpoint{IP: x.IP}, d)
	if err != nil {
		return nil, err
	}
	return []Event{event}, nil
}

var mcpEventClasses = map[string][2]int{
	"tool_call":        {6003, 1},
	"tool_register":    {6003, 2},
	"policy_block":     {3003, 99},
	"scope_escalation": {3003, 1},
	"sandbox_denial":   {6003, 99},
	"egress_block":     {4001, 5},
	"prompt_injection": {2004, 1},
}

func mcpAudit(raw json.RawMessage) ([]Event, error) {
	var x struct {
		EventID        string `json:"event_id"`
		Timestamp      string `json:"timestamp"`
		EventType      string `json:"event_type"`
		AgentID        string `json:"agent_id"`
		SessionID      string `json:"session_id"`
		TenantID       string `json:"tenant_id"`
		TargetTenantID string `json:"target_tenant_id"`
		ServerName     string `json:"server_name"`
		ToolName       string `json:"tool_name"`
		ToolSchemaHash string `json:"tool_schema_hash"`
		PrivilegeLevel string `json:"privilege_level"`
		Outcome        string `json:"outcome"`
		Scope          string `json:"scope"`
		DestHost       string `json:"dest_host"`
		SrcIP          string `json:"src_ip"`
		Reason         string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &x); err != nil {
		return nil, err
	}
	eventType := strings.ToLower(strings.TrimSpace(x.EventType))
	spec, ok := mcpEventClasses[eventType]
	if !ok {
		return nil, errors.New("unsupported mcp-audit event_type")
	}
	outcome := normalizeMCPOutcome(x.Outcome, eventType)
	src := Endpoint{}
	if addr, err := netip.ParseAddr(strings.TrimSpace(x.SrcIP)); err == nil {
		src.IP = addr.String()
	}
	d := Details{
		Kind:           eventType,
		Outcome:        outcome,
		Scope:          strings.TrimSpace(x.Scope),
		EventName:      eventType,
		ServerName:     strings.TrimSpace(x.ServerName),
		ToolName:       strings.TrimSpace(x.ToolName),
		ToolSchemaHash: strings.TrimSpace(x.ToolSchemaHash),
		PrivilegeLevel: strings.ToLower(strings.TrimSpace(x.PrivilegeLevel)),
		TenantID:       strings.TrimSpace(x.TenantID),
		TargetTenantID: strings.TrimSpace(x.TargetTenantID),
		DestHost:       strings.ToLower(strings.TrimSpace(x.DestHost)),
		Reason:         strings.TrimSpace(x.Reason),
	}
	event, err := newEvent(MCPAudit, raw, strings.TrimSpace(x.EventID), strings.TrimSpace(x.AgentID), strings.TrimSpace(x.Timestamp), spec[0], src, d)
	if err != nil {
		return nil, err
	}
	event.Activity = spec[1]
	event.Type = spec[0]*100 + spec[1]
	event.ActivityName = eventType
	event.Severity = mcpSeverity(eventType, d.PrivilegeLevel, outcome)
	if sess := strings.TrimSpace(x.SessionID); sess != "" {
		event.Actor.User.Name = sess
	}
	if d.ToolName != "" || d.ServerName != "" {
		op := d.ToolName
		if op == "" {
			op = eventType
		}
		api := &API{Operation: op}
		if d.ServerName != "" {
			api.Service = &Service{Name: d.ServerName}
		}
		event.API = api
	}
	return []Event{event}, nil
}

func normalizeMCPOutcome(raw, eventType string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "allow", "allowed", "success", "accept":
		return "success"
	case "deny", "denied", "block", "blocked", "failure", "rejected":
		return "failure"
	case "":
		switch eventType {
		case "policy_block", "sandbox_denial", "egress_block", "prompt_injection":
			return "failure"
		default:
			return "unknown"
		}
	default:
		return "unknown"
	}
}

func mcpSeverity(eventType, privilege, outcome string) int {
	switch eventType {
	case "prompt_injection", "egress_block":
		return 4
	case "sandbox_denial", "scope_escalation":
		if outcome == "failure" || privilege == "high" || privilege == "admin" {
			return 4
		}
		return 3
	case "policy_block":
		return 3
	default:
		return 1
	}
}
