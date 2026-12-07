package mgmt

var rolePerms = map[string]map[string]bool{
	"viewer":          {"incident.read": true, "report.read": true},
	"analyst":         {"incident.read": true, "incident.update": true, "report.read": true, "report.export": true},
	"investigator":    {"incident.read": true, "incident.update": true, "evidence.reveal": true, "evidence.content": true, "report.read": true, "report.export": true, "response.ticket": true, "response.isolate": true},
	"policy_author":   {"incident.read": true, "policy.read": true, "policy.draft": true, "report.read": true},
	"policy_approver": {"incident.read": true, "policy.read": true, "policy.approve": true, "report.read": true},
	"auditor":         {"incident.read": true, "policy.read": true, "audit.read": true, "report.read": true, "report.export": true, "compliance.read": true},
	"admin":           {"incident.read": true, "policy.read": true, "policy.draft": true, "audit.read": true, "retention.purge": true, "connector.manage": true, "report.read": true, "report.export": true, "user.manage": true, "compliance.read": true, "compliance.manage": true, "agent.manage": true, "agent.approve": true, "response.ticket": true, "response.isolate": true, "integrations.manage": true},
	"ingest_service":  {"ingest": true},
	"user_admin":      {"user.manage": true, "agent.manage": true, "agent.approve": true},
}

func can(roles []string, perm string) bool {
	for _, r := range roles {
		if rp, ok := rolePerms[r]; ok && rp[perm] {
			return true
		}
	}
	return false
}

func canSeeChannel(channels []string, channel string) bool {
	if len(channels) == 0 {
		return true
	}
	for _, c := range channels {
		if c == channel {
			return true
		}
	}
	return false
}
