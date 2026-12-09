package main

import (
	"fmt"
	"strings"
)

// WfpEndpointRule describes one outbound permit filter (remote IPv4/hostname resolved to IP by caller).
type WfpEndpointRule struct {
	Name       string
	RemoteAddr string
	Priority   uint16
}

// WfpIsolationPlan is the ordered WFP permit list plus a catch-all block label.
type WfpIsolationPlan struct {
	Sublayer string
	Block    string
	Allows   []WfpEndpointRule
}

// BuildWfpIsolationPlan turns allowed hosts into sorted permit rules and a block-all rule name.
func BuildWfpIsolationPlan(allowHosts []string, label string) WfpIsolationPlan {
	plan := WfpIsolationPlan{
		Sublayer: "DataWarden Agent isolation",
		Block:    fmt.Sprintf("DLP block outbound (%s)", label),
	}
	seen := map[string]struct{}{}
	for i, h := range allowHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		plan.Allows = append(plan.Allows, WfpEndpointRule{
			Name:       fmt.Sprintf("DLP allow %s", h),
			RemoteAddr: h,
			Priority:   uint16(1000 + i),
		})
	}
	return plan
}
