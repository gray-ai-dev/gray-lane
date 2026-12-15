package main

// The trusted-host registry, the Go copy of @gray/lane's TRUSTED_HOST_REGISTRY
// (workers/packages/lane/src/trusted-hosts.ts): which host id a host name a customer may trust is. Verifying a host
// (its TLS certificate, which egress checks on every dial) and trusting it (the customer's policy, by these ids) are
// two things; this table names the hosts, nothing here dials or refuses anything. trusted_hosts_test.go holds the
// table to the published workers/packages/lane/vendors/trusted-hosts.json and runs the matcher over the shared host
// cases of workers/packages/lane/test/fixtures/trusted-host-cases.json, which the TS matcher runs too.
//
// A row is `official` (one of the lane's official vendor hosts, bound to the model publishers it is the official API
// of) or a specialist host's own id with no publishers. A row names its hosts exactly: one host, or a template of a
// prefix, one region from a closed list and a suffix (bedrock-runtime.<region>.amazonaws.com). No suffix match, no
// wildcard. No specialist row ships yet.

// officialHostID is the id of the official vendor hosts.
const officialHostID = "official"

// hostTemplate is a regional row's hosts: prefix + region + suffix, the region one of regions.
type hostTemplate struct {
	prefix  string
	suffix  string
	regions []string
}

// trustedHostRow is one row: an exact host, or a template (host "").
type trustedHostRow struct {
	id         string
	host       string
	template   *hostTemplate
	publishers []string
}

// trustedHosts is the registry, in @gray/lane's order: the official hosts are routeTable's (routes.go), the first
// three and then the OpenAI-compatible vendors', each bound to its model publisher.
var trustedHosts = []trustedHostRow{
	{id: officialHostID, host: "api.anthropic.com", publishers: []string{"anthropic"}},
	{id: officialHostID, host: "api.openai.com", publishers: []string{"openai"}},
	{id: officialHostID, host: "chatgpt.com", publishers: []string{"openai"}},
	{id: officialHostID, host: "generativelanguage.googleapis.com", publishers: []string{"google"}},
	{id: officialHostID, host: "api.deepseek.com", publishers: []string{"deepseek"}},
	{id: officialHostID, host: "api.moonshot.ai", publishers: []string{"moonshotai"}},
	{id: officialHostID, host: "api.moonshot.cn", publishers: []string{"moonshotai"}},
	{id: officialHostID, host: "api.z.ai", publishers: []string{"z-ai"}},
	{id: officialHostID, host: "open.bigmodel.cn", publishers: []string{"z-ai"}},
	{id: officialHostID, host: "api.minimax.io", publishers: []string{"minimax"}},
	{id: officialHostID, host: "api.minimax.cn", publishers: []string{"minimax"}},
	{id: officialHostID, host: "dashscope-intl.aliyuncs.com", publishers: []string{"qwen"}},
	{id: officialHostID, host: "dashscope.aliyuncs.com", publishers: []string{"qwen"}},
}

// trustedHostMatch is what a host is in the registry.
type trustedHostMatch struct {
	hostID     string
	official   bool
	publishers []string
}

// matchesHost is whether row names host, compared exactly (lower case is the caller's: a dialed host name is).
func (row trustedHostRow) matchesHost(host string) bool {
	if row.template == nil {
		return host == row.host
	}
	for _, region := range row.template.regions {
		if host == row.template.prefix+region+row.template.suffix {
			return true
		}
	}
	return false
}

// trustedHostIn is the row of rows that names host, or false. @gray/lane's trustedHostByName is its twin.
func trustedHostIn(rows []trustedHostRow, host string) (trustedHostMatch, bool) {
	if host == "" {
		return trustedHostMatch{}, false
	}
	for _, row := range rows {
		if row.matchesHost(host) {
			return trustedHostMatch{hostID: row.id, official: row.id == officialHostID, publishers: row.publishers}, true
		}
	}
	return trustedHostMatch{}, false
}
