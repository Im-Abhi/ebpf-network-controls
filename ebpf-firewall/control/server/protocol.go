package server

// Command is a discrete operation the control server can execute.
type Command string

const (
	CmdBlock         Command = "block"
	CmdUnblock       Command = "unblock"
	CmdList          Command = "list"
	CmdStatus        Command = "status"
	CmdClear         Command = "clear"
	CmdStats         Command = "stats"
	CmdListPorts     Command = "listports"
	CmdSetDefault    Command = "setdefault"
	CmdDefault       Command = "default"
	CmdConntrack     Command = "conntrack"
	CmdBlockDomain   Command = "block-domain"
	CmdUnblockDomain Command = "unblock-domain"
	CmdListDomains   Command = "list-domains"
	CmdClearDomains  Command = "clear-domains"
)

// Request is a single JSON command received over the control socket.
// Direction selects which policy the command applies to: "in" (default, the
// XDP ingress path), "out" (the TC egress path), or "both". An empty
// Direction is normalized to "in" by the server.
type Request struct {
	Command   Command `json:"command"`
	Value     string  `json:"value,omitempty"`
	Protocol  string  `json:"protocol,omitempty"`
	Port      uint16  `json:"port,omitempty"`
	SPort     uint16  `json:"sport,omitempty"`
	Action    string  `json:"action,omitempty"`
	Priority  uint32  `json:"priority,omitempty"`
	Direction string  `json:"direction,omitempty"`
}

// PortRule is a protocol+port+destination rule as returned by the server.
// Action is the per-rule verdict ("pass" or "drop"); Priority orders rules
// that could match the same packet (higher wins; at equal priority the more
// specific port rule wins, and a tie against an IP rule resolves to DROP).
type PortRule struct {
	Protocol string `json:"protocol,omitempty"`
	Port     uint16 `json:"port,omitempty"`
	SPort    uint16 `json:"sport,omitempty"`
	Dst      string `json:"dst"`
	Action   string `json:"action"`
	Priority uint32 `json:"priority,omitempty"`
}

// BlockedRule is a CIDR rule as returned by the server, including its action
// and priority.
type BlockedRule struct {
	Cidr     string `json:"cidr"`
	Action   string `json:"action"`
	Priority uint32 `json:"priority"`
}

// ConntrackEntry is a tracked TCP flow as returned by the server. State is
// one of "new", "established", or "closed"; AgeSeconds is the time since the
// last accepted packet on the flow.
type ConntrackEntry struct {
	Src        string  `json:"src"`
	Dst        string  `json:"dst"`
	Sport      uint16  `json:"sport"`
	Dport      uint16  `json:"dport"`
	Protocol   string  `json:"protocol"`
	State      string  `json:"state"`
	AgeSeconds float64 `json:"age_seconds"`
}

// Stats holds aggregated global packet and byte counters. DomainDrops and
// QuicDrops carry the URL-filtering counters (COUNTER_EGRESS_DOMAIN_DROP /
// COUNTER_EGRESS_QUIC_DROP): TCP streams dropped on a blocklisted domain and
// UDP/443 datagrams dropped by the QUIC fence. Only the egress stats carry
// them — on ingress stats they are zero and omitted from JSON.
type Stats struct {
	TotalPackets uint64 `json:"total_packets"`
	TotalBytes   uint64 `json:"total_bytes"`
	DropPackets  uint64 `json:"drop_packets"`
	DropBytes    uint64 `json:"drop_bytes"`
	PassPackets  uint64 `json:"pass_packets"`
	PassBytes    uint64 `json:"pass_bytes"`
	DomainDrops  uint64 `json:"domain_drops,omitempty"`
	QuicDrops    uint64 `json:"quic_drops,omitempty"`
}

// Response is the JSON reply sent back to the client. BlockedRules/PortRules
// carry the ingress tables; EgressRules/EgressPortRules carry the egress
// tables when the request asked for "out"/"both". Direction echoes the
// normalized direction so multi-table replies are unambiguous for clients.
type Response struct {
	OK              bool             `json:"ok"`
	Error           string           `json:"error,omitempty"`
	Blocked         []string         `json:"blocked"`
	BlockedRules    []BlockedRule    `json:"blocked_rules"`
	Domains         []string         `json:"domains"`
	Count           int              `json:"count,omitempty"`
	Iface           string           `json:"interface,omitempty"`
	Attached        bool             `json:"attached,omitempty"`
	Stats           *Stats           `json:"stats,omitempty"`
	PortRules       []PortRule       `json:"port_rules"`
	Conntrack       []ConntrackEntry `json:"conntrack"`
	Default         string           `json:"default_policy,omitempty"`
	AttachMode      string           `json:"attach_mode,omitempty"`
	Direction       string           `json:"direction,omitempty"`
	EgressRules     []BlockedRule    `json:"egress_rules"`
	EgressPortRules []PortRule       `json:"egress_port_rules"`
	EgressDefault   string           `json:"egress_default_policy,omitempty"`
	EgressAttached  bool             `json:"egress_attached,omitempty"`
	EgressStats     *Stats           `json:"egress_stats,omitempty"`
}
