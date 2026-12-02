package proto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	TypeRegister    = "register"
	TypeMetrics     = "metrics"
	TypeApplyAck    = "apply_ack"
	TypeApplyConfig = "apply_config"
	TypeUpdateAgent = "update_agent"

	AgentPath            = "/ws/agent"
	MetricsInterval      = 3 * time.Second
	AgentTimeout         = 4 * MetricsInterval
	AgentDownloadTimeout = 5 * time.Minute
)

type Message[T any] struct {
	Type string `json:"type"`
	Data T      `json:"data"`
}

type Register struct {
	Hostname          string `json:"hostname"`
	OS                string `json:"os"`
	Arch              string `json:"arch"`
	IPv4              string `json:"ipv4"`
	IPv6              string `json:"ipv6"`
	LocalIPv4         string `json:"local_ipv4,omitempty"`
	SingboxVersion    string `json:"singbox_version"`
	RealmVersion      string `json:"realm_version"`
	AgentVersion      string `json:"agent_version,omitempty"`
	AgentSHA256       string `json:"agent_sha256,omitempty"`
	SecureUpdates     bool   `json:"secure_updates,omitempty"`
	SSHAvailable      bool   `json:"ssh_available,omitempty"`
	TerminalAvailable bool   `json:"terminal_available,omitempty"`
}

type UpdateAgent struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Version string `json:"version"`
}

// PingProtocolQUIC indicates a UDP-only landing where TCP cannot measure latency.
const (
	PingProtocolQUIC = "quic"
	// Keep the existing wire fields so older agents can still apply the bundle.
	PingProtocolQUICObfsPrefix = "quic+"
)

type Metrics struct {
	CPUPct           float64            `json:"cpu_pct"`
	MemUsed          uint64             `json:"mem_used"`
	MemTotal         uint64             `json:"mem_total"`
	DiskUsed         uint64             `json:"disk_used"`
	DiskTotal        uint64             `json:"disk_total"`
	RXBPS            uint64             `json:"rx_bps"`
	TXBPS            uint64             `json:"tx_bps"`
	RXTotal          uint64             `json:"rx_total"`
	TXTotal          uint64             `json:"tx_total"`
	UptimeSec        uint64             `json:"uptime_sec"`
	TCPConns         int                `json:"tcp_conns"`
	AgentUpdateError string             `json:"agent_update_error,omitempty"`
	PingVersion      string             `json:"ping_version,omitempty"`
	Pings            map[string]float64 `json:"pings"`
}

type ApplyAck struct {
	Version string `json:"version"`
	Success bool   `json:"success"`
	Error   string `json:"error"`
}

type ApplyConfig struct {
	Version       string            `json:"version,omitempty"`
	SingboxConfig json.RawMessage   `json:"singbox_config"`
	RealmConfig   string            `json:"realm_config,omitempty"`
	PingTargets   map[string]string `json:"ping_targets,omitempty"`
	PingProtocols map[string]string `json:"ping_protocols,omitempty"`
}

// ConfigVersion hashes the configuration fields as one JSON document. JSON
// encoding orders map keys and compacts embedded sing-box JSON for the wire.
func ConfigVersion(config ApplyConfig) string {
	config.Version = ""
	payload, err := json.Marshal(config)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(payload)
	return "sha256-" + hex.EncodeToString(digest[:])
}
