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

	AgentPath       = "/ws/agent"
	MetricsInterval = 3 * time.Second
	AgentTimeout    = 4 * MetricsInterval
)

type Message[T any] struct {
	Type string `json:"type"`
	Data T      `json:"data"`
}

type Register struct {
	Hostname       string `json:"hostname"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	SingboxVersion string `json:"singbox_version"`
	RealmVersion   string `json:"realm_version"`
}

type Metrics struct {
	CPUPct    float64            `json:"cpu_pct"`
	MemUsed   uint64             `json:"mem_used"`
	MemTotal  uint64             `json:"mem_total"`
	DiskUsed  uint64             `json:"disk_used"`
	DiskTotal uint64             `json:"disk_total"`
	RXBPS     uint64             `json:"rx_bps"`
	TXBPS     uint64             `json:"tx_bps"`
	RXTotal   uint64             `json:"rx_total"`
	TXTotal   uint64             `json:"tx_total"`
	UptimeSec uint64             `json:"uptime_sec"`
	TCPConns  int                `json:"tcp_conns"`
	Pings     map[string]float64 `json:"pings"`
}

type ApplyAck struct {
	Version string `json:"version"`
	Success bool   `json:"success"`
	Error   string `json:"error"`
}

type ApplyConfig struct {
	Version       string            `json:"version"`
	SingboxConfig json.RawMessage   `json:"singbox_config"`
	RealmConfig   string            `json:"realm_config,omitempty"`
	PingTargets   map[string]string `json:"ping_targets,omitempty"`
}

func ConfigVersion(config []byte) string {
	digest := sha256.Sum256(config)
	return "sha256-" + hex.EncodeToString(digest[:])
}
