package proto

const (
	AgentSSHPath     = "/ws/agent/ssh"
	SSHRequestHeader = "X-NodeLoom-SSH-Request"
	TypeOpenSSH      = "open_ssh"
	SSHFrameLimit    = 128 << 10
)

type OpenSSH struct {
	ID string `json:"id"`
}

// SSHFrame is used on the dedicated terminal connection. Binary frames carry
// only terminal input or output.
type SSHFrame struct {
	Type        string `json:"type"`
	User        string `json:"user,omitempty"`
	Password    string `json:"password,omitempty"`
	PrivateKey  string `json:"private_key,omitempty"`
	Passphrase  string `json:"passphrase,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Message     string `json:"message,omitempty"`
	Rows        int    `json:"rows,omitempty"`
	Cols        int    `json:"cols,omitempty"`
}
