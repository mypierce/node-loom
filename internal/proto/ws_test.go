package proto

import (
	"encoding/json"
	"testing"
)

func TestConfigVersionCoversBundle(t *testing.T) {
	base := ApplyConfig{SingboxConfig: json.RawMessage(` { "outbounds": [] } `),
		RealmConfig: "realm", PingTargets: map[string]string{"a": "a.example:443", "b": "b.example:443"},
		PingProtocols: map[string]string{"b": PingProtocolQUIC}}
	version := ConfigVersion(base)
	if version == "" {
		t.Fatal("valid bundle has no version")
	}
	same := base
	same.SingboxConfig = json.RawMessage(`{"outbounds":[]}`)
	same.Version = version
	same.PingTargets = map[string]string{"b": "b.example:443", "a": "a.example:443"}
	if ConfigVersion(same) != version {
		t.Fatal("wire encoding or version field changed the digest")
	}
	changes := []func(*ApplyConfig){
		func(c *ApplyConfig) { c.SingboxConfig = json.RawMessage(`{}`) },
		func(c *ApplyConfig) { c.RealmConfig = "" },
		func(c *ApplyConfig) { c.PingTargets = map[string]string{"a": "1.2.3.4:443", "b": "b.example:443"} },
		func(c *ApplyConfig) { c.PingProtocols = nil },
	}
	for i, change := range changes {
		next := base
		change(&next)
		if ConfigVersion(next) == version {
			t.Errorf("change %d did not change the digest", i)
		}
	}
}
