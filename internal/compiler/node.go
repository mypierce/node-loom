package compiler

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
)

// CompileNode builds the configuration bundle for one Agent.
func CompileNode(nodeID string, inbounds []db.Inbound, routes []db.Route, landings map[string]db.RouteLanding) (proto.ApplyConfig, error) {
	singbox, err := buildSingbox(inbounds)
	if err != nil {
		return proto.ApplyConfig{}, err
	}
	activeInbounds := make(map[string]bool, len(singbox.Inbounds))
	for _, inbound := range singbox.Inbounds {
		activeInbounds[inbound.Tag] = true
	}

	var realm strings.Builder
	config := proto.ApplyConfig{PingTargets: make(map[string]string)}
	for _, route := range routes {
		if !route.Enabled || route.EntryNodeID != nodeID || route.Mode == db.Direct {
			continue
		}
		if route.Mode != db.RelayRealm && !activeInbounds[route.EntryInboundID] {
			continue
		}

		landing := landings[route.LandingInboundID]
		if route.LandingType == db.External {
			landing = landings[route.LandingExternalID]
		}
		endpoint := managedEndpoint(landing.Node, landing.Inbound)
		if landing.External != nil {
			endpoint = externalEndpoint(*landing.External)
		}
		available := endpoint.usable()
		if route.Mode == db.RelaySingbox {
			rule := singboxRouteRule{Inbound: []string{route.EntryInboundID}, Action: "reject"}
			if available {
				tag := "relay-" + route.ID
				out, err := endpoint.outbound(tag)
				if err != nil {
					return proto.ApplyConfig{}, fmt.Errorf("route %q: %w", route.Name, err)
				}
				if out.DomainResolver != "" && singbox.DNS == nil {
					singbox.DNS = &singboxDNS{Servers: []singboxDNSServer{{Type: "local", Tag: "local"}}}
				}
				singbox.Outbounds = append(singbox.Outbounds, out)
				rule.Action, rule.Outbound = "route", tag
			}
			singbox.Route.Rules = append(singbox.Route.Rules, rule)
		}
		if !available {
			continue
		}

		remote := endpoint.address()
		config.PingTargets[route.ID] = remote
		if endpoint.protocol() == db.Hysteria2 {
			if config.PingProtocols == nil {
				config.PingProtocols = make(map[string]string)
			}
			config.PingProtocols[route.ID] = proto.PingProtocolQUIC
			if endpoint.external != nil {
				options, err := ExternalOptions(endpoint.external.ExternalNodeFields)
				if err != nil {
					return proto.ApplyConfig{}, fmt.Errorf("route %q: %w", route.Name, err)
				}
				if options.Obfs != "" {
					config.PingProtocols[route.ID] = proto.PingProtocolQUICObfsPrefix + options.Obfs + ":" + options.ObfsPassword
				}
			}
		}
		if route.Mode == db.RelayRealm {
			writeRealmEndpoint(&realm, route.EntryListenPort, remote, endpoint.protocol())
		}
	}

	config.SingboxConfig, err = json.Marshal(singbox)
	config.RealmConfig = realm.String()
	return config, err
}

type HostVariant struct {
	Family string
	Host   string
}

func normalizeHost(raw string) (string, bool) {
	host := strings.TrimSpace(raw)
	if inner, ok := strings.CutPrefix(host, "["); ok {
		if ip, ok := strings.CutSuffix(inner, "]"); ok && net.ParseIP(ip) != nil {
			host = ip
		}
	}
	return host, validHost(host)
}

// ConnectionHosts returns all usable connection endpoints for a node.
// When override_host is unset and both public IPv4 and IPv6 exist, both families are returned.
func ConnectionHosts(node db.Node) []HostVariant {
	if host, ok := normalizeHost(node.OverrideHost); ok {
		return []HostVariant{{Host: host}}
	}
	v4, ok4 := normalizeHost(node.PublicIPv4)
	v6, ok6 := normalizeHost(node.PublicIPv6)
	switch {
	case ok4 && ok6:
		return []HostVariant{{Family: "IPv4", Host: v4}, {Family: "IPv6", Host: v6}}
	case ok4:
		return []HostVariant{{Host: v4}}
	case ok6:
		return []HostVariant{{Host: v6}}
	default:
		return nil
	}
}

// ConnectionHost returns the node's preferred unbracketed host, if usable.
func ConnectionHost(node db.Node) string {
	hosts := ConnectionHosts(node)
	if len(hosts) == 0 {
		return ""
	}
	return hosts[0].Host
}
