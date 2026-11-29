package compiler

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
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
		host := ConnectionHost(landing.Node)
		available := landing.Inbound.Enabled && host != ""
		if route.Mode == db.RelaySingbox {
			rule := singboxRouteRule{Inbound: []string{route.EntryInboundID}, Action: "reject"}
			if available {
				tag := "relay-" + route.ID
				out, err := landingOutbound(tag, host, landing.Inbound)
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

		remote := net.JoinHostPort(host, strconv.Itoa(landing.Inbound.ListenPort))
		config.PingTargets[route.ID] = remote
		if landing.Inbound.Protocol == db.Hysteria2 {
			if config.PingProtocols == nil {
				config.PingProtocols = make(map[string]string)
			}
			config.PingProtocols[route.ID] = proto.PingProtocolQUIC
		}
		if route.Mode == db.RelayRealm {
			writeRealmEndpoint(&realm, route.EntryListenPort, remote, landing.Inbound.Protocol)
		}
	}

	config.SingboxConfig, err = json.Marshal(singbox)
	config.RealmConfig = realm.String()
	return config, err
}

// ConnectionHost returns the node's preferred unbracketed host, if usable.
func ConnectionHost(node db.Node) string {
	for _, host := range []string{node.OverrideHost, node.PublicIPv4, node.PublicIPv6} {
		host = strings.TrimSpace(host)
		if inner, ok := strings.CutPrefix(host, "["); ok {
			if ip, ok := strings.CutSuffix(inner, "]"); ok && net.ParseIP(ip) != nil {
				host = ip
			}
		}
		if validHost(host) {
			return host
		}
	}
	return ""
}
