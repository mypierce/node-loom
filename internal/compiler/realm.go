package compiler

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"pulse-relay/internal/db"
)

func writeRealmEndpoint(config *strings.Builder, port int, remote, protocol string) {
	if config.Len() > 0 {
		config.WriteByte('\n')
	}
	// Realm accepts IPv4-mapped IPv6 connections on this socket by default.
	listen := net.JoinHostPort("::", strconv.Itoa(port))
	fmt.Fprintf(config, "[[endpoints]]\nlisten = %q\nremote = %q\n", listen, remote)
	switch protocol {
	case db.Hysteria2:
		config.WriteString("[endpoints.network]\nuse_udp = true\nno_tcp = true\n")
	case db.Shadowsocks, db.ShadowsocksAEAD, db.SOCKS5:
		config.WriteString("[endpoints.network]\nuse_udp = true\n")
	}
}
