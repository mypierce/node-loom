//go:build linux

package agent

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func openFirewallPort(ctx context.Context, port int) error {
	if port < 1 || port > 65535 {
		return nil
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	portStr := strconv.Itoa(port)

	if ufw, err := exec.LookPath("ufw"); err == nil {
		if status, err := exec.CommandContext(cmdCtx, ufw, "status").CombinedOutput(); err == nil &&
			strings.Contains(string(status), "Status: active") {
			out, err := exec.CommandContext(cmdCtx, ufw, "allow", portStr).CombinedOutput()
			if err != nil {
				return fmt.Errorf("ufw allow %s: %w (%s)", portStr, err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}

	if fw, err := exec.LookPath("firewall-cmd"); err == nil {
		if state, err := exec.CommandContext(cmdCtx, fw, "--state").CombinedOutput(); err == nil &&
			strings.TrimSpace(string(state)) == "running" {
			for _, args := range [][]string{
				{"--add-port=" + portStr + "/tcp", "--add-port=" + portStr + "/udp"},
				{"--permanent", "--add-port=" + portStr + "/tcp", "--add-port=" + portStr + "/udp"},
			} {
				if out, err := exec.CommandContext(cmdCtx, fw, args...).CombinedOutput(); err != nil {
					return fmt.Errorf("firewall-cmd %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
				}
			}
			return nil
		}
	}

	for _, tool := range []string{"iptables", "ip6tables"} {
		bin, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		rules, err := exec.CommandContext(cmdCtx, bin, "-S", "INPUT").CombinedOutput()
		if err != nil {
			continue
		}
		text := string(rules)
		if !strings.Contains(text, "-P INPUT DROP") && !strings.Contains(text, "-j REJECT") && !strings.Contains(text, "-j DROP") {
			continue
		}
		for _, proto := range []string{"tcp", "udp"} {
			if exec.CommandContext(cmdCtx, bin, "-C", "INPUT", "-p", proto, "--dport", portStr, "-j", "ACCEPT").Run() == nil {
				continue
			}
			if out, err := exec.CommandContext(cmdCtx, bin, "-I", "INPUT", "1", "-p", proto, "--dport", portStr, "-j", "ACCEPT").CombinedOutput(); err != nil {
				return fmt.Errorf("%s allow %s/%s: %w (%s)", tool, portStr, proto, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}
