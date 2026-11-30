//go:build !linux

package agent

import "context"

func openFirewallPort(context.Context, int) error {
	return nil
}
