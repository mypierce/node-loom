package hub

import (
	"context"
	"testing"
	"time"
)

func TestPushConfigsHandlesUpdateRetryWithoutConfigChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	retry := make(chan time.Time, 1)
	retry <- time.Now()
	retried := false
	New(nil).PushConfigs(ctx, "", nil, nil, nil, retry, func() {
		retried = true
		cancel()
	})
	if !retried {
		t.Fatal("update retry did not run on the existing connection")
	}
}
