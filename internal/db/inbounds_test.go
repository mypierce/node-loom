package db

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func TestInboundCRUD(t *testing.T) {
	store, err := openTestStore(t, filepath.Join(t.TempDir(), "inbounds.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := t.Context()
	first, err := store.CreateNode(ctx, NodeFields{Name: "Line", Role: "line"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.CreateNode(ctx, NodeFields{Name: "Landing", Role: "landing"})
	if err != nil {
		t.Fatal(err)
	}
	fields := InboundFields{Name: " primary ", Protocol: Hysteria2, ListenPort: 65535,
		Enabled: true, ConfigJSON: json.RawMessage(`{"password":"test"}`)}
	if _, err := store.CreateInbound(ctx, "missing", fields); !errors.Is(err, ErrNotFound) {
		t.Fatalf("create for missing node: %v", err)
	}
	inbound, err := store.CreateInbound(ctx, first.ID, fields)
	if err != nil || inbound.NodeID != first.ID || inbound.ID == "" || inbound.Name != "primary" ||
		inbound.ListenPort != 65535 || !inbound.Enabled || inbound.CreatedAt <= 0 {
		t.Fatalf("create inbound = %+v, %v", inbound, err)
	}
	if _, err := store.CreateInbound(ctx, first.ID, fields); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("create duplicate port: %v", err)
	}
	if _, err := store.CreateInbound(ctx, second.ID, fields); err != nil {
		t.Fatalf("same port on another node: %v", err)
	}

	fields.Name = "fallback"
	fields.ListenPort = 1
	another, err := store.CreateInbound(ctx, first.ID, fields)
	if err != nil {
		t.Fatal(err)
	}
	fields.Enabled = false
	if _, err := store.UpdateInbound(ctx, inbound.ID, fields); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("disable and move to an occupied port: %v", err)
	}
	inbounds, err := store.ListInbounds(ctx, first.ID)
	if err != nil || len(inbounds) != 2 || inbounds[0].ID != another.ID || inbounds[1].ID != inbound.ID || !inbounds[1].Enabled {
		t.Fatalf("list inbounds = %+v, %v", inbounds, err)
	}
	fields.ListenPort = 65535
	if updated, err := store.UpdateInbound(ctx, inbound.ID, fields); err != nil || updated.Enabled ||
		updated.ID != inbound.ID || updated.NodeID != inbound.NodeID || updated.CreatedAt != inbound.CreatedAt {
		t.Fatalf("update keeping own port = %+v, %v", updated, err)
	}
	for _, port := range []int{-1, 0, 65536} {
		fields.ListenPort = port
		if _, err := store.CreateInbound(ctx, first.ID, fields); !errors.Is(err, ErrInboundPort) {
			t.Errorf("create with port %d: %v", port, err)
		}
		if _, err := store.UpdateInbound(ctx, inbound.ID, fields); !errors.Is(err, ErrInboundPort) {
			t.Errorf("update with port %d: %v", port, err)
		}
	}

	deleted, err := store.DeleteInbound(ctx, inbound.ID)
	if err != nil || deleted.ID != inbound.ID || deleted.NodeID != first.ID {
		t.Fatalf("delete inbound = %+v, %v", deleted, err)
	}
	if _, err := store.Inbound(ctx, inbound.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted inbound: %v", err)
	}
	if _, err := store.DeleteInbound(ctx, inbound.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete missing inbound: %v", err)
	}
	fields.ListenPort = 65535
	if _, err := store.UpdateInbound(ctx, inbound.ID, fields); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing inbound: %v", err)
	}
	if _, err := store.CreateInbound(ctx, first.ID, fields); err != nil {
		t.Fatalf("reuse port after deletion: %v", err)
	}
}

func TestInboundConcurrentPortConflict(t *testing.T) {
	store, err := openTestStore(t, filepath.Join(t.TempDir(), "inbounds.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := t.Context()
	node, err := store.CreateNode(ctx, NodeFields{Name: "Both", Role: "both"})
	if err != nil {
		t.Fatal(err)
	}
	fields := InboundFields{Name: "inbound", Protocol: Shadowsocks, ListenPort: 8443, ConfigJSON: json.RawMessage("{}")}
	const requests = 8
	results := make(chan error, requests)
	var group sync.WaitGroup
	for range requests {
		group.Go(func() {
			_, err := store.CreateInbound(ctx, node.ID, fields)
			results <- err
		})
	}
	group.Wait()
	close(results)
	var created int
	for err := range results {
		switch {
		case err == nil:
			created++
		case errors.Is(err, ErrPortConflict):
		default:
			t.Errorf("unexpected insert error: %v", err)
		}
	}
	if created != 1 {
		t.Fatalf("created %d inbounds for a single port", created)
	}
}
