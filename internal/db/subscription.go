package db

import (
	"context"
	"database/sql"
)

type SubscriptionInputs struct {
	Routes        []Route
	Nodes         map[string]Node
	Inbounds      map[string]Inbound
	ExternalNodes map[string]ExternalNode
}

// SubscriptionInputs keeps the routes, addresses and credentials in one read snapshot.
func (s *Store) SubscriptionInputs(ctx context.Context) (SubscriptionInputs, error) {
	tx, err := s.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return SubscriptionInputs{}, err
	}
	defer tx.Rollback()

	inputs, err := readSubscriptionInputs(ctx, tx, "WHERE enabled = 1", nil)
	if err != nil {
		return SubscriptionInputs{}, err
	}
	return inputs, tx.Commit()
}

func readSubscriptionInputs(ctx context.Context, tx *sql.Tx, where string, args []any) (SubscriptionInputs, error) {
	routes, err := listRoutes(ctx, tx, where, args)
	if err != nil {
		return SubscriptionInputs{}, err
	}
	inputs := SubscriptionInputs{
		Routes: routes, Nodes: make(map[string]Node), Inbounds: make(map[string]Inbound),
		ExternalNodes: make(map[string]ExternalNode),
	}
	for _, route := range routes {
		for _, id := range []string{route.EntryExternalID, route.LandingExternalID} {
			if _, ok := inputs.ExternalNodes[id]; id == "" || ok {
				continue
			}
			node, err := getExternalNode(ctx, tx, id)
			if err != nil {
				return SubscriptionInputs{}, err
			}
			inputs.ExternalNodes[id] = node
		}
		for _, nodeID := range []string{route.EntryNodeID, route.LandingNodeID} {
			if _, ok := inputs.Nodes[nodeID]; nodeID == "" || ok {
				continue
			}
			node, err := scanNode(tx.QueryRowContext(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE id = ?", nodeID))
			if err != nil {
				return SubscriptionInputs{}, err
			}
			inputs.Nodes[nodeID] = node
		}
		for _, inboundID := range []string{route.EntryInboundID, route.LandingInboundID} {
			if _, ok := inputs.Inbounds[inboundID]; inboundID == "" || ok {
				continue
			}
			inbound, err := scanInbound(tx.QueryRowContext(ctx, "SELECT "+inboundColumns+" FROM inbounds WHERE id = ?", inboundID))
			if err != nil {
				return SubscriptionInputs{}, err
			}
			inputs.Inbounds[inboundID] = inbound
		}
	}
	return inputs, nil
}
