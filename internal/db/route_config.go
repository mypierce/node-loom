package db

import (
	"context"
	"database/sql"
)

type RouteLanding struct {
	Node     Node
	Inbound  Inbound
	External *ExternalNode
}

// NodeConfigInputs reads local inbounds and remote endpoints from one SQLite snapshot.
func (s *Store) NodeConfigInputs(ctx context.Context, nodeID string) ([]Inbound, []Route, map[string]RouteLanding, error) {
	tx, err := s.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, nil, err
	}
	defer tx.Rollback()

	inbounds, err := listInbounds(ctx, tx, nodeID)
	if err != nil {
		return nil, nil, nil, err
	}
	routes, err := listRoutes(ctx, tx, "WHERE entry_node_id = ? AND enabled = 1", []any{nodeID})
	if err != nil {
		return nil, nil, nil, err
	}
	landings := make(map[string]RouteLanding)
	for _, route := range routes {
		if route.Mode == Direct {
			continue
		}
		if route.LandingType == External {
			if _, ok := landings[route.LandingExternalID]; !ok {
				node, err := getExternalNode(ctx, tx, route.LandingExternalID)
				if err != nil {
					return nil, nil, nil, err
				}
				landings[node.ID] = RouteLanding{External: &node}
			}
			continue
		}
		if _, ok := landings[route.LandingInboundID]; ok {
			continue
		}
		inbound, err := routeInbound(ctx, tx, "landing_inbound_id", route.LandingInboundID, route.LandingNodeID)
		if err != nil {
			return nil, nil, nil, err
		}
		node, err := scanNode(tx.QueryRowContext(ctx, "SELECT "+nodeColumns+" FROM nodes WHERE id = ?", route.LandingNodeID))
		if err != nil {
			return nil, nil, nil, err
		}
		landings[inbound.ID] = RouteLanding{Node: node, Inbound: inbound}
	}
	return inbounds, routes, landings, tx.Commit()
}

type RouteTopology struct {
	Route
	EntryPort       int    `json:"entry_port"`
	LandingPort     int    `json:"landing_port"`
	EntryEnabled    bool   `json:"entry_enabled"`
	LandingEnabled  bool   `json:"landing_enabled"`
	LandingProtocol string `json:"landing_protocol"`
}

type RouteEndpointOption struct {
	Type     string `json:"type"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	NodeID   string `json:"node_id,omitempty"`
	NodeName string `json:"node_name,omitempty"`
	Server   string `json:"server,omitempty"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Enabled  bool   `json:"enabled"`
}

func (s *Store) ListRouteEndpoints(ctx context.Context) ([]RouteEndpointOption, error) {
	rows, err := s.QueryContext(ctx, `SELECT 'managed' AS type, i.id, i.name, n.id, n.name AS node_name,
		'' AS server, i.protocol, i.listen_port AS port, i.enabled
		FROM inbounds i JOIN nodes n ON n.id = i.node_id
		UNION ALL SELECT 'external', id, name, '', '', server, protocol, port, enabled FROM external_nodes
		ORDER BY node_name, name, port, type, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	options := make([]RouteEndpointOption, 0)
	for rows.Next() {
		var option RouteEndpointOption
		if err := rows.Scan(&option.Type, &option.ID, &option.Name, &option.NodeID, &option.NodeName, &option.Server,
			&option.Protocol, &option.Port, &option.Enabled); err != nil {
			return nil, err
		}
		options = append(options, option)
	}
	return options, rows.Err()
}

// ListRouteTopology provides listener details for the panel without including credentials.
func (s *Store) ListRouteTopology(ctx context.Context) ([]RouteTopology, error) {
	rows, err := s.QueryContext(ctx, `SELECT `+routeColumns+`,
		CASE WHEN mode = 'relay_realm' THEN COALESCE(entry_listen_port, 0)
			WHEN entry_type = 'external' THEN COALESCE((SELECT port FROM external_nodes WHERE id = entry_external_id), 0) ELSE
			COALESCE((SELECT listen_port FROM inbounds WHERE inbounds.id = entry_inbound_id), 0) END,
		CASE WHEN landing_type = 'external' THEN COALESCE((SELECT port FROM external_nodes WHERE id = landing_external_id), 0)
			ELSE COALESCE((SELECT listen_port FROM inbounds WHERE inbounds.id = landing_inbound_id), 0) END,
		CASE WHEN mode = 'relay_realm' THEN 1
			WHEN entry_type = 'external' THEN COALESCE((SELECT enabled FROM external_nodes WHERE id = entry_external_id), 0) ELSE
			COALESCE((SELECT enabled FROM inbounds WHERE inbounds.id = entry_inbound_id), 0) END,
		CASE WHEN landing_type = 'external' THEN COALESCE((SELECT enabled FROM external_nodes WHERE id = landing_external_id), 0)
			ELSE COALESCE((SELECT enabled FROM inbounds WHERE inbounds.id = landing_inbound_id), 0) END,
		CASE WHEN landing_type = 'external' THEN COALESCE((SELECT protocol FROM external_nodes WHERE id = landing_external_id), '')
			ELSE COALESCE((SELECT protocol FROM inbounds WHERE inbounds.id = landing_inbound_id), '') END
		FROM routes ORDER BY sort_order, created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	routes := make([]RouteTopology, 0)
	for rows.Next() {
		var route RouteTopology
		fields := append(route.Route.scanFields(), &route.EntryPort, &route.LandingPort,
			&route.EntryEnabled, &route.LandingEnabled, &route.LandingProtocol)
		if err := rows.Scan(fields...); err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, rows.Err()
}
