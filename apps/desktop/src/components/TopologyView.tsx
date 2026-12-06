import "@xyflow/react/dist/style.css";
import { Background, Controls, Edge, Node, ReactFlow } from "@xyflow/react";
import { useState } from "react";
import { ReconciliationReport, TopologyGraphView } from "../api/client";

interface TopologyViewProps {
  graph: TopologyGraphView | null;
  reconciliation: ReconciliationReport | null;
  stateFilter: string;
  onFilterChange: (nextFilter: string) => void;
  onSavePosition: (nodeId: string, posX: number, posY: number) => Promise<void>;
  onResolveDrift: (driftId: string, status: "accepted_update" | "blocked") => Promise<void>;
}

export function TopologyView({
  graph,
  reconciliation,
  stateFilter,
  onFilterChange,
  onSavePosition,
  onResolveDrift,
}: TopologyViewProps) {
  const [exportedJson, setExportedJson] = useState<string | null>(null);

  const rawNodes = graph?.nodes ?? [];
  const rawEdges = graph?.edges ?? [];
  const filteredNodes =
    stateFilter === "all"
      ? rawNodes
      : rawNodes.filter((node) => node.state_kind === stateFilter);
  const filteredIds = new Set(filteredNodes.map((n) => n.id));
  const filteredEdges = rawEdges.filter(
    (edge) => filteredIds.has(edge.source_node_id) && filteredIds.has(edge.target_node_id)
  );

  const flowNodes: Node[] = filteredNodes.map((n, idx) => ({
    id: n.id,
    position: {
      x: n.pos_x || 80 + (idx % 4) * 200,
      y: n.pos_y || 60 + Math.floor(idx / 4) * 140,
    },
    data: { label: `${n.label} [${n.state_kind}]` },
  }));

  const flowEdges: Edge[] = filteredEdges.map((e) => ({
    id: e.id,
    source: e.source_node_id,
    target: e.target_node_id,
    label: `${e.source_interface} <-> ${e.target_interface} (${e.state_kind})`,
    animated: e.state_kind === "verified",
  }));

  return (
    <div className="workflows-layout">
      <div className="workflows-column">
        <div className="inline-form">
          <select value={stateFilter} onChange={(e) => onFilterChange(e.target.value)}>
            <option value="all">All Topology States</option>
            <option value="expected">Expected Design</option>
            <option value="discovered">Discovered Reality</option>
            <option value="verified">Empirically Verified</option>
          </select>
          <button
            type="button"
            className="btn-secondary"
            onClick={() =>
              setExportedJson(JSON.stringify({ nodes: filteredNodes, edges: filteredEdges }, null, 2))
            }
          >
            Export Topology JSON
          </button>
        </div>

        <div
          style={{
            height: 340,
            width: "100%",
            border: "1px solid var(--border)",
            borderRadius: 8,
            background: "#0b1220",
          }}
        >
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            fitView
            onNodeDragStop={(_ev, node) => {
              void onSavePosition(node.id, node.position.x, node.position.y);
            }}
          >
            <Background />
            <Controls />
          </ReactFlow>
        </div>

        {exportedJson && <pre className="export-preview">{exportedJson}</pre>}
      </div>

      <div className="events-column">
        <h3>Port Mapping ({graph?.port_mappings.length ?? 0})</h3>
        {!graph || graph.port_mappings.length === 0 ? (
          <p className="muted">No links mapped yet.</p>
        ) : (
          <ul className="event-list">
            {graph.port_mappings.map((pm, idx) => (
              <li key={idx} className="event-item">
                <span className="event-type">{pm.link_status}</span>
                <strong>
                  {pm.device_a}:{pm.interface_a} &lt;-&gt; {pm.device_b}:{pm.interface_b}
                </strong>
                <span className="muted">
                  Method: {pm.verification_method} · Conf: {Math.round(pm.confidence * 100)}%
                </span>
              </li>
            ))}
          </ul>
        )}

        <h3>Reconciliation Drifts ({reconciliation?.drifts.length ?? 0})</h3>
        {!reconciliation || reconciliation.drifts.length === 0 ? (
          <p className="muted">No open configuration/state drifts.</p>
        ) : (
          <ul className="event-list">
            {reconciliation.drifts.map((drift) => (
              <li key={drift.id} className="event-item">
                <span className="event-type">
                  {drift.drift_type} [{drift.resolution_status}]
                </span>
                <span className="muted">
                  Expected: {drift.expected_value} | Found: {drift.discovered_value}
                </span>
                <div className="transition-row">
                  <button
                    type="button"
                    className="btn-chip"
                    onClick={() => void onResolveDrift(drift.id, "accepted_update")}
                  >
                    Accept Update
                  </button>
                  <button
                    type="button"
                    className="btn-chip"
                    onClick={() => void onResolveDrift(drift.id, "blocked")}
                  >
                    Block
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
