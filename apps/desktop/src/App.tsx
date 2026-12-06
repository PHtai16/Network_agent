import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  ApprovalRecordDTO,
  AuditRecord,
  buildEventsWebSocketUrl,
  ChatMessageDTO,
  ConfigBackupDTO,
  DeploymentResultDTO,
  DeviceDTO,
  DocumentationExportDTO,
  HealthStatus,
  HypothesisRecord,
  KnowledgeItemDTO,
  LiveEventDTO,
  ManagedSessionInfo,
  ModelProviderConfigDTO,
  neaApi,
  NetworkDocumentationReportDTO,
  ProjectContextSnapshotDTO,
  ProjectSummary,
  ReconciliationReport,
  RecoveryRecordDTO,
  RenderedConfigDTO,
  RequirementAnalysis,
  RequirementItem,
  SerialPortInfo,
  SkillDetailDTO,
  SkillRunDTO,
  SkillSummary,
  TopologyGraphView,
  ValidationRunDTO,
  VendorDocSummaryDTO,
  WorkflowDetail,
  WorkflowEvent,
} from "./api/client";
import { DocumentationView } from "./components/DocumentationView";
import { KnowledgeView } from "./components/KnowledgeView";
import { NativeChatView } from "./components/NativeChatView";
import { SkillsManagementView } from "./components/SkillsManagementView";
import { TopologyView } from "./components/TopologyView";
import { ValidationRecoveryView } from "./components/ValidationRecoveryView";

type WorkspaceTab =
  | "workflows"
  | "chat"
  | "devices"
  | "requirements"
  | "topology"
  | "configs"
  | "approvals"
  | "validation"
  | "documentation"
  | "knowledge"
  | "skills"
  | "audit";

const NEXT_TRANSITIONS: Record<string, string[]> = {
  PENDING: ["RUNNING", "CANCELLED"],
  RUNNING: ["PAUSED", "WAITING_APPROVAL", "BLOCKED", "FAILED", "COMPLETED", "CANCELLED"],
  PAUSED: ["RUNNING", "CANCELLED"],
  WAITING_APPROVAL: ["RUNNING", "PAUSED", "CANCELLED"],
  BLOCKED: ["RUNNING", "CANCELLED"],
  FAILED: ["RUNNING", "CANCELLED"],
  COMPLETED: [],
  CANCELLED: [],
};

export function App() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [skills, setSkills] = useState<SkillSummary[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [workflows, setWorkflows] = useState<WorkflowDetail[]>([]);
  const [selectedWorkflowId, setSelectedWorkflowId] = useState<string | null>(null);
  const [events, setEvents] = useState<WorkflowEvent[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditRecord[]>([]);
  const [devices, setDevices] = useState<DeviceDTO[]>([]);
  const [sessions, setSessions] = useState<ManagedSessionInfo[]>([]);
  const [hypotheses, setHypotheses] = useState<HypothesisRecord[]>([]);
  const [serialPorts, setSerialPorts] = useState<SerialPortInfo[]>([]);
  const [devHostname, setDevHostname] = useState("");
  const [devVendor, setDevVendor] = useState("cisco");
  const [devIp, setDevIp] = useState("");
  const [requirements, setRequirements] = useState<RequirementItem[]>([]);
  const [reqAnalysis, setReqAnalysis] = useState<RequirementAnalysis | null>(null);
  const [reqFilename, setReqFilename] = useState("network_spec.txt");
  const [reqText, setReqText] = useState("");
  const [topologyGraph, setTopologyGraph] = useState<TopologyGraphView | null>(null);
  const [reconciliation, setReconciliation] = useState<ReconciliationReport | null>(null);
  const [topoFilter, setTopoFilter] = useState("all");
  const [renderedConfigs, setRenderedConfigs] = useState<RenderedConfigDTO[]>([]);
  const [configBackups, setConfigBackups] = useState<ConfigBackupDTO[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRecordDTO[]>([]);
  const [deployments, setDeployments] = useState<DeploymentResultDTO[]>([]);
  const [validationRuns, setValidationRuns] = useState<ValidationRunDTO[]>([]);
  const [recoveryHistory, setRecoveryHistory] = useState<RecoveryRecordDTO[]>([]);
  const [docPreview, setDocPreview] = useState<NetworkDocumentationReportDTO | null>(null);
  const [docExports, setDocExports] = useState<DocumentationExportDTO[]>([]);
  const [chatMessages, setChatMessages] = useState<ChatMessageDTO[]>([]);
  const [aiProviders, setAiProviders] = useState<ModelProviderConfigDTO[]>([]);
  const [projectContext, setProjectContext] = useState<ProjectContextSnapshotDTO | null>(null);
  const [skillRuns, setSkillRuns] = useState<SkillRunDTO[]>([]);
  const [selectedSkillDetail, setSelectedSkillDetail] = useState<SkillDetailDTO | null>(null);
  const [knowledgeItems, setKnowledgeItems] = useState<KnowledgeItemDTO[]>([]);
  const [vendorDocs, setVendorDocs] = useState<VendorDocSummaryDTO[]>([]);
  const [liveEvents, setLiveEvents] = useState<LiveEventDTO[]>([]);
  const [wsStatus, setWsStatus] = useState<"disconnected" | "connected">("disconnected");
  const [approvalReasons, setApprovalReasons] = useState<Record<string, string>>({});
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("workflows");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exportPreview, setExportPreview] = useState<string | null>(null);

  const [projectName, setProjectName] = useState("");
  const [projectDesc, setProjectDesc] = useState("");
  const [projectEnv, setProjectEnv] = useState<"lab" | "production">("lab");

  const [workflowType, setWorkflowType] = useState("network-deployment");
  const [workflowStage, setWorkflowStage] = useState("Project Import");

  const loadBootstrap = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [h, projs, sk] = await Promise.all([
        neaApi.getHealth(),
        neaApi.listProjects(false),
        neaApi.listSkills(),
      ]);
      setHealth(h);
      setProjects(projs);
      setSkills(sk);
      setSelectedProjectId((prev) =>
        prev && projs.some((p) => p.id === prev) ? prev : projs[0]?.id ?? null
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load NEA runtime");
    } finally {
      setLoading(false);
    }
  }, []);

  const loadProjectData = useCallback(async (projectId: string) => {
    setError(null);
    try {
      const [
        wfs,
        audits,
        devs,
        sess,
        hyps,
        coms,
        reqs,
        analysis,
        topo,
        drifts,
        cfgs,
        bkps,
        apprs,
        deps,
        vals,
        recs,
        dprev,
        dexps,
        chats,
        provs,
        ctx,
        sruns,
        know,
        vdocs,
      ] = await Promise.all([
        neaApi.listWorkflows(projectId),
        neaApi.listAudit(projectId),
        neaApi.listDevices(projectId),
        neaApi.listSessions(projectId),
        neaApi.listHypotheses(projectId),
        neaApi.listSerialPorts(),
        neaApi.listRequirements(projectId),
        neaApi.analyzeRequirements(projectId),
        neaApi.getTopology(projectId),
        neaApi.listDrifts(projectId),
        neaApi.listConfigurations(projectId),
        neaApi.listBackups(projectId),
        neaApi.listApprovals(projectId),
        neaApi.listDeployments(projectId),
        neaApi.listValidations(projectId),
        neaApi.listRecoveryHistory(projectId),
        neaApi.previewDocumentation(projectId),
        neaApi.listDocumentationExports(projectId),
        neaApi.listChatMessages(projectId),
        neaApi.listAiProviders(),
        neaApi.getProjectContext(projectId),
        neaApi.listSkillRuns(projectId),
        neaApi.listKnowledge({ include_stale: true }),
        neaApi.listVendorDocs(),
      ]);
      setWorkflows(wfs);
      setAuditLogs(audits);
      setDevices(devs);
      setSessions(sess);
      setHypotheses(hyps);
      setSerialPorts(coms);
      setRequirements(reqs);
      setReqAnalysis(analysis);
      setTopologyGraph(topo);
      setReconciliation(drifts);
      setRenderedConfigs(cfgs);
      setConfigBackups(bkps);
      setApprovals(apprs);
      setDeployments(deps);
      setValidationRuns(vals);
      setRecoveryHistory(recs);
      setDocPreview(dprev);
      setDocExports(dexps);
      setChatMessages(chats);
      setAiProviders(provs);
      setProjectContext(ctx);
      setSkillRuns(sruns);
      setKnowledgeItems(know);
      setVendorDocs(vdocs);
      setSelectedWorkflowId((prev) =>
        prev && wfs.some((w) => w.id === prev) ? prev : wfs[0]?.id ?? null
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load project state");
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  useEffect(() => {
    if (!selectedProjectId) {
      setWorkflows([]);
      setAuditLogs([]);
      setSelectedWorkflowId(null);
      setEvents([]);
      return;
    }
    void loadProjectData(selectedProjectId);
  }, [selectedProjectId, loadProjectData]);

  useEffect(() => {
    if (!selectedProjectId) {
      setLiveEvents([]);
      setWsStatus("disconnected");
      return;
    }
    let cancelled = false;
    setLiveEvents([]);
    const ws = new WebSocket(buildEventsWebSocketUrl(selectedProjectId));
    ws.onopen = () => {
      if (!cancelled) setWsStatus("connected");
    };
    ws.onclose = () => {
      if (!cancelled) setWsStatus("disconnected");
    };
    ws.onerror = () => {
      if (!cancelled) setWsStatus("disconnected");
    };
    ws.onmessage = (evt) => {
      if (cancelled) return;
      try {
        const parsed = JSON.parse(String(evt.data)) as LiveEventDTO;
        setLiveEvents((prev) => {
          if (prev.some((item) => item.event_id === parsed.event_id)) {
            return prev;
          }
          return [parsed, ...prev].slice(0, 50);
        });
      } catch {
        // ignore malformed websocket event payloads
      }
    };
    return () => {
      cancelled = true;
      ws.close();
    };
  }, [selectedProjectId]);

  useEffect(() => {
    if (!selectedWorkflowId) {
      setEvents([]);
      return;
    }
    neaApi
      .listWorkflowEvents(selectedWorkflowId)
      .then(setEvents)
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Failed to load workflow events");
      });
  }, [selectedWorkflowId]);

  const handleCreateProject = async (e: FormEvent) => {
    e.preventDefault();
    if (!projectName.trim()) return;
    setError(null);
    try {
      const created = await neaApi.createProject({
        name: projectName.trim(),
        description: projectDesc.trim(),
        environment: projectEnv,
      });
      setProjectName("");
      setProjectDesc("");
      await loadBootstrap();
      setSelectedProjectId(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create project failed");
    }
  };

  const handleArchiveProject = async () => {
    if (!selectedProjectId) return;
    setError(null);
    try {
      await neaApi.archiveProject(selectedProjectId);
      setExportPreview(null);
      await loadBootstrap();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Archive project failed");
    }
  };

  const handleExportProject = async () => {
    if (!selectedProjectId) return;
    setError(null);
    try {
      const bundle = await neaApi.exportProject(selectedProjectId);
      setExportPreview(JSON.stringify(bundle, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Export project failed");
    }
  };

  const handleCreateWorkflow = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId) return;
    setError(null);
    try {
      const wf = await neaApi.createWorkflow(selectedProjectId, {
        workflow_type: workflowType,
        current_stage: workflowStage.trim() || "initialized",
        checkpoint: { initiated_from: "local-web-ui" },
      });
      await loadProjectData(selectedProjectId);
      setSelectedWorkflowId(wf.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create workflow failed");
    }
  };

  const handleTransition = async (workflowId: string, targetStatus: string) => {
    if (!selectedProjectId) return;
    setError(null);
    try {
      await neaApi.transitionWorkflow(workflowId, {
        target_status: targetStatus,
        reason: `Transitioned to ${targetStatus} via NEA UI`,
      });
      await loadProjectData(selectedProjectId);
      const updatedEvents = await neaApi.listWorkflowEvents(workflowId);
      setEvents(updatedEvents);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Workflow transition failed");
    }
  };

  const selectedProject = projects.find((p) => p.id === selectedProjectId) ?? null;
  const selectedWorkflow = workflows.find((w) => w.id === selectedWorkflowId) ?? null;

  return (
    <div className="nea-shell">
      <aside className="nea-sidebar">
        <div className="nea-brand">
          <span className="nea-brand-tag">NEA</span>
          <div>
            <h1>Network Engineer Agent</h1>
            <p className="muted">Local-First Core Workspace</p>
          </div>
        </div>

        <section className="health-card">
          <div className="health-row">
            <span>Backend API</span>
            <strong className={health?.database_ready ? "status-ok" : "status-warn"}>
              {health ? "ONLINE" : "CONNECTING"}
            </strong>
          </div>
          {health && (
            <div className="health-meta">
              <span>Env: {health.environment}</span>
              <span>Skills: {health.registered_skills}</span>
              <span>Recovered: {health.recovered_workflows}</span>
            </div>
          )}
        </section>

        <section className="sidebar-section">
          <h2>Network Projects ({projects.length})</h2>
          {loading ? (
            <p className="muted">Loading projects...</p>
          ) : projects.length === 0 ? (
            <p className="muted">No active projects yet. Create one below.</p>
          ) : (
            <ul className="project-list">
              {projects.map((p) => (
                <li key={p.id}>
                  <button
                    type="button"
                    className={`project-item ${p.id === selectedProjectId ? "active" : ""}`}
                    onClick={() => {
                      setSelectedProjectId(p.id);
                      setExportPreview(null);
                    }}
                  >
                    <span className="project-name">{p.name}</span>
                    <span className="env-pill">{p.environment}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        <form className="create-project-form" onSubmit={handleCreateProject}>
          <h3>New Project</h3>
          <input
            type="text"
            placeholder="Project name (e.g. HQ Core)"
            value={projectName}
            onChange={(e) => setProjectName(e.target.value)}
            required
            minLength={2}
          />
          <input
            type="text"
            placeholder="Short description"
            value={projectDesc}
            onChange={(e) => setProjectDesc(e.target.value)}
          />
          <select
            value={projectEnv}
            onChange={(e) => setProjectEnv(e.target.value as "lab" | "production")}
          >
            <option value="lab">Lab Environment</option>
            <option value="production">Production Environment</option>
          </select>
          <button type="submit" className="btn-primary">
            Create Project
          </button>
        </form>
      </aside>

      <main className="nea-main">
        {error && (
          <div className="error-banner" role="alert">
            <span>{error}</span>
            <button type="button" onClick={() => setError(null)}>
              Dismiss
            </button>
          </div>
        )}

        <section className="metrics-grid">
          <div className="metric-card">
            <span className="metric-label">Active Projects</span>
            <strong className="metric-value">{projects.length}</strong>
          </div>
          <div className="metric-card">
            <span className="metric-label">Registered Core Skills</span>
            <strong className="metric-value">{skills.length}</strong>
          </div>
          <div className="metric-card">
            <span className="metric-label">Project Workflows</span>
            <strong className="metric-value">{workflows.length}</strong>
          </div>
          <div className="metric-card">
            <span className="metric-label">Recovered on Startup</span>
            <strong className="metric-value">{health?.recovered_workflows ?? 0}</strong>
          </div>
        </section>

        {!selectedProject ? (
          <section className="empty-workspace">
            <h2>Select or Create a Network Project</h2>
            <p className="muted">
              Each project keeps isolated inventory, topology, workflows, and immutable audit logs.
            </p>
          </section>
        ) : (
          <section className="workspace-panel">
            <header className="workspace-header">
              <div>
                <h2>{selectedProject.name}</h2>
                <p className="muted">
                  {selectedProject.description || "No description"} · {selectedProject.id}
                </p>
              </div>
              <div className="header-actions">
                <button type="button" className="btn-secondary" onClick={handleExportProject}>
                  Export JSON
                </button>
                <button type="button" className="btn-danger" onClick={handleArchiveProject}>
                  Archive
                </button>
              </div>
            </header>

            {exportPreview && (
              <pre className="export-preview">{exportPreview}</pre>
            )}

            <nav className="tab-bar">
              <button
                type="button"
                className={activeTab === "workflows" ? "active" : ""}
                onClick={() => setActiveTab("workflows")}
              >
                Workflows ({workflows.length})
              </button>
              <button
                type="button"
                className={activeTab === "chat" ? "active" : ""}
                onClick={() => setActiveTab("chat")}
              >
                Native AI Chat ({chatMessages.length})
              </button>
              <button
                type="button"
                className={activeTab === "devices" ? "active" : ""}
                onClick={() => setActiveTab("devices")}
              >
                Devices &amp; Sessions ({devices.length})
              </button>
              <button
                type="button"
                className={activeTab === "requirements" ? "active" : ""}
                onClick={() => setActiveTab("requirements")}
              >
                Requirements ({requirements.length})
              </button>
              <button
                type="button"
                className={activeTab === "topology" ? "active" : ""}
                onClick={() => setActiveTab("topology")}
              >
                Topology &amp; Reconcile ({topologyGraph?.nodes.length ?? 0})
              </button>
              <button
                type="button"
                className={activeTab === "configs" ? "active" : ""}
                onClick={() => setActiveTab("configs")}
              >
                Config Review ({renderedConfigs.length})
              </button>
              <button
                type="button"
                className={activeTab === "approvals" ? "active" : ""}
                onClick={() => setActiveTab("approvals")}
              >
                Approvals &amp; Deploy ({approvals.length})
              </button>
              <button
                type="button"
                className={activeTab === "validation" ? "active" : ""}
                onClick={() => setActiveTab("validation")}
              >
                Validation &amp; Recovery ({validationRuns.length})
              </button>
              <button
                type="button"
                className={activeTab === "documentation" ? "active" : ""}
                onClick={() => setActiveTab("documentation")}
              >
                Docs ({docExports.length})
              </button>
              <button
                type="button"
                className={activeTab === "skills" ? "active" : ""}
                onClick={() => setActiveTab("skills")}
              >
                Skills Registry ({skills.length})
              </button>
              <button
                type="button"
                className={activeTab === "knowledge" ? "active" : ""}
                onClick={() => setActiveTab("knowledge")}
              >
                Knowledge ({knowledgeItems.length})
              </button>
              <button
                type="button"
                className={activeTab === "audit" ? "active" : ""}
                onClick={() => setActiveTab("audit")}
              >
                Audit Log ({auditLogs.length})
              </button>
            </nav>

            {activeTab === "workflows" && (
              <div className="workflows-layout">
                <div className="workflows-column">
                  <form className="inline-form" onSubmit={handleCreateWorkflow}>
                    <select
                      value={workflowType}
                      onChange={(e) => setWorkflowType(e.target.value)}
                    >
                      <option value="network-deployment">network-deployment</option>
                      <option value="incident-investigation">incident-investigation</option>
                    </select>
                    <input
                      type="text"
                      value={workflowStage}
                      onChange={(e) => setWorkflowStage(e.target.value)}
                      placeholder="Initial stage"
                    />
                    <button type="submit" className="btn-primary">
                      Start Workflow
                    </button>
                  </form>

                  {workflows.length === 0 ? (
                    <p className="muted">No workflows created for this project yet.</p>
                  ) : (
                    <ul className="workflow-list">
                      {workflows.map((wf) => (
                        <li
                          key={wf.id}
                          className={`workflow-card ${wf.id === selectedWorkflowId ? "selected" : ""}`}
                          onClick={() => setSelectedWorkflowId(wf.id)}
                        >
                          <div className="workflow-top">
                            <strong>{wf.workflow_type}</strong>
                            <span className="state-badge">{wf.status}</span>
                          </div>
                          <p className="muted">
                            Stage: {wf.current_stage} · {wf.id}
                          </p>
                          <div className="transition-row">
                            {(NEXT_TRANSITIONS[wf.status] ?? []).map((nextStatus) => (
                              <button
                                key={nextStatus}
                                type="button"
                                className="btn-chip"
                                onClick={(ev) => {
                                  ev.stopPropagation();
                                  void handleTransition(wf.id, nextStatus);
                                }}
                              >
                                {"-> "}
                                {nextStatus}
                              </button>
                            ))}
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="events-column">
                  <h3>Workflow Checkpoint & Events</h3>
                  {!selectedWorkflow ? (
                    <p className="muted">Select a workflow to inspect checkpoint and events.</p>
                  ) : (
                    <>
                      <pre className="checkpoint-box">
                        {JSON.stringify(selectedWorkflow.checkpoint, null, 2)}
                      </pre>
                      <ul className="event-list">
                        {events.map((ev) => (
                          <li key={ev.id} className="event-item">
                            <span className="event-type">{ev.event_type}</span>
                            <span className="muted">
                              {new Date(ev.created_at).toLocaleString()}
                            </span>
                            <code>{JSON.stringify(ev.payload)}</code>
                          </li>
                        ))}
                      </ul>
                    </>
                  )}
                </div>
              </div>
            )}

            {activeTab === "devices" && (
              <div className="workflows-layout">
                <div className="workflows-column">
                  <form
                    className="inline-form"
                    onSubmit={async (ev) => {
                      ev.preventDefault();
                      if (!selectedProjectId || !devHostname.trim()) return;
                      try {
                        await neaApi.registerDevice(selectedProjectId, {
                          hostname: devHostname.trim(),
                          vendor: devVendor,
                          management_ip: devIp.trim() || null,
                          discovery_state: "Discovered",
                        });
                        setDevHostname("");
                        setDevIp("");
                        await loadProjectData(selectedProjectId);
                      } catch (err) {
                        setError(err instanceof Error ? err.message : "Failed to register device");
                      }
                    }}
                  >
                    <input
                      type="text"
                      placeholder="Hostname (e.g. CORE-SW1)"
                      value={devHostname}
                      onChange={(e) => setDevHostname(e.target.value)}
                      required
                    />
                    <select value={devVendor} onChange={(e) => setDevVendor(e.target.value)}>
                      <option value="cisco">Cisco</option>
                      <option value="mikrotik">MikroTik</option>
                      <option value="fortinet">Fortinet</option>
                    </select>
                    <input
                      type="text"
                      placeholder="Mgmt IP (optional)"
                      value={devIp}
                      onChange={(e) => setDevIp(e.target.value)}
                    />
                    <button type="submit" className="btn-primary">
                      Add Device
                    </button>
                  </form>

                  <h3>Inventory ({devices.length})</h3>
                  {devices.length === 0 ? (
                    <p className="muted">No discovered or registered devices yet.</p>
                  ) : (
                    <ul className="workflow-list">
                      {devices.map((dev) => (
                        <li key={dev.id} className="workflow-card">
                          <div className="workflow-top">
                            <strong>{dev.hostname}</strong>
                            <span className="state-badge">{dev.discovery_state}</span>
                          </div>
                          <p className="muted">
                            {dev.vendor} {dev.model} · IP: {dev.management_ip || "N/A"} · Conf:{" "}
                            {Math.round(dev.confidence_score * 100)}%
                          </p>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="events-column">
                  <h3>Windows COM Ports ({serialPorts.length})</h3>
                  {serialPorts.length === 0 ? (
                    <p className="muted">No host COM/USB serial ports detected.</p>
                  ) : (
                    <ul className="event-list">
                      {serialPorts.map((port) => (
                        <li key={port.device} className="event-item">
                          <span className="event-type">{port.device}</span>
                          <span>{port.is_busy ? `Busy (${port.blocking_process ?? "Locked"})` : "Ready"}</span>
                          <span className="muted">{port.description}</span>
                        </li>
                      ))}
                    </ul>
                  )}

                  <h3>Active Sessions ({sessions.length})</h3>
                  {sessions.length === 0 ? (
                    <p className="muted">No active device sessions.</p>
                  ) : (
                    <ul className="event-list">
                      {sessions.map((s) => (
                        <li key={s.session_id} className="event-item">
                          <span className="event-type">{s.target_key}</span>
                          <span>{s.state}</span>
                        </li>
                      ))}
                    </ul>
                  )}

                  <h3>Investigation Hypotheses ({hypotheses.length})</h3>
                  {hypotheses.length === 0 ? (
                    <p className="muted">No investigation hypotheses recorded yet.</p>
                  ) : (
                    <ul className="event-list">
                      {hypotheses.map((h) => (
                        <li key={h.id} className="event-item">
                          <span className="event-type">{h.status.toUpperCase()}</span>
                          <strong>{h.title}</strong>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}

            {activeTab === "requirements" && (
              <div className="workflows-layout">
                <div className="workflows-column">
                  <form
                    className="inline-form"
                    onSubmit={async (ev) => {
                      ev.preventDefault();
                      if (!selectedProjectId || !reqText.trim()) return;
                      try {
                        await neaApi.importRequirementText(selectedProjectId, {
                          filename: reqFilename.trim() || "spec.txt",
                          content_text: reqText,
                        });
                        setReqText("");
                        await loadProjectData(selectedProjectId);
                      } catch (err) {
                        setError(err instanceof Error ? err.message : "Failed to import spec");
                      }
                    }}
                  >
                    <input
                      type="text"
                      value={reqFilename}
                      onChange={(e) => setReqFilename(e.target.value)}
                      placeholder="Filename (.txt, .cfg, .csv)"
                    />
                    <input
                      type="text"
                      value={reqText}
                      onChange={(e) => setReqText(e.target.value)}
                      placeholder="Paste VLAN/subnet/device spec line..."
                      required
                    />
                    <button type="submit" className="btn-primary">
                      Import Spec
                    </button>
                  </form>

                  {requirements.length === 0 ? (
                    <p className="muted">No requirements extracted yet.</p>
                  ) : (
                    <ul className="workflow-list">
                      {requirements.map((req) => (
                        <li key={req.id} className="workflow-card">
                          <div className="workflow-top">
                            <strong>{req.title}</strong>
                            <span className="state-badge">{req.confirmation_status}</span>
                          </div>
                          <p className="muted">{JSON.stringify(req.payload)}</p>
                          <div className="transition-row">
                            <button
                              type="button"
                              className="btn-chip"
                              onClick={async () => {
                                if (!selectedProjectId) return;
                                await neaApi.confirmRequirement(selectedProjectId, req.id, {
                                  confirmation_status: "confirmed",
                                });
                                await loadProjectData(selectedProjectId);
                              }}
                            >
                              Confirm
                            </button>
                            <button
                              type="button"
                              className="btn-chip"
                              onClick={async () => {
                                if (!selectedProjectId) return;
                                await neaApi.confirmRequirement(selectedProjectId, req.id, {
                                  confirmation_status: "rejected",
                                });
                                await loadProjectData(selectedProjectId);
                              }}
                            >
                              Reject
                            </button>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="events-column">
                  <h3>Contradictions &amp; Missing Info</h3>
                  {reqAnalysis && (
                    <p className="muted">
                      Confirmed: {reqAnalysis.confirmed_count} · Inferred:{" "}
                      {reqAnalysis.inferred_count} · Ready:{" "}
                      {reqAnalysis.ready_for_planning ? "Yes" : "No"}
                    </p>
                  )}
                  <ul className="event-list">
                    {(reqAnalysis?.contradictions ?? []).map((c, idx) => (
                      <li key={`c-${idx}`} className="event-item">
                        <span className="event-type">{c.code}</span>
                        <span>{c.message}</span>
                      </li>
                    ))}
                    {(reqAnalysis?.missing_info ?? []).map((m, idx) => (
                      <li key={`m-${idx}`} className="event-item">
                        <span className="event-type">{m.code}</span>
                        <span>{m.message}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {activeTab === "topology" && (
              <TopologyView
                graph={topologyGraph}
                reconciliation={reconciliation}
                stateFilter={topoFilter}
                onFilterChange={setTopoFilter}
                onSavePosition={async (nodeId, posX, posY) => {
                  if (!selectedProjectId) return;
                  await neaApi.updateTopologyNodePosition(selectedProjectId, nodeId, posX, posY);
                }}
                onResolveDrift={async (driftId, status) => {
                  if (!selectedProjectId) return;
                  await neaApi.resolveDrift(selectedProjectId, driftId, status);
                  await loadProjectData(selectedProjectId);
                }}
              />
            )}

            {activeTab === "configs" && (
              <div className="workflows-layout">
                <div className="workflows-column">
                  <h3>Versioned Configuration &amp; Unified Diff ({renderedConfigs.length})</h3>
                  {renderedConfigs.length === 0 ? (
                    <p className="muted">No proposed configurations rendered yet.</p>
                  ) : (
                    <ul className="workflow-list">
                      {renderedConfigs.map((cfg) => (
                        <li key={cfg.version_id} className="workflow-card">
                          <div className="workflow-top">
                            <strong>
                              v{cfg.version_number} · {cfg.vendor.toUpperCase()}
                            </strong>
                            <span className="state-badge">
                              Tier {cfg.approval_tier_required} ·{" "}
                              {cfg.preflight_passed ? "Preflight OK" : "Blocked"}
                            </span>
                          </div>
                          <p className="muted">Hash: {cfg.diff_hash.slice(0, 16)}</p>
                          <pre className="checkpoint-box">{cfg.diff_text || cfg.rendered_config}</pre>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="events-column">
                  <h3>Sanitized Backups ({configBackups.length})</h3>
                  {configBackups.length === 0 ? (
                    <p className="muted">No pre-change backups captured yet.</p>
                  ) : (
                    <ul className="event-list">
                      {configBackups.map((b) => (
                        <li key={b.id} className="event-item">
                          <span className="event-type">{b.backup_kind}</span>
                          <span>{b.device_id}</span>
                          <span className="muted">SHA: {b.sha256.slice(0, 16)}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}

            {activeTab === "approvals" && (
              <div className="workflows-layout">
                <div className="workflows-column">
                  <h3>Human Approval Center L0-L3 ({approvals.length})</h3>
                  {approvals.length === 0 ? (
                    <p className="muted">No approval requests queued yet.</p>
                  ) : (
                    <ul className="workflow-list">
                      {approvals.map((appItem) => (
                        <li key={appItem.id} className="workflow-card">
                          <div className="workflow-top">
                            <strong>Tier {appItem.approval_level}</strong>
                            <span className="state-badge">{appItem.status}</span>
                          </div>
                          <p className="muted">
                            Device: {appItem.device_hostname ?? appItem.device_id ?? "Project"}
                            {appItem.config_version_number != null
                              ? ` · v${appItem.config_version_number}`
                              : ""}{" "}
                            · Hash: {appItem.diff_hash.slice(0, 14)}
                          </p>
                          {appItem.risk_summary && (
                            <p className="muted">Risk: {appItem.risk_summary}</p>
                          )}
                          {(appItem.approved_by || appItem.invalidated_at) && (
                            <p className="muted">
                              {appItem.approved_by ? `Actor: ${appItem.approved_by}` : ""}
                              {appItem.approved_at
                                ? ` · Approved: ${new Date(appItem.approved_at).toLocaleString()}`
                                : ""}
                              {appItem.invalidated_at
                                ? ` · Invalidated: ${new Date(
                                    appItem.invalidated_at
                                  ).toLocaleString()}`
                                : ""}
                            </p>
                          )}
                          {appItem.diff_text && (
                            <pre className="checkpoint-box">{appItem.diff_text}</pre>
                          )}
                          {appItem.status === "pending" && (
                            <>
                              <input
                                type="text"
                                placeholder="Decision reason or revision note (optional)"
                                value={approvalReasons[appItem.id] ?? ""}
                                onChange={(e) =>
                                  setApprovalReasons((prev) => ({
                                    ...prev,
                                    [appItem.id]: e.target.value,
                                  }))
                                }
                              />
                              <div className="transition-row">
                                <button
                                  type="button"
                                  className="btn-chip"
                                  onClick={async () => {
                                    if (!selectedProjectId) return;
                                    setError(null);
                                    try {
                                      await neaApi.decideApproval(selectedProjectId, appItem.id, {
                                        action: "approve",
                                        expected_diff_hash: appItem.diff_hash,
                                        reason: approvalReasons[appItem.id] ?? "",
                                      });
                                      await loadProjectData(selectedProjectId);
                                    } catch (err) {
                                      setError(
                                        err instanceof Error ? err.message : "Approval failed"
                                      );
                                    }
                                  }}
                                >
                                  Approve
                                </button>
                                <button
                                  type="button"
                                  className="btn-chip"
                                  onClick={async () => {
                                    if (!selectedProjectId) return;
                                    setError(null);
                                    try {
                                      await neaApi.decideApproval(selectedProjectId, appItem.id, {
                                        action: "reject",
                                        reason: approvalReasons[appItem.id] ?? "",
                                      });
                                      await loadProjectData(selectedProjectId);
                                    } catch (err) {
                                      setError(
                                        err instanceof Error ? err.message : "Rejection failed"
                                      );
                                    }
                                  }}
                                >
                                  Reject
                                </button>
                                <button
                                  type="button"
                                  className="btn-chip"
                                  onClick={async () => {
                                    if (!selectedProjectId) return;
                                    setError(null);
                                    try {
                                      await neaApi.decideApproval(selectedProjectId, appItem.id, {
                                        action: "request_revision",
                                        reason: approvalReasons[appItem.id] ?? "",
                                      });
                                      await loadProjectData(selectedProjectId);
                                    } catch (err) {
                                      setError(
                                        err instanceof Error
                                          ? err.message
                                          : "Request revision failed"
                                      );
                                    }
                                  }}
                                >
                                  Request Revision
                                </button>
                              </div>
                            </>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="events-column">
                  <h3>Deployment Runs ({deployments.length})</h3>
                  {deployments.length === 0 ? (
                    <p className="muted">No deployments executed yet.</p>
                  ) : (
                    <ul className="event-list">
                      {deployments.map((dep) => (
                        <li key={dep.id} className="event-item">
                          <span className="event-type">{dep.status}</span>
                          <strong>{dep.id.slice(0, 12)}</strong>
                          {dep.steps.map((st) => (
                            <span key={st.id} className="muted">
                              #{st.sequence_order} [{st.status}] {st.result_summary}
                            </span>
                          ))}
                        </li>
                      ))}
                    </ul>
                  )}

                  <h3>
                    Live Event Stream ({liveEvents.length}) · {wsStatus}
                  </h3>
                  {liveEvents.length === 0 ? (
                    <p className="muted">Waiting for live workflow/deployment events...</p>
                  ) : (
                    <ul className="event-list">
                      {liveEvents.map((evt) => (
                        <li key={evt.event_id} className="event-item">
                          <span className="event-type">
                            [{evt.severity}] {evt.event_type}
                          </span>
                          <span className="muted">
                            {new Date(evt.timestamp).toLocaleString()}
                            {evt.device_id ? ` · ${evt.device_id}` : ""}
                          </span>
                          <code>{JSON.stringify(evt.payload)}</code>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}

            {activeTab === "validation" && selectedProjectId && (
              <ValidationRecoveryView
                projectId={selectedProjectId}
                devices={devices}
                validationRuns={validationRuns}
                recoveryHistory={recoveryHistory}
                onRunValidation={async () => {
                  await neaApi.runValidation(selectedProjectId, {
                    project_id: selectedProjectId,
                    offline_only: true,
                  });
                  await loadProjectData(selectedProjectId);
                }}
                onCheckEligibility={async (payload) => {
                  const res = await neaApi.checkRollbackEligibility(selectedProjectId, {
                    project_id: selectedProjectId,
                    ...payload,
                  });
                  await loadProjectData(selectedProjectId);
                  return res;
                }}
              />
            )}

            {activeTab === "documentation" && selectedProjectId && (
              <DocumentationView
                projectId={selectedProjectId}
                preview={docPreview}
                exportsList={docExports}
                onRefreshPreview={async () => {
                  await loadProjectData(selectedProjectId);
                }}
                onExport={async (fmt) => {
                  await neaApi.exportDocumentation(selectedProjectId, fmt);
                  await loadProjectData(selectedProjectId);
                }}
              />
            )}

            {activeTab === "chat" && selectedProjectId && (
              <NativeChatView
                projectId={selectedProjectId}
                messages={chatMessages}
                providers={aiProviders}
                contextSnapshot={projectContext}
                onSendMessage={async (content, providerId) => {
                  await neaApi.sendChatMessage(selectedProjectId, {
                    content,
                    provider_id: providerId,
                  });
                  await loadProjectData(selectedProjectId);
                }}
              />
            )}

            {activeTab === "skills" && selectedProjectId && (
              <SkillsManagementView
                projectId={selectedProjectId}
                skills={skills}
                selectedSkillDetail={selectedSkillDetail}
                skillRuns={skillRuns}
                onSelectSkill={async (skillId) => {
                  const detail = await neaApi.getSkillDetail(skillId);
                  setSelectedSkillDetail(detail);
                }}
                onStartSkillRun={async (skillId, inputs) => {
                  await neaApi.startSkillRun(selectedProjectId, skillId, inputs);
                  await loadProjectData(selectedProjectId);
                }}
              />
            )}

            {activeTab === "knowledge" && (
              <KnowledgeView
                items={knowledgeItems}
                vendorDocs={vendorDocs}
                onRefresh={async (filters) => {
                  const fresh = await neaApi.listKnowledge(filters);
                  setKnowledgeItems(fresh);
                }}
                onIngestVendorDocs={async (vendors) => {
                  const report = await neaApi.ingestVendorDocs({
                    vendors,
                    actor: "desktop-operator",
                  });
                  const fresh = await neaApi.listKnowledge({ include_stale: true });
                  setKnowledgeItems(fresh);
                  return report;
                }}
                onCreateCandidate={async (payload) => {
                  await neaApi.createKnowledgeCandidate(payload);
                  const fresh = await neaApi.listKnowledge({ include_stale: true });
                  setKnowledgeItems(fresh);
                }}
                onAddEvidence={async (itemId, payload) => {
                  await neaApi.addKnowledgeEvidence(itemId, payload);
                  const fresh = await neaApi.listKnowledge({ include_stale: true });
                  setKnowledgeItems(fresh);
                }}
                onPromote={async (itemId, payload) => {
                  await neaApi.promoteKnowledge(itemId, payload);
                  const fresh = await neaApi.listKnowledge({ include_stale: true });
                  setKnowledgeItems(fresh);
                }}
                onDetectStale={async (payload) => {
                  await neaApi.detectStaleKnowledge(payload);
                  const fresh = await neaApi.listKnowledge({ include_stale: true });
                  setKnowledgeItems(fresh);
                }}
              />
            )}

            {activeTab === "audit" && (
              <ul className="audit-list">
                {auditLogs.map((entry) => (
                  <li key={entry.id} className="audit-item">
                    <strong>{entry.action}</strong>
                    <span>{entry.outcome}</span>
                    <span className="muted">
                      {entry.actor} · {new Date(entry.created_at).toLocaleString()}
                    </span>
                    <code>{JSON.stringify(entry.details)}</code>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
