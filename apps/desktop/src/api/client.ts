export interface HealthStatus {
  status: string;
  environment: string;
  database_ready: boolean;
  registered_skills: number;
  recovered_workflows: number;
}

export interface ProjectSummary {
  id: string;
  name: string;
  description: string;
  environment: "lab" | "production";
  status: "active" | "archived";
  created_at: string;
  updated_at: string;
}

export interface WorkflowDetail {
  id: string;
  project_id: string;
  workflow_type: string;
  status: string;
  current_stage: string;
  updated_at: string;
  checkpoint: Record<string, unknown>;
}

export interface WorkflowEvent {
  id: string;
  project_id: string;
  workflow_id: string;
  event_type: string;
  severity: string;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface SkillSummary {
  id: string;
  version: string;
  name: string;
  display_name: string;
  category: string;
  default_mode: string;
  allow_configuration_changes: boolean;
  max_approval_tier: string;
  workflow_definition: string;
  wave_1_vendors: string[];
  wave_2_vendors: string[];
}

export interface AuditRecord {
  id: string;
  project_id: string | null;
  correlation_id: string;
  actor: string;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface SerialPortInfo {
  device: string;
  description: string;
  hwid: string;
  manufacturer: string | null;
  is_busy: boolean;
  busy_reason: string | null;
  blocking_process: string | null;
}

export interface DeviceDTO {
  id: string;
  project_id: string;
  hostname: string;
  vendor: string;
  model: string;
  os_version: string;
  management_ip: string | null;
  role: string;
  discovery_state: "Discovered" | "Reachable" | "Authenticated";
  confidence_score: number;
  serial_number: string | null;
  created_at: string;
}

export interface ManagedSessionInfo {
  session_id: string;
  project_id: string | null;
  device_id: string;
  transport_type: string;
  target_key: string;
  state: string;
  transcript_path: string;
  opened_at: string;
  last_activity_at: string;
}

export interface HypothesisRecord {
  id: string;
  project_id: string;
  title: string;
  status: string;
  confidence: number;
  evidence: string[];
}

export interface RequirementItem {
  id: string;
  project_id: string;
  category: string;
  title: string;
  payload: Record<string, unknown>;
  confirmation_status: "inferred" | "confirmed" | "rejected";
  source_file_id: string | null;
  created_at: string;
}

export interface RequirementAnalysis {
  project_id: string;
  total_requirements: number;
  inferred_count: number;
  confirmed_count: number;
  rejected_count: number;
  contradictions: Array<{ code: string; severity: string; message: string }>;
  missing_info: Array<{ code: string; category: string; message: string; required_for: string }>;
  ready_for_planning: boolean;
}

export interface TopologyNodeView {
  id: string;
  project_id: string;
  device_id: string | null;
  label: string;
  topology_layer: string;
  state_kind: string;
  pos_x: number;
  pos_y: number;
}

export interface TopologyEdgeView {
  id: string;
  project_id: string;
  source_node_id: string;
  target_node_id: string;
  source_interface: string;
  target_interface: string;
  state_kind: string;
  verification_method: string;
  confidence: number;
}

export interface PortMappingEntry {
  device_a: string;
  interface_a: string;
  device_b: string;
  interface_b: string;
  vlan: string;
  link_status: string;
  neighbor_evidence: string;
  verification_method: string;
  timestamp: string;
  confidence: number;
}

export interface TopologyGraphView {
  project_id: string;
  nodes: TopologyNodeView[];
  edges: TopologyEdgeView[];
  port_mappings: PortMappingEntry[];
}

export interface DriftRecordDTO {
  id: string;
  project_id: string;
  device_id: string | null;
  drift_type: string;
  expected_value: string;
  discovered_value: string;
  resolution_status: string;
  detected_at: string;
}

export interface ReconciliationReport {
  project_id: string;
  drifts: DriftRecordDTO[];
  open_drift_count: number;
  blocked_count: number;
  ready_for_configuration: boolean;
}

export interface RenderedConfigDTO {
  configuration_id: string;
  version_id: string;
  project_id: string;
  device_id: string;
  vendor: string;
  version_number: number;
  rendered_config: string;
  diff_text: string;
  diff_hash: string;
  preflight_passed: boolean;
  syntax_valid: boolean;
  syntax_errors: string[];
  risk_level: string;
  approval_tier_required: string;
  created_at: string;
}

export interface ConfigBackupDTO {
  id: string;
  project_id: string;
  device_id: string;
  backup_kind: string;
  storage_path: string;
  sha256: string;
  created_at: string;
}

export interface ApprovalRecordDTO {
  id: string;
  project_id: string;
  workflow_id: string;
  device_id: string | null;
  device_hostname?: string | null;
  config_version_id: string | null;
  config_version_number?: number | null;
  approval_level: string;
  diff_hash: string;
  diff_text?: string | null;
  risk_summary?: string;
  status: string;
  approved_by: string | null;
  approved_at: string | null;
  invalidated_at: string | null;
}

export interface LiveEventDTO {
  event_id: string;
  project_id: string | null;
  workflow_id: string | null;
  task_id: string | null;
  device_id: string | null;
  event_type: string;
  severity: "INFO" | "WARNING" | "ERROR";
  payload: Record<string, unknown>;
  timestamp: string;
}

export interface SkillRunDTO {
  id: string;
  project_id: string;
  skill_id: string;
  skill_version: string;
  workflow_id: string;
  status: string;
  current_stage: string;
  total_stages: number;
  completed_stages: string[];
  inputs: Record<string, unknown>;
  outputs: Record<string, unknown>;
  started_at: string;
  completed_at: string | null;
}

export type ValidationStatus = "PASS" | "FAIL" | "WARNING" | "NOT_TESTED" | "BLOCKED";
export type ValidationGroup =
  | "DEVICE"
  | "VLAN"
  | "ROUTING"
  | "SERVICES"
  | "SECURITY"
  | "END_TO_END";

export interface ValidationResultDTO {
  id: string;
  validation_run_id: string;
  requirement_id: string | null;
  device_id: string | null;
  test_group: ValidationGroup;
  test_name: string;
  expected_result: string;
  actual_result: string;
  status: ValidationStatus;
  evidence: string;
  source: string;
  confidence: number;
  reason: string;
  timestamp: string;
}

export interface ValidationRunDTO {
  id: string;
  project_id: string;
  deployment_id: string | null;
  workflow_id: string | null;
  started_at: string;
  completed_at: string | null;
  counts_by_status: Record<string, number>;
  counts_by_group: Record<string, Record<string, number>>;
  results: ValidationResultDTO[];
}

export interface RollbackEligibilityResult {
  record_id: string;
  project_id: string;
  device_id: string;
  backup_id: string | null;
  eligible: boolean;
  risk_level: string;
  blocking_reasons: string[];
  warnings: string[];
  checks: Record<string, boolean>;
  manual_recovery_guide: string | null;
  created_at: string;
}

export type DocumentationFormat = "docx" | "pdf" | "xlsx" | "csv" | "svg" | "png" | "json";

export interface ReportSectionDTO {
  section_number: number;
  key: string;
  title: string;
  provenance: string;
  warnings: string[];
  summary: string;
  rows: Record<string, unknown>[];
}

export interface NetworkDocumentationReportDTO {
  project_id: string;
  project_name: string;
  environment: string;
  generated_at: string;
  unverified_warnings: string[];
  provenance_counts: Record<string, number>;
  sections: ReportSectionDTO[];
}

export interface DocumentationExportDTO {
  id: string;
  project_id: string;
  export_format: DocumentationFormat;
  file_path: string;
  redaction_verified: boolean;
  created_at: string;
}

export interface ModelProviderConfigDTO {
  id: string;
  name: string;
  provider_type: string;
  base_url: string;
  model_name: string;
  api_key_vault_key: string | null;
  timeout_seconds: number;
  max_retries: number;
  enabled: boolean;
}

export interface ProjectContextSnapshotDTO {
  project_id: string;
  project_name: string;
  environment: string;
  device_count: number;
  devices: Array<Record<string, unknown>>;
  requirement_count: number;
  unconfirmed_requirements: number;
  topology_node_count: number;
  topology_edge_count: number;
  open_drift_count: number;
  configuration_count: number;
  workflow_count: number;
  pending_approval_count: number;
  validation_run_count: number;
  documentation_export_count: number;
  generated_at: string;
}

export interface ChatMessageDTO {
  id: string;
  project_id: string;
  role: string;
  content: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ChatTurnResponseDTO {
  user_message: ChatMessageDTO;
  assistant_message: ChatMessageDTO;
  llm_called: boolean;
  route_kind: string;
  provider_status: string;
}

export interface SkillDetailDTO {
  id: string;
  version: string;
  name: string;
  display_name: string;
  category: string;
  required_inputs: string[];
  optional_inputs: string[];
  preconditions: string[];
  capabilities: string[];
  allowed_tools: string[];
  permission_level: Record<string, unknown>;
  workflow_definition: string;
  stages: string[];
  approval_gates: Array<Record<string, unknown>>;
  expected_outputs: string[];
  supported_device_matrix: Record<string, string[]>;
  acceptance_tests: string[];
}

export interface KnowledgeEvidenceDTO {
  id: string;
  knowledge_item_id: string;
  source_type: string;
  evidence_summary: string;
  passed_regression: boolean;
  recorded_at: string;
}

export interface KnowledgeItemDTO {
  id: string;
  skill_id: string;
  vendor: string;
  model: string;
  firmware: string;
  context: string;
  content: string;
  status: "EXPERIMENTAL" | "OBSERVED" | "VERIFIED" | "DEPRECATED";
  confidence: number;
  is_stale: boolean;
  version: number;
  created_at: string;
  last_verified_at: string | null;
  evidences: KnowledgeEvidenceDTO[];
}

export interface VendorDocSummaryDTO {
  vendor: string;
  display_name: string;
  wave: 1 | 2;
  driver_status: "OFFLINE_INTEGRATION_VERIFIED" | "NOT_IMPLEMENTED";
  os_families: string[];
  commit_model: string;
  save_commands: string[];
  safe_rollback_mechanism: string;
  topic_count: number;
  categories: string[];
}

export interface VendorIngestReportDTO {
  vendor: string;
  topic_count: number;
  created: number;
  updated: number;
  skipped: number;
  knowledge_status: string;
}

export interface VendorCorpusIngestReportDTO {
  vendor_order: string[];
  reports: VendorIngestReportDTO[];
  total_topics: number;
  total_created: number;
  total_updated: number;
  total_skipped: number;
}

export interface RecoveryRecordDTO {
  id: string;
  project_id: string;
  device_id: string | null;
  deployment_id: string | null;
  workflow_id: string | null;
  backup_id: string | null;
  action_kind: string;
  eligible: boolean;
  status: string;
  reason: string;
  manual_guide_markdown: string | null;
  created_at: string;
}

export interface DeploymentStepDTO {
  id: string;
  device_id: string;
  sequence_order: number;
  status: string;
  result_summary: string;
}

export interface DeploymentResultDTO {
  id: string;
  project_id: string;
  workflow_id: string;
  approval_id: string;
  status: string;
  steps: DeploymentStepDTO[];
  started_at: string | null;
  completed_at: string | null;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!response.ok) {
    let message = `HTTP ${response.status}`;
    try {
      const errBody = (await response.json()) as { message?: string; detail?: string };
      message = errBody.message ?? errBody.detail ?? message;
    } catch {
      // ignore non-JSON error body
    }
    throw new Error(message);
  }
  return (await response.json()) as T;
}

export const neaApi = {
  getHealth: () => requestJson<HealthStatus>("/api/v1/health"),
  listProjects: (includeArchived = false) =>
    requestJson<ProjectSummary[]>(`/api/v1/projects?include_archived=${includeArchived}`),
  createProject: (payload: {
    name: string;
    description: string;
    environment: "lab" | "production";
  }) =>
    requestJson<ProjectSummary>("/api/v1/projects", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  archiveProject: (projectId: string) =>
    requestJson<ProjectSummary>(`/api/v1/projects/${projectId}/archive`, {
      method: "POST",
    }),
  exportProject: (projectId: string) =>
    requestJson<Record<string, unknown>>(`/api/v1/projects/${projectId}/export`),
  listWorkflows: (projectId: string) =>
    requestJson<WorkflowDetail[]>(`/api/v1/projects/${projectId}/workflows`),
  createWorkflow: (
    projectId: string,
    payload: {
      workflow_type: string;
      current_stage: string;
      checkpoint: Record<string, unknown>;
    }
  ) =>
    requestJson<WorkflowDetail>(`/api/v1/projects/${projectId}/workflows`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  transitionWorkflow: (
    workflowId: string,
    payload: {
      target_status: string;
      current_stage?: string;
      reason?: string;
    }
  ) =>
    requestJson<WorkflowDetail>(`/api/v1/workflows/${workflowId}/transition`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listWorkflowEvents: (workflowId: string) =>
    requestJson<WorkflowEvent[]>(`/api/v1/workflows/${workflowId}/events`),
  listSkills: () => requestJson<SkillSummary[]>("/api/v1/skills"),
  getSkillDetail: (skillId: string) => requestJson<SkillDetailDTO>(`/api/v1/skills/${skillId}`),
  startSkillRun: (projectId: string, skillId: string, inputs: Record<string, unknown>) =>
    requestJson<SkillRunDTO>(`/api/v1/projects/${projectId}/skills/${skillId}/runs`, {
      method: "POST",
      body: JSON.stringify({ inputs }),
    }),
  listAudit: (projectId: string) =>
    requestJson<AuditRecord[]>(`/api/v1/projects/${projectId}/audit`),
  listSerialPorts: () => requestJson<SerialPortInfo[]>("/api/v1/discovery/serial-ports"),
  listDevices: (projectId: string) =>
    requestJson<DeviceDTO[]>(`/api/v1/projects/${projectId}/devices`),
  registerDevice: (
    projectId: string,
    payload: {
      hostname: string;
      vendor: string;
      management_ip?: string | null;
      role?: string;
      discovery_state?: string;
    }
  ) =>
    requestJson<DeviceDTO>(`/api/v1/projects/${projectId}/devices`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSessions: (projectId: string) =>
    requestJson<ManagedSessionInfo[]>(`/api/v1/projects/${projectId}/sessions`),
  listHypotheses: (projectId: string) =>
    requestJson<HypothesisRecord[]>(`/api/v1/projects/${projectId}/hypotheses`),
  listRequirements: (projectId: string) =>
    requestJson<RequirementItem[]>(`/api/v1/projects/${projectId}/requirements`),
  analyzeRequirements: (projectId: string) =>
    requestJson<RequirementAnalysis>(`/api/v1/projects/${projectId}/requirements/analysis`),
  importRequirementText: (
    projectId: string,
    payload: { filename: string; content_text: string }
  ) =>
    requestJson<Record<string, unknown>>(
      `/api/v1/projects/${projectId}/requirements/import`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),
  confirmRequirement: (
    projectId: string,
    requirementId: string,
    payload: { confirmation_status: "inferred" | "confirmed" | "rejected"; title?: string }
  ) =>
    requestJson<RequirementItem>(
      `/api/v1/projects/${projectId}/requirements/${requirementId}`,
      {
        method: "PATCH",
        body: JSON.stringify(payload),
      }
    ),
  getTopology: (projectId: string) =>
    requestJson<TopologyGraphView>(`/api/v1/projects/${projectId}/topology`),
  updateTopologyNodePosition: (
    projectId: string,
    nodeId: string,
    posX: number,
    posY: number
  ) =>
    requestJson<TopologyNodeView>(
      `/api/v1/projects/${projectId}/topology/nodes/${nodeId}`,
      {
        method: "PATCH",
        body: JSON.stringify({ pos_x: posX, pos_y: posY }),
      }
    ),
  listDrifts: (projectId: string) =>
    requestJson<ReconciliationReport>(`/api/v1/projects/${projectId}/reconciliation/drifts`),
  resolveDrift: (
    projectId: string,
    driftId: string,
    resolutionStatus: "open" | "accepted_update" | "blocked"
  ) =>
    requestJson<DriftRecordDTO>(
      `/api/v1/projects/${projectId}/reconciliation/drifts/${driftId}`,
      {
        method: "PATCH",
        body: JSON.stringify({ resolution_status: resolutionStatus }),
      }
    ),
  listConfigurations: (projectId: string) =>
    requestJson<RenderedConfigDTO[]>(`/api/v1/projects/${projectId}/configurations`),
  listBackups: (projectId: string) =>
    requestJson<ConfigBackupDTO[]>(`/api/v1/projects/${projectId}/configurations/backups`),
  listApprovals: (projectId: string) =>
    requestJson<ApprovalRecordDTO[]>(`/api/v1/projects/${projectId}/approvals`),
  decideApproval: (
    projectId: string,
    approvalId: string,
    payload: {
      action: "approve" | "reject" | "request_revision";
      actor?: string;
      expected_diff_hash?: string;
      reason?: string;
    }
  ) =>
    requestJson<ApprovalRecordDTO>(
      `/api/v1/projects/${projectId}/approvals/${approvalId}/decide`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),
  listDeployments: (projectId: string) =>
    requestJson<DeploymentResultDTO[]>(`/api/v1/projects/${projectId}/deployments`),
  listSkillRuns: (projectId: string) =>
    requestJson<SkillRunDTO[]>(`/api/v1/projects/${projectId}/skill-runs`),
  listValidations: (projectId: string) =>
    requestJson<ValidationRunDTO[]>(`/api/v1/projects/${projectId}/validations`),
  runValidation: (projectId: string, payload: { project_id: string; offline_only?: boolean }) =>
    requestJson<ValidationRunDTO>(`/api/v1/projects/${projectId}/validations/run`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listRecoveryHistory: (projectId: string) =>
    requestJson<RecoveryRecordDTO[]>(`/api/v1/projects/${projectId}/recovery/history`),
  checkRollbackEligibility: (
    projectId: string,
    payload: {
      project_id: string;
      device_id: string;
      has_out_of_band_access: boolean;
      management_reachable: boolean;
      affects_management_plane: boolean;
    }
  ) =>
    requestJson<RollbackEligibilityResult>(
      `/api/v1/projects/${projectId}/recovery/eligibility`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      }
    ),
  previewDocumentation: (projectId: string) =>
    requestJson<NetworkDocumentationReportDTO>(
      `/api/v1/projects/${projectId}/documentation/preview`
    ),
  listDocumentationExports: (projectId: string) =>
    requestJson<DocumentationExportDTO[]>(`/api/v1/projects/${projectId}/documentation/exports`),
  exportDocumentation: (projectId: string, format: DocumentationFormat) =>
    requestJson<DocumentationExportDTO>(`/api/v1/projects/${projectId}/documentation/export`, {
      method: "POST",
      body: JSON.stringify({ format }),
    }),
  listAiProviders: () => requestJson<ModelProviderConfigDTO[]>("/api/v1/ai/providers"),
  getProjectContext: (projectId: string) =>
    requestJson<ProjectContextSnapshotDTO>(`/api/v1/projects/${projectId}/context`),
  listChatMessages: (projectId: string) =>
    requestJson<ChatMessageDTO[]>(`/api/v1/projects/${projectId}/chat/messages`),
  sendChatMessage: (
    projectId: string,
    payload: { content: string; provider_id?: string; actor?: string }
  ) =>
    requestJson<ChatTurnResponseDTO>(`/api/v1/projects/${projectId}/chat/messages`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listKnowledge: (filters?: {
    skill_id?: string;
    vendor?: string;
    status?: string;
    include_stale?: boolean;
  }) => {
    const q = new URLSearchParams();
    if (filters?.skill_id) q.set("skill_id", filters.skill_id);
    if (filters?.vendor) q.set("vendor", filters.vendor);
    if (filters?.status) q.set("status", filters.status);
    if (filters?.include_stale !== undefined) {
      q.set("include_stale", String(filters.include_stale));
    }
    const qs = q.toString();
    return requestJson<KnowledgeItemDTO[]>(`/api/v1/knowledge${qs ? `?${qs}` : ""}`);
  },
  createKnowledgeCandidate: (payload: {
    skill_id: string;
    vendor: string;
    model: string;
    firmware: string;
    context: string;
    content: string;
    strip_project_identifiers?: boolean;
  }) =>
    requestJson<KnowledgeItemDTO>("/api/v1/knowledge", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  addKnowledgeEvidence: (
    itemId: string,
    payload: { source_type: string; evidence_summary: string; passed_regression: boolean }
  ) =>
    requestJson<KnowledgeItemDTO>(`/api/v1/knowledge/${itemId}/evidence`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  promoteKnowledge: (
    itemId: string,
    payload: {
      target_status: "OBSERVED" | "VERIFIED" | "DEPRECATED";
      reviewer: string;
      reason: string;
    }
  ) =>
    requestJson<KnowledgeItemDTO>(`/api/v1/knowledge/${itemId}/promote`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  detectStaleKnowledge: (payload: { vendor?: string; current_firmware?: string }) =>
    requestJson<{ scanned_count: number; marked_stale_ids: string[]; preserved_history: boolean }>(
      "/api/v1/knowledge/detect-stale",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  listVendorDocs: () => requestJson<VendorDocSummaryDTO[]>("/api/v1/vendor-docs"),
  ingestVendorDocs: (payload?: { vendors?: string[]; actor?: string }) =>
    requestJson<VendorCorpusIngestReportDTO>("/api/v1/vendor-docs/ingest", {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),
};

export function buildEventsWebSocketUrl(projectId: string): string {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/api/v1/ws/events?project_id=${encodeURIComponent(
    projectId
  )}&replay=true`;
}
