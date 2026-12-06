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
  listAudit: (projectId: string) =>
    requestJson<AuditRecord[]>(`/api/v1/projects/${projectId}/audit`),
};
