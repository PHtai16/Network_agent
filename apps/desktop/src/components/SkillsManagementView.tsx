import { FormEvent, useState } from "react";
import { SkillDetailDTO, SkillRunDTO, SkillSummary } from "../api/client";

interface SkillsManagementViewProps {
  projectId: string;
  skills: SkillSummary[];
  selectedSkillDetail: SkillDetailDTO | null;
  skillRuns: SkillRunDTO[];
  onSelectSkill: (skillId: string) => Promise<void>;
  onStartSkillRun: (skillId: string, inputs: Record<string, unknown>) => Promise<void>;
}

export function SkillsManagementView({
  projectId,
  skills,
  selectedSkillDetail,
  skillRuns,
  onSelectSkill,
  onStartSkillRun,
}: SkillsManagementViewProps) {
  const [symptom, setSymptom] = useState("Intermittent VLAN / gateway packet loss");
  const [requirementsBundle, setRequirementsBundle] = useState("project-requirements");
  const [startingId, setStartingId] = useState<string | null>(null);

  const handleStart = async (e: FormEvent, skillId: string) => {
    e.preventDefault();
    setStartingId(skillId);
    try {
      const inputs =
        skillId === "incident-investigation"
          ? { incident_description: symptom.trim() || "Operator initiated diagnostics" }
          : { requirements_bundle: requirementsBundle.trim() || "project-requirements" };
      await onStartSkillRun(skillId, inputs);
    } finally {
      setStartingId(null);
    }
  };

  return (
    <div className="workflows-layout" data-project-id={projectId}>
      <div className="workflows-column">
        <h3>Registered Core Skills ({skills.length})</h3>
        <div className="skills-grid">
          {skills.map((skill) => (
            <article key={skill.id} className="skill-card">
              <div className="workflow-top">
                <strong>{skill.display_name}</strong>
                <span className="state-badge">{skill.version}</span>
              </div>
              <p className="muted">
                ID: {skill.id} · Mode: {skill.default_mode} · Max Tier: {skill.max_approval_tier}
              </p>
              <p className="muted">Wave 1 Vendors: {skill.wave_1_vendors.join(", ")}</p>
              <div className="transition-row">
                <button
                  type="button"
                  className="btn-chip"
                  onClick={() => void onSelectSkill(skill.id)}
                >
                  Inspect Manifest
                </button>
              </div>
              <form className="inline-form" onSubmit={(e) => void handleStart(e, skill.id)}>
                {skill.id === "incident-investigation" ? (
                  <input
                    type="text"
                    value={symptom}
                    onChange={(e) => setSymptom(e.target.value)}
                    placeholder="Incident description"
                  />
                ) : (
                  <input
                    type="text"
                    value={requirementsBundle}
                    onChange={(e) => setRequirementsBundle(e.target.value)}
                    placeholder="Requirements bundle"
                  />
                )}
                <button
                  type="submit"
                  className="btn-primary"
                  disabled={startingId === skill.id}
                >
                  {startingId === skill.id ? "Starting..." : `Run ${skill.id}`}
                </button>
              </form>
            </article>
          ))}
        </div>

        <h3>Skill Run History ({skillRuns.length})</h3>
        {skillRuns.length === 0 ? (
          <p className="muted">No skill runs executed for this project yet.</p>
        ) : (
          <ul className="workflow-list">
            {skillRuns.map((run) => (
              <li key={run.id} className="workflow-card">
                <div className="workflow-top">
                  <strong>{run.skill_id}</strong>
                  <span className="state-badge">{run.status}</span>
                </div>
                <p className="muted">
                  Stage: {run.current_stage} ({run.completed_stages.length}/{run.total_stages}) ·{" "}
                  Workflow: {run.workflow_id}
                </p>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="events-column">
        <h3>Manifest &amp; Approval Gates</h3>
        {selectedSkillDetail ? (
          <pre className="checkpoint-box">{JSON.stringify(selectedSkillDetail, null, 2)}</pre>
        ) : (
          <p className="muted">Click "Inspect Manifest" on any Skill to view schema details.</p>
        )}
      </div>
    </div>
  );
}
