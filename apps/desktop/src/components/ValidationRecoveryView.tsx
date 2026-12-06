import { useState } from "react";
import {
  DeviceDTO,
  RecoveryRecordDTO,
  RollbackEligibilityResult,
  ValidationGroup,
  ValidationRunDTO,
  ValidationStatus,
} from "../api/client";

interface Props {
  projectId: string;
  devices: DeviceDTO[];
  validationRuns: ValidationRunDTO[];
  recoveryHistory: RecoveryRecordDTO[];
  onRunValidation: () => Promise<void>;
  onCheckEligibility: (payload: {
    device_id: string;
    has_out_of_band_access: boolean;
    management_reachable: boolean;
    affects_management_plane: boolean;
  }) => Promise<RollbackEligibilityResult>;
}

const VALIDATION_GROUPS: ("ALL" | ValidationGroup)[] = [
  "ALL",
  "DEVICE",
  "VLAN",
  "ROUTING",
  "SERVICES",
  "SECURITY",
  "END_TO_END",
];

const VALIDATION_STATUSES: ("ALL" | ValidationStatus)[] = [
  "ALL",
  "PASS",
  "FAIL",
  "WARNING",
  "NOT_TESTED",
  "BLOCKED",
];

export function ValidationRecoveryView({
  devices,
  validationRuns,
  recoveryHistory,
  onRunValidation,
  onCheckEligibility,
}: Props) {
  const [selectedRunIdx, setSelectedRunIdx] = useState(0);
  const [groupFilter, setGroupFilter] = useState<"ALL" | ValidationGroup>("ALL");
  const [statusFilter, setStatusFilter] = useState<"ALL" | ValidationStatus>("ALL");
  const [deviceFilter, setDeviceFilter] = useState<string>("ALL");
  const [running, setRunning] = useState(false);

  const [targetDeviceId, setTargetDeviceId] = useState<string>(devices[0]?.id ?? "");
  const [hasOob, setHasOob] = useState(false);
  const [mgmtReachable, setMgmtReachable] = useState(true);
  const [affectsMgmt, setAffectsMgmt] = useState(false);
  const [latestCheck, setLatestCheck] = useState<RollbackEligibilityResult | null>(null);
  const [viewError, setViewError] = useState<string | null>(null);

  const activeRun = validationRuns[selectedRunIdx] ?? validationRuns[0] ?? null;
  const filteredResults = (activeRun?.results ?? []).filter((r) => {
    if (groupFilter !== "ALL" && r.test_group !== groupFilter) return false;
    if (statusFilter !== "ALL" && r.status !== statusFilter) return false;
    if (deviceFilter !== "ALL" && r.device_id !== deviceFilter) return false;
    return true;
  });

  const handleRun = async () => {
    setRunning(true);
    setViewError(null);
    try {
      await onRunValidation();
      setSelectedRunIdx(0);
    } catch (err) {
      setViewError(err instanceof Error ? err.message : "Validation run failed");
    } finally {
      setRunning(false);
    }
  };

  const handleEligibility = async () => {
    const devId = targetDeviceId || devices[0]?.id;
    if (!devId) return;
    setViewError(null);
    try {
      const res = await onCheckEligibility({
        device_id: devId,
        has_out_of_band_access: hasOob,
        management_reachable: mgmtReachable,
        affects_management_plane: affectsMgmt,
      });
      setLatestCheck(res);
    } catch (err) {
      setViewError(err instanceof Error ? err.message : "Eligibility check failed");
    }
  };

  return (
    <div className="workflows-layout">
      <div className="workflows-column">
        <div className="workflow-top">
          <h3>Validation Dashboard (6 Groups &amp; Evidence)</h3>
          <button
            type="button"
            className="btn-primary"
            disabled={running}
            onClick={() => void handleRun()}
          >
            {running ? "Running..." : "Run Validation"}
          </button>
        </div>

        {viewError && <div className="error-banner">{viewError}</div>}

        {activeRun ? (
          <>
            <div className="transition-row">
              <span className="state-badge">PASS: {activeRun.counts_by_status.PASS ?? 0}</span>
              <span className="state-badge">FAIL: {activeRun.counts_by_status.FAIL ?? 0}</span>
              <span className="state-badge">
                WARNING: {activeRun.counts_by_status.WARNING ?? 0}
              </span>
              <span className="state-badge">
                NOT_TESTED: {activeRun.counts_by_status.NOT_TESTED ?? 0}
              </span>
              <span className="state-badge">
                BLOCKED: {activeRun.counts_by_status.BLOCKED ?? 0}
              </span>
            </div>

            <div className="inline-form">
              <select
                value={selectedRunIdx}
                onChange={(e) => setSelectedRunIdx(Number(e.target.value))}
              >
                {validationRuns.map((run, idx) => (
                  <option key={run.id} value={idx}>
                    Run {run.id.slice(0, 8)} · {new Date(run.started_at).toLocaleString()}
                  </option>
                ))}
              </select>
              <select
                value={groupFilter}
                onChange={(e) => setGroupFilter(e.target.value as "ALL" | ValidationGroup)}
              >
                {VALIDATION_GROUPS.map((g) => (
                  <option key={g} value={g}>
                    Group: {g}
                  </option>
                ))}
              </select>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as "ALL" | ValidationStatus)}
              >
                {VALIDATION_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    Status: {s}
                  </option>
                ))}
              </select>
              <select value={deviceFilter} onChange={(e) => setDeviceFilter(e.target.value)}>
                <option value="ALL">All Devices</option>
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.hostname}
                  </option>
                ))}
              </select>
            </div>

            <ul className="workflow-list">
              {filteredResults.map((res) => (
                <li key={res.id} className="workflow-card">
                  <div className="workflow-top">
                    <strong>
                      [{res.test_group}] {res.test_name}
                    </strong>
                    <span className="state-badge">{res.status}</span>
                  </div>
                  <p className="muted">
                    Expected: {res.expected_result} · Actual: {res.actual_result}
                  </p>
                  <p className="muted">
                    Source: {res.source} · Confidence: {(res.confidence * 100).toFixed(0)}%
                    {res.requirement_id ? ` · Req: ${res.requirement_id.slice(0, 8)}` : ""}
                  </p>
                  {res.evidence && <code>{res.evidence}</code>}
                  {res.reason && <p className="muted">Note: {res.reason}</p>}
                </li>
              ))}
            </ul>
          </>
        ) : (
          <p className="muted">No validation runs recorded yet. Click Run Validation.</p>
        )}
      </div>

      <div className="events-column">
        <h3>Rollback Eligibility &amp; Recovery History ({recoveryHistory.length})</h3>
        {devices.length > 0 && (
          <div className="workflow-card">
            <div className="inline-form">
              <select
                value={targetDeviceId || devices[0]?.id || ""}
                onChange={(e) => setTargetDeviceId(e.target.value)}
              >
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.hostname} ({d.vendor})
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn-primary"
                onClick={() => void handleEligibility()}
              >
                Check Eligibility
              </button>
            </div>
            <div className="transition-row">
              <label>
                <input
                  type="checkbox"
                  checked={hasOob}
                  onChange={(e) => setHasOob(e.target.checked)}
                />{" "}
                Out-of-Band Console
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={mgmtReachable}
                  onChange={(e) => setMgmtReachable(e.target.checked)}
                />{" "}
                Mgmt Reachable
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={affectsMgmt}
                  onChange={(e) => setAffectsMgmt(e.target.checked)}
                />{" "}
                Affects Mgmt Plane
              </label>
            </div>
            {latestCheck && (
              <div>
                <p>
                  <strong>
                    {latestCheck.eligible ? "ELIGIBLE" : "BLOCKED (Manual Guide Generated)"}
                  </strong>{" "}
                  · Risk: {latestCheck.risk_level}
                </p>
                {latestCheck.manual_recovery_guide && (
                  <pre className="checkpoint-box">{latestCheck.manual_recovery_guide}</pre>
                )}
              </div>
            )}
          </div>
        )}

        {recoveryHistory.length === 0 ? (
          <p className="muted">No recovery checks or rollbacks recorded yet.</p>
        ) : (
          <ul className="event-list">
            {recoveryHistory.map((rec) => (
              <li key={rec.id} className="event-item">
                <span className="event-type">
                  [{rec.action_kind}] {rec.status}
                </span>
                <span className="muted">{rec.reason}</span>
                {rec.manual_guide_markdown && (
                  <pre className="checkpoint-box">{rec.manual_guide_markdown}</pre>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
