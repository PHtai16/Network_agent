import { FormEvent, useState } from "react";
import {
  KnowledgeItemDTO,
  VendorCorpusIngestReportDTO,
  VendorDocSummaryDTO,
} from "../api/client";

interface KnowledgeViewProps {
  items: KnowledgeItemDTO[];
  vendorDocs?: VendorDocSummaryDTO[];
  onRefresh: (filters: {
    skill_id?: string;
    vendor?: string;
    status?: string;
    include_stale?: boolean;
  }) => Promise<void>;
  onIngestVendorDocs?: (vendors?: string[]) => Promise<VendorCorpusIngestReportDTO>;
  onCreateCandidate: (payload: {
    skill_id: string;
    vendor: string;
    model: string;
    firmware: string;
    context: string;
    content: string;
    strip_project_identifiers: boolean;
  }) => Promise<void>;
  onAddEvidence: (
    itemId: string,
    payload: { source_type: string; evidence_summary: string; passed_regression: boolean }
  ) => Promise<void>;
  onPromote: (
    itemId: string,
    payload: {
      target_status: "OBSERVED" | "VERIFIED" | "DEPRECATED";
      reviewer: string;
      reason: string;
    }
  ) => Promise<void>;
  onDetectStale: (payload: { vendor?: string; current_firmware?: string }) => Promise<void>;
}

export function KnowledgeView({
  items,
  vendorDocs = [],
  onRefresh,
  onIngestVendorDocs,
  onCreateCandidate,
  onAddEvidence,
  onPromote,
  onDetectStale,
}: KnowledgeViewProps) {
  const [skillId, setSkillId] = useState("network-deployment");
  const [vendor, setVendor] = useState("cisco");
  const [model, setModel] = useState("C9300-48P");
  const [firmware, setFirmware] = useState("17.9.4a");
  const [context, setContext] = useState("");
  const [content, setContent] = useState("");
  const [reviewer, setReviewer] = useState("lead-engineer");
  const [filterVendor, setFilterVendor] = useState("");
  const [includeStale, setIncludeStale] = useState(true);
  const [staleFirmware, setStaleFirmware] = useState("17.12.1");
  const [ingestStatus, setIngestStatus] = useState<string | null>(null);
  const [isIngesting, setIsIngesting] = useState(false);

  const handleIngest = async (vendors?: string[]) => {
    if (!onIngestVendorDocs) return;
    setIsIngesting(true);
    setIngestStatus(null);
    try {
      const report = await onIngestVendorDocs(vendors);
      setIngestStatus(
        `Seeded ${report.vendor_order.length} vendor(s): created=${report.total_created}, ` +
          `updated=${report.total_updated}, skipped=${report.total_skipped} (OBSERVED).`
      );
    } catch (err) {
      setIngestStatus(err instanceof Error ? err.message : "Failed to ingest vendor docs");
    } finally {
      setIsIngesting(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!context.trim() || !content.trim()) return;
    await onCreateCandidate({
      skill_id: skillId,
      vendor,
      model,
      firmware,
      context: context.trim(),
      content: content.trim(),
      strip_project_identifiers: true,
    });
    setContext("");
    setContent("");
  };

  return (
    <div className="workflows-layout">
      <div className="workflows-column">
        <div className="workflow-top">
          <h3>Learning &amp; Knowledge Center ({items.length})</h3>
          <button
            type="button"
            className="btn-chip"
            onClick={() =>
              void onRefresh({
                vendor: filterVendor || undefined,
                include_stale: includeStale,
              })
            }
          >
            Refresh
          </button>
        </div>

        {vendorDocs.length > 0 && (
          <div className="workflow-card">
            <div className="workflow-top">
              <strong>
                Official Vendor CLI Reference Packs ({vendorDocs.length} vendors)
              </strong>
              {onIngestVendorDocs && (
                <button
                  type="button"
                  className="btn-primary"
                  disabled={isIngesting}
                  onClick={() => void handleIngest()}
                >
                  {isIngesting ? "Ingesting..." : "Ingest All 8 Vendor Docs (OBSERVED)"}
                </button>
              )}
            </div>
            <p className="muted">
              Curated official docs assist drafting and triage directly; Wave 2 drivers stay
              NOT_IMPLEMENTED and L0-L3 approval gates remain enforced.
            </p>
            <div className="transition-row">
              {vendorDocs.map((pack) => (
                <button
                  key={pack.vendor}
                  type="button"
                  className="btn-chip"
                  onClick={() => {
                    setFilterVendor(pack.vendor);
                    void onRefresh({ vendor: pack.vendor, include_stale: includeStale });
                  }}
                >
                  {pack.vendor} (W{pack.wave} · {pack.topic_count})
                </button>
              ))}
            </div>
            {ingestStatus && <p className="muted">{ingestStatus}</p>}
          </div>
        )}

        <form className="inline-form" onSubmit={(e) => void handleSubmit(e)}>
          <select value={skillId} onChange={(e) => setSkillId(e.target.value)}>
            <option value="network-deployment">network-deployment</option>
            <option value="incident-investigation">incident-investigation</option>
          </select>
          <input
            type="text"
            value={vendor}
            onChange={(e) => setVendor(e.target.value)}
            placeholder="Vendor"
          />
          <input
            type="text"
            value={model}
            onChange={(e) => setModel(e.target.value)}
            placeholder="Model"
          />
          <input
            type="text"
            value={firmware}
            onChange={(e) => setFirmware(e.target.value)}
            placeholder="Firmware"
          />
          <input
            type="text"
            value={context}
            onChange={(e) => setContext(e.target.value)}
            placeholder="Context / scenario"
          />
          <input
            type="text"
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Verified recipe (auto-sanitized)"
          />
          <button type="submit" className="btn-primary">
            Add Candidate
          </button>
        </form>

        <div className="inline-form">
          <input
            type="text"
            value={filterVendor}
            onChange={(e) => setFilterVendor(e.target.value)}
            placeholder="Filter vendor (optional)"
          />
          <label>
            <input
              type="checkbox"
              checked={includeStale}
              onChange={(e) => setIncludeStale(e.target.checked)}
            />{" "}
            Show stale
          </label>
          <input
            type="text"
            value={reviewer}
            onChange={(e) => setReviewer(e.target.value)}
            placeholder="Human reviewer ID"
          />
        </div>

        <div className="inline-form">
          <input
            type="text"
            value={staleFirmware}
            onChange={(e) => setStaleFirmware(e.target.value)}
            placeholder="Current target firmware"
          />
          <button
            type="button"
            className="btn-chip"
            onClick={() =>
              void onDetectStale({
                vendor: filterVendor || undefined,
                current_firmware: staleFirmware || undefined,
              })
            }
          >
            Scan Stale Firmware
          </button>
        </div>

        {items.length === 0 ? (
          <p className="muted">No knowledge entries match current filters.</p>
        ) : (
          <ul className="workflow-list">
            {items.map((item) => (
              <li key={item.id} className="workflow-card">
                <div className="workflow-top">
                  <strong>
                    [{item.skill_id}] {item.vendor}/{item.model}@{item.firmware}
                  </strong>
                  <span className="state-badge">
                    {item.status}
                    {item.is_stale ? " (STALE)" : ""}
                  </span>
                </div>
                <p>
                  <strong>{item.context}:</strong> {item.content}
                </p>
                <p className="muted">
                  v{item.version} · Evidences: {item.evidences.length} (passing:{" "}
                  {item.evidences.filter((ev) => ev.passed_regression).length})
                </p>
                <div className="transition-row">
                  <button
                    type="button"
                    className="btn-chip"
                    onClick={() =>
                      void onAddEvidence(item.id, {
                        source_type: "regression",
                        evidence_summary: "Mock/regression verification passed",
                        passed_regression: true,
                      })
                    }
                  >
                    + Passing Evidence
                  </button>
                  {item.status === "EXPERIMENTAL" && (
                    <button
                      type="button"
                      className="btn-chip"
                      onClick={() =>
                        void onPromote(item.id, {
                          target_status: "OBSERVED",
                          reviewer,
                          reason: "Initial evidence verified",
                        })
                      }
                    >
                      Promote OBSERVED
                    </button>
                  )}
                  {item.status === "OBSERVED" && (
                    <button
                      type="button"
                      className="btn-chip"
                      onClick={() =>
                        void onPromote(item.id, {
                          target_status: "VERIFIED",
                          reviewer,
                          reason: "Regression verified by human reviewer",
                        })
                      }
                    >
                      Promote VERIFIED
                    </button>
                  )}
                  {item.status !== "DEPRECATED" && (
                    <button
                      type="button"
                      className="btn-chip"
                      onClick={() =>
                        void onPromote(item.id, {
                          target_status: "DEPRECATED",
                          reviewer,
                          reason: "Superseded recipe",
                        })
                      }
                    >
                      Deprecate
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
