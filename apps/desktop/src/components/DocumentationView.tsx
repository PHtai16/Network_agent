import { useState } from "react";
import {
  DocumentationExportDTO,
  DocumentationFormat,
  NetworkDocumentationReportDTO,
} from "../api/client";

interface Props {
  projectId: string;
  preview: NetworkDocumentationReportDTO | null;
  exportsList: DocumentationExportDTO[];
  onRefreshPreview: () => Promise<void>;
  onExport: (format: DocumentationFormat) => Promise<void>;
}

const FORMATS: DocumentationFormat[] = ["docx", "pdf", "xlsx", "csv", "svg", "png", "json"];

export function DocumentationView({
  projectId,
  preview,
  exportsList,
  onRefreshPreview,
  onExport,
}: Props) {
  const [selectedFormat, setSelectedFormat] = useState<DocumentationFormat>("docx");
  const [busy, setBusy] = useState(false);
  const [viewError, setViewError] = useState<string | null>(null);

  const handleExport = async () => {
    setBusy(true);
    setViewError(null);
    try {
      await onExport(selectedFormat);
    } catch (err) {
      setViewError(err instanceof Error ? err.message : "Export failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="workflows-layout">
      <div className="workflows-column">
        <div className="workflow-top">
          <h3>Documentation Center (14 Sections)</h3>
          <div className="transition-row">
            <select
              value={selectedFormat}
              onChange={(e) => setSelectedFormat(e.target.value as DocumentationFormat)}
            >
              {FORMATS.map((fmt) => (
                <option key={fmt} value={fmt}>
                  {fmt.toUpperCase()}
                </option>
              ))}
            </select>
            <button
              type="button"
              className="btn-primary"
              disabled={busy}
              onClick={() => void handleExport()}
            >
              {busy ? "Exporting..." : "Export"}
            </button>
            <button type="button" className="btn-chip" onClick={() => void onRefreshPreview()}>
              Refresh
            </button>
          </div>
        </div>

        {viewError && <div className="error-banner">{viewError}</div>}

        {preview && preview.unverified_warnings.length > 0 && (
          <div className="workflow-card">
            <strong>Unverified Data Warnings</strong>
            {preview.unverified_warnings.map((w, i) => (
              <p key={i} className="muted">
                {w}
              </p>
            ))}
          </div>
        )}

        {!preview ? (
          <p className="muted">Loading report preview...</p>
        ) : (
          <ul className="workflow-list">
            {preview.sections.map((sec) => (
              <li key={sec.key} className="workflow-card">
                <div className="workflow-top">
                  <strong>{sec.title}</strong>
                  <span className="state-badge">{sec.provenance}</span>
                </div>
                <p className="muted">{sec.summary}</p>
                <p className="muted">Rows: {sec.rows.length}</p>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="events-column">
        <h3>Generated Exports ({exportsList.length})</h3>
        {exportsList.length === 0 ? (
          <p className="muted">No handover documents exported yet.</p>
        ) : (
          <ul className="event-list">
            {exportsList.map((exp) => (
              <li key={exp.id} className="event-item">
                <span className="event-type">
                  {exp.export_format.toUpperCase()} ·{" "}
                  {exp.redaction_verified ? "SECRET-CLEAN" : "UNVERIFIED"}
                </span>
                <span className="muted">{new Date(exp.created_at).toLocaleString()}</span>
                <a
                  className="btn-chip"
                  href={`/api/v1/projects/${encodeURIComponent(
                    projectId
                  )}/documentation/exports/${encodeURIComponent(exp.id)}/download`}
                  target="_blank"
                  rel="noreferrer"
                >
                  Download
                </a>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
