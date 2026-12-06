import { FormEvent, useState } from "react";
import {
  ChatMessageDTO,
  ModelProviderConfigDTO,
  ProjectContextSnapshotDTO,
} from "../api/client";

interface NativeChatViewProps {
  projectId: string;
  messages: ChatMessageDTO[];
  providers: ModelProviderConfigDTO[];
  contextSnapshot: ProjectContextSnapshotDTO | null;
  onSendMessage: (content: string, providerId?: string) => Promise<void>;
}

export function NativeChatView({
  projectId,
  messages,
  providers,
  contextSnapshot,
  onSendMessage,
}: NativeChatViewProps) {
  const [input, setInput] = useState("");
  const [selectedProvider, setSelectedProvider] = useState("");
  const [sending, setSending] = useState(false);
  const [showContext, setShowContext] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!input.trim() || sending) return;
    setSending(true);
    try {
      await onSendMessage(input.trim(), selectedProvider || undefined);
      setInput("");
    } finally {
      setSending(false);
    }
  };

  const quickRunSkill = async (skillId: "incident-investigation" | "network-deployment") => {
    if (sending) return;
    setSending(true);
    try {
      const cmd =
        skillId === "incident-investigation"
          ? "/skill incident-investigation Operator initiated diagnostics"
          : "/skill network-deployment";
      await onSendMessage(cmd, selectedProvider || undefined);
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="workflows-layout" data-project-id={projectId}>
      <div className="workflows-column">
        <div className="workflow-top">
          <h3>Native AI Chat (Policy-Guarded)</h3>
          <button
            type="button"
            className="btn-chip"
            onClick={() => setShowContext((prev) => !prev)}
          >
            {showContext ? "Hide Project Context" : "Show Project Context"}
          </button>
        </div>

        <p className="muted">
          Deterministic commands (<code>subnet 10.10.20.0/24</code>, <code>list devices</code>,{" "}
          <code>/skill incident-investigation</code>, <code>/skill network-deployment</code>) execute
          without LLM calls. Providers configured: {providers.length}.
        </p>

        <div className="transition-row">
          <button
            type="button"
            className="btn-chip"
            disabled={sending}
            onClick={() => void quickRunSkill("incident-investigation")}
          >
            Trigger incident-investigation
          </button>
          <button
            type="button"
            className="btn-chip"
            disabled={sending}
            onClick={() => void quickRunSkill("network-deployment")}
          >
            Trigger network-deployment
          </button>
          <button
            type="button"
            className="btn-chip"
            disabled={sending}
            onClick={() => void onSendMessage("project summary")}
          >
            Deterministic Summary
          </button>
        </div>

        <form className="inline-form" onSubmit={handleSubmit}>
          <select
            value={selectedProvider}
            onChange={(e) => setSelectedProvider(e.target.value)}
            aria-label="Model provider"
          >
            <option value="">Default / Auto</option>
            {providers.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.model_name})
              </option>
            ))}
          </select>
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask NEA, calculate subnet, or /skill ..."
          />
          <button type="submit" className="btn-primary" disabled={sending || !input.trim()}>
            {sending ? "Sending..." : "Send"}
          </button>
        </form>

        {messages.length === 0 ? (
          <p className="muted">No chat messages recorded for this project yet.</p>
        ) : (
          <ul className="event-list">
            {messages.map((msg) => {
              const llmCalled = msg.metadata?.llm_called === false ? "Deterministic / No LLM" : null;
              const routeKind =
                typeof msg.metadata?.route_kind === "string" ? msg.metadata.route_kind : "";
              return (
                <li key={msg.id} className="event-item">
                  <div className="workflow-top">
                    <strong>{msg.role.toUpperCase()}</strong>
                    <span className="muted">
                      {llmCalled ?? routeKind} · {new Date(msg.created_at).toLocaleString()}
                    </span>
                  </div>
                  <p>{msg.content}</p>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="events-column">
        <h3>Project Context &amp; Safety Boundary</h3>
        <p className="muted">
          AI never executes raw shell commands, never bypasses Policy Engine, and never writes
          configs without Human Approval L0-L3.
        </p>
        {showContext && contextSnapshot ? (
          <pre className="checkpoint-box">{JSON.stringify(contextSnapshot, null, 2)}</pre>
        ) : (
          <p className="muted">
            Devices: {contextSnapshot?.device_count ?? 0} · Requirements:{" "}
            {contextSnapshot?.requirement_count ?? 0} · Open Drifts:{" "}
            {contextSnapshot?.open_drift_count ?? 0} · Pending Approvals:{" "}
            {contextSnapshot?.pending_approval_count ?? 0}
          </p>
        )}
      </div>
    </div>
  );
}
