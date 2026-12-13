import React, { useMemo, useState } from "react";
import {
  ExtensionViewState,
  PublicAiAnalysisResultView,
  PublicAiExtensionState,
} from "../../src/types/messages";
import { getMethodColorClass, postToHost } from "./vscodeBridge";

interface AiDashboardProps {
  state: ExtensionViewState;
}

const PROGRESS_STAGE_LABELS: Record<string, string> = {
  preparing: "Preparing",
  "validating-consent": "Checking Consent",
  "checking-cache": "Checking Cache",
  "contacting-provider": "Contacting Gemini",
  retrying: "Retrying",
  "validating-response": "Validating Response",
  completed: "Completed",
  cancelled: "Cancelled",
  error: "Error",
};

const CONFIDENCE_PILL_CLASS: Record<string, string> = {
  LOW: "badge-neutral",
  MEDIUM: "badge-warn",
  HIGH: "badge-neutral",
};

export const AiDashboard: React.FC<AiDashboardProps> = ({ state }) => {
  const aiState: PublicAiExtensionState | undefined = state.aiState;
  const providerConfig = aiState?.providerConfig;
  const prepared = aiState?.preparedPreview;
  const activeJob = aiState?.activeJob;
  const latestResult = aiState?.latestResult;
  const sessionHistory = aiState?.sessionHistory ?? [];
  const aiError = aiState?.lastError ?? providerConfig?.lastError;

  const [customModelInput, setCustomModelInput] = useState("");
  const [showConfigSection, setShowConfigSection] = useState(false);

  const isRunningAnalysis =
    Boolean(activeJob) &&
    activeJob?.stage !== "completed" &&
    activeJob?.stage !== "cancelled" &&
    activeJob?.stage !== "error";

  const isModelOpActive =
    Boolean(providerConfig?.isDiscoveringModels) ||
    Boolean(providerConfig?.isVerifyingModel);

  const modelOptions = useMemo(() => {
    const selected = providerConfig?.selectedModel ?? "gemini-2.5-flash";
    const list = providerConfig?.availableModels ?? [];
    if (list.some((m) => m.id === selected)) {
      return list;
    }
    return [
      {
        id: selected,
        displayName: selected,
        supportsGenerateContent: true as const,
        metadataVerifiedOnly: true as const,
      },
      ...list,
    ];
  }, [providerConfig?.availableModels, providerConfig?.selectedModel]);

  const modelStatusClass =
    providerConfig?.modelStatus === "verified"
      ? "badge-ok"
      : providerConfig?.modelStatus === "invalid"
      ? "badge-fail"
      : "badge-warn";

  const handleApplyCustomModel = () => {
    const trimmed = customModelInput.trim();
    if (!trimmed) return;
    postToHost({ type: "selectAiModel", payload: { model: trimmed } });
    setCustomModelInput("");
  };

  const handleRerunWithFreshConsent = (res: PublicAiAnalysisResultView) => {
    postToHost({
      type: "prepareAiAnalysis",
      payload: {
        targetKind: res.targetKind,
        targetId: res.targetId,
        runId: res.runId,
        scanId: res.scanId,
        forceRefresh: true,
      },
    });
  };

  return (
    <div className="phase3f-stack">
      {/* A. Header */}
      <section className="dashboard-pane">
        <div className="pane-header-row">
          <div>
            <h2 className="section-heading">AI Failure Analysis</h2>
            <p className="field-hint">
              Optional BYOK diagnostic assistance powered by Google Gemini. AI insights are
              strictly advisory and never modify deterministic test results, security findings, or scores.
            </p>
          </div>
          <div className="inline-actions-wrap">
            <span className="reqly-pill badge-neutral">Optional BYOK</span>
            <span
              className={`reqly-pill ${
                providerConfig?.hasApiKey ? "badge-ok" : "badge-warn"
              }`}
            >
              {providerConfig?.hasApiKey ? "Gemini Key Stored" : "No API Key"}
            </span>
            <span className={`reqly-pill ${modelStatusClass}`}>
              Model: {providerConfig?.modelStatus ?? "unverified"}
            </span>
            <button
              type="button"
              className="btn-secondary btn-xs"
              onClick={() => setShowConfigSection((v) => !v)}
              aria-expanded={showConfigSection || !providerConfig?.hasApiKey}
            >
              {showConfigSection || !providerConfig?.hasApiKey
                ? "Hide Provider Setup"
                : "Provider Setup"}
            </button>
          </div>
        </div>

        {!state.workspaceTrusted && (
          <div className="notice-box" role="status">
            <strong>Restricted Mode:</strong> External AI discovery, verification, and failure
            analysis are disabled in untrusted workspaces.
          </div>
        )}

        {aiError && (
          <div className="global-error-banner" role="alert">
            <span>
              <strong className="mono">{aiError.code}:</strong> {aiError.message}
            </span>
          </div>
        )}
      </section>

      {/* B. Provider Configuration Panel */}
      {(showConfigSection ||
        !providerConfig?.hasApiKey ||
        providerConfig?.modelStatus !== "verified" ||
        isModelOpActive) && (
        <section className="dashboard-pane" aria-label="AI Provider Configuration">
          <div className="pane-header-row">
            <div>
              <h3 className="section-heading">Google Gemini Configuration (BYOK)</h3>
              <p className="field-hint">
                API keys are stored encrypted in VS Code SecretStorage and never shared with the webview or logged.
              </p>
            </div>
            <div className="inline-actions-wrap">
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={isRunningAnalysis}
                onClick={() =>
                  postToHost({
                    type: "configureAiApiKey",
                    payload: {
                      mode: providerConfig?.hasApiKey ? "replace" : "configure",
                    },
                  })
                }
              >
                {providerConfig?.hasApiKey ? "Replace API Key" : "Configure API Key"}
              </button>
              {providerConfig?.hasApiKey && (
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={isRunningAnalysis || isModelOpActive}
                  onClick={() => postToHost({ type: "clearAiApiKey" })}
                >
                  Remove Key
                </button>
              )}
            </div>
          </div>

          <div className="ai-config-grid">
            <div className="form-field">
              <label className="field-label" htmlFor="ai-model-select">
                Selected Model ({providerConfig?.provider ?? "gemini"})
              </label>
              <div className="ai-input-inline">
                <select
                  id="ai-model-select"
                  className="reqly-select"
                  value={providerConfig?.selectedModel ?? "gemini-2.5-flash"}
                  disabled={isRunningAnalysis || isModelOpActive}
                  onChange={(e) =>
                    postToHost({
                      type: "selectAiModel",
                      payload: { model: e.target.value },
                    })
                  }
                >
                  {modelOptions.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.displayName !== m.id ? `${m.id} (${m.displayName})` : m.id}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={
                    !state.workspaceTrusted ||
                    !providerConfig?.hasApiKey ||
                    isRunningAnalysis ||
                    isModelOpActive
                  }
                  onClick={() => postToHost({ type: "discoverAiModels" })}
                >
                  {providerConfig?.isDiscoveringModels
                    ? "Discovering..."
                    : "Discover Models"}
                </button>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  disabled={
                    !state.workspaceTrusted ||
                    !providerConfig?.hasApiKey ||
                    isRunningAnalysis ||
                    isModelOpActive
                  }
                  onClick={() =>
                    postToHost({
                      type: "verifyAiModel",
                      payload: { model: providerConfig?.selectedModel },
                    })
                  }
                >
                  {providerConfig?.isVerifyingModel ? "Verifying..." : "Verify Model"}
                </button>
              </div>
            </div>

            <div className="form-field">
              <label className="field-label" htmlFor="ai-custom-model-input">
                Or Enter Model ID Explicitly
              </label>
              <div className="ai-input-inline">
                <input
                  id="ai-custom-model-input"
                  type="text"
                  className="reqly-input mono"
                  value={customModelInput}
                  placeholder="e.g. gemini-2.5-flash"
                  disabled={isRunningAnalysis || isModelOpActive}
                  onChange={(e) => setCustomModelInput(e.target.value)}
                />
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={
                    !customModelInput.trim() || isRunningAnalysis || isModelOpActive
                  }
                  onClick={handleApplyCustomModel}
                >
                  Use Model ID
                </button>
              </div>
            </div>
          </div>

          <div className="inline-notice notice-muted">
            <strong>Network & Metadata Notice:</strong> Clicking{" "}
            <em>Discover Models</em> or <em>Verify Model</em> sends a request to Google
            Gemini (<span className="mono">generativelanguage.googleapis.com</span>) using your
            stored API key. Verified status confirms API metadata and{" "}
            <span className="mono">generateContent</span> support only — it does not guarantee
            available quota or structured-output compatibility.
          </div>

          {!providerConfig?.hasApiKey && (
            <div className="notice-box" role="status">
              <strong>Configuration incomplete:</strong> Add your own Google Gemini API key via
              the masked VS Code prompt to verify a model and run advisory failure analysis.
            </div>
          )}

          {providerConfig?.hasApiKey && providerConfig.modelStatus !== "verified" && (
            <div className="notice-box" role="status">
              <strong>Model verification required:</strong> Production AI analysis requires an
              explicitly verified Gemini model before transmitting any diagnostic context.
            </div>
          )}
        </section>
      )}

      {/* E. Active Job Progress */}
      {activeJob && (
        <section
          className="dashboard-pane"
          role="status"
          aria-live="polite"
          aria-label="AI Analysis Progress"
        >
          <div className="pane-header-row">
            <div className="inline-actions-wrap">
              <span className="reqly-pill badge-warn">
                {PROGRESS_STAGE_LABELS[activeJob.stage] ?? activeJob.stage}
              </span>
              {activeJob.attempt !== undefined && activeJob.maxAttempts !== undefined && (
                <span className="reqly-pill badge-neutral mono">
                  Attempt {activeJob.attempt}/{activeJob.maxAttempts}
                </span>
              )}
              <span>{activeJob.message}</span>
            </div>
            {isRunningAnalysis && (
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => postToHost({ type: "cancelAiAnalysis" })}
              >
                Cancel Analysis
              </button>
            )}
          </div>
        </section>
      )}

      {/* C & D. Selected Target + Privacy Consent Panel */}
      {prepared && (
        <section className="dashboard-pane ai-consent-panel" aria-label="AI Privacy Consent Preview">
          <div className="pane-header-row">
            <div>
              <h3 className="section-heading">
                Review Outgoing Diagnostic Context & Consent
              </h3>
              <p className="field-hint">
                Nothing has been transmitted to Google Gemini yet. Review the exact sanitized
                JSON below and confirm via the native VS Code authorization dialog.
              </p>
            </div>
            <div className="inline-actions-wrap">
              {prepared.forceRefresh && (
                <span className="reqly-pill badge-warn">Force Refresh</span>
              )}
              <span className="reqly-pill badge-neutral mono">
                {prepared.totalPromptBytes.toLocaleString()} / 16,384 B
              </span>
            </div>
          </div>

          <div className="ai-target-card">
            <div className="pane-header-row">
              <div className="inline-actions-wrap">
                <span className="reqly-pill badge-neutral">
                  {prepared.target.targetKind}
                </span>
                <span className={`method-badge ${getMethodColorClass(prepared.target.method)}`}>
                  {prepared.target.method}
                </span>
                <span className="mono">{prepared.target.localPathTemplate}</span>
              </div>
              <div className="inline-actions-wrap">
                {prepared.target.observedStatus !== null && (
                  <span className="reqly-pill badge-neutral mono">
                    HTTP {prepared.target.observedStatus}
                  </span>
                )}
                <span className="reqly-pill badge-warn">
                  {prepared.target.outcomeSummary}
                </span>
              </div>
            </div>
            <p className="field-hint">
              <strong>Local Target Source:</strong> {prepared.target.sourceSummary}.{" "}
              <em>
                This local path template is shown strictly inside VS Code; static route segment
                names are replaced with opaque structural labels in the outgoing context below.
              </em>
            </p>
          </div>

          <div className="ai-consent-meta-grid">
            <div>
              <span className="field-label">Provider / Model</span>
              <div className="mono">
                Google Gemini · {prepared.model}
              </div>
            </div>
            <div>
              <span className="field-label">External Destination</span>
              <div className="mono">https://{prepared.destinationHost}</div>
            </div>
            <div>
              <span className="field-label">Digest Fingerprint (SHA-256)</span>
              <div className="mono" title={prepared.digestFingerprint}>
                {prepared.digestFingerprint.slice(0, 20)}...
              </div>
            </div>
          </div>

          <div className="notice-box">
            <strong>Privacy &amp; Quota Disclosure:</strong> Target API credentials,
            cookies, sensitive headers, query values, raw request/response bodies,
            workspace paths, and static route segment names are excluded from diagnostic
            content. Your Gemini API key is used only to authenticate requests to Google
            Gemini through the <span className="mono">x-goog-api-key</span> HTTPS header
            and is never included in the diagnostic prompt, webview state, logs, or AI
            analysis history. Confirming sends the host-constructed prompt components below
            to Google Gemini, may consume your Gemini API quota, and is governed by Google
            Gemini&apos;s applicable terms. Always-allow is disabled.
          </div>

          <div className="form-field">
            <span className="field-label">
              Exact Outgoing Sanitized Diagnostic JSON
              {prepared.truncated ? " (truncated within 16 KiB limit)" : ""}
            </span>
            <pre className="response-pre ai-json-preview mono">
              <code>{prepared.contextPreviewJson}</code>
            </pre>
          </div>

          <div className="form-field">
            <span className="field-label">
              Host-Generated Evidence Identifiers Included ({prepared.evidenceCatalog.length})
            </span>
            <ul className="diagnostic-list ai-evidence-list">
              {prepared.evidenceCatalog.map((ev) => (
                <li key={ev.evidenceId} className="diagnostic-line">
                  <span className="mono">[{ev.evidenceId}]</span>{" "}
                  <span className="reqly-pill badge-neutral mono">{ev.code}</span>{" "}
                  <span>{ev.summary}</span>
                </li>
              ))}
            </ul>
          </div>

          <details className="ai-prompt-transparency">
            <summary className="field-label">
              View Exact Outgoing Prompt Components (System Instruction &amp; User Prompt)
            </summary>
            <p className="field-hint">
              The Gemini API request sends these two immutable host-constructed prompt fields
              (shown verbatim below). Your Gemini API key is transmitted strictly in the{" "}
              <span className="mono">x-goog-api-key</span> HTTPS request header for Google
              Gemini authentication and never enters prompts, webview state, logs, or history.
            </p>
            <div className="form-field">
              <span className="field-label">1. System Instruction</span>
              <pre className="response-pre ai-json-preview mono">
                <code>{prepared.systemInstruction}</code>
              </pre>
            </div>
            <div className="form-field">
              <span className="field-label">
                2. Exact Outgoing User Prompt (Evidence IDs, Wrapper, Diagnostic JSON &amp; Suffix)
              </span>
              <pre className="response-pre ai-json-preview mono">
                <code>{prepared.exactUserPrompt}</code>
              </pre>
            </div>
          </details>

          {(!providerConfig?.hasApiKey ||
            providerConfig?.modelStatus !== "verified") && (
            <div className="notice-box" role="status">
              <strong>Action required before confirmation:</strong>{" "}
              {!providerConfig?.hasApiKey
                ? "Configure your Gemini API key above."
                : "Verify the selected Gemini model metadata above."}
            </div>
          )}

          <div className="pane-header-row">
            <div className="inline-actions-wrap">
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={
                  !state.workspaceTrusted ||
                  !providerConfig?.hasApiKey ||
                  providerConfig?.modelStatus !== "verified" ||
                  isRunningAnalysis
                }
                onClick={() =>
                  postToHost({
                    type: "confirmAiAnalysis",
                    payload: {
                      preparedId: prepared.preparedId,
                      forceRefresh: prepared.forceRefresh,
                    },
                  })
                }
              >
                Confirm &amp; Send to Gemini...
              </button>
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={isRunningAnalysis}
                onClick={() =>
                  postToHost({
                    type: "declineAiAnalysis",
                    payload: { preparedId: prepared.preparedId },
                  })
                }
              >
                Cancel / Dismiss
              </button>
            </div>
          </div>
        </section>
      )}

      {/* F. Analysis Result */}
      {latestResult ? (
        <section className="dashboard-pane" aria-label="Advisory AI Analysis Result">
          <div className="pane-header-row">
            <div>
              <h3 className="section-heading">
                Advisory Explanation ·{" "}
                <span className="mono">{latestResult.targetLabel}</span>
              </h3>
              <p className="field-hint mono">
                {latestResult.model} · {new Date(latestResult.generatedAt).toLocaleString()}
                {latestResult.usage
                  ? ` · ${latestResult.usage.latencyMs} ms${
                      latestResult.usage.totalTokenCount
                        ? ` · ${latestResult.usage.totalTokenCount} tokens`
                        : ""
                    }`
                  : ""}
              </p>
            </div>
            <div className="inline-actions-wrap">
              <span className="reqly-pill badge-neutral">
                {latestResult.analysis.category}
              </span>
              <span
                className={`reqly-pill ${
                  CONFIDENCE_PILL_CLASS[latestResult.analysis.confidence] ?? "badge-neutral"
                }`}
                title="Model self-reported confidence — not a deterministic pass/fail verdict."
              >
                AI Confidence: {latestResult.analysis.confidence}
              </span>
              {latestResult.cached && (
                <span className="reqly-pill badge-ok">Cached</span>
              )}
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={!state.workspaceTrusted || isRunningAnalysis}
                onClick={() => handleRerunWithFreshConsent(latestResult)}
              >
                Re-run Analysis
              </button>
            </div>
          </div>

          <div className="ai-result-block">
            <h4 className="ai-subheading">Failure Summary (Advisory)</h4>
            <p className="ai-prose">{latestResult.analysis.summary}</p>
          </div>

          <div className="ai-result-block ai-deterministic-box">
            <h4 className="ai-subheading">
              Observed Deterministic Evidence (Host-Verified Facts)
            </h4>
            <ul className="diagnostic-list">
              {latestResult.analysis.observedEvidence.map((ev) => (
                <li key={ev.evidenceId} className="diagnostic-line">
                  <span className="mono">[{ev.evidenceId}]</span>{" "}
                  <span className="reqly-pill badge-neutral mono">{ev.code}</span>{" "}
                  <span>{ev.summary}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="ai-result-grid">
            <div className="ai-result-block">
              <h4 className="ai-subheading">
                Possible Root Causes (AI Hypotheses — Unverified)
              </h4>
              <ul className="ai-bullet-list">
                {latestResult.analysis.possibleCauses.map((cause, idx) => (
                  <li key={idx}>{cause}</li>
                ))}
              </ul>
            </div>

            <div className="ai-result-block">
              <h4 className="ai-subheading">Recommended Remediation</h4>
              {latestResult.analysis.recommendedFixes.length === 0 ? (
                <p className="field-hint">No specific fixes proposed.</p>
              ) : (
                <ul className="ai-bullet-list">
                  {latestResult.analysis.recommendedFixes.map((fix, idx) => (
                    <li key={idx}>{fix}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          <div className="ai-result-grid">
            <div className="ai-result-block">
              <h4 className="ai-subheading">Suggested Verification Steps</h4>
              <ul className="ai-bullet-list">
                {latestResult.analysis.verificationSteps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>

            <div className="ai-result-block">
              <h4 className="ai-subheading">Analysis Limitations</h4>
              {latestResult.analysis.limitations.length === 0 ? (
                <p className="field-hint">None reported beyond host context bounds.</p>
              ) : (
                <ul className="ai-bullet-list">
                  {latestResult.analysis.limitations.map((lim, idx) => (
                    <li key={idx}>{lim}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          <div className="inline-notice notice-muted" role="note">
            <strong>Advisory Notice:</strong> {latestResult.advisoryNotice}
          </div>
        </section>
      ) : (
        !prepared && (
          <section className="dashboard-pane">
            <div className="empty-state">
              <p>No AI failure analysis selected yet.</p>
              <p className="field-hint">
                Click <strong>Analyze Failure</strong> on a failed test in Automated Tests,{" "}
                <strong>Explain Finding</strong> in Security, or{" "}
                <strong>Analyze Response</strong> on an HTTP error/transport failure in the
                Request Builder to review a sanitized preview before contacting Gemini.
              </p>
            </div>
          </section>
        )
      )}

      {/* G. Ephemeral Session Analysis History */}
      <section className="dashboard-pane" aria-label="Session AI Analysis History">
        <div className="pane-header-row">
          <div>
            <h3 className="section-heading">
              Session AI History ({sessionHistory.length})
            </h3>
            <p className="field-hint">
              In-memory only for this extension host session (cleared when VS Code closes or restarts).
            </p>
          </div>
          {sessionHistory.length > 0 && (
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={isRunningAnalysis}
              onClick={() => postToHost({ type: "clearAiCache" })}
            >
              Clear AI History / Cache
            </button>
          )}
        </div>

        {sessionHistory.length === 0 ? (
          <p className="field-hint">
            No validated AI analyses recorded in this session yet.
          </p>
        ) : (
          <div className="history-list">
            {sessionHistory.map((item) => {
              const isSelected = latestResult?.analysisId === item.analysisId;
              return (
                <button
                  key={item.analysisId}
                  type="button"
                  className={`history-row ${isSelected ? "history-row-active" : ""}`}
                  onClick={() =>
                    postToHost({
                      type: "selectAiSessionResult",
                      payload: { analysisId: item.analysisId },
                    })
                  }
                >
                  <div className="history-row-top">
                    <span className="reqly-pill badge-neutral">{item.targetKind}</span>
                    <span className="mono">{item.targetLabel}</span>
                    <span className="reqly-pill badge-neutral">{item.analysis.category}</span>
                    {item.cached && <span className="reqly-pill badge-ok">Cached</span>}
                  </div>
                  <div className="history-row-meta mono">
                    <span>{item.model}</span>
                    <span>{new Date(item.generatedAt).toLocaleString()}</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
};
