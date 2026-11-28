"use client";

import { useState, useEffect, useMemo } from "react";
import {
  GitCompare,
  ArrowRightLeft,
  RotateCw,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Clock,
  ArrowRight,
  Info,
  Download,
  X,
  Search,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { EnrichedTestRun } from "@/lib/services/test-run";
import {
  TestRunComparisonResult,
  TestComparisonItem,
} from "@/lib/services/test-run-comparison";

interface TestRunComparisonViewProps {
  projectId: string;
  runs: EnrichedTestRun[];
  initialBaseRunId?: string;
  initialTargetRunId?: string;
  onClose: () => void;
}

const METHOD_STYLES: Record<string, string> = {
  GET: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
  POST: "bg-blue-500/10 text-blue-400 border-blue-500/30",
  PUT: "bg-amber-500/10 text-amber-400 border-amber-500/30",
  PATCH: "bg-amber-500/10 text-amber-400 border-amber-500/30",
  DELETE: "bg-rose-500/10 text-rose-400 border-rose-500/30",
  OPTIONS: "bg-zinc-500/10 text-zinc-400 border-zinc-500/30",
  HEAD: "bg-zinc-500/10 text-zinc-400 border-zinc-500/30",
};

export function TestRunComparisonView({
  projectId,
  runs,
  initialBaseRunId,
  initialTargetRunId,
  onClose,
}: TestRunComparisonViewProps) {
  // Default to comparing the second run (baseline) with the newest run (target)
  const [baseRunId, setBaseRunId] = useState<string>(
    initialBaseRunId || (runs.length >= 2 ? runs[1].id : runs[0]?.id || "")
  );
  const [targetRunId, setTargetRunId] = useState<string>(
    initialTargetRunId || (runs.length >= 1 ? runs[0].id : "")
  );

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [comparison, setComparison] = useState<TestRunComparisonResult | null>(
    null
  );

  const [activeTab, setActiveTab] = useState<
    "ALL" | "REGRESSIONS" | "RECOVERIES" | "MUTATED" | "STABLE" | "UNMATCHED"
  >("ALL");
  const [searchQuery, setSearchQuery] = useState("");

  const isSameRun = Boolean(baseRunId && targetRunId && baseRunId === targetRunId);
  const displayError = error || (isSameRun ? "Please choose two different test runs to compare." : null);

  const handleSwap = () => {
    setLoading(true);
    setBaseRunId(targetRunId);
    setTargetRunId(baseRunId);
  };

  const handleRunSelect = (newBase: string, newTarget: string) => {
    setLoading(true);
    setBaseRunId(newBase);
    setTargetRunId(newTarget);
  };

  useEffect(() => {
    if (!baseRunId || !targetRunId || baseRunId === targetRunId) {
      return;
    }

    let active = true;

    fetch(
      `/api/projects/${projectId}/runs/compare?baseRunId=${encodeURIComponent(
        baseRunId
      )}&targetRunId=${encodeURIComponent(targetRunId)}`
    )
      .then(async (res) => {
        const json = await res.json();
        if (!active) return;
        if (!res.ok || !json.success) {
          throw new Error(json.error || "Failed to compare test runs.");
        }
        setComparison(json.comparison);
        setError(null);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(
          err instanceof Error
            ? err.message
            : "An unexpected error occurred during run comparison."
        );
        setComparison(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [baseRunId, targetRunId, projectId]);

  // Filtered comparison items
  const filteredItems = useMemo(() => {
    if (!comparison) return [];

    let items: TestComparisonItem[] = [];
    if (activeTab === "ALL") {
      items = [
        ...comparison.differences.regressions,
        ...comparison.differences.recoveries,
        ...comparison.differences.statusCodeChanges,
        ...comparison.differences.stable,
      ];
      // Deduplicate in case a test was in both statusCodeChanges and regressions/recoveries
      const seen = new Set<string>();
      items = items.filter((it) => {
        if (seen.has(it.key)) return false;
        seen.add(it.key);
        return true;
      });
    } else if (activeTab === "REGRESSIONS") {
      items = comparison.differences.regressions;
    } else if (activeTab === "RECOVERIES") {
      items = comparison.differences.recoveries;
    } else if (activeTab === "MUTATED") {
      items = comparison.differences.statusCodeChanges;
    } else if (activeTab === "STABLE") {
      items = comparison.differences.stable;
    }

    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      items = items.filter(
        (it) =>
          it.testCaseName.toLowerCase().includes(q) ||
          it.endpoint.toLowerCase().includes(q) ||
          it.method.toLowerCase().includes(q)
      );
    }

    return items;
  }, [comparison, activeTab, searchQuery]);

  // Export comparison as JSON
  const handleExportComparison = () => {
    if (!comparison) return;
    const blob = new Blob([JSON.stringify(comparison, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `reqly-comparison-${comparison.baseRun.id.slice(
      0,
      6
    )}-vs-${comparison.targetRun.id.slice(0, 6)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="rounded-xl border border-indigo-500/30 bg-zinc-950 p-6 space-y-6 shadow-xl">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b border-zinc-800 pb-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-indigo-500/40 bg-indigo-500/10 text-indigo-400">
            <GitCompare className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-base font-semibold text-zinc-100">
                Test Run Regression Intelligence
              </h2>
              <Badge
                variant="outline"
                className="border-indigo-500/30 bg-indigo-500/10 text-indigo-300 font-mono text-[10px]"
              >
                Differential Analysis
              </Badge>
            </div>
            <p className="text-xs text-zinc-400">
              Deterministic comparison of test case outcomes, HTTP status
              codes, and latency observations across executions.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {comparison && (
            <Button
              variant="outline"
              size="sm"
              onClick={handleExportComparison}
              className="h-8 border-zinc-800 bg-zinc-900 text-xs text-zinc-300 hover:text-white"
            >
              <Download className="mr-1.5 h-3.5 w-3.5" />
              Export Comparison JSON
            </Button>
          )}
          <Button
            variant="ghost"
            size="sm"
            onClick={onClose}
            className="h-8 w-8 p-0 text-zinc-400 hover:text-white hover:bg-zinc-800"
          >
            <X className="h-4 w-4" />
          </Button>
        </div>
      </div>

      {/* Selector Bar */}
      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-center rounded-lg border border-zinc-800/80 bg-zinc-900/40 p-4">
        {/* Baseline Selector */}
        <div className="md:col-span-5 space-y-1">
          <label className="text-[11px] font-medium text-zinc-400 flex items-center justify-between">
            <span>Baseline Run (Older / Reference)</span>
            {baseRunId && (
              <span className="font-mono text-zinc-500 text-[10px]">
                ID: {baseRunId.slice(0, 8)}
              </span>
            )}
          </label>
          <select
            value={baseRunId}
            onChange={(e) => handleRunSelect(e.target.value, targetRunId)}
            disabled={loading}
            className="w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-200 focus:outline-none focus:ring-1 focus:ring-indigo-500 font-mono"
          >
            {runs.map((r, i) => (
              <option key={r.id} value={r.id}>
                Run #{runs.length - i} — {new Date(r.createdAt).toLocaleString()} (
                {r.passed}/{r.totalTests} passed)
              </option>
            ))}
          </select>
        </div>

        {/* Swap Button */}
        <div className="md:col-span-2 flex justify-center pt-3 md:pt-0">
          <Button
            variant="outline"
            size="sm"
            onClick={handleSwap}
            disabled={loading || baseRunId === targetRunId}
            title="Swap Baseline and Target"
            className="h-9 px-3 border-zinc-800 bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
          >
            <ArrowRightLeft className="h-3.5 w-3.5" />
          </Button>
        </div>

        {/* Target Selector */}
        <div className="md:col-span-5 space-y-1">
          <label className="text-[11px] font-medium text-zinc-400 flex items-center justify-between">
            <span>Target Run (Newer / Comparison)</span>
            {targetRunId && (
              <span className="font-mono text-zinc-500 text-[10px]">
                ID: {targetRunId.slice(0, 8)}
              </span>
            )}
          </label>
          <select
            value={targetRunId}
            onChange={(e) => handleRunSelect(baseRunId, e.target.value)}
            disabled={loading}
            className="w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-200 focus:outline-none focus:ring-1 focus:ring-indigo-500 font-mono"
          >
            {runs.map((r, i) => (
              <option key={r.id} value={r.id}>
                Run #{runs.length - i} — {new Date(r.createdAt).toLocaleString()} (
                {r.passed}/{r.totalTests} passed)
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Error state */}
      {displayError && (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
          <span>{displayError}</span>
        </div>
      )}

      {/* Loading state */}
      {loading && (
        <div className="flex items-center justify-center py-12 gap-3 text-xs text-zinc-400">
          <RotateCw className="h-4 w-4 animate-spin text-indigo-400" />
          <span>Computing deterministic test comparison...</span>
        </div>
      )}

      {/* Comparison Body */}
      {comparison && !loading && (
        <div className="space-y-6">
          {/* Telemetry Summary Cards */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            {/* Matched Tests */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
              <div className="text-[11px] font-medium text-zinc-400">
                Matched Tests
              </div>
              <div className="mt-1 text-xl font-semibold text-white">
                {comparison.summary.totalMatched}
              </div>
              <div className="mt-0.5 text-[10px] text-zinc-500">
                Deterministic keys
              </div>
            </div>

            {/* Regressions */}
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/5 p-3">
              <div className="text-[11px] font-medium text-rose-400 flex items-center gap-1">
                <XCircle className="h-3 w-3" /> Regressions
              </div>
              <div className="mt-1 text-xl font-semibold text-rose-300">
                {comparison.summary.regressions}
              </div>
              <div className="mt-0.5 text-[10px] text-zinc-500">
                Passed → Failed/Error
              </div>
            </div>

            {/* Recoveries */}
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
              <div className="text-[11px] font-medium text-emerald-400 flex items-center gap-1">
                <CheckCircle2 className="h-3 w-3" /> Recoveries
              </div>
              <div className="mt-1 text-xl font-semibold text-emerald-300">
                {comparison.summary.recoveries}
              </div>
              <div className="mt-0.5 text-[10px] text-zinc-500">
                Failed → Passed
              </div>
            </div>

            {/* Status Code Mutations */}
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
              <div className="text-[11px] font-medium text-amber-400 flex items-center gap-1">
                <AlertTriangle className="h-3 w-3" /> Status Changed
              </div>
              <div className="mt-1 text-xl font-semibold text-amber-300">
                {comparison.summary.statusCodeMutations}
              </div>
              <div className="mt-0.5 text-[10px] text-zinc-500">
                HTTP code mutated
              </div>
            </div>

            {/* Stable Passed */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
              <div className="text-[11px] font-medium text-zinc-400">
                Stable Passed
              </div>
              <div className="mt-1 text-xl font-semibold text-zinc-200">
                {comparison.summary.stablePassed}
              </div>
              <div className="mt-0.5 text-[10px] text-zinc-500">
                Passed in both
              </div>
            </div>

            {/* Average Latency Delta */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
              <div className="text-[11px] font-medium text-zinc-400 flex items-center gap-1">
                <Clock className="h-3 w-3" /> Latency Delta
              </div>
              <div
                className={`mt-1 text-xl font-semibold font-mono ${
                  comparison.summary.averageLatencyChangeMs !== null &&
                  comparison.summary.averageLatencyChangeMs < 0
                    ? "text-emerald-400"
                    : comparison.summary.averageLatencyChangeMs !== null &&
                      comparison.summary.averageLatencyChangeMs > 100
                    ? "text-rose-400"
                    : "text-zinc-200"
                }`}
              >
                {comparison.summary.averageLatencyChangeMs !== null
                  ? `${comparison.summary.averageLatencyChangeMs > 0 ? "+" : ""}${
                      comparison.summary.averageLatencyChangeMs
                    }ms`
                  : "N/A"}
              </div>
              <div className="mt-0.5 text-[10px] text-zinc-500">
                Observed timing
              </div>
            </div>
          </div>

          {/* Notes & Limitations Banner */}
          <div className="flex items-start gap-2.5 rounded-lg border border-zinc-800/80 bg-zinc-900/30 p-3 text-[11px] text-zinc-400">
            <Info className="h-3.5 w-3.5 shrink-0 text-zinc-500 mt-0.5" />
            <div className="space-y-0.5">
              {comparison.notes.map((note, i) => (
                <p key={i}>{note}</p>
              ))}
            </div>
          </div>

          {/* Filter Bar & Search */}
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                variant={activeTab === "ALL" ? "default" : "outline"}
                size="sm"
                onClick={() => setActiveTab("ALL")}
                className={`h-7 text-xs ${
                  activeTab === "ALL"
                    ? "bg-zinc-200 text-zinc-950 font-medium"
                    : "border-zinc-800 bg-zinc-950 text-zinc-400"
                }`}
              >
                All Matched ({comparison.summary.totalMatched})
              </Button>
              <Button
                variant={activeTab === "REGRESSIONS" ? "default" : "outline"}
                size="sm"
                onClick={() => setActiveTab("REGRESSIONS")}
                className={`h-7 text-xs ${
                  activeTab === "REGRESSIONS"
                    ? "bg-rose-600 text-white font-medium"
                    : "border-zinc-800 bg-zinc-950 text-rose-400 hover:bg-rose-500/10"
                }`}
              >
                Regressions ({comparison.summary.regressions})
              </Button>
              <Button
                variant={activeTab === "RECOVERIES" ? "default" : "outline"}
                size="sm"
                onClick={() => setActiveTab("RECOVERIES")}
                className={`h-7 text-xs ${
                  activeTab === "RECOVERIES"
                    ? "bg-emerald-600 text-white font-medium"
                    : "border-zinc-800 bg-zinc-950 text-emerald-400 hover:bg-emerald-500/10"
                }`}
              >
                Recoveries ({comparison.summary.recoveries})
              </Button>
              <Button
                variant={activeTab === "MUTATED" ? "default" : "outline"}
                size="sm"
                onClick={() => setActiveTab("MUTATED")}
                className={`h-7 text-xs ${
                  activeTab === "MUTATED"
                    ? "bg-amber-600 text-white font-medium"
                    : "border-zinc-800 bg-zinc-950 text-amber-400 hover:bg-amber-500/10"
                }`}
              >
                Status Code Mutations ({comparison.summary.statusCodeMutations})
              </Button>
              <Button
                variant={activeTab === "STABLE" ? "default" : "outline"}
                size="sm"
                onClick={() => setActiveTab("STABLE")}
                className={`h-7 text-xs ${
                  activeTab === "STABLE"
                    ? "bg-zinc-700 text-white font-medium"
                    : "border-zinc-800 bg-zinc-950 text-zinc-400"
                }`}
              >
                Stable ({comparison.summary.stablePassed + comparison.summary.stableFailed})
              </Button>
              {(comparison.summary.unmatchedInBase > 0 ||
                comparison.summary.unmatchedInTarget > 0 ||
                comparison.summary.ambiguousCount > 0) && (
                <Button
                  variant={activeTab === "UNMATCHED" ? "default" : "outline"}
                  size="sm"
                  onClick={() => setActiveTab("UNMATCHED")}
                  className={`h-7 text-xs ${
                    activeTab === "UNMATCHED"
                      ? "bg-zinc-700 text-white font-medium"
                      : "border-zinc-800 bg-zinc-950 text-zinc-400"
                  }`}
                >
                  Unmatched / Ambiguous (
                  {comparison.summary.unmatchedInBase +
                    comparison.summary.unmatchedInTarget +
                    comparison.summary.ambiguousCount}
                  )
                </Button>
              )}
            </div>

            <div className="relative w-full sm:w-60">
              <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
              <Input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter comparison tests..."
                className="h-8 pl-8 text-xs bg-zinc-950 border-zinc-800"
              />
            </div>
          </div>

          {/* Test Comparison List */}
          {activeTab !== "UNMATCHED" ? (
            filteredItems.length > 0 ? (
              <div className="space-y-2">
                {filteredItems.map((item) => {
                  const methodStyle =
                    METHOD_STYLES[item.method] || METHOD_STYLES.GET;

                  return (
                    <div
                      key={item.key}
                      className={`rounded-lg border p-3 text-xs transition-colors ${
                        item.classification === "REGRESSION"
                          ? "border-rose-500/40 bg-rose-950/20"
                          : item.classification === "RECOVERY"
                          ? "border-emerald-500/40 bg-emerald-950/20"
                          : item.hasStatusCodeChange
                          ? "border-amber-500/40 bg-amber-950/20"
                          : "border-zinc-800/80 bg-zinc-900/30"
                      }`}
                    >
                      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1.5 sm:flex-nowrap">
                          {item.classification === "REGRESSION" ? (
                            <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
                          ) : item.classification === "RECOVERY" ? (
                            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                          ) : item.hasStatusCodeChange ? (
                            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
                          ) : (
                            <div className="h-2 w-2 rounded-full bg-zinc-600 shrink-0 ml-1 mr-1" />
                          )}

                          <span
                            className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-bold border ${methodStyle}`}
                          >
                            {item.method}
                          </span>

                          <span className="min-w-0 break-all font-mono text-zinc-300 sm:truncate sm:break-normal">
                            {item.endpoint}
                          </span>

                          <span className="text-zinc-400 truncate hidden md:inline">
                            — {item.testCaseName}
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-3 sm:shrink-0 font-mono text-[11px]">
                          {/* Outcome badge */}
                          <Badge
                            variant="outline"
                            className={`text-[10px] ${
                              item.classification === "REGRESSION"
                                ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                                : item.classification === "RECOVERY"
                                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                                : item.classification === "STABLE_PASS"
                                ? "border-zinc-800 bg-zinc-900 text-zinc-300"
                                : "border-zinc-800 bg-zinc-900 text-zinc-400"
                            }`}
                          >
                            {item.classification}
                          </Badge>

                          {/* Status code delta */}
                          <div className="flex items-center gap-1.5 bg-zinc-950 px-2 py-0.5 rounded border border-zinc-800">
                            <span className="text-zinc-500">Status:</span>
                            <span
                              className={
                                item.baseResult.status === "PASSED"
                                  ? "text-emerald-400"
                                  : "text-rose-400"
                              }
                            >
                              {item.baseResult.actualStatus ?? "ERR"}
                            </span>
                            <ArrowRight className="h-3 w-3 text-zinc-600" />
                            <span
                              className={
                                item.targetResult.status === "PASSED"
                                  ? "text-emerald-400 font-bold"
                                  : "text-rose-400 font-bold"
                              }
                            >
                              {item.targetResult.actualStatus ?? "ERR"}
                            </span>
                          </div>

                          {/* Latency delta */}
                          {item.latencyChange.deltaMs !== null && (
                            <div className="flex items-center gap-1 text-[11px]">
                              <span className="text-zinc-500">
                                {item.latencyChange.baseMs}ms →{" "}
                                {item.latencyChange.targetMs}ms
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded ${
                                  item.latencyChange.deltaMs < 0
                                    ? "bg-emerald-500/10 text-emerald-400"
                                    : item.latencyChange.deltaMs > 50
                                    ? "bg-rose-500/10 text-rose-400"
                                    : "bg-zinc-800 text-zinc-400"
                                }`}
                              >
                                {item.latencyChange.deltaMs > 0 ? "+" : ""}
                                {item.latencyChange.deltaMs}ms
                              </span>
                            </div>
                          )}
                        </div>
                      </div>

                      {/* Error trace comparison if regression or error present */}
                      {(item.baseResult.error || item.targetResult.error) && (
                        <div className="mt-2.5 pt-2 border-t border-zinc-800/60 grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                          {item.baseResult.error && (
                            <div className="text-zinc-500">
                              <span className="font-semibold text-zinc-400">
                                Baseline Diagnostic:
                              </span>{" "}
                              {item.baseResult.error}
                            </div>
                          )}
                          {item.targetResult.error && (
                            <div className="text-rose-400/90">
                              <span className="font-semibold text-rose-300">
                                Target Diagnostic:
                              </span>{" "}
                              {item.targetResult.error}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="rounded-lg border border-dashed border-zinc-800 p-8 text-center text-xs text-zinc-500">
                No tests match the current filter in this comparison.
              </div>
            )
          ) : (
            /* Unmatched & Ambiguous tab */
            <div className="space-y-4">
              {comparison.differences.ambiguousMatches.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold text-amber-300 flex items-center gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5" />
                    Ambiguous Tests Excluded from Differential Metrics (
                    {comparison.differences.ambiguousMatches.length})
                  </h4>
                  <div className="space-y-1.5">
                    {comparison.differences.ambiguousMatches.map((amb, i) => (
                      <div
                        key={i}
                        className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-2.5 text-xs text-zinc-300"
                      >
                        <div className="font-mono text-[11px] text-amber-200">
                          {amb.key}
                        </div>
                        <div className="mt-1 text-[11px] text-zinc-400">
                          Found {amb.countInBase} instance(s) in baseline and{" "}
                          {amb.countInTarget} instance(s) in target. {amb.reason}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {comparison.differences.unmatchedInTarget.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold text-zinc-300">
                    Newly Added Tests in Target Run (
                    {comparison.differences.unmatchedInTarget.length})
                  </h4>
                  <div className="space-y-1.5">
                    {comparison.differences.unmatchedInTarget.map((u, i) => (
                      <div
                        key={i}
                        className="flex items-center justify-between rounded-md border border-zinc-800 bg-zinc-900/40 p-2 text-xs"
                      >
                        <span className="font-mono text-zinc-300 truncate">
                          {u.result.method} {u.result.endpoint} —{" "}
                          {u.result.testCaseName}
                        </span>
                        <Badge
                          variant="outline"
                          className="text-[10px] border-zinc-700 bg-zinc-800 text-zinc-300"
                        >
                          Target Status: {u.result.status}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {comparison.differences.unmatchedInBase.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold text-zinc-400">
                    Tests Removed / Missing in Target Run (
                    {comparison.differences.unmatchedInBase.length})
                  </h4>
                  <div className="space-y-1.5">
                    {comparison.differences.unmatchedInBase.map((u, i) => (
                      <div
                        key={i}
                        className="flex items-center justify-between rounded-md border border-zinc-800 bg-zinc-900/40 p-2 text-xs"
                      >
                        <span className="font-mono text-zinc-400 truncate">
                          {u.result.method} {u.result.endpoint} —{" "}
                          {u.result.testCaseName}
                        </span>
                        <span className="text-[10px] text-zinc-500 font-mono">
                          Was in Baseline
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
