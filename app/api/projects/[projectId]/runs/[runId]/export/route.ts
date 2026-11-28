import { NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
import {
  buildRunExportData,
  convertRunExportToCsv,
} from "@/lib/services/report-export";

interface RouteParams {
  params: Promise<{ projectId: string; runId: string }>;
}

export async function GET(req: Request, { params }: RouteParams) {
  const session = await getSession();
  if (!session) {
    return NextResponse.json(
      { success: false, error: "Unauthorized", code: "UNAUTHORIZED" },
      { status: 401 }
    );
  }

  const { projectId, runId } = await params;
  const { searchParams } = new URL(req.url);
  const format = (searchParams.get("format") || "json").toLowerCase();

  try {
    const reportData = await buildRunExportData(projectId, session.id, runId);

    if (format === "csv") {
      const csvContent = convertRunExportToCsv(reportData);
      return new NextResponse(csvContent, {
        status: 200,
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="reqly-run-${runId.slice(0, 8)}.csv"`,
        },
      });
    }

    // Default JSON export
    return new NextResponse(JSON.stringify(reportData, null, 2), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="reqly-run-${runId.slice(0, 8)}.json"`,
      },
    });
  } catch (err: unknown) {
    console.error("Report export error:", err);
    const message =
      err instanceof Error ? err.message : "Failed to export test run report.";
    const isNotFound =
      message.includes("not found") || message.includes("unauthorized");

    return NextResponse.json(
      {
        success: false,
        error: message,
        code: isNotFound ? "NOT_FOUND" : "INTERNAL_ERROR",
      },
      { status: isNotFound ? 404 : 500 }
    );
  }
}
