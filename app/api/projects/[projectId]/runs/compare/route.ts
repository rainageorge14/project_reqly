import { NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
import { compareProjectTestRuns } from "@/lib/services/test-run-comparison";

interface RouteParams {
  params: Promise<{ projectId: string }>;
}

export async function GET(req: Request, { params }: RouteParams) {
  const session = await getSession();
  if (!session) {
    return NextResponse.json(
      { success: false, error: "Unauthorized", code: "UNAUTHORIZED" },
      { status: 401 }
    );
  }

  const { projectId } = await params;
  const { searchParams } = new URL(req.url);

  const baseRunId = searchParams.get("baseRunId");
  const targetRunId = searchParams.get("targetRunId");

  if (!baseRunId || !targetRunId) {
    return NextResponse.json(
      {
        success: false,
        error: "Both 'baseRunId' and 'targetRunId' query parameters are required for comparison.",
        code: "INVALID_QUERY_PARAMS",
      },
      { status: 400 }
    );
  }

  try {
    const comparison = await compareProjectTestRuns(
      projectId,
      session.id,
      baseRunId,
      targetRunId
    );

    return NextResponse.json({ success: true, comparison });
  } catch (err: unknown) {
    console.error("Test run comparison error:", err);
    const message =
      err instanceof Error ? err.message : "Failed to compare test runs.";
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
