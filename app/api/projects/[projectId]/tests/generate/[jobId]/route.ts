import { NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
import {
  advanceSpecGenerationJobStep,
  getSpecGenerationProgress,
} from "@/lib/services/generation-queue";
import { getProjectTestCases } from "@/lib/services/test-case";

interface RouteParams {
  params: Promise<{ projectId: string; jobId: string }>;
}

export async function GET(_req: Request, { params }: RouteParams) {
  const session = await getSession();
  if (!session) {
    return NextResponse.json(
      { success: false, error: "Unauthorized", code: "UNAUTHORIZED" },
      { status: 401 }
    );
  }

  const { projectId, jobId } = await params;

  try {
    const progress = await getSpecGenerationProgress(projectId, session.id, jobId);
    if (!progress) {
      return NextResponse.json(
        { success: false, error: "Generation job not found.", code: "NOT_FOUND" },
        { status: 404 }
      );
    }

    return NextResponse.json({ success: true, progress });
  } catch (error) {
    console.error("Error fetching generation job progress:", error);
    return NextResponse.json(
      {
        success: false,
        error: "Failed to read generation job status.",
        code: "INTERNAL_ERROR",
      },
      { status: 500 }
    );
  }
}

export async function POST(req: Request, { params }: RouteParams) {
  const session = await getSession();
  if (!session) {
    return NextResponse.json(
      { success: false, error: "Unauthorized", code: "UNAUTHORIZED" },
      { status: 401 }
    );
  }

  const { projectId, jobId } = await params;

  try {
    let maxBatchesPerStep = 3;
    let concurrency = 3;
    try {
      const body = await req.json();
      if (body && typeof body.maxBatchesPerStep === "number") {
        maxBatchesPerStep = Math.max(1, Math.min(10, Math.floor(body.maxBatchesPerStep)));
      }
      if (body && typeof body.concurrency === "number") {
        concurrency = Math.max(1, Math.min(5, Math.floor(body.concurrency)));
      }
    } catch {
      // Optional body
    }

    const progress = await advanceSpecGenerationJobStep({
      projectId,
      userId: session.id,
      jobId,
      maxBatchesPerStep,
      concurrency,
    });

    if (progress.done) {
      const updated = await getProjectTestCases(projectId, session.id);
      return NextResponse.json({
        success: true,
        progress,
        count: updated?.testCases.length ?? progress.generatedTestCount,
        testCases: updated?.testCases ?? [],
        stats: updated?.stats ?? null,
      });
    }

    return NextResponse.json({ success: true, progress }, { status: 202 });
  } catch (error) {
    console.error("Error stepping generation job:", error);
    const message =
      error instanceof Error ? error.message : "Failed to step generation job.";
    const isNotFound =
      message.includes("not found") || message.includes("access denied");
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
