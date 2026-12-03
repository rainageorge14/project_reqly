import { notFound } from "next/navigation";
import { requireAuth } from "@/lib/auth";
import { getProjectById, getLatestProjectSpec } from "@/lib/services/project";
import { NormalizedEndpoint, OpenApiStats } from "@/lib/openapi";
import { ProjectImportClient } from "@/components/project-import-client";

interface ImportPageProps {
  params: Promise<{ projectId: string }>;
}

export default async function ProjectImportPage({ params }: ImportPageProps) {
  const user = await requireAuth();
  const { projectId } = await params;

  const [project, specData] = await Promise.all([
    getProjectById(projectId, user.id),
    getLatestProjectSpec(projectId),
  ]);
  if (!project) {
    notFound();
  }

  const initialSpec =
    specData?.spec && specData.parsed
      ? {
          id: specData.spec.id,
          title: specData.spec.name,
          version: specData.spec.version,
          openapiVersion: specData.spec.openapiVersion,
        }
      : null;
  const initialEndpoints: NormalizedEndpoint[] =
    specData?.parsed?.endpoints ?? [];
  const initialStats: OpenApiStats | null = specData?.parsed?.stats ?? null;

  return (
    <div className="space-y-6">
      <ProjectImportClient
        projectId={project.id}
        initialSpec={initialSpec}
        initialEndpoints={initialEndpoints}
        initialStats={initialStats}
      />
    </div>
  );
}
