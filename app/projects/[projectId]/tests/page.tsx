import { notFound } from "next/navigation";
import { requireAuth } from "@/lib/auth";
import { getProjectById, getLatestProjectSpec } from "@/lib/services/project";
import { getProjectTestCases } from "@/lib/services/test-case";
import { TestCasesClient } from "@/components/test-cases-client";

interface TestsPageProps {
  params: Promise<{ projectId: string }>;
}

export default async function ProjectTestsPage({ params }: TestsPageProps) {
  const user = await requireAuth();
  const { projectId } = await params;

  const [project, specData, testData] = await Promise.all([
    getProjectById(projectId, user.id),
    getLatestProjectSpec(projectId),
    getProjectTestCases(projectId, user.id),
  ]);

  if (!project) {
    notFound();
  }

  const hasSpec = Boolean(specData?.parsed);
  const specTitle = specData?.parsed?.title;
  const specEndpointCount = specData?.parsed?.endpoints.length;

  const initialTestCases = testData?.testCases || [];
  const initialStats = testData?.stats || {
    total: 0,
    aiGenerated: 0,
    manual: 0,
    byCategory: {
      Functional: 0,
      Validation: 0,
      "Edge Case": 0,
      Authentication: 0,
      Authorization: 0,
    },
    byMethod: {},
    categories: [],
  };

  return (
    <TestCasesClient
      projectId={projectId}
      initialTestCases={initialTestCases}
      initialStats={initialStats}
      hasSpec={hasSpec}
      specTitle={specTitle}
      specEndpointCount={specEndpointCount}
    />
  );
}
