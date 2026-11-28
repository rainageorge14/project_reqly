import { db } from "../lib/db";
import * as dotenv from "dotenv";
import { parseAndNormalizeOpenApi } from "../lib/openapi";
import { generateTestCasesFromEndpoints } from "../lib/ai";

dotenv.config({ path: ".env.local" });
process.env.AI_MODEL = "gemini-flash-lite-latest";

async function testBatch() {
  const spec = await db.apiSpec.findFirst({
    where: { projectId: "cmwkgb9dn0005p8gikhrirocj" },
  });
  if (!spec) {
    console.log("No spec found");
    return;
  }
  const parsed = parseAndNormalizeOpenApi(spec.content);
  if (!parsed.success) {
    console.log("Parse failed");
    return;
  }
  console.log("Total endpoints:", parsed.result.endpoints.length);
  const sampleEndpoints = parsed.result.endpoints.slice(0, 3);
  console.log("Testing 3 endpoints with gemini-flash-lite-latest...");
  const start = Date.now();
  const res = await generateTestCasesFromEndpoints(sampleEndpoints, {
    apiTitle: parsed.result.title,
    apiVersion: parsed.result.version,
    batchSize: 3,
  });
  const elapsed = Date.now() - start;
  console.log(`Finished in ${elapsed}ms!`);
  console.log("Success:", res.success);
  console.log("Total test cases:", res.totalGenerated);
  if (res.testCases.length > 0) {
    console.log("Sample test case:", res.testCases[0].name, res.testCases[0].method, res.testCases[0].endpoint);
  }
  if (res.error) {
    console.log("Error:", res.error);
  }
}

testBatch().catch(console.error).finally(() => process.exit(0));
