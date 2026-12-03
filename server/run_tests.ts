import { runAcceptanceMatrix } from './testsMatrix.ts';

async function main() {
  console.log('Running Arun Cyber Triage (ACT) T1-T12 Acceptance Matrix...\n');
  const results = await runAcceptanceMatrix();
  let failed = 0;
  for (const r of results) {
    const badge = r.passed ? 'PASS' : 'FAIL';
    if (!r.passed) failed++;
    console.log(`[${badge}] ${r.test_id} - ${r.name} (${r.duration_ms}ms)`);
    console.log(`       Expected: ${r.expected}`);
    console.log(`       Observed: ${r.observed}`);
  }
  console.log(`\nSummary: ${results.length - failed}/${results.length} tests passed.`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
