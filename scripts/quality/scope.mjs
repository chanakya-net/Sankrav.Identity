// Shared by editor integrations and the frontend check.
export const ignored = [
  '**/{node_modules,.bun,.npm,.yarn,.pnpm-store,packages,vendor,third_party,third-party}/**',
  '**/{dist,build,out-tsc,.angular,.ui-audit,playwright-report,test-results,Generated,generated,__generated__}/**',
  '**/*.{min,g,g.i,gen,generated,Generated,designer,Designer,ngtypecheck,ngfactory,ngstyle}.*',
  'src/frontend/{coverage,tmp}/**',
  'src/frontend/*/{coverage,tmp}/**',
];

export const limits = {
  lines: 500,
  functionLines: 80,
  functions: 20,
  parameters: 6,
  lineLength: 140,
  depth: 4,
};
