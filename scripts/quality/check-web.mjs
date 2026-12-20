import { readFileSync, readdirSync } from 'node:fs';
import { limits } from './scope.mjs';

function verify(dir) {
  for (const item of readdirSync(dir, { withFileTypes: true })) {
    if (['node_modules', 'dist', '.angular', 'coverage', 'public', 'test-results', 'playwright-report'].includes(item.name)) continue;
    const path = dir + '/' + item.name;
    if (item.isDirectory()) {
      verify(path);
      continue;
    }
    if (!/\.(ts|js|html|css|scss|mjs)$/.test(path)) continue;
    const lines = readFileSync(path, 'utf8').trimEnd().split(/\r?\n/);
    if (lines.length > limits.lines) throw Error(path + ' exceeds ' + limits.lines + ' lines');
    lines.forEach((line, index) => {
      if (line.length > limits.lineLength && !line.includes('://')) {
        throw Error(path + ':' + (index + 1) + ' exceeds ' + limits.lineLength + ' columns');
      }
    });
  }
}

verify('src/frontend');
