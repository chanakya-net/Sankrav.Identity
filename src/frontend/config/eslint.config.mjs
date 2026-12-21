import { resolve } from 'node:path';
import { rules as identityRules } from '../../../scripts/quality/angular-rules.mjs';
import { defineConfig, globalIgnores } from 'eslint/config';
import js from '@eslint/js';
import ts from 'typescript-eslint';
import angular from 'angular-eslint';
import { ignored, limits } from '../../../scripts/quality/scope.mjs';

export default defineConfig(
  globalIgnores(ignored),
  { linterOptions: { reportUnusedDisableDirectives: 'error' } },
  {
    files: ['src/frontend/**/*.{ts,mts,cts}'],
    extends: [js.configs.recommended, ts.configs.recommended, angular.configs.tsRecommended],
    plugins: { identity: { rules: identityRules } },
    rules: {
      'identity/external-template': 'error',
      'identity/function-count': 'error',
      'complexity': ['error', 15],
      'max-depth': ['error', limits.depth],
      'max-params': ['error', limits.parameters],
      'max-lines': ['error', limits.lines],
      'max-lines-per-function': ['error', { max: limits.functionLines }],
      'max-statements-per-line': ['error', { max: 1 }],
      'max-len': ['error', { code: limits.lineLength, ignoreUrls: true }],
      'eqeqeq': ['error', 'always', { null: 'ignore' }],
      'no-duplicate-imports': ['error', { allowSeparateTypeImports: true }],
      'no-console': 'error',
      'prefer-const': 'error',
      '@typescript-eslint/no-non-null-assertion': 'error',
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/consistent-type-imports': 'error',
      '@angular-eslint/use-lifecycle-interface': 'error',
      '@angular-eslint/prefer-on-push-component-change-detection': 'error',
      '@angular-eslint/no-duplicates-in-metadata-arrays': 'error',
      '@angular-eslint/no-pipe-impure': 'error',
      '@angular-eslint/prefer-output-readonly': 'error',
    },
  },
  {
    files: ['src/frontend/identity-admin/src/**/*.ts'],
    ignores: ['**/*.spec.ts'],
    languageOptions: {
      parserOptions: {
        project: ['./src/frontend/identity-admin/tsconfig.json'],
        tsconfigRootDir: resolve(import.meta.dirname, '../../..'),
      },
    },
    rules: {
      '@angular-eslint/no-uncalled-signals': 'error',
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': 'error',
      '@typescript-eslint/await-thenable': 'error',
      '@typescript-eslint/no-unnecessary-type-assertion': 'error',
    },
  },
  {
    files: ['src/frontend/**/*.html'],
    extends: [angular.configs.templateRecommended, angular.configs.templateAccessibility],
    rules: {
      '@angular-eslint/template/no-any': 'error',
      '@angular-eslint/template/no-non-null-assertion': 'error',
      '@angular-eslint/template/no-duplicate-attributes': 'error',
      '@angular-eslint/template/conditional-complexity': ['error', { maxComplexity: 4 }],
      '@angular-eslint/template/use-track-by-function': 'error',
      '@angular-eslint/template/prefer-control-flow': 'error',
    },
  },
);
