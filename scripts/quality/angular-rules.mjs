import { limits } from './scope.mjs';

function externalTemplate(context) {
  const names = new Set(['Component']);
  return {
    ImportDeclaration(node) {
      if (node.source.value !== '@angular/core') return;
      for (const specifier of node.specifiers) {
        if (specifier.imported?.name === 'Component') names.add(specifier.local.name);
      }
    },
    Decorator(node) {
      const call = node.expression;
      if (call.type !== 'CallExpression') return;
      if (!names.has(call.callee.name) && call.callee.property?.name !== 'Component') return;
      const properties = call.arguments[0]?.properties ?? [];
      const key = property => property.key?.name ?? property.key?.value;
      const url = properties.find(property => key(property) === 'templateUrl')?.value;
      const inline = properties.some(property => key(property) === 'template');
      if (inline || url?.type !== 'Literal' || typeof url.value !== 'string' || !url.value.endsWith('.html')) {
        context.report({ node, message: 'Use templateUrl with a separate .html file for this component.' });
      }
    },
  };
}

function functionCount(context) {
  let count = 0;
  function check(node) {
    if (++count === limits.functions + 1) {
      context.report({ node, message: 'Split this file into smaller units. Maximum functions per file is ' + limits.functions + '.' });
    }
  }
  return {
    FunctionDeclaration: check,
    FunctionExpression: check,
    ArrowFunctionExpression: check,
  };
}

export const rules = {
  'external-template': { meta: { type: 'problem', schema: [] }, create: externalTemplate },
  'function-count': { meta: { type: 'suggestion', schema: [] }, create: functionCount },
};
