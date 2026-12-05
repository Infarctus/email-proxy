import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

// Run from `web/` (see test/run.mjs). Resolve the readable TypeScript sources,
// not the bundled copies, so this test sees exactly what the build sees.
const srcDir = join(process.cwd(), 'src');

const IMPORT_RE = /(?:^|\n)\s*(?:import|export)\s+(?!type\b)(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]/g;

function localImports(file: string): string[] {
  const text = readFileSync(file, 'utf8');
  const specs: string[] = [];
  for (const match of text.matchAll(IMPORT_RE)) specs.push(match[1]);
  return specs;
}

function resolveLocal(fromFile: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null;
  const base = resolve(dirname(fromFile), spec);
  for (const candidate of [base, `${base}.ts`, join(base, 'index.ts')]) {
    try {
      if (statSync(candidate).isFile()) return candidate;
    } catch {
      // try the next candidate
    }
  }
  return null;
}

function findCycles(graph: Map<string, string[]>): string[][] {
  const color = new Map<string, 0 | 1 | 2>();
  const stack: string[] = [];
  const cycles: string[][] = [];

  const visit = (node: string): void => {
    color.set(node, 1);
    stack.push(node);
    for (const next of graph.get(node) ?? []) {
      const state = color.get(next) ?? 0;
      if (state === 0) {
        visit(next);
      } else if (state === 1) {
        const start = stack.lastIndexOf(next);
        if (start !== -1) cycles.push([...stack.slice(start), next]);
      }
    }
    stack.pop();
    color.set(node, 2);
  };

  for (const node of graph.keys()) {
    if ((color.get(node) ?? 0) === 0) visit(node);
  }
  return cycles;
}

test('web/src import graph is acyclic (DAG)', () => {
  const files = readdirSync(srcDir)
    .filter((name) => name.endsWith('.ts'))
    .map((name) => join(srcDir, name))
    .sort();

  assert.ok(files.length > 0, `no TypeScript sources found in ${srcDir}`);

  const graph = new Map<string, string[]>();
  const unresolved: string[] = [];

  for (const file of files) {
    const deps: string[] = [];
    for (const spec of localImports(file)) {
      const resolved = resolveLocal(file, spec);
      if (resolved) deps.push(resolved);
      else if (spec.startsWith('.')) unresolved.push(`${relative(srcDir, file)} -> ${spec}`);
    }
    graph.set(file, deps);
  }

  assert.deepEqual(unresolved, [], `unresolved local imports:\n${unresolved.join('\n')}`);

  const cycles = findCycles(graph);
  const rendered = cycles.map((cycle) => cycle.map((file) => relative(srcDir, file)).join(' -> '));
  assert.equal(cycles.length, 0, `expected 0 cycles, found ${cycles.length}:\n${rendered.join('\n')}`);
});
