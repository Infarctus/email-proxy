import { build } from "esbuild";
import { minify } from "html-minifier-terser";
import { readFile, writeFile } from "node:fs/promises";
import { stat } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const src = `${root}web/src`;
const out = `${root}static`;

// 1. JS: bundle + minify. Lowering template literals to string concatenation
//    (supported: {"template-literal": false}) makes esbuild print every string
//    with escaped newlines, so the whole bundle ends up on a single line.
await build({
  entryPoints: [`${src}/main.ts`],
  outfile: `${out}/app.js`,
  bundle: true,
  minify: true,
  format: "iife",
  target: ["es2020"],
  charset: "utf8",
  legalComments: "none",
  sourcemap: false,
  supported: { "template-literal": false },
  logLevel: "info",
});

// 2. CSS: minify the extracted stylesheet.
await build({
  entryPoints: [`${src}/app.css`],
  outfile: `${out}/app.css`,
  minify: true,
  logLevel: "info",
});

// 3. HTML: minify the dashboard shell (source keeps readable markup; inline
//    style attributes are boolean-safe: collapseBooleanAttributes stays off
//    so `defer`, `hidden`, `checked`, `required` survive untouched).
const html = await readFile(`${src}/index.html`, "utf8");
const minified = await minify(html, {
  collapseWhitespace: true,
  removeComments: true,
  caseSensitive: true,
});
await writeFile(`${out}/index.html`, minified);

for (const f of ["app.js", "app.css", "index.html"]) {
  const { size } = await stat(`${out}/${f}`);
  console.log(`bundle: ${f} -> ${Math.round(size / 1024)} KB`);
}
