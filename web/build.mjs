import { build } from "esbuild";
import { stat } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const outfile = `${root}static/app.js`;

await build({
  entryPoints: [`${root}web/src/main.ts`],
  outfile,
  bundle: true,
  minify: true,
  format: "iife",
  target: ["es2020"],
  charset: "utf8",
  legalComments: "none",
  sourcemap: false,
  logLevel: "info",
});

const { size } = await stat(outfile);
console.log(`bundle: ${Math.round(size / 1024)} KB -> ${outfile}`);
