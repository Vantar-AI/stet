// Build the web verifier bundle: dist/web/stet-verify-<version>.js (+ .sri, the integrity value for the <script> tag).
// The bundle is the CLI's own verify code. Only Node built-ins are swapped:
// - node:crypto -> src/browser/crypto-shim.ts (Ed25519 / P-256 verify, sha256; no signing)
// - node:url -> src/browser/url-shim.ts (domainToASCII, for the url_host and email_domain rules of a mandate)
// - every other node:* module -> a stub that records the call and throws. The certificate checks do not call
//   them (test/web-verifier.test.ts). The evidence fetch calls node:dns lookup; its catch turns the throw into
//   "statement missing", which fails closed for evidence that counts (review R-004).
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { BunPlugin } from "bun";

const root = resolve(import.meta.dir, "..");
const version = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version as string;

/** Every name imported from each node:* module anywhere in src (so the stubs export all of them). */
function importedNames(): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  const re = /import\s*\{([^}]*)\}\s*from\s*"(node:[a-z_/]+)"/g;
  for (const f of readdirSync(join(root, "src"), { recursive: true }) as string[]) {
    if (!f.endsWith(".ts")) continue;
    const text = readFileSync(join(root, "src", f), "utf8");
    for (const m of text.matchAll(re)) {
      const set = out.get(m[2]!) ?? new Set<string>();
      for (const part of m[1]!.split(",")) {
        const name = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/)[0]!.trim();
        if (name && !part.trim().startsWith("type ")) set.add(name);
      }
      out.set(m[2]!, set);
    }
  }
  return out;
}

const names = importedNames();

const nodeShims: BunPlugin = {
  name: "stet-node-shims",
  setup(build) {
    build.onResolve({ filter: /^node:crypto$/ }, () => ({ path: join(root, "src/browser/crypto-shim.ts") }));
    // Another import from node:url stops the build: the shim does not export it.
    build.onResolve({ filter: /^node:url$/ }, () => ({ path: join(root, "src/browser/url-shim.ts") }));
    // A module-scoped Buffer in every src file that uses the Node global, never a page global.
    const bufferFile = join(root, "src/browser/buffer.ts");
    build.onLoad({ filter: /\/src\/.*\.ts$/ }, async (a) => {
      const text = await Bun.file(a.path).text();
      if (!a.path.startsWith(join(root, "src") + "/") || a.path === bufferFile || !/\bBuffer\b/.test(text) || /import\s*\{[^}]*\bBuffer\b[^}]*\}\s*from/.test(text)) return { contents: text, loader: "ts" };
      return { contents: `import { Buffer } from ${JSON.stringify(bufferFile)};\n${text}`, loader: "ts" };
    });
    build.onResolve({ filter: /^node:/ }, (a) => ({ path: a.path, namespace: "stet-stub" }));
    build.onLoad({ filter: /.*/, namespace: "stet-stub" }, (a) => {
      const list = [...(names.get(a.path) ?? [])];
      const body = list
        // Each call is recorded first, so a test can prove the verify path never reaches a stub (even when
        // the caller catches the throw).
        .map((n) => `export function ${n}() { (globalThis.__stetStubCalls ??= []).push("${a.path} ${n}"); throw new Error("${a.path} ${n} is not available in the browser verifier"); }`)
        .join("\n");
      return { contents: `${body}\nexport default {};\n`, loader: "js" };
    });
  },
};

/** Bundle one entry for the browser with the shims. Returns the JS text (version filled in). */
export async function bundle(entry: string, opts: { minify?: boolean } = {}): Promise<string> {
  const res = await Bun.build({
    entrypoints: [entry],
    target: "browser",
    format: "esm",
    minify: opts.minify ?? true,
    plugins: [nodeShims],
    // No settings from the page: every process.env read becomes an empty object at build time, so no
    // script on the page can set STET_TODAY, STET_TEST or STET_TRUST_ROOTS (review R-003).
    // Buffer: "undefined" rewrites only unbound references, so a file the Buffer injection missed fails
    // closed instead of using a page global (review T-003).
    define: { "process.env.NODE_ENV": '"production"', "process.env": "{}", Buffer: "undefined" },
  });
  if (!res.success) throw new Error(res.logs.map(String).join("\n"));
  return (await res.outputs[0]!.text()).replace("__STET_VERSION__", version);
}

if (import.meta.main) {
  const js = await bundle(join(root, "src/browser/verify.ts"));
  const outDir = join(root, "dist/web");
  mkdirSync(outDir, { recursive: true });
  const file = join(outDir, `stet-verify-${version}.js`);
  writeFileSync(file, js);
  const sha = createHash("sha384").update(js).digest("base64");
  writeFileSync(`${file}.sri`, `sha384-${sha}\n`);
  console.log(`${file}  ${(js.length / 1024).toFixed(0)} KB  sha384-${sha}`);
}
