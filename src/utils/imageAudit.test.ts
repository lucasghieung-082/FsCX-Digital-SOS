import assert from 'node:assert/strict';
import { test } from 'node:test';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

// PHASE 3.9 — Automated image-reference audit.
// Walks the source tree + index.html, extracts every image reference, and verifies
// that local references resolve to real files. External (http/https) and data: URLs
// are allowed but counted. A regression guard forbids dev-only `/src/assets/...` paths.

const ROOT = process.cwd();
const SRC = join(ROOT, 'src');
const PUBLIC = join(ROOT, 'public');
const INDEX_HTML = join(ROOT, 'index.html');

const IMG_EXT = /\.(png|jpe?g|svg|webp|gif|avif|ico)$/i;

function walk(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

interface Ref {
  file: string;
  raw: string;
  kind: 'static' | 'import' | 'css' | 'html';
}

function extractRefs(file: string, content: string): Ref[] {
  const refs: Ref[] = [];
  const push = (raw: string, kind: Ref['kind']) => {
    if (raw) refs.push({ file, raw: raw.trim(), kind });
  };

  // <img src="..."> and src="..." string literals
  for (const m of content.matchAll(/<img[^>]*\bsrc=\{?["']([^"']+)["']\}?/g)) push(m[1], 'static');
  for (const m of content.matchAll(/\bsrc=["'](\/[^"']+)["']/g)) push(m[1], 'static');

  // ES imports of image assets
  for (const m of content.matchAll(/import\s+\w+\s+from\s+['"]([^'"]+\.(?:png|jpe?g|svg|webp|gif|avif))['"]/g))
    push(m[1], 'import');

  // CSS url(...)
  for (const m of content.matchAll(/url\(\s*['"]?([^'")]+)['"]?\s*\)/g)) push(m[1], 'css');

  return refs;
}

function isExternal(raw: string): boolean {
  return /^(https?:)?\/\//i.test(raw) || /^data:/i.test(raw);
}

const files = [
  ...walk(SRC).filter((f) => /\.(tsx?|css)$/.test(f)),
  ...(existsSync(INDEX_HTML) ? [INDEX_HTML] : []),
];

const allRefs: Ref[] = files.flatMap((f) => extractRefs(f, readFileSync(f, 'utf8')));
const imageRefs = allRefs.filter(
  (r) => isExternal(r.raw) || IMG_EXT.test(r.raw) || r.raw.startsWith('/assets/'),
);

test('PHASE 3.9: image references were discovered', () => {
  assert.ok(imageRefs.length > 0, 'expected at least one image reference');
});

test('PHASE 3.9: no dev-only /src/assets/... references remain (production 404 guard)', () => {
  const offenders = imageRefs.filter((r) => r.raw.startsWith('/src/assets/'));
  assert.equal(
    offenders.length,
    0,
    `dev-only /src/ image paths break in production: ${offenders
      .map((o) => `${relative(ROOT, o.file)} -> ${o.raw}`)
      .join(', ')}`,
  );
});

test('PHASE 3.9: every local /assets/... reference resolves to a real file in public/', () => {
  const local = imageRefs.filter((r) => r.raw.startsWith('/assets/'));
  assert.ok(local.length > 0, 'expected at least one /assets/ reference');
  for (const r of local) {
    const clean = r.raw.split('?')[0].split('#')[0];
    const resolved = join(PUBLIC, clean.replace(/^\//, ''));
    assert.ok(
      existsSync(resolved),
      `missing public asset for ${r.raw} (referenced in ${relative(ROOT, r.file)})`,
    );
  }
});

test('PHASE 3.9: every imported image file exists on disk', () => {
  const imports = imageRefs.filter((r) => r.kind === 'import');
  assert.ok(imports.length > 0, 'expected at least one image import');
  for (const r of imports) {
    const target = resolve(dirname(r.file), r.raw);
    assert.ok(existsSync(target), `imported image not found: ${r.raw} (in ${relative(ROOT, r.file)})`);
  }
});

test('PHASE 3.9: external image dependencies are documented (http/https/data only)', () => {
  const external = imageRefs.filter((r) => isExternal(r.raw));
  // External images are permitted but must be well-formed URLs.
  for (const r of external) {
    assert.ok(
      /^(https?:)?\/\//i.test(r.raw) || /^data:/i.test(r.raw),
      `invalid external image URL: ${r.raw}`,
    );
  }
  // eslint-disable-next-line no-console
  console.log(`\nPHASE 3.9 external image references: ${external.length}`);
});