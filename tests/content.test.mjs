import assert from 'node:assert';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
const source = process.argv.includes('--source');
const legacy = readFileSync('static/index.html', 'utf8');
const fragments = ['header', 'main', 'modals'].map((n) => readFileSync(`src/fragments/${n}.html`, 'utf8')).join('');
const extract = (h) => h.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/g, '').replace(/<[^>]+>/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/\s+/g, ' ').trim();
assert.equal(extract(fragments).length, 1331, 'fragment text length changed');
assert.equal(createHash('sha256').update(extract(legacy)).digest('hex'), '364bc22439a005fc052a2be099d26094aea3628c5457ae84ec0ece70f03abb67', 'legacy fixture changed');
const ids = (h) => [...h.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]).sort().join(',');
assert.equal(ids(fragments), ids(legacy.replace(/<script[\s\S]*?<\/script>/g, '')), 'DOM ids differ from legacy body');
for (const cls of ['rui-navbar-brand', 'dbx-wrap', 'dbx-hdr-tab', 'rui-modal-backdrop']) assert.ok(fragments.includes(cls), cls);
assert.ok(readFileSync('src/styles.css', 'utf8').includes('.dbx-wrap'), 'styles missing');
assert.ok(readFileSync('src/legacy.ts', 'utf8').includes('/api/databases'), 'API wiring missing');
if (!source) {
  assert.ok(existsSync('dist/index.html'), 'dist missing');
  const assets = readdirSync('dist/assets').join(' ');
  assert.ok(/\.js/.test(assets) && /\.css/.test(assets), 'dist assets missing');
  assert.ok(readFileSync('dist/index.html', 'utf8').includes('Firm DB Explorer'), 'title missing');
}
console.log('db-explorer content tests ok', extract(legacy).length);
