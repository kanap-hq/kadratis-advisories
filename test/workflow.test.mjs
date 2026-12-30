import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import { readProducts } from '../src/products.mjs';

const folder = new URL('../.github/workflows/', import.meta.url);
const workflows = Object.fromEntries(readdirSync(folder).map((name) => [name, readFileSync(new URL(name, folder), 'utf8')]));

test('actions come from GitHub and are pinned by commit', () => {
  for (const [name, text] of Object.entries(workflows)) {
    for (const [, used] of text.matchAll(/uses:\s*(\S+)/g)) assert.match(used, /^actions\/[a-z-]+@[0-9a-f]{40}$/, name);
  }
});

test('no expression reaches a shell: values go through the environment', () => {
  for (const [name, text] of Object.entries(workflows)) {
    const lines = text.split('\n');
    lines.forEach((line, index) => {
      if (!line.includes('${{')) return;
      assert.match(line, /^\s+(?:[A-Z_]+|due|ref): \$\{\{ [^}]+ \}\}$/, `${name}, line ${index + 1}`);
    });
    assert.doesNotMatch(text, /pull_request_target|workflow_run/);
  }
});

test('each key is seen by one step: the one of the model that reads, and the one that signs', () => {
  const text = Object.values(workflows).join('\n');
  assert.deepEqual(text.match(/secrets\.\w+/g).sort(), ['secrets.ANTHROPIC_API_KEY', 'secrets.FEED_SIGNING_KEY']);
  const [build, publish] = workflows['feed.yml'].split('\n  publish:\n');
  assert.doesNotMatch(build, /FEED_SIGNING_KEY|contents: write|environment:/);
  assert.match(build, /\n        run: node build\.mjs out\n\s+env:\n(?:\s+(?:#.*|GITHUB_TOKEN: .*)\n)*\s+ANTHROPIC_API_KEY: \$\{\{ secrets\.ANTHROPIC_API_KEY \}\}\n/);
  assert.match(publish, /environment: publish/);
  // The answers already paid for are kept with the feed.
  assert.match(publish, /git add .*feed\/readings\.json/);
  assert.match(publish, /- run: node sign\.mjs out\n\s+env:\n\s+FEED_SIGNING_KEY: \$\{\{ secrets\.FEED_SIGNING_KEY \}\}\n/);
});

test('products.json is valid, and every tag pattern reads one version', () => {
  const tags = {
    'eclipse-jetty': ['jetty-9.4.58.v20250814', '9.4.58'], 'docker-engine': ['docker-v29.10.2', '29.10.2'], ruby: ['v3_3_12', '3_3_12'], squid: ['SQUID_7_8', '7_8'],
    nginx: ['release-1.31.11', '1.31.11'], php: ['php-8.6.1', '8.6.1'], authentik: ['version/2026.11.1', '2026.11.1'], 'apache-struts': ['STRUTS_7_5_1', '7_5_1'],
    ovirt: ['ovirt-engine-4.5.3.11', '4.5.3.11'], 'apache-activemq': ['activemq-6.4.1', '6.4.1'], 'spring-framework': ['v5.2.25.RELEASE', '5.2.25'], grafana: ['v13.2.9', '13.2.9'],
  };
  const products = readProducts();
  for (const [key, [tag, version]] of Object.entries(tags)) assert.equal(new RegExp(products[key].stable_tag).exec(tag)[1], version);
  for (const other of ['v13.0.1+security-01', 'v13.2.9-rc1', 'nightly', 'api/v13.2.9', 'v13.2.9\n']) assert.equal(new RegExp(products.grafana.stable_tag).exec(other), null, other);
});

test('a pass is due once the feed is old enough, and always when asked by hand', () => {
  const written = (hours) => execFileSync(process.execPath, ['due.mjs', String(hours)], { cwd: new URL('../', import.meta.url), encoding: 'utf8' });
  assert.match(written(0.001), /a pass is due/);
  assert.match(written(1_000_000), /nothing to do yet/);
  const feed = workflows['feed.yml'];
  // Nothing is read, paid for or published before the question is asked.
  assert.ok(feed.indexOf('node due.mjs') < feed.indexOf('node build.mjs'));
  assert.match(feed, /if: github\.ref == 'refs\/heads\/main' && needs\.build\.outputs\.due == 'true'/);
});
