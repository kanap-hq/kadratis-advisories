import assert from 'node:assert/strict';
import test from 'node:test';
import { readReleases, readTagDates } from '../src/github.mjs';

/** Answers every request with `repository`, and keeps what was asked. */
function answer(t, repository) {
  const asked = [];
  t.mock.method(globalThis, 'fetch', async (_, { body }) => {
    asked.push(JSON.parse(body));
    return Response.json({ data: { repository } });
  });
  return asked;
}

test('fewer releases than GitHub counts is an outage, not a quiet day', async (t) => {
  const node = { tagName: 'v2.1.4', isPrerelease: false, isDraft: false, publishedAt: '2026-06-01T10:00:00Z', url: 'x', description: null, tagCommit: { committedDate: '2026-05-30T10:00:00Z' } };
  const releases = { totalCount: 1, pageInfo: { hasNextPage: false }, nodes: [node] };
  answer(t, { nameWithOwner: 'acme/server', releases });
  const [release] = await readReleases('acme/server', 'token');
  assert.deepEqual([release.tag, release.taggedAt, release.notes], ['v2.1.4', '2026-05-30T10:00:00Z', '']);
  releases.totalCount = 2;
  await assert.rejects(readReleases('acme/server', 'token'), /1 releases out of 2/);
  delete releases.totalCount;
  await assert.rejects(readReleases('acme/server', 'token'), /out of/);
});

test('a tag is dated by its commit, and its name never enters the query', async (t) => {
  const asked = answer(t, { t0: { target: { committedDate: '2026-05-01T00:00:00Z' } }, t1: { target: { target: { committedDate: '2026-05-02T00:00:00Z' } } }, t2: { target: { committedDate: '2026-05-03T00:00:00Z' } }, t3: null });
  const dates = await readTagDates('acme/server', ['v2.2.0', 'v2.2.1', 'x") { id }'], 'token');
  assert.deepEqual([...dates], [['v2.2.0', '2026-05-01T00:00:00Z'], ['v2.2.1', '2026-05-02T00:00:00Z'], ['x") { id }', '2026-05-03T00:00:00Z']]);
  assert.ok(!asked[0].query.includes('id }') && asked[0].variables.t2 === 'refs/tags/x") { id }');
  await assert.rejects(readTagDates('acme/server', ['a', 'b', 'c', 'd'], 'token'), /no date for a tag/);
});
