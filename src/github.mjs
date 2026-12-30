// Reads GitHub: the releases of a repository with their notes, and its tags.
// Everything returned here was written by someone else. It is data: never print it, never run it.

import { execFile } from 'node:child_process';
import { setTimeout as wait } from 'node:timers/promises';
import { promisify } from 'node:util';

const run = promisify(execFile);
const REPOSITORY = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;
const ATTEMPTS = 5;

const RELEASES = `query ($owner: String!, $name: String!, $size: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    nameWithOwner
    releases(first: $size, after: $after, orderBy: { field: CREATED_AT, direction: DESC }) {
      totalCount
      pageInfo { hasNextPage endCursor }
      nodes { tagName isPrerelease isDraft publishedAt url description tagCommit { committedDate } }
    }
  }
}`;

/** Runs `task` again after a failure, a little later each time. The last failure is thrown. */
export async function withRetries(task, { attempts = ATTEMPTS, delay = 2000 } = {}) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await task(attempt);
    } catch (error) {
      if (attempt >= attempts || error.final) throw error;
      await wait(error.after ?? delay * 2 ** (attempt - 1));
    }
  }
}

/** Runs `task` on every item, a few at a time. The first failure stops them all. */
export async function each(items, size, task) {
  const queue = [...items];
  await Promise.all(Array.from({ length: size }, async () => {
    while (queue.length > 0) await task(queue.shift());
  }));
}

async function graphql(query, variables, token) {
  const response = await fetch('https://api.github.com/graphql', {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', 'user-agent': 'kadratis-advisories' },
    body: JSON.stringify({ query, variables }),
    signal: AbortSignal.timeout(60_000),
  });
  if (!response.ok) throw new Error(`GitHub answered ${response.status}`);
  const body = await response.json();
  if (body.errors?.length || !body.data?.repository) throw new Error('GitHub answered with an error or without the repository');
  return body.data;
}

/**
 * Every published release of `repository`, newest first: `{ tag, prerelease, publishedAt, taggedAt, url, notes }`.
 * Throws when GitHub hands over fewer releases than it counts: an outage must not read as a quiet day.
 */
export async function readReleases(repository, token) {
  const [owner, name] = splitRepository(repository);
  const releases = [];
  let read = 0;
  let after = null;
  for (;;) {
    const data = await withRetries((attempt) => graphql(RELEASES, { owner, name, size: attempt > 2 ? 20 : 100, after }, token));
    // A renamed repository answers under its new name, and its addresses change: a person decides.
    if (data.repository.nameWithOwner.toLowerCase() !== repository.toLowerCase()) {
      throw new Error(`${repository} is now called something else on GitHub: update products.json`);
    }
    const page = data.repository.releases;
    read += page.nodes.length;
    for (const node of page.nodes) {
      if (node.isDraft || !node.publishedAt) continue;
      releases.push({ tag: node.tagName, prerelease: node.isPrerelease, publishedAt: node.publishedAt, taggedAt: node.tagCommit?.committedDate, url: node.url, notes: node.description ?? '' });
    }
    if (!page.pageInfo.hasNextPage) {
      if (!(read >= page.totalCount)) throw new Error(`${repository}: GitHub gave ${read} releases out of ${page.totalCount}`);
      return releases;
    }
    after = page.pageInfo.endCursor;
  }
}

/** The names of every tag of `repository`. */
export async function readTags(repository) {
  splitRepository(repository);
  const { stdout } = await withRetries(() => run(
    'git',
    ['ls-remote', '--tags', '--refs', `https://github.com/${repository}.git`],
    { maxBuffer: 64 * 1024 * 1024, timeout: 120_000, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } },
  ));
  return stdout.split('\n').filter(Boolean).map((line) => line.slice(line.indexOf('\t') + 1).replace(/^refs\/tags\//, ''));
}

/** tag → the date of its commit, for `tags`. Throws when GitHub leaves one without a date. */
export async function readTagDates(repository, tags, token) {
  const [owner, name] = splitRepository(repository);
  const dates = new Map();
  for (let start = 0; start < tags.length; start += 100) {
    const batch = tags.slice(start, start + 100);
    // The names travel as variables: they never become part of the query.
    const query = `query ($owner: String!, $name: String!, ${batch.map((_, i) => `$t${i}: String!`).join(', ')}) {
      repository(owner: $owner, name: $name) { ${batch.map((_, i) => `t${i}: ref(qualifiedName: $t${i}) { target { ...dated ... on Tag { target { ...dated } } } }`).join('\n')} }
    } fragment dated on Commit { committedDate }`;
    const variables = { owner, name, ...Object.fromEntries(batch.map((tag, i) => [`t${i}`, `refs/tags/${tag}`])) };
    const { repository: found } = await withRetries(() => graphql(query, variables, token));
    batch.forEach((tag, i) => {
      const at = found[`t${i}`]?.target?.committedDate ?? found[`t${i}`]?.target?.target?.committedDate;
      if (!at) throw new Error(`${repository}: GitHub gave no date for a tag`);
      dates.set(tag, at);
    });
  }
  return dates;
}

function splitRepository(repository) {
  if (!REPOSITORY.test(repository)) throw new Error('Not a GitHub repository name');
  return repository.split('/');
}
