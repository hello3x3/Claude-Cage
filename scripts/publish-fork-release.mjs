import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const repo = 'hello3x3/Claude-Cage';
const { GITHUB_REPOSITORY, GITHUB_REF_NAME: tag, SOURCE_SHA: sha, CI_RUN_ID: runID, RUNNER_TEMP } = process.env;
assert.equal(GITHUB_REPOSITORY, repo);
assert.match(sha, /^[0-9a-f]{40}$/);
assert.match(runID, /^\d+$/);
const version = (await readFile('VERSION', 'utf8')).trim();
assert.match(version, /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/);
assert.equal(tag, `v${version}`);

const directory = process.argv[2];
const marker = `<!-- cage-fork-release ${tag} ${sha} -->`;
const gh = (...args) => execFileSync('gh', args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }).trim();
const api = (path, ...args) => gh('api', `repos/${repo}/${path}`, ...args);
const list = path => JSON.parse(api(path, '--paginate', '--slurp')).flat();

function verifyTag() {
  let { object } = JSON.parse(api(`git/ref/tags/${tag}`));
  while (object.type === 'tag') ({ object } = JSON.parse(api(`git/tags/${object.sha}`)));
  assert.equal(object.type, 'commit');
  assert.equal(object.sha, sha, 'The tag no longer identifies the tested commit');
}

function findRelease() {
  // The authenticated release list includes drafts. Treat API errors as failures.
  const matches = list('releases?per_page=100').filter(release => release.tag_name === tag);
  assert.ok(matches.length <= 1, 'More than one release has this tag');
  return matches[0];
}

async function stagedAssets() {
  const manifest = await readFile(join(directory, 'SHA256SUMS'));
  const digests = new Map();
  for (const line of manifest.toString('utf8').trimEnd().split(/\r?\n/)) {
    const match = /^([0-9a-f]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._-]*)$/.exec(line);
    assert.ok(match && !digests.has(match[2]) && match[2] !== 'SHA256SUMS', 'Invalid staged checksum');
    digests.set(match[2], match[1]);
  }
  digests.set('SHA256SUMS', createHash('sha256').update(manifest).digest('hex'));
  assert.deepEqual((await readdir(directory)).sort(), [...digests.keys()].sort());
  const expected = new Map();
  for (const [name, hash] of digests) {
    const stat = await lstat(join(directory, name));
    assert.ok(stat.isFile() && stat.size > 0, `Invalid staged asset: ${name}`);
    expected.set(name, { digest: `sha256:${hash}`, size: stat.size });
  }
  return expected;
}

async function createDraft() {
  let notes;
  try {
    notes = await readFile(`docs/releases/${tag}-fork.md`, 'utf8');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    notes = `Cage ${tag} for Windows, macOS and Linux.`;
  }
  const notesFile = join(RUNNER_TEMP, 'fork-release-notes.md');
  await writeFile(notesFile, `${notes.trim()}\n\n[GitHub Actions](https://github.com/${repo}/actions/runs/${runID})\n\n${marker}\n`);
  gh('release', 'create', tag, '--repo', repo, '--target', sha, '--verify-tag', '--draft',
    '--title', `Cage ${tag}`, '--notes-file', notesFile, ...(version.includes('-') ? ['--prerelease'] : []));
}

const expected = await stagedAssets();
verifyTag();
let release = findRelease();
if (!release) {
  await createDraft();
  release = findRelease();
}
assert.ok(release?.body?.split(/\r?\n/).includes(marker), 'Release belongs to another publication');
assert.equal(release.author.login, 'github-actions[bot]', 'Release was created by a different account');

function verifiedAssets({ recoverUpload = false } = {}) {
  const complete = new Set();
  for (const asset of list(`releases/${release.id}/assets?per_page=100`)) {
    assert.ok(expected.has(asset.name), `Unexpected release asset: ${asset.name}`);
    if (recoverUpload && asset.state === 'starter' && asset.size === 0) {
      // GitHub can leave an empty placeholder when an upload fails mid-request.
      api(`releases/assets/${asset.id}`, '--method', 'DELETE');
      continue;
    }
    const { digest, size } = expected.get(asset.name);
    assert.equal(asset.state, 'uploaded', asset.name);
    assert.equal(asset.size, size, asset.name);
    assert.equal(asset.digest, digest, asset.name);
    assert.ok(!complete.has(asset.name), `Duplicate release asset: ${asset.name}`);
    complete.add(asset.name);
  }
  return complete;
}

if (release.draft) {
  const uploaded = verifiedAssets({ recoverUpload: true });
  for (const name of expected.keys()) {
    if (!uploaded.has(name)) gh('release', 'upload', tag, join(directory, name), '--repo', repo);
  }
}
assert.equal(verifiedAssets().size, expected.size, 'Release is missing assets');
verifyTag();
if (release.draft) {
  const published = JSON.parse(api(`releases/${release.id}`, '--method', 'PATCH', '-F', 'draft=false'));
  assert.equal(published.draft, false);
}
console.log(release.html_url);
