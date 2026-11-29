import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const repo = 'hello3x3/Claude-Cage';
const { SOURCE_SHA: sha, CI_RUN_ID: runID, GH_TOKEN: token } = process.env;
const tag = process.env.RELEASE_TAG || process.env.GITHUB_REF_NAME;
const directory = process.argv[2];
const marker = `<!-- cage-fork-release ${tag} ${sha} -->`;
const headers = { accept: 'application/vnd.github+json', authorization: `Bearer ${token}` };

async function request(url, options, operation) {
  let response;
  try {
    response = await fetch(url, { ...options, redirect: 'error' });
  } catch (cause) {
    throw new Error(`${operation}: ${cause.cause?.code || cause.name || 'network failure'}`, { cause });
  }
  if (!response.ok) {
    const info = await response.json().catch(() => ({}));
    const details = Array.isArray(info.errors) ? info.errors.map(e => [e.field, e.code].filter(Boolean).join(' ')).filter(Boolean).join(', ') : '';
    const message = [info.message, details].filter(Boolean).join(' — ').slice(0, 300);
    const error = new Error(`${operation}: GitHub HTTP ${response.status}${message ? ` — ${message}` : ''}`);
    error.status = response.status;
    throw error;
  }
  if (response.status === 204) return null;
  return response.json();
}

function api(path, method = 'GET', payload) {
  return request(`https://api.github.com/repos/${repo}/${path}`, {
    method, headers: { ...headers, 'content-type': 'application/json' },
    signal: AbortSignal.timeout(60000), body: JSON.stringify(payload),
  }, `${method} ${path.split('?')[0]}`);
}

async function list(path) {
  const result = [];
  for (let page = 1; ; page++) {
    const items = await api(`${path}?per_page=100&page=${page}`);
    result.push(...items);
    if (items.length < 100) return result;
  }
}

async function verifyTag() {
  let { object } = await api(`git/ref/tags/${tag}`);
  while (object.type === 'tag') ({ object } = await api(`git/tags/${object.sha}`));
  assert.ok(object.type === 'commit' && object.sha === sha, 'The tag no longer identifies the tested commit');
}

const hasMarker = release => release.body?.split(/\r?\n/).includes(marker);
function checkOwnership(release) {
  assert.ok(Number.isSafeInteger(release.id) && hasMarker(release), 'Release belongs to another publication');
  assert.equal(release.author?.login, 'github-actions[bot]', 'Release was created by a different account');
  assert.ok(release.tag_name === tag || (release.draft && /^untagged-/.test(release.tag_name)), 'Unexpected release tag');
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
  assert.deepEqual((await readdir(directory)).sort(), [...digests.keys()].sort(), 'Staged files differ from SHA256SUMS');
  const expected = new Map();
  for (const [name, hash] of digests) {
    const stat = await lstat(join(directory, name));
    assert.ok(stat.isFile() && stat.size > 0, `Invalid staged asset: ${name}`);
    expected.set(name, { digest: `sha256:${hash}`, size: stat.size });
  }
  return expected;
}

async function findOrCreateRelease(version) {
  const matches = (await list('releases')).filter(r => r.tag_name === tag || (r.draft && hasMarker(r)));
  assert.ok(matches.length <= 1, 'More than one release matches the tag or publication marker');
  if (matches.length) return matches[0];
  let notes;
  try {
    notes = await readFile(`docs/releases/${tag}-fork.md`, 'utf8');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    notes = `Cage ${tag} for Windows, macOS and Linux.`;
  }
  return api('releases', 'POST', {
    tag_name: tag, draft: true, prerelease: version.includes('-'), name: `Cage ${tag}`,
    body: `${notes.trim()}\n\n[GitHub Actions](https://github.com/${repo}/actions/runs/${runID})\n\n${marker}\n`,
  });
}

function checkAsset(asset, file) {
  assert.ok(asset.state === 'uploaded' && asset.size === file.size && asset.digest === file.digest,
    `GitHub returned a different state, size or digest for ${asset.name}`);
}

async function upload(id, name, file) {
  const url = `https://uploads.github.com/repos/${repo}/releases/${id}/assets?name=${encodeURIComponent(name)}`;
  for (let attempt = 1; attempt <= 3; attempt++) {
    const release = await api(`releases/${id}`);
    checkOwnership(release);
    assert.ok(release.draft, 'Only the owned draft can receive additional assets');
    const prior = release.assets.find(a => a.name === name);
    if (prior?.state === 'starter' && prior.size === 0) {
      await api(`releases/assets/${prior.id}`, 'DELETE');
    } else if (prior) {
      checkAsset(prior, file);
      return;
    }
    try {
      const added = await request(url, {
        method: 'POST', headers: { ...headers, 'content-type': 'application/octet-stream', 'content-length': String(file.size) },
        body: createReadStream(join(directory, name)), duplex: 'half', signal: AbortSignal.timeout(20 * 60 * 1000),
      }, `Upload ${name}`);
      assert.equal(added.name, name, 'GitHub renamed the uploaded asset');
      checkAsset(added, file);
      return;
    } catch (error) {
      // After a dropped response or 502 GitHub may already have stored the file.
      // Read the draft again before retrying so we do not overwrite an upload.
      if (attempt === 3 || (!error.cause && ![429, 500, 502, 503, 504].includes(error.status))) throw error;
      await delay(attempt * 2000);
    }
  }
}

async function main() {
  assert.equal(process.env.GITHUB_REPOSITORY, repo, 'Unexpected release repository');
  assert.ok(token, 'The publishing workflow did not provide GH_TOKEN');
  assert.match(sha, /^[0-9a-f]{40}$/, 'Invalid source commit');
  assert.match(runID, /^\d+$/, 'Invalid source CI run ID');
  const version = (await readFile('VERSION', 'utf8')).trim();
  assert.match(version, /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/);
  assert.equal(tag, `v${version}`, 'Requested release tag differs from VERSION');
  const expected = await stagedAssets();
  await verifyTag();
  const release = await findOrCreateRelease(version);
  checkOwnership(release);
  const path = `releases/${release.id}`;
  if (release.draft) {
    for (const [name, file] of expected) await upload(release.id, name, file);
  }
  const verified = await list(`${path}/assets`);
  assert.deepEqual(verified.map(a => a.name).sort(), [...expected.keys()].sort(), 'Release asset names differ from SHA256SUMS');
  for (const asset of verified) checkAsset(asset, expected.get(asset.name));
  await verifyTag();
  if (release.draft) {
    const updated = await api(path, 'PATCH', { tag_name: tag, draft: false });
    assert.ok(!updated.draft && updated.tag_name === tag, 'GitHub did not publish the expected release');
  }
  console.log(`https://github.com/${repo}/releases/tag/${tag}`);
}

main().catch(error => {
  let message = String(error.message);
  if (token) message = message.replaceAll(token, '***');
  console.error(`::error::${message.slice(0, 500).replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A')}`);
  process.exitCode = 1;
});
