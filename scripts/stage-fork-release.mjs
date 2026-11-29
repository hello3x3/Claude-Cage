// Assemble the four development artifacts downloaded from the fork's CI run.
import { readdir } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { readManifest, releaseNames, stageVerifiedAssets } from './prepare-release-assets.mjs';

async function main() {
  const [input, output, version] = process.argv.slice(2);
  if (process.argv.length !== 5) throw new Error('Usage: node scripts/stage-fork-release.mjs INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY VERSION');
  const names = await releaseNames();
  if (version !== names.version) throw new Error(`Requested version ${version} differs from repository VERSION ${names.version}`);
  const expected = {
    windows: [
      `Cage-${names.version}-windows-amd64-setup-unsigned.exe`,
      names.windowsSource, names.qemuSource, names.qemuKeymap, names.qemuChanges, `${names.qemuPrefix}tar.gz`,
    ],
    linux: [names.linux, names.linuxSource],
    'macos-arm64': [`Cage-${names.version}-macos-arm64-test.tar.gz`],
    'macos-amd64': [`Cage-${names.version}-macos-amd64-test.tar.gz`],
  };
  const all = new Map();
  const inputsToVerify = [];
  for (const [platform, required] of Object.entries(expected)) {
    const root = join(input, platform);
    const files = await readdir(root, { recursive: true });
    const manifests = files.filter(file => basename(file) === 'SHA256SUMS');
    if (manifests.length !== 1) throw new Error(`Expected one SHA256SUMS in ${root}, found ${manifests.length}`);
    const directory = dirname(join(root, manifests[0]));
    const entries = await readManifest(directory);
    for (const name of required) {
      if (!entries.has(name)) throw new Error(`Missing ${platform} asset in SHA256SUMS: ${name}`);
    }
    for (const [name, digest] of entries) {
      if (!required.includes(name)) throw new Error(`Unexpected ${platform} asset in SHA256SUMS: ${name}`);
      const previous = all.get(name);
      if (previous && previous !== digest) throw new Error(`Conflicting same-name release asset: ${name}`);
      inputsToVerify.push({ source: join(directory, name), digest, name, first: !previous });
      all.set(name, digest);
    }
  }
  if (!all.has(names.macSource)) throw new Error(`Missing source for the bundled macOS Mihomo: ${names.macSource}`);
  const result = await stageVerifiedAssets({ target: resolve(output), version: names.version, all, inputsToVerify });
  console.log(`Staged ${result.assets.length} verified assets and SHA256SUMS for Cage ${result.version} in ${result.directory}`);
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
