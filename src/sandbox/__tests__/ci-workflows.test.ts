import { describe, it, expect, afterEach, vi } from 'vitest';
import { promises, mkdtempSync, mkdirSync, writeFileSync, symlinkSync, chmodSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { ciWorkflows } from '../ci-workflows.js';

describe('ciWorkflows', () => {
  const made: string[] = [];
  let locked: string | undefined;

  function tmp(prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), prefix));
    made.push(dir);
    return dir;
  }

  function repo(): string {
    const root = tmp('ciwf-');
    mkdirSync(join(root, '.github/workflows/nested'), { recursive: true });
    return root;
  }

  afterEach(() => {
    vi.restoreAllMocks();
    try {
      if (locked) chmodSync(locked, 0o755);
    } finally {
      locked = undefined;
      made.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true }));
    }
  });

  it('lists regular .yml and .yaml files directly in .github/workflows, sorted, with their sizes', async () => {
    const root = repo();
    writeFileSync(join(root, '.github/workflows/test.yml'), 'on: push');
    writeFileSync(join(root, '.github/workflows/ci build.yaml'), 'on: [push]');
    writeFileSync(join(root, '.github/workflows/README.md'), '#');
    writeFileSync(join(root, '.github/workflows/nested/deep.yml'), 'on: push');

    expect(await ciWorkflows(root)).toEqual([
      { path: '.github/workflows/ci build.yaml', bytes: 10 },
      { path: '.github/workflows/test.yml', bytes: 8 },
    ]);
  });

  it('lists exactly 64 workflows, the most it reports', async () => {
    const root = repo();
    for (let i = 0; i < 64; i++) writeFileSync(join(root, `.github/workflows/w${i}.yml`), '');

    expect(await ciWorkflows(root)).toHaveLength(64);
  });

  it('sorts by path whatever the directory order (Node readdir sorts; Bun readdir does not)', async () => {
    const root = repo();
    writeFileSync(join(root, '.github/workflows/a.yml'), 'a');
    writeFileSync(join(root, '.github/workflows/b.yml'), 'bb');
    const readdir = promises.readdir.bind(promises);
    vi.spyOn(promises, 'readdir').mockImplementation(async (dir, options) => (await readdir(dir, options as never)).reverse() as never);

    expect(await ciWorkflows(root)).toEqual([
      { path: '.github/workflows/a.yml', bytes: 1 },
      { path: '.github/workflows/b.yml', bytes: 2 },
    ]);
  });

  it('answers [] when .github or .github/workflows is missing', async () => {
    expect(await ciWorkflows(tmp('none-'))).toEqual([]);

    const githubOnly = tmp('gh-');
    mkdirSync(join(githubOnly, '.github'));
    expect(await ciWorkflows(githubOnly)).toEqual([]);
  });

  describe('when discovery may be incomplete, it answers null (unknown), never "no workflows"', () => {
    it('when .github or .github/workflows is itself a symlink (an ancestor, not just a leaf)', async () => {
      const real = tmp('real-');
      mkdirSync(join(real, 'workflows'));
      writeFileSync(join(real, 'workflows/ci.yml'), 'on: push');

      const viaGithub = tmp('lgh-');
      symlinkSync(real, join(viaGithub, '.github'));
      expect(await ciWorkflows(viaGithub)).toBeNull();

      const viaWorkflows = tmp('lwf-');
      mkdirSync(join(viaWorkflows, '.github'));
      symlinkSync(join(real, 'workflows'), join(viaWorkflows, '.github/workflows'));
      expect(await ciWorkflows(viaWorkflows)).toBeNull();
    });

    it('when a workflow is a symlink', async () => {
      const root = repo();
      writeFileSync(join(root, 'elsewhere.yml'), 'on: push');
      symlinkSync(join(root, 'elsewhere.yml'), join(root, '.github/workflows/link.yml'));

      expect(await ciWorkflows(root)).toBeNull();
    });

    it('when a workflow name is outside the character set', async () => {
      const root = repo();
      writeFileSync(join(root, '.github/workflows/ü.yml'), '');

      expect(await ciWorkflows(root)).toBeNull();
    });

    it('when a workflow name is longer than 100 characters before the extension', async () => {
      const root = repo();
      writeFileSync(join(root, `.github/workflows/${'a'.repeat(100)}.yml`), '');
      expect(await ciWorkflows(root)).toHaveLength(1);

      writeFileSync(join(root, `.github/workflows/${'a'.repeat(101)}.yml`), '');
      expect(await ciWorkflows(root)).toBeNull();
    });

    it('when there are more than 64 workflows', async () => {
      const root = repo();
      for (let i = 0; i < 65; i++) writeFileSync(join(root, `.github/workflows/w${i}.yml`), '');

      expect(await ciWorkflows(root)).toBeNull();
    });

    it.skipIf(process.getuid?.() === 0)('when the directory is unreadable (skipped as root, where chmod 000 cannot deny)', async () => {
      const root = repo();
      locked = join(root, '.github/workflows');
      chmodSync(locked, 0o000);

      expect(await ciWorkflows(root)).toBeNull();
    });
  });
});
