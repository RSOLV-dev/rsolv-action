import { describe, it, expect, afterEach, vi } from 'vitest';
import { promises, type BigIntStats, mkdtempSync, mkdirSync, writeFileSync, symlinkSync, chmodSync, rmSync } from 'fs';
import { execFileSync } from 'child_process';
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

  function errno(code: string): NodeJS.ErrnoException {
    return Object.assign(new Error(code), { code });
  }

  // Answers lstat of `target` (on its `nth` call, or every call) with `substitute`'s stat or a rejection.
  type Substitute = string | NodeJS.ErrnoException | ((st: BigIntStats) => object);
  function lstatOf(target: string, substitute: Substitute, nth?: number): void {
    const real = promises.lstat.bind(promises);
    let calls = 0;
    vi.spyOn(promises, 'lstat').mockImplementation((async (path: string, options?: never) => {
      if (path !== target || (nth !== undefined && ++calls !== nth)) return real(path, options);
      if (typeof substitute === 'string') return real(substitute, options);
      if (typeof substitute === 'function') return substitute((await real(path, options)) as unknown as BigIntStats);
      throw substitute;
    }) as never);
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

  it('lists a directory of exactly 1,024 entries, the most it reads, counting every entry', async () => {
    const root = repo(); // `nested` + ci.yml + 1,022 others = 1,024
    writeFileSync(join(root, '.github/workflows/ci.yml'), 'on: push');
    for (let i = 0; i < 1022; i++) writeFileSync(join(root, `.github/workflows/n${i}.txt`), '');

    expect(await ciWorkflows(root)).toEqual([{ path: '.github/workflows/ci.yml', bytes: 8 }]);
  });

  it('sorts by path whatever order the directory yields', async () => {
    const root = repo();
    writeFileSync(join(root, '.github/workflows/a.yml'), 'a');
    writeFileSync(join(root, '.github/workflows/b.yml'), 'bb');
    const opendir = promises.opendir.bind(promises);
    vi.spyOn(promises, 'opendir').mockImplementation((async (dir: string) => {
      const entries = [];
      for await (const e of await opendir(dir)) entries.push(e);
      return (async function* () {
        yield* entries.sort((x, y) => (x.name < y.name ? 1 : -1));
      })();
    }) as never);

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
    it('when .github or .github/workflows is a regular file', async () => {
      const githubFile = tmp('ghf-');
      writeFileSync(join(githubFile, '.github'), '');
      expect(await ciWorkflows(githubFile)).toBeNull();

      const workflowsFile = tmp('wff-');
      mkdirSync(join(workflowsFile, '.github'));
      writeFileSync(join(workflowsFile, '.github/workflows'), '');
      expect(await ciWorkflows(workflowsFile)).toBeNull();
    });

    it('when .github/workflows disappears after its checks (ENOENT then is not "missing")', async () => {
      const root = repo();
      writeFileSync(join(root, '.github/workflows/ci.yml'), 'on: push');
      vi.spyOn(promises, 'opendir').mockRejectedValue(errno('ENOENT'));

      expect(await ciWorkflows(root)).toBeNull();
    });

    it('when .github/workflows holds 1,025 entries, YAML or not', async () => {
      const root = repo(); // `nested` + ci.yml + 1,023 others = 1,025
      writeFileSync(join(root, '.github/workflows/ci.yml'), 'on: push');
      for (let i = 0; i < 1023; i++) writeFileSync(join(root, `.github/workflows/n${i}.txt`), '');

      expect(await ciWorkflows(root)).toBeNull();
    });

    it('when a workflow is a FIFO or a directory', async () => {
      const fifo = repo();
      execFileSync('mkfifo', [join(fifo, '.github/workflows/f.yml')]);
      expect(await ciWorkflows(fifo)).toBeNull();

      const dir = repo();
      mkdirSync(join(dir, '.github/workflows/dir.yml'));
      expect(await ciWorkflows(dir)).toBeNull();
    });

    it('when an extension is not lower case (CI.YML, x.Yaml)', async () => {
      for (const name of ['CI.YML', 'x.Yaml']) {
        const root = repo();
        writeFileSync(join(root, `.github/workflows/${name}`), 'on: push');
        expect(await ciWorkflows(root)).toBeNull();
      }
    });

    it('when an ancestor stat fails with anything but ENOENT', async () => {
      for (const dir of ['.github', '.github/workflows']) {
        vi.restoreAllMocks();
        const root = repo();
        lstatOf(join(root, dir), errno('EIO'));
        expect(await ciWorkflows(root)).toBeNull();
      }
    });

    it('when the stat of a workflow fails or is no longer a regular file', async () => {
      const root = repo();
      const leaf = join(root, '.github/workflows/ci.yml');
      writeFileSync(leaf, 'on: push');

      lstatOf(leaf, errno('EIO'));
      expect(await ciWorkflows(root)).toBeNull();

      vi.restoreAllMocks();
      lstatOf(leaf, join(root, '.github/workflows/nested'));
      expect(await ciWorkflows(root)).toBeNull();
    });

    it('when .github or .github/workflows is not the same directory after the listing', async () => {
      const elsewhere = tmp('other-');
      for (const dir of ['.github', '.github/workflows']) {
        vi.restoreAllMocks();
        const root = repo();
        writeFileSync(join(root, '.github/workflows/ci.yml'), 'on: push');
        lstatOf(join(root, dir), elsewhere, 2);
        expect(await ciWorkflows(root)).toBeNull();
      }
    });

    it('when an ancestor keeps its inode but changes device, or stops being a directory, after the listing', async () => {
      const changes: Array<(st: BigIntStats) => object> = [
        (st) => Object.assign(st, { dev: st.dev + 1n }),
        (st) => Object.assign(st, { isDirectory: () => false }),
      ];
      for (const change of changes) {
        vi.restoreAllMocks();
        const root = repo();
        writeFileSync(join(root, '.github/workflows/ci.yml'), 'on: push');
        lstatOf(join(root, '.github/workflows'), change, 2);
        expect(await ciWorkflows(root)).toBeNull();
      }
    });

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
