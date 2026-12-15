import { describe, it, expect } from 'vitest';
import { execFile, execFileSync } from 'child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const SCRIPT = resolve(__dirname, '../../../scripts/install-pgdg-key.sh');
const FIXTURES = resolve(__dirname, 'fixtures/pgdg');
const PGDG_FPR = 'B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8';

function install(source: string, dest: string): Promise<{ code: number; stderr: string }> {
  return new Promise((done) => {
    execFile('sh', [SCRIPT, dest], { env: { ...process.env, PGDG_KEY_URL: source } }, (error, _stdout, stderr) => {
      done({ code: error ? Number(error.code ?? 1) : 0, stderr: String(stderr) });
    });
  });
}

function keyFile(...fixtures: string[]): string {
  const path = join(mkdtempSync(join(tmpdir(), 'pgdg-')), 'key.asc');
  writeFileSync(path, fixtures.map((f) => readFileSync(join(FIXTURES, f), 'utf8')).join(''));
  return path;
}

/** The primary-key fingerprints in a keyring, as `gpg --show-keys` lists them. */
function primaryFingerprints(keyring: string): string[] {
  const out = execFileSync('gpg', ['--show-keys', '--with-colons', keyring], {
    env: { ...process.env, GNUPGHOME: mkdtempSync(join(tmpdir(), 'gnupg-')) },
    stdio: ['ignore', 'pipe', 'ignore'],
  }).toString();
  const lines = out.split('\n');
  return lines.flatMap((line, i) => (line.startsWith('pub:') ? [lines[i + 1].split(':')[9]] : []));
}

describe('install-pgdg-key.sh', () => {
  describe('when the download is exactly the pinned PGDG key', () => {
    it('installs a binary keyring holding that one key', async () => {
      const dest = join(mkdtempSync(join(tmpdir(), 'pgdg-')), 'keyrings', 'pgdg.gpg');

      const { code } = await install(`file://${keyFile('pgdg.asc')}`, dest);

      expect(code).toBe(0);
      expect(primaryFingerprints(dest)).toEqual([PGDG_FPR]);
    });
  });

  describe('when a second key is appended as another armored block', () => {
    it('refuses it and installs nothing', async () => {
      const dest = join(mkdtempSync(join(tmpdir(), 'pgdg-')), 'pgdg.gpg');

      const { code, stderr } = await install(`file://${keyFile('pgdg.asc', 'other.asc')}`, dest);

      expect(code).not.toBe(0);
      expect(stderr).toMatch(/refusing/);
      expect(existsSync(dest)).toBe(false);
    });
  });

  describe('when the download is a single key that is not the pinned one', () => {
    it('refuses it and installs nothing', async () => {
      const dest = join(mkdtempSync(join(tmpdir(), 'pgdg-')), 'pgdg.gpg');

      const { code, stderr } = await install(`file://${keyFile('other.asc')}`, dest);

      expect(code).not.toBe(0);
      expect(stderr).toMatch(/refusing/);
      expect(existsSync(dest)).toBe(false);
    });
  });

  describe('when the download fails', () => {
    it('installs nothing', async () => {
      const dir = mkdtempSync(join(tmpdir(), 'pgdg-'));
      const dest = join(dir, 'pgdg.gpg');

      const { code } = await install(`file://${join(dir, 'missing.asc')}`, dest);

      expect(code).not.toBe(0);
      expect(existsSync(dest)).toBe(false);
    });
  });
});
