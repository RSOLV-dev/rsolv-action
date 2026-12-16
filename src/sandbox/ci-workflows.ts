import { promises as fs, type BigIntStats } from 'fs';
import { join } from 'path';

const ANCESTORS = ['.github', '.github/workflows'] as const;
const DIR = ANCESTORS[1];
// Any case, so `CI.YML` is refused by NAME (unknown) instead of silently skipped.
const YAML = /\.ya?ml$/i;
const NAME = /^[A-Za-z0-9._ -]{1,100}\.ya?ml$/;
const MAX = 64;
// Every entry counts, YAML or not. Real workflow directories hold tens of files; 1,024 is 16x the
// YAML cap and bounds the walk at about 256 KiB of names (NAME_MAX 255) and a few ms.
const MAX_ENTRIES = 1024;

export interface CiWorkflow {
  path: string;
  bytes: number;
}

function code(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException).code;
}

const sameDir = (a: BigIntStats, b: BigIntStats): boolean => b.isDirectory() && a.dev === b.dev && a.ino === b.ino;

/**
 * RFC-151 §5.2: the base's workflow files (names and sizes, never contents; the platform reads
 * contents from base facts). `[]` only when the first lstat finds `.github` or `.github/workflows`
 * absent; `null` whenever the listing may be incomplete, which the platform treats as unknown,
 * never as "no services". Never logs: the scan's fd 2 must stay empty.
 *
 * Threat model: the scan runs alone in the sealed sandbox on a fresh checkout, with no concurrent
 * writer, so replacement races aren't reachable. The leaf `isFile()` and the ancestors' dev/ino
 * re-check close the cheap cases anyway; an fd-based (openat) walk would buy nothing more here.
 */
export async function ciWorkflows(root: string): Promise<CiWorkflow[] | null> {
  // A symlinked ancestor would list files git doesn't hold at those paths: unknown, never a listing.
  const before: BigIntStats[] = [];
  for (const dir of ANCESTORS) {
    try {
      const st = await fs.lstat(join(root, dir), { bigint: true });
      if (!st.isDirectory()) return null;
      before.push(st);
    } catch (error) {
      return code(error) === 'ENOENT' ? [] : null;
    }
  }
  try {
    const names: string[] = [];
    let entries = 0;
    // Leaving the loop early closes the directory.
    for await (const e of await fs.opendir(join(root, DIR))) {
      if (++entries > MAX_ENTRIES) return null;
      if (!YAML.test(e.name)) continue;
      if (!NAME.test(e.name) || names.push(e.name) > MAX) return null;
    }
    const found: CiWorkflow[] = [];
    for (const name of names) {
      const st = await fs.lstat(join(root, DIR, name));
      if (!st.isFile()) return null;
      found.push({ path: `${DIR}/${name}`, bytes: st.size });
    }
    for (const [i, dir] of ANCESTORS.entries()) {
      if (!sameDir(before[i], await fs.lstat(join(root, dir), { bigint: true }))) return null;
    }
    return found.sort((a, b) => (a.path < b.path ? -1 : 1));
  } catch {
    // Including ENOENT: the directory was there a moment ago, so its absence now is unknown.
    return null;
  }
}
