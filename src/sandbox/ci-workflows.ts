import { promises as fs, type Dirent } from 'fs';
import { join } from 'path';

const DIR = '.github/workflows';
const YAML = /\.ya?ml$/;
const NAME = /^[A-Za-z0-9._ -]{1,100}\.ya?ml$/;
const MAX = 64;

export interface CiWorkflow {
  path: string;
  bytes: number;
}

function code(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException).code;
}

/**
 * RFC-151 §5.2: the base's workflow files (names and sizes, never contents; the platform reads
 * contents from base facts). `[]` only when the directory doesn't exist; `null` whenever the
 * listing may be incomplete, which the platform treats as unknown, never as "no services".
 * Never logs: the scan's fd 2 must stay empty.
 */
export async function ciWorkflows(root: string): Promise<CiWorkflow[] | null> {
  // A symlinked ancestor would list files git doesn't hold at those paths: unknown, never a listing.
  for (const dir of ['.github', DIR]) {
    try {
      if (!(await fs.lstat(join(root, dir))).isDirectory()) return null;
    } catch (error) {
      return code(error) === 'ENOENT' ? [] : null;
    }
  }
  let entries: Dirent[];
  try {
    entries = await fs.readdir(join(root, DIR), { withFileTypes: true });
  } catch (error) {
    return code(error) === 'ENOENT' ? [] : null;
  }
  const yaml = entries.filter((e) => YAML.test(e.name));
  if (yaml.length > MAX || yaml.some((e) => !e.isFile() || !NAME.test(e.name))) return null;
  try {
    const found = await Promise.all(
      yaml.map(async (e) => ({ path: `${DIR}/${e.name}`, bytes: (await fs.lstat(join(root, DIR, e.name))).size })),
    );
    return found.sort((a, b) => (a.path < b.path ? -1 : 1));
  } catch {
    return null;
  }
}
