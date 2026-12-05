import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const directories = ['src', 'tests', 'tools'];
for (const directory of directories) {
  const files = readdirSync(directory, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.js'));
  for (const entry of files) {
    const path = join(entry.parentPath, entry.name);
    const result = spawnSync(process.execPath, ['--check', path], { stdio: 'inherit' });
    if (result.status !== 0) {
      throw result.error ?? new Error(`Syntax check failed for ${path}`);
    }
  }
}
