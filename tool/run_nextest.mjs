import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const MIN_TMPFS_AVAIL_BYTES = 2 * 1024 * 1024 * 1024;
const LINUX_TMPFS_MAGIC = 0x01021994;

function isTmpfs(dirPath) {
  try {
    return Number(fs.statfsSync(dirPath).type) === LINUX_TMPFS_MAGIC;
  } catch {
    return false;
  }
}

function resolveNextestEnv(baseEnv) {
  const env = { ...baseEnv };
  if (env.DISABLE_TMPFS_TMPDIR === '1' || process.platform !== 'linux') {
    return env;
  }
  const currentTmp = env.TMPDIR || os.tmpdir();
  if (isTmpfs(currentTmp)) {
    return env;
  }
  try {
    fs.accessSync('/dev/shm', fs.constants.W_OK | fs.constants.X_OK);
    const stat = fs.statfsSync('/dev/shm');
    if (Number(stat.type) !== LINUX_TMPFS_MAGIC) {
      return env;
    }
    const availBytes = Number(stat.bavail) * Number(stat.bsize);
    if (!Number.isFinite(availBytes) || availBytes < MIN_TMPFS_AVAIL_BYTES) {
      return env;
    }
    const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
    const tmpDir = path.join('/dev/shm', `cargo-nextest-tmp-${uid}`);
    fs.mkdirSync(tmpDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(tmpDir, 0o700);
    env.TMPDIR = tmpDir;
  } catch {
    // Fall back transparently to the platform default temporary directory.
  }
  return env;
}

const args = process.argv.slice(2);
const result = spawnSync('cargo', ['nextest', ...args], {
  stdio: 'inherit',
  env: resolveNextestEnv(process.env),
});

if (result.error) {
  throw result.error;
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
