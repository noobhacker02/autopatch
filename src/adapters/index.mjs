// Adapter registry. Each adapter implements the interface documented in docs/ADAPTERS.md.
import fs from 'node:fs';

export async function loadAdapter(name) {
  switch (name) {
    case 'npm': return (await import('./npm.mjs')).default;
    case 'nextjs':
      // the Next.js adapter finds and stops its own server processes through /proc and process groups
      if (process.platform !== 'linux' || !fs.existsSync('/proc')) throw new Error('the nextjs adapter currently needs Linux (it uses /proc and process groups). On Windows/macOS use the npm adapter, or run autopatch in WSL/a Linux container.');
      return (await import('./nextjs.mjs')).default;
    case 'wordpress':
      if (process.platform === 'win32') throw new Error('the wordpress adapter currently needs Linux or macOS (php, pkill, unzip, bash). On Windows use WSL.');
      return (await import('./wordpress.mjs')).default;
    default: throw new Error(`unknown adapter "${name}" (npm, nextjs, wordpress)`);
  }
}
