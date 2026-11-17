// socket-tmp.mjs — a private temp dir short enough for the vault daemon's
// Unix sockets. Test batteries put identity stores (and therefore the
// daemon's endpoints, incl. <id>/owner/vaultd.sock.owner) under a temp
// dir. macOS's per-user $TMPDIR (/var/folders/…/T, realpath /private/var/…)
// is long enough that those endpoints exceed the 104-byte sun_path limit,
// and the product now refuses such a path by name (daemon-transport.mjs
// endpointPathProblem). The harness therefore picks the first base whose
// realpath leaves room for the deepest endpoint it will create: $TMPDIR
// first, then /tmp. mkdtemp makes the dir 0700, so either base is private.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { endpointPathProblem } from '../daemon-transport.mjs';

export function mkdtempForSockets(prefix, deepestEndpoint = path.join('id-x', 'owner', 'vaultd.sock.owner')) {
  const bases = process.platform === 'win32' ? [os.tmpdir()] : [os.tmpdir(), '/tmp'];
  for (const base of bases) {
    let real; try { real = fs.realpathSync(base); } catch { continue; }
    const probe = path.join(real, `${prefix}XXXXXX`, deepestEndpoint);
    if (!endpointPathProblem(probe)) return fs.mkdtempSync(path.join(real, prefix));
  }
  throw new Error(`no temp base is short enough for the daemon's Unix sockets (tried ${bases.join(', ')})`);
}
