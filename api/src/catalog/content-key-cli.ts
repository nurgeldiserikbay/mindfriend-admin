import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  generateContentKey,
  readPending,
  signPending,
  summarize,
} from './offline';
import { verifySignature } from './signer';

/**
 * Offline content key tool (INF07, ADR-30; runbook api/docs/content-keys.md).
 * Run on the key holder's machine with the passphrase in MF_KEY_PASSPHRASE
 * (for example `read -rs MF_KEY_PASSPHRASE; export MF_KEY_PASSPHRASE`).
 *
 *   content-key generate <out-dir> [--id <key-id>]
 *   content-key show <pending.json>
 *   content-key sign <pending.json> --key <file.pem> --id <key-id> --yes [--out sig.json]
 *   content-key verify <release.json> --keys <keys.json>
 */
function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

function passphrase(): string {
  const p = process.env.MF_KEY_PASSPHRASE;
  if (!p) throw new Error('set MF_KEY_PASSPHRASE');
  return p;
}

const out = (s: string) => process.stdout.write(`${s}\n`);
const json = (f: string): unknown => JSON.parse(readFileSync(f, 'utf8'));

function main(argv: string[]) {
  const [cmd, file, ...rest] = argv;
  switch (cmd) {
    case 'generate': {
      if (!file) throw new Error('usage: generate <out-dir> [--id <key-id>]');
      const k = generateContentKey(passphrase(), flag(rest, '--id'));
      const pem = join(file, `${k.keyId}.pkcs8.pem`);
      writeFileSync(pem, k.encryptedPem, { mode: 0o600, flag: 'wx' });
      const pub = { keyId: k.keyId, spki: k.spki, fingerprint: k.fingerprint };
      writeFileSync(
        join(file, `${k.keyId}.public.json`),
        `${JSON.stringify(pub, null, 2)}\n`,
        { mode: 0o644, flag: 'wx' },
      );
      out(`key id       ${k.keyId}`);
      out(`fingerprint  ${k.fingerprint}`);
      out(`public SPKI  ${k.spki}`);
      out(`private key  ${pem} (encrypted; back it up offline)`);
      return;
    }
    case 'show': {
      if (!file) throw new Error('usage: show <pending.json>');
      summarize(readPending(json(file))).lines.forEach(out);
      return;
    }
    case 'sign': {
      const key = flag(rest, '--key');
      const id = flag(rest, '--id');
      if (!file || !key || !id) {
        throw new Error(
          'usage: sign <pending.json> --key <pem> --id <key-id> --yes',
        );
      }
      const p = readPending(json(file));
      summarize(p).lines.forEach(out);
      if (!rest.includes('--yes')) {
        throw new Error('review the release above, then repeat with --yes');
      }
      const s = signPending(p, readFileSync(key, 'utf8'), passphrase(), id);
      const result = JSON.stringify({ signature: s.signature });
      const dest = flag(rest, '--out');
      if (dest) writeFileSync(dest, `${result}\n`, { mode: 0o644 });
      out(`upload for release #${s.sequence}:`);
      out(result);
      return;
    }
    case 'verify': {
      const keys = flag(rest, '--keys');
      if (!file || !keys)
        throw new Error('usage: verify <release.json> --keys <keys.json>');
      const r = json(file) as {
        body: string;
        signature: string;
        keyId: string;
      };
      // A keyring ({id: spki} or {id: {spki}}) or one `<id>.public.json`.
      const raw = json(keys) as Record<string, unknown>;
      const map: Record<string, string> =
        typeof raw.keyId === 'string' && typeof raw.spki === 'string'
          ? { [raw.keyId]: raw.spki }
          : Object.fromEntries(
              Object.entries(raw).map(([k, v]) => [
                k,
                typeof v === 'string' ? v : (v as { spki: string }).spki,
              ]),
            );
      if (!verifySignature(map, r.keyId, r.body, r.signature)) {
        throw new Error('signature does not verify');
      }
      out(`ok: release signed by ${r.keyId}`);
      return;
    }
    default:
      throw new Error('commands: generate, show, sign, verify');
  }
}

try {
  main(process.argv.slice(2));
} catch (e) {
  process.stderr.write(`${(e as Error).message}\n`);
  process.exit(1);
}
