// The boot box helper's Node entry (docs/design/relay-no-always-on-host.md §3.5 step 3, 13.11 P2d). build.sh bundles it
// with esbuild (bundle.mjs beside this file) into the lane image as /srv/lane/boot-box.mjs; the measured pre-launch of a
// phase-2 app (deploy/tee/pre-launch.stack.sh) runs it once per attempt:
//
//   docker run --rm -i --pull never --network bridge --user 10001:10001 --read-only --cap-drop ALL \
//     --security-opt no-new-privileges --tmpfs /tmp --entrypoint node \
//     -v /var/run/dstack.sock:/var/run/dstack.sock -v /var/lib/gray-persist/relay:/persist -v <work>/box:/out \
//     <lane image by digest> /srv/lane/boot-box.mjs --socket /var/run/dstack.sock --persist /persist --out /out
//
// Its input is one JSON object on stdin, {bridge_url, key_seed, relay_id, relay_key[, budget_ms]} (the seed never in
// argv or env), its logic is workers/gateway/src/lane/prelaunch-boot-box.ts (`openBootBox`), and its answer is files
// in --out:
//
//   designated  login.json        {"password","registry","username"}        mode 0600
//               designation.json  the designation's JCS                       mode 0600
//               designation.sig   its signature, 128 lower hex                mode 0600
//   empty slot  empty             the reason code (EMPTY_SLOT_REASONS)        mode 0600
//
// Exit status: 0 with one of the two answers; 75 (EX_TEMPFAIL) when Gray's copy (with no disk record) or Gray's share is
// unavailable, so pre-launch waits and runs it again; 124 (EX_BUDGET) when the attempt's total wall-clock budget
// (`budget_ms`) expired, so pre-launch stops retrying at once; 1 for anything else, which stops the boot. Standard
// output carries fixed lines only (`gray-boot-box: <words>`), never a value read at run time; pre-launch passes on only
// lines of that form. Why it needs the network: the copy and the share are bridge calls (Gray's measured code, nothing
// of the relay's in it but ciphertext until the share arrives sealed to this run's key), so it runs on Docker's default
// bridge, not on the compose's networks and never on the relay's.
import { randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, readdirSync, readSync, renameSync, rmSync, unlinkSync, writeFileSync, writeSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { argv, exit, stdin, stdout } from 'node:process';
import { StackConfigClient } from '../../../workers/gateway/src/lane/remote/stack.ts';
import {
  BOOT_BOX_CALL_CAP_MS,
  BOOT_BOX_FILE_MAX_BYTES,
  BOOT_BOX_SEEN_MAX_BYTES,
  BootBoxBudgetError,
  BootBoxFault,
  BootBoxUnavailable,
  openBootBox,
  stackBridgeKeyIdOf,
} from '../../../workers/gateway/src/lane/prelaunch-boot-box.ts';

const EX_TEMPFAIL = 75;
const EX_BUDGET = 124;
const GUEST_TIMEOUT_MS = BOOT_BOX_CALL_CAP_MS;
const BRIDGE_TIMEOUT_MS = BOOT_BOX_CALL_CAP_MS;
const DEFAULT_ATTEMPT_BUDGET_MS = 3 * BOOT_BOX_CALL_CAP_MS;
const MAX_ATTEMPT_BUDGET_MS = 86_400_000;
const NAMES = new Set(['boot.v1', 'boot.v1.seen']);
// P7-4: the vault of Gray's pair, staged under the box record's hash before the box (vault-disk.mjs promotes it).
const STAGED = /^vault\.v1\.boot-[0-9a-f]{64}$/;
// Leftover atomic-write temp files from an earlier crashed writeDurable call.
const STALE_TEMP_FORM = /^\.(?:boot\.v1(?:\.seen)?|vault\.v1\.boot-[0-9a-f]{64})\.[1-9][0-9]*\.[0-9a-f]{12}\.tmp$/;

function say(line) {
  stdout.write(`gray-boot-box: ${line}\n`);
}

function args() {
  const out = {};
  const rest = argv.slice(2);
  for (let index = 0; index < rest.length; index += 2) {
    const flag = rest[index];
    const value = rest[index + 1];
    if (!['--socket', '--persist', '--out'].includes(flag) || typeof value !== 'string' || !value.startsWith('/')) throw new Error('usage');
    out[flag.slice(2)] = value;
  }
  if (out.socket === undefined || out.persist === undefined || out.out === undefined) throw new Error('usage');
  return out;
}

async function readInput() {
  const chunks = [];
  let size = 0;
  for await (const chunk of stdin) {
    size += chunk.length;
    if (size > 4096) throw new Error('input too long');
    chunks.push(chunk);
  }
  const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const keys = value !== null && typeof value === 'object' && !Array.isArray(value) ? Object.keys(value).sort().join(',') : '';
  if (keys !== 'bridge_url,key_seed,relay_id,relay_key' && keys !== 'bridge_url,budget_ms,key_seed,relay_id,relay_key') {
    throw new Error('input members');
  }
  const { bridge_url: bridgeUrl, budget_ms: rawBudgetMs, key_seed: keySeed, relay_id: relayId, relay_key: relayKey } = value;
  if (typeof bridgeUrl !== 'string' || !/^https:\/\/[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$/.test(bridgeUrl)) throw new Error('bridge_url');
  if (typeof keySeed !== 'string' || !/^[0-9a-f]{64}$/.test(keySeed)) throw new Error('key_seed');
  if (typeof relayId !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(relayId)) throw new Error('relay_id');
  if (typeof relayKey !== 'string' || !/^[0-9a-f]{64}$/.test(relayKey)) throw new Error('relay_key');
  let budgetMs = DEFAULT_ATTEMPT_BUDGET_MS;
  if (rawBudgetMs !== undefined) {
    if (typeof rawBudgetMs !== 'number' || !Number.isSafeInteger(rawBudgetMs) || rawBudgetMs < 1 || rawBudgetMs > MAX_ATTEMPT_BUDGET_MS) {
      throw new Error('budget_ms');
    }
    budgetMs = rawBudgetMs;
  }
  return { bridgeUrl, keySeed: Uint8Array.from(Buffer.from(keySeed, 'hex')), relayId, relayKey, budgetMs };
}

/** One POST of the guest agent's prpc on its unix socket (dstack v0.6.1: v0 at /, v1 at /v1), its JSON answer. */
function guest(socketPath, path, body, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason instanceof Error ? signal.reason : new BootBoxBudgetError(0, 0));
      return;
    }
    const text = JSON.stringify(body);
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      fn(value);
    };
    const onAbort = () => {
      const reason = signal?.reason instanceof Error ? signal.reason : new BootBoxBudgetError(0, 0);
      request.destroy(reason);
      finish(reject, reason);
    };
    const request = httpRequest({
      socketPath,
      path,
      method: 'POST',
      headers: { host: 'localhost', 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) },
      timeout: Math.max(1, Math.min(GUEST_TIMEOUT_MS, timeoutMs)),
    }, response => {
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 4 * 1024 * 1024) request.destroy(new Error(`${path} answered too much`));
        else chunks.push(chunk);
      });
      response.on('end', () => {
        if (response.statusCode !== 200) return finish(reject, new Error(`${path} answered ${response.statusCode}`));
        try {
          finish(resolve, JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch {
          finish(reject, new Error(`${path} did not answer JSON`));
        }
      });
      response.on('error', err => finish(reject, err));
    });
    signal?.addEventListener('abort', onAbort, { once: true });
    request.on('timeout', () => request.destroy(new Error(`${path} timed out`)));
    request.on('error', err => finish(reject, err));
    request.end(text);
  });
}

/** Write `text` to `dir/name` atomically and durably: unique O_EXCL temp file (0600), full write, fsync, rename, fsync of the directory. */
function writeDurable(dir, name, text) {
  const temporary = join(dir, `.${name}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  let fd = null;
  let renamed = false;
  try {
    fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    const bytes = Buffer.from(text, 'utf8');
    let at = 0;
    while (at < bytes.length) at += writeSync(fd, bytes, at, bytes.length - at);
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    renameSync(temporary, join(dir, name));
    renamed = true;
    const dirFd = openSync(dir, constants.O_RDONLY | (constants.O_DIRECTORY ?? 0));
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch (error) {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // already failing
      }
    }
    if (!renamed) {
      try {
        rmSync(temporary, { force: true });
      } catch {
        // already failing
      }
    }
    throw error;
  }
}

/** Remove leftover `.<boot-box-file>.<pid>.<12hex>.tmp` files from an earlier crashed write; live files stay untouched. */
function cleanStaleTempFiles(dir) {
  let dirStat;
  try {
    dirStat = lstatSync(dir);
  } catch {
    return;
  }
  if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) return;
  let names;
  try {
    names = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of names) {
    if (!STALE_TEMP_FORM.test(name)) continue;
    const path = join(dir, name);
    try {
      const stat = lstatSync(path);
      if (stat.isFile()) unlinkSync(path);
    } catch {
      // Best-effort cleanup of stale temp files at startup.
    }
  }
}

/**
 * Read a boot-box state file with O_NOFOLLOW | O_NONBLOCK and a strict fail-closed length cap (U-115).
 * Returns null only on ENOENT; oversized files, symlinks, and non-regular files (including FIFOs) throw
 * BootBoxFault immediately rather than blocking or silently falling back to an empty/zero state.
 */
function readSmall(dir, name) {
  if (!NAMES.has(name)) throw new Error('not a boot box file');
  const maxBytes = name === 'boot.v1.seen' ? BOOT_BOX_SEEN_MAX_BYTES : BOOT_BOX_FILE_MAX_BYTES;
  const faultCode = name === 'boot.v1.seen' ? 'seen_invalid' : 'disk';
  const path = join(dir, name);
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    if (error && error.code === 'ENOENT') return null;
    if (error && error.code === 'ELOOP') throw new BootBoxFault(faultCode, 'symlink');
    throw error;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > maxBytes) throw new BootBoxFault(faultCode, 'oversized');
    const buf = Buffer.allocUnsafe(maxBytes + 1);
    let total = 0;
    while (total <= maxBytes) {
      const n = readSync(fd, buf, total, maxBytes + 1 - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total > maxBytes) throw new BootBoxFault(faultCode, 'oversized');
    return buf.subarray(0, total).toString('utf8');
  } finally {
    closeSync(fd);
  }
}

async function main() {
  const paths = args();
  const input = await readInput();
  const startedMs = performance.now();
  const deadlineMs = startedMs + input.budgetMs;
  const budgetAbort = new AbortController();
  const budgetTimer = setTimeout(() => {
    budgetAbort.abort(new BootBoxBudgetError(Math.ceil(performance.now() - startedMs), input.budgetMs));
  }, input.budgetMs);
  budgetTimer.unref?.();

  const remainingMs = () => {
    const left = Math.floor(deadlineMs - performance.now());
    if (left <= 0 || budgetAbort.signal.aborted) {
      throw new BootBoxBudgetError(Math.ceil(performance.now() - startedMs), input.budgetMs);
    }
    return left;
  };

  /** Bound every bridge HTTP call to both BRIDGE_TIMEOUT_MS and the attempt's remaining total budget. */
  const deadlineFetch = async (url, init = {}) => {
    const left = remainingMs();
    const callTimeoutMs = Math.max(1, Math.min(BRIDGE_TIMEOUT_MS, left));
    const controller = new AbortController();
    const onBudget = () => controller.abort(budgetAbort.signal.reason);
    const onCaller = () => controller.abort(init.signal?.reason);
    budgetAbort.signal.addEventListener('abort', onBudget, { once: true });
    init.signal?.addEventListener('abort', onCaller, { once: true });
    const timer = setTimeout(() => controller.abort(new Error('bridge call timed out')), callTimeoutMs);
    timer.unref?.();
    try {
      const response = await fetch(url, { ...init, signal: controller.signal });
      remainingMs();
      return response;
    } finally {
      clearTimeout(timer);
      budgetAbort.signal.removeEventListener('abort', onBudget);
      init.signal?.removeEventListener('abort', onCaller);
    }
  };

  try {
    cleanStaleTempFiles(paths.persist);
    const info = await guest(paths.socket, '/v1/Info', {}, remainingMs(), budgetAbort.signal);
    const appId = info?.app_id;
    if (typeof appId !== 'string' || !/^[0-9a-f]{40}$/.test(appId)) throw new BootBoxFault('guest_agent', 'no app id');
    const client = new StackConfigClient({
      baseUrl: input.bridgeUrl,
      keyId: await stackBridgeKeyIdOf(appId, input.keySeed),
      signingKey: input.keySeed,
      fetch: deadlineFetch,
      timeoutMs: Math.min(BRIDGE_TIMEOUT_MS, input.budgetMs),
    });
    const outcome = await openBootBox({
      relayId: input.relayId,
      relayKey: input.relayKey,
      appId,
      bridge: client,
      deadline: { now: () => performance.now(), deadlineMs, budgetMs: input.budgetMs },
      async getKey(path) {
        const answer = await guest(paths.socket, '/GetKey', { path, purpose: '' }, remainingMs(), budgetAbort.signal);
        const key = typeof answer?.key === 'string' && /^[0-9a-f]{64}$/.test(answer.key) ? answer.key : null;
        if (key === null) throw new Error('GetKey answered no 32-byte key');
        return Uint8Array.from(Buffer.from(key, 'hex'));
      },
      async quote(reportData) {
        const answer = await guest(paths.socket, '/GetQuote', { report_data: Buffer.from(reportData).toString('hex') }, remainingMs(), budgetAbort.signal);
        if (typeof answer?.quote !== 'string' || !/^([0-9a-f]{2})+$/.test(answer.quote) || typeof answer?.event_log !== 'string') {
          throw new Error('GetQuote answered no quote and event log');
        }
        return { quote: answer.quote, eventLog: answer.event_log };
      },
      readFile: async name => readSmall(paths.persist, name),
      writeFile: async (name, text) => {
        remainingMs();
        if (!NAMES.has(name) && !STAGED.test(name)) throw new Error('not a boot box file');
        writeDurable(paths.persist, name, text);
      },
    });
    remainingMs();
    if (outcome.kind === 'empty') {
      writeFileSync(join(paths.out, 'empty'), outcome.reason, { mode: 0o600, flag: 'wx' });
      say(`empty slot (${outcome.reason})`);
      return 0;
    }
    const { box } = outcome;
    const d = box.designation;
    // JCS of the designation (keys sorted; strings of checked forms, safe integers, null): what the relay signed after
    // the domain line, which pre-launch checks again with the guest's OpenSSL.
    const designation = `{"image":${JSON.stringify(d.image)},"issued_ms":${d.issuedMs},"previous":${JSON.stringify(d.previous)},"relay_id":${JSON.stringify(d.relayId)},"seq":${d.seq}}`;
    writeFileSync(join(paths.out, 'designation.json'), designation, { mode: 0o600, flag: 'wx' });
    writeFileSync(join(paths.out, 'designation.sig'), box.designationSig, { mode: 0o600, flag: 'wx' });
    writeFileSync(join(paths.out, 'login.json'), JSON.stringify({ password: box.registry.password, registry: box.registry.host, username: box.registry.username }), { mode: 0o600, flag: 'wx' });
    say(`boot box opened (version ${outcome.header.version}, designation ${d.seq})`);
    return 0;
  } finally {
    clearTimeout(budgetTimer);
  }
}

main().then(code => exit(code), error => {
  if (error instanceof BootBoxBudgetError) {
    say('boot box timed out');
    exit(EX_BUDGET);
  }
  if (error instanceof BootBoxUnavailable) {
    say(error.code === 'share_unavailable' ? 'share not available, retrying' : 'boot box copy not available, retrying');
    exit(EX_TEMPFAIL);
  }
  // The class of the failure and a closed code, never its message (a parse error's message may quote its input).
  if (error instanceof BootBoxFault) say(`failed (${error.code})`);
  else say(`failed (${error instanceof Error && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : 'error'}${typeof error?.code === 'string' && /^[a-z_]{1,40}$/i.test(error.code) ? ` ${error.code}` : ''})`);
  exit(1);
});
