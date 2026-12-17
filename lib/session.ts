import { redis } from "./kv.js";
import { randomHex } from "./token.js";

export type SessionRecord = {
  jti: string;
  licenseId: string;
  hwidHash: string;
  ip: string;
  lastSeen: number;
  exp: number; // epoch seconds
  active: boolean;
  module: string;
};

export function sessionKey(jti: string): string {
  return `session:${jti}`;
}

export function licenseSessionsKey(licenseId: string): string {
  return `license_sessions:${licenseId}`;
}

function licenseLockKey(licenseId: string): string {
  return `lock:license:${licenseId}`;
}

export async function acquireLicenseLock(licenseId: string, ttlSeconds = 5): Promise<string | null> {
  const token = randomHex(16);
  const res = await redis().set(licenseLockKey(licenseId), token, { nx: true, ex: Math.max(1, ttlSeconds) });
  return res === "OK" ? token : null;
}

export async function releaseLicenseLock(licenseId: string, token: string): Promise<void> {
  // Atomic compare-and-delete to avoid releasing another worker's lock.
  await redis().eval(
    "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
    [licenseLockKey(licenseId)],
    [token],
  );
}

export async function createSession(record: SessionRecord, ttlSeconds: number): Promise<void> {
  const ttl = Math.max(1, ttlSeconds);
  await redis().set(sessionKey(record.jti), record, { ex: ttl });
  await redis().sadd(licenseSessionsKey(record.licenseId), record.jti);
  // No TTL on license_sessions: session records have TTL and stale ids are cleaned on access/kill.
}

export async function getSession(jti: string): Promise<SessionRecord | null> {
  const v = await redis().get<SessionRecord>(sessionKey(jti));
  return v ?? null;
}

export async function touchSession(jti: string, ip: string): Promise<SessionRecord | null> {
  const session = await getSession(jti);
  if (!session) return null;
  session.lastSeen = Date.now();
  session.ip = ip || session.ip;
  session.active = true;
  const ttl = Math.max(1, session.exp - Math.floor(Date.now() / 1000));
  await redis().set(sessionKey(jti), session, { ex: ttl });
  return session;
}

export async function deleteSession(jti: string): Promise<void> {
  const session = await getSession(jti);
  if (session) {
    await redis().srem(licenseSessionsKey(session.licenseId), jti);
  }
  await redis().del(sessionKey(jti));
}

export async function listSessionsForLicense(licenseId: string): Promise<SessionRecord[]> {
  const jtIs = await redis().smembers<string[]>(licenseSessionsKey(licenseId));
  const out: SessionRecord[] = [];
  for (const jti of jtIs || []) {
    const s = await getSession(jti);
    if (s) {
      out.push(s);
    } else {
      await redis().srem(licenseSessionsKey(licenseId), jti);
    }
  }
  return out;
}

export async function killAllSessionsForLicense(licenseId: string): Promise<void> {
  const jtIs = await redis().smembers<string[]>(licenseSessionsKey(licenseId));
  for (const jti of jtIs || []) {
    await redis().del(sessionKey(jti));
  }
  await redis().del(licenseSessionsKey(licenseId));
}

export async function scanAllKeys(
  pattern: string,
  count = 100,
  maxIterations = 20,
): Promise<{ keys: string[]; truncated: boolean }> {
  const out: string[] = [];
  let cursor: string | number = 0;
  let iterations = 0;
  do {
    const res: any = await redis().scan(cursor as any, { match: pattern, count });
    iterations++;
    if (Array.isArray(res)) {
      cursor = res[0];
      const keys = res[1] || [];
      for (const k of keys) out.push(String(k));
    } else if (res && typeof res === "object") {
      cursor = res.cursor ?? 0;
      const keys = res.keys || [];
      for (const k of keys) out.push(String(k));
    } else {
      break;
    }
    if (iterations >= maxIterations) {
      return { keys: out, truncated: String(cursor) !== "0" };
    }
  } while (String(cursor) !== "0");
  return { keys: out, truncated: false };
}
