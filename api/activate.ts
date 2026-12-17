import type { VercelRequest, VercelResponse } from "@vercel/node";
import { checkRateLimit, getClientIp } from "../lib/rateLimit.js";
import { getLicenseByKeyHash, putLicense } from "../lib/kv.js";
import { hashHwid, randomHex, sha256Hex, signJwt } from "../lib/token.js";
import {
  acquireLicenseLock,
  createSession,
  deleteSession,
  listSessionsForLicense,
  releaseLicenseLock,
} from "../lib/session.js";
import type { ActivateRequest, ActivateResponse } from "../lib/types.js";

const TOKEN_TTL_SECONDS = 86400;

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== "POST") {
    res.status(405).json({ ok: false, reason: "bad_request" });
    return;
  }

  const ip = getClientIp(req);
  const allowed = await checkRateLimit(ip, 10).catch(() => false);
  if (!allowed) {
    res.status(429).json({ ok: false, reason: "rate_limited" });
    return;
  }

  let lockLicenseId = "";
  let lockToken = "";
  try {
    const body = (req.body || {}) as ActivateRequest;
    const key = typeof body.key === "string" ? body.key.trim() : "";
    const hwid = typeof body.hwid === "string" ? body.hwid.trim() : "";
    const moduleName = typeof body.module === "string" ? body.module.trim() : "";

    if (!key || !hwid || !moduleName) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }

    const keyHash = sha256Hex(key);
    const license = await getLicenseByKeyHash(keyHash);
    if (!license) {
      res.status(401).json({ ok: false, reason: "invalid_key" });
      return;
    }

    if (license.banned) {
      res.status(403).json({ ok: false, reason: "banned" });
      return;
    }

    const now = Date.now();
    if (license.expires > 0 && now > license.expires) {
      res.status(403).json({ ok: false, reason: "expired" });
      return;
    }

    if (license.modules.length > 0 && !license.modules.includes(moduleName)) {
      res.status(403).json({ ok: false, reason: "module_not_allowed" });
      return;
    }

    let hwidHash: string;
    try {
      hwidHash = hashHwid(hwid);
    } catch {
      console.error("activate: hwid hash failed");
      res.status(500).json({ ok: false, reason: "server_error" });
      return;
    }

    lockLicenseId = license.licenseId;
    const acquired = await acquireLicenseLock(lockLicenseId, 5);
    if (!acquired) {
      res.status(409).json({ ok: false, reason: "conflict" });
      return;
    }
    lockToken = acquired;

    const lockedLicense = await getLicenseByKeyHash(keyHash);
    if (!lockedLicense) {
      res.status(401).json({ ok: false, reason: "invalid_key" });
      return;
    }
    if (lockedLicense.banned) {
      res.status(403).json({ ok: false, reason: "banned" });
      return;
    }
    if (lockedLicense.expires > 0 && Date.now() > lockedLicense.expires) {
      res.status(403).json({ ok: false, reason: "expired" });
      return;
    }
    if (lockedLicense.modules.length > 0 && !lockedLicense.modules.includes(moduleName)) {
      res.status(403).json({ ok: false, reason: "module_not_allowed" });
      return;
    }

    if (!lockedLicense.hwidHash) {
      lockedLicense.hwidHash = hwidHash;
      await putLicense(lockedLicense);
    } else if (lockedLicense.hwidHash !== hwidHash) {
      res.status(403).json({ ok: false, reason: "hwid_mismatch" });
      return;
    }

    const maxSessionsRaw = (lockedLicense as any).maxSessions;
    const maxSessions = typeof maxSessionsRaw === "number" && Number.isFinite(maxSessionsRaw)
      ? Math.floor(maxSessionsRaw)
      : 1;
    if (maxSessions > 0) {
      const existing = await listSessionsForLicense(lockedLicense.licenseId);
      while (existing.length >= maxSessions) {
        const oldest = existing.sort((a, b) => (a.lastSeen || 0) - (b.lastSeen || 0))[0];
        if (!oldest) break;
        await deleteSession(oldest.jti);
        const idx = existing.findIndex((s) => s.jti === oldest.jti);
        if (idx >= 0) {
          existing.splice(idx, 1);
        } else {
          existing.shift();
        }
      }
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const licExpSec = lockedLicense.expires > 0 ? Math.floor(lockedLicense.expires / 1000) : nowSec + TOKEN_TTL_SECONDS;
    const exp = Math.min(licExpSec, nowSec + TOKEN_TTL_SECONDS);
    if (exp <= nowSec) {
      res.status(403).json({ ok: false, reason: "expired" });
      return;
    }

    const jti = randomHex(16);
    const token = signJwt({
      sub: lockedLicense.licenseId,
      hwidHash,
      exp,
      iat: nowSec,
      jti,
    });

    await createSession(
      {
        jti,
        licenseId: lockedLicense.licenseId,
        hwidHash,
        ip,
        lastSeen: Date.now(),
        exp,
        active: true,
        module: moduleName,
      },
      exp - nowSec,
    );

    res.status(200).json({ ok: true, token, expires: exp * 1000 });
  } catch {
    console.error("activate failed");
    res.status(400).json({ ok: false, reason: "bad_request" });
  } finally {
    if (lockLicenseId && lockToken) {
      await releaseLicenseLock(lockLicenseId, lockToken).catch(() => undefined);
    }
  }
}
