import type { VercelRequest, VercelResponse } from "@vercel/node";
import { checkRateLimit, getClientIp } from "../lib/rateLimit.js";
import { getBearer, timingSafeEqualStr, verifyJwt } from "../lib/token.js";
import { getLicenseById } from "../lib/kv.js";
import { getSession, touchSession } from "../lib/session.js";
import type { HeartbeatResponse } from "../lib/types.js";

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== "POST") {
    res.status(405).json({ ok: false, reason: "unauthorized" });
    return;
  }

  const ip = getClientIp(req);
  const allowed = await checkRateLimit(ip, 10).catch(() => false);
  if (!allowed) {
    res.status(429).json({ ok: false, reason: "rate_limited" });
    return;
  }

  try {
    const token = getBearer(req.headers.authorization);
    if (!token) {
      res.status(401).json({ ok: false, reason: "unauthorized" });
      return;
    }

    const payload = verifyJwt(token);
    if (!payload) {
      res.status(401).json({ ok: false, reason: "unauthorized" });
      return;
    }

    if (!payload.hwidHash) {
      res.status(401).json({ ok: false, reason: "unauthorized" });
      return;
    }

    const session = await getSession(payload.jti);
    if (!session) {
      res.status(401).json({ ok: false, reason: "unauthorized" });
      return;
    }
    if (!session.active) {
      res.status(401).json({ ok: false, reason: "unauthorized" });
      return;
    }
    if (session.licenseId !== payload.sub) {
      res.status(401).json({ ok: false, reason: "unauthorized" });
      return;
    }

    const license = await getLicenseById(payload.sub);
    if (!license) {
      res.status(401).json({ ok: false, reason: "unauthorized" });
      return;
    }
    if (license.banned) {
      res.status(403).json({ ok: false, reason: "banned" });
      return;
    }
    if (license.expires > 0 && Date.now() > license.expires) {
      res.status(403).json({ ok: false, reason: "expired" });
      return;
    }
    if (license.hwidHash && !timingSafeEqualStr(license.hwidHash, payload.hwidHash)) {
      res.status(401).json({ ok: false, reason: "unauthorized" });
      return;
    }

    // Force re-activation for legacy sessions without module binding.
    if (!session.module) {
      res.status(401).json({ ok: false, reason: "reactivation_required" });
      return;
    }
    if (license.modules.length > 0 && !license.modules.includes(session.module)) {
      res.status(403).json({ ok: false, reason: "unauthorized" });
      return;
    }

    await touchSession(payload.jti, ip);
    res.status(200).json({ ok: true, expires: payload.exp * 1000 });
  } catch {
    console.error("heartbeat failed");
    res.status(401).json({ ok: false, reason: "unauthorized" });
  }
}
