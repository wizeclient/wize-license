import type { VercelRequest } from "@vercel/node";
import { redis, rateKey } from "./kv.js";

export function getClientIp(req: VercelRequest): string {
  const realIp = req.headers["x-real-ip"];
  const real = Array.isArray(realIp) ? realIp[0] : realIp;
  if (typeof real === "string" && real.trim().length > 0) {
    return real.trim();
  }

  const vercelFwd = req.headers["x-vercel-forwarded-for"];
  const vf = Array.isArray(vercelFwd) ? vercelFwd[0] : vercelFwd;
  if (typeof vf === "string" && vf.trim().length > 0) {
    const first = vf.split(",")[0].trim();
    if (first) return first;
  }

  const xf = req.headers["x-forwarded-for"];
  const forwarded = Array.isArray(xf) ? xf[0] : xf;
  if (typeof forwarded === "string" && forwarded.trim().length > 0) {
    // Use rightmost IP to reduce spoofing risk when multiple proxies are present.
    const parts = forwarded.split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length > 0) return parts[parts.length - 1];
  }

  const remote = req.socket?.remoteAddress;
  if (typeof remote === "string" && remote.trim().length > 0) {
    return remote.trim();
  }

  return "unknown";
}

export async function checkRateLimit(ip: string, limitPerMinute = 10): Promise<boolean> {
  const safeIp = ip && ip.trim() && ip !== "unknown" ? ip.trim() : "unknown";
  const minute = Math.floor(Date.now() / 60000);
  const key = rateKey(safeIp, minute);
  const count = await redis().incr(key);
  if (typeof count !== "number" || !Number.isFinite(count)) {
    // Fail closed on unexpected counter result.
    return false;
  }
  if (count === 1) {
    await redis().expire(key, 70);
  }
  return count <= limitPerMinute;
}
