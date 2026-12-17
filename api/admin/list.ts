import type { VercelRequest, VercelResponse } from "@vercel/node";
import { requireAdmin } from "../../lib/adminAuth.js";
import { redis } from "../../lib/kv.js";
import { scanAllKeys, listSessionsForLicense } from "../../lib/session.js";
import type { LicenseRecord } from "../../lib/types.js";

function mask(value: string): string {
  if (!value) return "";
  if (value.length <= 12) return value;
  return value.slice(0, 8) + "...";
}

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== "GET") {
    res.status(405).json({ ok: false, reason: "bad_request" });
    return;
  }
  if (!requireAdmin(req)) {
    res.status(401).json({ ok: false, reason: "unauthorized" });
    return;
  }

  try {
    const scan = await scanAllKeys("license:*", 200, 50);
    const licenses: any[] = [];
    const sessions: any[] = [];

    for (const k of scan.keys) {
      if (k.startsWith("license_id:")) continue;
      const lic = await redis().get<LicenseRecord>(k);
      if (!lic) continue;
      const licSessions = await listSessionsForLicense(lic.licenseId);
      licenses.push({
        licenseId: lic.licenseId,
        keyHash: mask(lic.keyHash),
        hwidHash: lic.hwidHash ? mask(lic.hwidHash) : "",
        expires: lic.expires,
        modules: lic.modules,
        banned: lic.banned,
        createdAt: lic.createdAt,
        maxSessions: typeof (lic as any).maxSessions === "number" ? (lic as any).maxSessions : null,
        activeSessions: licSessions.length,
      });
      for (const s of licSessions) {
        sessions.push({
          jti: s.jti,
          licenseId: s.licenseId,
          hwidHash: s.hwidHash ? mask(s.hwidHash) : "",
          ip: s.ip,
          lastSeen: s.lastSeen,
          exp: s.exp,
          active: s.active,
          module: s.module || "",
        });
      }
    }

    licenses.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    sessions.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));

    res.status(200).json({ ok: true, licenses, sessions, truncated: scan.truncated });
  } catch {
    console.error("admin/list failed");
    res.status(500).json({ ok: false, reason: "error" });
  }
}
