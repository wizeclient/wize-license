import type { VercelRequest, VercelResponse } from "@vercel/node";
import { requireAdmin } from "../../lib/adminAuth.js";
import { deleteSession, getSession, killAllSessionsForLicense } from "../../lib/session.js";
import { getLicenseById } from "../../lib/kv.js";

type Body = { jti?: string; licenseId?: string };

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== "POST") {
    res.status(405).json({ ok: false, reason: "bad_request" });
    return;
  }
  if (!requireAdmin(req)) {
    res.status(401).json({ ok: false, reason: "unauthorized" });
    return;
  }

  try {
    const body = (req.body || {}) as Body;
    const jti = typeof body.jti === "string" ? body.jti.trim() : "";
    const licenseId = typeof body.licenseId === "string" ? body.licenseId.trim() : "";

    if (!jti && !licenseId) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }

    if (licenseId) {
      const license = await getLicenseById(licenseId);
      if (!license) {
        res.status(400).json({ ok: false, reason: "bad_request" });
        return;
      }
    }

    if (jti && licenseId) {
      const session = await getSession(jti);
      if (session && session.licenseId !== licenseId) {
        res.status(400).json({ ok: false, reason: "bad_request" });
        return;
      }
    }

    if (licenseId) {
      await killAllSessionsForLicense(licenseId);
    } else if (jti) {
      await deleteSession(jti);
    }

    res.status(200).json({ ok: true });
  } catch {
    console.error("admin/kill-session failed");
    res.status(400).json({ ok: false, reason: "bad_request" });
  }
}
