import type { VercelRequest, VercelResponse } from "@vercel/node";
import { getLicenseById, putLicense } from "../lib/kv.js";
import { acquireLicenseLock, killAllSessionsForLicense, releaseLicenseLock } from "../lib/session.js";
import { requireAdmin } from "../lib/adminAuth.js";
import type { RevokeRequest, RevokeResponse } from "../lib/types.js";

export default async function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method !== "POST") {
    res.status(405).json({ ok: false, reason: "bad_request" });
    return;
  }
  if (!requireAdmin(req)) {
    res.status(401).json({ ok: false, reason: "unauthorized" });
    return;
  }

  let lockLicenseId = "";
  let lockToken = "";
  try {
    const body = (req.body || {}) as RevokeRequest;
    const licenseId = typeof body.licenseId === "string" ? body.licenseId.trim() : "";
    if (!licenseId) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }

    lockLicenseId = licenseId;
    const acquired = await acquireLicenseLock(lockLicenseId, 5);
    if (!acquired) {
      res.status(409).json({ ok: false, reason: "conflict" });
      return;
    }
    lockToken = acquired;

    const license = await getLicenseById(licenseId);
    if (!license) {
      // Do not reveal license existence.
      res.status(200).json({ ok: true });
      return;
    }

    license.banned = true;
    await putLicense(license);
    await killAllSessionsForLicense(licenseId);
    res.status(200).json({ ok: true });
  } catch {
    console.error("revoke failed");
    res.status(400).json({ ok: false, reason: "bad_request" });
  } finally {
    if (lockLicenseId && lockToken) {
      await releaseLicenseLock(lockLicenseId, lockToken).catch(() => undefined);
    }
  }
}
