import type { VercelRequest, VercelResponse } from "@vercel/node";
import crypto from "node:crypto";
import { requireAdmin } from "../../lib/adminAuth.js";
import { putLicense } from "../../lib/kv.js";
import { hashHwid, randomHex, sha256Hex } from "../../lib/token.js";
import type { LicenseRecord } from "../../lib/types.js";

type CreateBody = {
  module?: string;
  expires?: number;
  hwid?: string;
  maxSessions?: number;
};

const MAX_EXPIRES_MS = 10 * 365 * 24 * 60 * 60 * 1000;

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
    const body = (req.body || {}) as CreateBody;
    const moduleName = typeof body.module === "string" ? body.module.trim() : "";

    if (typeof body.expires !== "number" || !Number.isFinite(body.expires)) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }
    const expires = body.expires;

    if (body.maxSessions !== undefined && (typeof body.maxSessions !== "number" || !Number.isFinite(body.maxSessions))) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }
    const maxSessions = body.maxSessions === undefined ? 1 : Math.floor(body.maxSessions);

    const hwid = typeof body.hwid === "string" ? body.hwid.trim() : "";

    if (!moduleName) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }
    if (expires <= Date.now()) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }
    if (expires > Date.now() + MAX_EXPIRES_MS) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }
    if (maxSessions < 1 || maxSessions > 100) {
      res.status(400).json({ ok: false, reason: "bad_request" });
      return;
    }

    const licenseId = crypto.randomUUID();
    const key = randomHex(32);
    const keyHash = sha256Hex(key);
    let hwidHash = "";
    if (hwid) {
      try {
        hwidHash = hashHwid(hwid);
      } catch {
        console.error("admin/create: hwid hash failed");
        res.status(500).json({ ok: false, reason: "server_error" });
        return;
      }
    }

    const record: LicenseRecord & { maxSessions: number } = {
      licenseId,
      keyHash,
      hwidHash,
      expires,
      modules: [moduleName],
      banned: false,
      createdAt: Date.now(),
      maxSessions,
    };

    await putLicense(record as LicenseRecord);

    res.status(200).json({
      ok: true,
      licenseId,
      key,
      expires,
      modules: record.modules,
      maxSessions: record.maxSessions,
    });
  } catch {
    console.error("admin/create failed");
    res.status(400).json({ ok: false, reason: "bad_request" });
  }
}
