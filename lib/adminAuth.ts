import crypto from "node:crypto";
import type { VercelRequest } from "@vercel/node";

export function requireAdmin(req: VercelRequest): boolean {
  const admin = process.env.ADMIN_KEY;
  const header = req.headers["x-admin-key"];
  const providedRaw = Array.isArray(header) ? header[0] : header;
  const provided = typeof providedRaw === "string" ? providedRaw.trim() : "";

  // Fail closed when admin key is missing or too short.
  if (!admin || admin.length < 32) return false;
  if (!provided) return false;

  const a = Buffer.from(admin, "utf8");
  const b = Buffer.from(provided, "utf8");
  if (a.length !== b.length) {
    // Constant-time compare against dummy to reduce length timing leak.
    const dummy = Buffer.alloc(a.length);
    crypto.timingSafeEqual(a, dummy);
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}
