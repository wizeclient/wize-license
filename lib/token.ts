import crypto from "node:crypto";

export type JwtPayload = {
  sub: string;
  hwidHash: string;
  exp: number; // seconds
  iat: number; // seconds
  jti: string;
};

function b64urlEncode(input: Buffer | string): string {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, "utf8");
  return buf.toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function b64urlDecode(input: string): Buffer {
  const pad = 4 - (input.length % 4 || 4);
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad === 4 ? 0 : pad);
  return Buffer.from(b64, "base64");
}

function getSecret(): Buffer {
  const hex = process.env.SERVER_SECRET;
  // Fail closed: require configured secret with at least 32 bytes.
  if (!hex || !/^[0-9a-fA-F]+$/.test(hex) || hex.length < 64 || hex.length % 2 !== 0) {
    throw new Error("Bad server secret");
  }
  return Buffer.from(hex, "hex");
}

export function sha256Hex(data: string): string {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

export function randomHex(bytes = 16): string {
  return crypto.randomBytes(bytes).toString("hex");
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  const aa = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (aa.length !== bb.length) {
    const dummy = Buffer.alloc(aa.length);
    crypto.timingSafeEqual(aa, dummy);
    return false;
  }
  return crypto.timingSafeEqual(aa, bb);
}

export function signJwt(payload: JwtPayload): string {
  const header = { alg: "HS256", typ: "JWT" };
  const h = b64urlEncode(JSON.stringify(header));
  const p = b64urlEncode(JSON.stringify(payload));
  const data = `${h}.${p}`;
  const sig = crypto.createHmac("sha256", getSecret()).update(data).digest();
  return `${data}.${b64urlEncode(sig)}`;
}

export function verifyJwt(token: string): JwtPayload | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [h, p, s] = parts;
    const data = `${h}.${p}`;
    const expected = crypto.createHmac("sha256", getSecret()).update(data).digest();
    const actual = b64urlDecode(s);
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;

    const header = JSON.parse(b64urlDecode(h).toString("utf8"));
    if (header.alg !== "HS256" || header.typ !== "JWT") return null;

    const payload = JSON.parse(b64urlDecode(p).toString("utf8")) as JwtPayload;
    if (!payload || typeof payload.sub !== "string" || typeof payload.hwidHash !== "string") return null;
    if (typeof payload.exp !== "number" || typeof payload.iat !== "number" || typeof payload.jti !== "string") return null;
    if (!/^[0-9a-f]{32}$/i.test(payload.jti)) return null;

    const now = Math.floor(Date.now() / 1000);
    if (payload.exp <= now) return null;
    if (payload.iat > now + 60) return null;
    return payload;
  } catch {
    return null;
  }
}

export function hashHwid(hwid: string): string {
  const salt = process.env.HWID_SALT;
  if (!salt || !/^[0-9a-fA-F]{32,}$/.test(salt)) {
    throw new Error("Bad HWID salt");
  }
  return sha256Hex(`${hwid}|${salt}`);
}

export function getBearer(reqHeader: string | string[] | undefined): string | null {
  const v = Array.isArray(reqHeader) ? reqHeader[0] : reqHeader;
  if (!v) return null;
  const m = v.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : null;
}
