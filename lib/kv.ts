import { Redis } from "@upstash/redis";
import type { LicenseRecord } from "./types.js";

function requiredEnv(name: string): string {
  const v = process.env[name];
  if (!v || !v.trim()) {
    throw new Error("Missing env");
  }
  return v.trim();
}

let redisInstance: Redis | null = null;

export function redis(): Redis {
  if (!redisInstance) {
    redisInstance = new Redis({
      url: requiredEnv("KV_REST_API_URL"),
      token: requiredEnv("KV_REST_API_TOKEN"),
    });
  }
  return redisInstance;
}

export function licenseKey(keyHash: string): string {
  return `license:${keyHash}`;
}

export function licenseByIdKey(licenseId: string): string {
  return `license_id:${licenseId}`;
}

export function tokenKey(jti: string): string {
  return `token:${jti}`;
}

export function rateKey(ip: string, minute: number): string {
  return `rate:${ip}:${minute}`;
}

export async function getLicenseByKeyHash(keyHash: string): Promise<LicenseRecord | null> {
  const v = await redis().get<LicenseRecord>(licenseKey(keyHash));
  return v ?? null;
}

export async function getLicenseById(licenseId: string): Promise<LicenseRecord | null> {
  const keyHash = await redis().get<string>(licenseByIdKey(licenseId));
  if (!keyHash) return null;
  return getLicenseByKeyHash(keyHash);
}

export async function putLicense(record: LicenseRecord): Promise<void> {
  await redis().set(licenseKey(record.keyHash), record);
  await redis().set(licenseByIdKey(record.licenseId), record.keyHash);
}
