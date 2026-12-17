export type LicenseRecord = {
  licenseId: string;
  keyHash: string;
  hwidHash: string; // "" means not bound yet
  expires: number; // epoch ms
  modules: string[];
  banned: boolean;
  createdAt: number;
  maxSessions?: number;
};

export type ActivateRequest = {
  key?: string;
  hwid?: string;
  module?: string;
};

export type ActivateResponse =
  | { ok: true; token: string; expires: number }
  | { ok: false; reason: "invalid_key" | "hwid_mismatch" | "expired" | "banned" | "bad_request" | "rate_limited" | "module_not_allowed" | "server_error" | "conflict" };

export type HeartbeatResponse =
  | { ok: true; expires: number }
  | { ok: false; reason: "unauthorized" | "banned" | "expired" | "rate_limited" | "reactivation_required" };

export type RevokeRequest = {
  licenseId?: string;
};

export type RevokeResponse =
  | { ok: true }
  | { ok: false; reason: "bad_request" | "unauthorized" | "conflict" };
