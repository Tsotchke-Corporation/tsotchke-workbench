// Loopback qveil-ui control plane client + `.qveil` Virtual DNS table state model.
// Enforces strict loopback URLs (127.0.0.1 / ::1 / localhost) and X-QVeil-Token CSRF auth.

import { isLoopbackHost } from "./irc_client.ts";

export type HopMode = "2-hop" | "3-hop";

export interface QVeilRelayEndpoint {
  address?: string;
  addr?: string;
  jurisdiction?: string;
  asn?: number;
}

export interface QVeilStatus {
  connected: boolean;
  mode: string;
  protocol: string;
  socks5: string;
  dnsStub: string;
  dnsQueriesProtected: number;
  spqrRekeys: number;
  uptimeSeconds: number;
  hopMode: HopMode;
  guard: QVeilRelayEndpoint;
  middle?: QVeilRelayEndpoint;
  exit: QVeilRelayEndpoint;
  l3TunActive?: boolean;
  udpFastPathActive?: boolean;
}

export interface QVeilConnectRequest {
  mode: "auto" | "direct" | "stealth";
  issuerUrl?: string;
  authorityId?: string;
  preferGuard?: string;
  preferExit?: string;
  guardAddr?: string;
  middleAddr?: string;
  exitAddr?: string;
  socksListen?: string;
  dnsListen?: string;
  dnsUpstream?: string;
  padCells?: boolean;
  pureNonLattice?: boolean;
  daitaMs?: number;
  fullL3Tun?: boolean;
}

export interface ByoServerProfile {
  name: string;
  guardAddr: string;
  middleAddr?: string;
  exitAddr: string;
  padCells?: boolean;
  pureNonLattice?: boolean;
}

export interface QVeilRelayDescriptor {
  role: string;
  addr: string;
  jurisdiction: string;
  asn: number;
  idHex?: string;
}

export interface VirtualDnsEntry {
  domain: string;
  virtualIp: string;
  lastUsed: string;
}

const QVEIL_DOMAIN_RE = /^[0-9a-f]{64}\.qveil$/;

export function isValidQVeilDomain(domain: string): boolean {
  const normalized = domain.trim().toLowerCase().replace(/\.$/, "");
  return QVEIL_DOMAIN_RE.test(normalized);
}

export function isVirtualQVeilIp(ip: string): boolean {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (nums[0] !== 10 || nums[1] !== 88) return false;
  if (nums[2] < 64 || nums[2] > 127) return false;
  if (nums[2] === 64 && nums[3] === 0) return false;
  if (nums[2] === 127 && nums[3] === 255) return false;
  return true;
}

export function validateLoopbackApiUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`FAIL-CLOSED: invalid qveil-ui API URL ${JSON.stringify(rawUrl)}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`FAIL-CLOSED: unsupported API URL scheme ${parsed.protocol}`);
  }
  if (!isLoopbackHost(parsed.hostname)) {
    throw new Error(`FAIL-CLOSED: qveil-ui control API must be loopback-only (got ${parsed.hostname})`);
  }
  return parsed.origin;
}

export class VirtualDnsTable {
  private readonly byDomain = new Map<string, VirtualDnsEntry>();
  private readonly byIp = new Map<string, VirtualDnsEntry>();

  upsert(domain: string, virtualIp: string, lastUsed = new Date().toISOString()): VirtualDnsEntry {
    const canonDomain = domain.trim().toLowerCase().replace(/\.$/, "");
    const cleanIp = virtualIp.trim();
    if (!isValidQVeilDomain(canonDomain)) {
      throw new Error(`Invalid .qveil domain: ${domain}`);
    }
    if (!isVirtualQVeilIp(cleanIp)) {
      throw new Error(`Virtual IP ${virtualIp} is outside 10.88.64.1-10.88.127.254`);
    }

    const prevDomain = this.byDomain.get(canonDomain);
    if (prevDomain && prevDomain.virtualIp !== cleanIp) {
      this.byIp.delete(prevDomain.virtualIp);
    }
    const prevIp = this.byIp.get(cleanIp);
    if (prevIp && prevIp.domain !== canonDomain) {
      this.byDomain.delete(prevIp.domain);
    }

    const entry: VirtualDnsEntry = {
      domain: canonDomain,
      virtualIp: cleanIp,
      lastUsed,
    };
    this.byDomain.set(canonDomain, entry);
    this.byIp.set(cleanIp, entry);
    return entry;
  }

  lookupByIp(ip: string): VirtualDnsEntry | undefined {
    return this.byIp.get(ip.trim());
  }

  lookupByDomain(domain: string): VirtualDnsEntry | undefined {
    return this.byDomain.get(domain.trim().toLowerCase().replace(/\.$/, ""));
  }

  list(): VirtualDnsEntry[] {
    return Array.from(this.byDomain.values()).sort((a, b) => a.virtualIp.localeCompare(b.virtualIp));
  }

  syncEntries(entries: VirtualDnsEntry[]): number {
    let added = 0;
    for (const e of entries) {
      if (isValidQVeilDomain(e.domain) && isVirtualQVeilIp(e.virtualIp)) {
        this.upsert(e.domain, e.virtualIp, e.lastUsed || new Date().toISOString());
        added++;
      }
    }
    return added;
  }
}

export interface QVeilControlClientOptions {
  baseUrl?: string;
  authToken?: string;
  fetchImpl?: typeof fetch;
}

export class QVeilControlClient {
  public readonly baseUrl: string;
  private authToken: string;
  private readonly fetchImpl: typeof fetch;
  public readonly vdns = new VirtualDnsTable();
  public readonly byoProfiles: ByoServerProfile[] = [];

  constructor(options: QVeilControlClientOptions = {}) {
    this.baseUrl = validateLoopbackApiUrl(options.baseUrl ?? "http://127.0.0.1:8787");
    this.authToken = (options.authToken ?? "").trim();
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  setAuthToken(token: string): void {
    this.authToken = token.trim();
  }

  addByoProfile(profile: ByoServerProfile): void {
    if (!profile.guardAddr.trim() || !profile.exitAddr.trim()) {
      throw new Error("BYO server profile requires guardAddr and exitAddr");
    }
    const idx = this.byoProfiles.findIndex((p) => p.name.toLowerCase() === profile.name.toLowerCase());
    if (idx >= 0) {
      this.byoProfiles[idx] = profile;
    } else {
      this.byoProfiles.push(profile);
    }
  }

  buildConnectRequestForHopMode(
    hopMode: HopMode,
    opts: {
      guardAddr: string;
      middleAddr?: string;
      exitAddr: string;
      socksListen?: string;
      dnsListen?: string;
      padCells?: boolean;
      pureNonLattice?: boolean;
    },
  ): QVeilConnectRequest {
    if (hopMode === "3-hop" && !opts.middleAddr?.trim()) {
      throw new Error("3-hop onion mode requires a middleAddr relay");
    }
    return {
      mode: "direct",
      guardAddr: opts.guardAddr.trim(),
      middleAddr: hopMode === "3-hop" ? opts.middleAddr?.trim() : "",
      exitAddr: opts.exitAddr.trim(),
      socksListen: opts.socksListen ?? "127.0.0.1:1080",
      dnsListen: opts.dnsListen ?? "127.0.0.1:5353",
      padCells: opts.padCells ?? true,
      pureNonLattice: opts.pureNonLattice ?? false,
    };
  }

  buildByoConnectRequest(profile: ByoServerProfile): QVeilConnectRequest {
    const hopMode: HopMode = profile.middleAddr?.trim() ? "3-hop" : "2-hop";
    return this.buildConnectRequestForHopMode(hopMode, {
      guardAddr: profile.guardAddr,
      middleAddr: profile.middleAddr,
      exitAddr: profile.exitAddr,
      padCells: profile.padCells ?? true,
      pureNonLattice: profile.pureNonLattice ?? false,
    });
  }

  async getStatus(): Promise<QVeilStatus> {
    const resp = await this.fetchImpl(`${this.baseUrl}/api/status`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    if (!resp.ok) {
      throw new Error(`GET /api/status failed (${resp.status})`);
    }
    const raw = (await resp.json()) as Record<string, unknown>;
    const guard = (raw.guard as QVeilRelayEndpoint | undefined) ?? {};
    const middle = raw.middle as QVeilRelayEndpoint | undefined;
    const exit = (raw.exit as QVeilRelayEndpoint | undefined) ?? {};
    const hasMiddle = Boolean(middle && (middle.addr || middle.address));

    return {
      connected: Boolean(raw.connected),
      mode: typeof raw.mode === "string" ? raw.mode : "disconnected",
      protocol: typeof raw.protocol === "string" ? raw.protocol : "QIP-01/QVEIL-GO-V1",
      socks5: typeof raw.socks5 === "string" ? raw.socks5 : "",
      dnsStub: typeof raw.dnsStub === "string" ? raw.dnsStub : "",
      dnsQueriesProtected: Number(raw.dnsQueriesProtected ?? 0),
      spqrRekeys: Number(raw.spqrRekeys ?? 0),
      uptimeSeconds: Number(raw.uptimeSeconds ?? 0),
      hopMode: hasMiddle ? "3-hop" : "2-hop",
      guard,
      middle,
      exit,
      l3TunActive: Boolean(raw.l3TunActive),
      udpFastPathActive: Boolean(raw.udpFastPathActive),
    };
  }

  async connect(req: QVeilConnectRequest): Promise<void> {
    await this.postMutating("/api/connect", req);
  }

  async connectByo(profile: ByoServerProfile): Promise<void> {
    const req = this.buildByoConnectRequest(profile);
    await this.connect(req);
  }

  async disconnect(): Promise<void> {
    await this.postMutating("/api/disconnect", {});
  }

  async rekey(): Promise<void> {
    await this.postMutating("/api/rekey", {});
  }

  async getRelays(): Promise<QVeilRelayDescriptor[]> {
    const resp = await this.fetchImpl(`${this.baseUrl}/api/directory/relays`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    if (!resp.ok) {
      throw new Error(`GET /api/directory/relays failed (${resp.status})`);
    }
    const raw = (await resp.json()) as { relays?: QVeilRelayDescriptor[] } | QVeilRelayDescriptor[];
    return Array.isArray(raw) ? raw : raw.relays ?? [];
  }

  private async postMutating(path: string, body: unknown): Promise<void> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (this.authToken) {
      headers["X-QVeil-Token"] = this.authToken;
    }
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      const detail = await resp.text().catch(() => "");
      throw new Error(`POST ${path} failed (${resp.status}): ${detail.trim()}`);
    }
  }
}
