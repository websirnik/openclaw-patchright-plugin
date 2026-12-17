/**
 * Network policy and the per-browser egress proxy.
 *
 * Every stealth Chrome is launched with this proxy as its only route out (Patchright adds
 * `<-loopback>`, so even loopback goes through it). The proxy is the security boundary: it
 * resolves each destination itself, checks every address against the policy, and connects to an
 * address it checked, so a later DNS answer (rebinding) cannot move an approved connection. It
 * covers everything Chrome sends through a proxy: HTTP, HTTPS, WebSockets, redirects, preconnects
 * and service-worker traffic. When the session has its own upstream proxy (a residential proxy,
 * say), the policy is applied here first and the connection is then tunnelled through it to the
 * checked address, so the upstream never resolves a name. Only upstreams the operator lists in
 * remoteDnsProxies receive the hostname instead. Names for proxied connections are resolved with
 * DNS-over-HTTPS through the same upstream, so lookups leave from the proxy's exit, not the gateway.
 */
import { Agent, createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import { BlockList, connect as netConnect, isIP, type Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { connect as http2Connect, type ClientHttp2Session } from "node:http2";
import { lookup } from "node:dns/promises";
import type { Duplex } from "node:stream";

export type NetSettings = {
  allowPrivate: boolean;
  allowHosts: readonly string[];
  /** Upstream proxies ("host" or "host:port") that may resolve destination names themselves. */
  remoteDnsProxies?: readonly string[];
  /** Resolve names for proxied connections with DNS-over-HTTPS through the upstream (default true). */
  dnsOverProxy?: boolean;
};
export type Resolver = (host: string) => Promise<string[]>;
export type Dialer = (address: string, port: number) => Promise<Socket>;

const OPEN_NET: NetSettings = { allowPrivate: true, allowHosts: [] };
const CONNECT_TIMEOUT_MS = 10_000;
const HANDSHAKE_TIMEOUT_MS = 30_000;

// ----- address policy -----
const BLOCKED_NETS = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  BLOCKED_NETS.addSubnet(net, prefix, "ipv4");
}
for (const [net, prefix] of [
  ["::", 96], // unspecified, loopback, IPv4-compatible
  ["64:ff9b:1::", 48], // local-use NAT64
  ["100::", 64], // discard
  ["2001:db8::", 32], // documentation
  ["fc00::", 7], // unique local
  ["fe80::", 10], // link-local
  ["fec0::", 10], // site-local (deprecated)
  ["ff00::", 8], // multicast
] as const) {
  BLOCKED_NETS.addSubnet(net, prefix, "ipv6");
}

function ipv6Groups(address: string): number[] | null {
  let a = address.toLowerCase();
  const dotted = a.match(/^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (dotted) {
    const [b0, b1, b2, b3] = dotted.slice(2).map(Number);
    a = `${dotted[1]}${((b0 << 8) | b1).toString(16)}:${((b2 << 8) | b3).toString(16)}`;
  }
  const halves = a.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const groups = halves.length === 2 ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}

const v4From = (hi: number, lo: number) => [hi >> 8, hi & 255, lo >> 8, lo & 255].join(".");

/** True for loopback, private, link-local, CGNAT, multicast, reserved and other non-public addresses. */
export function isBlockedAddress(address: string): boolean {
  const ip = address.replace(/^\[|\]$/g, "").split("%")[0];
  const family = isIP(ip);
  if (family === 4) return BLOCKED_NETS.check(ip, "ipv4");
  if (family !== 6) return false;
  if (BLOCKED_NETS.check(ip, "ipv6")) return true; // also covers IPv4-mapped ::ffff:a.b.c.d
  const g = ipv6Groups(ip);
  if (!g) return true;
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) {
    return BLOCKED_NETS.check(v4From(g[6], g[7]), "ipv4"); // NAT64 well-known prefix
  }
  if (g[0] === 0x2002) return BLOCKED_NETS.check(v4From(g[1], g[2]), "ipv4"); // 6to4
  return false;
}

// ----- DNS -----
const DNS_TTL_MS = 30_000;
const dnsCache = new Map<string, { at: number; addresses: Promise<string[]> }>();

/**
 * System resolver with a short cache. Caching is safe here because the proxy connects to the exact
 * address it checked; a cached answer is never re-resolved by Chrome or anyone else.
 */
export const systemResolver: Resolver = (host) => {
  const hit = dnsCache.get(host);
  if (hit && Date.now() - hit.at < DNS_TTL_MS) return hit.addresses;
  const addresses = lookup(host, { all: true, verbatim: true }).then((list) => list.map((a) => a.address));
  const entry = { at: Date.now(), addresses };
  dnsCache.set(host, entry);
  if (dnsCache.size > 1000) dnsCache.delete(dnsCache.keys().next().value!);
  addresses.catch(() => {
    if (dnsCache.get(host) === entry) dnsCache.delete(host);
  });
  return addresses;
};

// ----- destination checks -----
function bareHost(host: string): string {
  return host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

/** "host:port", with IPv6 in brackets. */
export function authority(host: string, port: number): string {
  const h = bareHost(host);
  return `${isIP(h.split("%")[0]) === 6 ? `[${h}]` : h}:${port}`;
}

/** Does a config list of "host" / "host:port" entries (IPv6 in brackets) name host:port? */
export function hostListed(list: readonly string[] | undefined, host: string, port: number): boolean {
  if (!list?.length) return false;
  const bare = bareHost(host);
  const key = isIP(bare.split("%")[0]) === 6 ? `[${bare}]` : bare;
  return list.includes(key) || list.includes(`${key}:${port}`);
}

export type Destination = { ok: true; addresses: string[] } | { ok: false; reason: string };

/**
 * May a connection go to host:port? On success, returns the addresses that were checked; the caller
 * must connect to one of those and nothing else. DNS failures are refusals (fail closed).
 */
export async function checkDestination(
  host: string,
  port: number,
  net: NetSettings,
  resolver: Resolver = systemResolver,
): Promise<Destination> {
  const bare = bareHost(host);
  if (!bare) return { ok: false, reason: "no host" };
  const allowed = net.allowPrivate || hostListed(net.allowHosts, bare, port);
  if (!allowed && (bare === "localhost" || bare.endsWith(".localhost"))) {
    return { ok: false, reason: `${bare} is a loopback host` };
  }
  let addresses: string[];
  if (isIP(bare.split("%")[0])) {
    addresses = [bare];
  } else {
    try {
      addresses = await resolver(bare);
    } catch (err) {
      if (err instanceof BlockedDestination) throw err; // e.g. the upstream that carries DNS is itself refused
      const detail = err instanceof ResolverError ? ` (${err.message})` : "";
      return { ok: false, reason: `${bare} could not be resolved${detail}` };
    }
    if (!addresses.length) return { ok: false, reason: `${bare} could not be resolved` };
  }
  if (!allowed) {
    const bad = addresses.find((a) => isBlockedAddress(a));
    if (bad) {
      return {
        ok: false,
        reason: bad === bare ? `${bare} is a local or private address` : `${bare} resolves to local or private address ${bad}`,
      };
    }
  }
  return { ok: true, addresses };
}

/**
 * Why Chrome may not load this URL, or null when it may. Only http(s) to allowed addresses passes;
 * hostnames are resolved and every address they map to is checked. Used for early, readable errors;
 * the egress proxy enforces the same rule on every connection.
 */
export async function checkRemoteUrl(raw: string, net: NetSettings, resolver?: Resolver): Promise<string | null> {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "not a valid URL";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return `${u.protocol} URLs are not allowed`;
  const port = Number(u.port || (u.protocol === "https:" ? 443 : 80));
  const d = await checkDestination(u.hostname, port, net, resolver);
  return d.ok ? null : d.reason;
}

const SCHEME_RE = /^[a-z][a-z0-9+.-]*:\/\//i;

/** A model-supplied inline proxy must not point at a local or private address (use a configured proxyProfile). */
export async function checkProxyServer(server: string, net: NetSettings, resolver?: Resolver): Promise<string | null> {
  let up: UpstreamProxy;
  try {
    up = parseUpstream({ server }, true);
  } catch (err) {
    return (err as Error).message;
  }
  const d = await checkDestination(up.host, up.port, net, resolver);
  return d.ok ? null : d.reason;
}

// ----- upstream proxies -----
export type UpstreamProxy = {
  protocol: "http:" | "https:" | "socks5:";
  host: string;
  port: number;
  username?: string;
  password?: string;
  /** Destinations that go direct instead of through this proxy (still under the address policy). */
  bypass: string[];
  /** Model-supplied proxies must pass the address policy themselves, on every connection. */
  untrusted: boolean;
};

const DEFAULT_PORTS: Record<UpstreamProxy["protocol"], number> = { "http:": 80, "https:": 443, "socks5:": 1080 };

export function parseUpstream(
  p: { server: string; username?: string; password?: string; bypass?: string },
  untrusted: boolean,
): UpstreamProxy {
  let u: URL;
  try {
    u = new URL(SCHEME_RE.test(p.server) ? p.server : `http://${p.server}`);
  } catch {
    throw new Error("not a valid proxy URL");
  }
  const scheme = u.protocol === "socks5h:" ? "socks5:" : u.protocol;
  if (scheme !== "http:" && scheme !== "https:" && scheme !== "socks5:") {
    throw new Error(`unsupported proxy scheme ${u.protocol} (use http, https or socks5)`);
  }
  const host = bareHost(u.hostname);
  if (!host) throw new Error("proxy URL has no host");
  const username = p.username ?? (u.username ? decodeURIComponent(u.username) : undefined);
  const password = p.password ?? (u.password ? decodeURIComponent(u.password) : undefined);
  return {
    protocol: scheme,
    host,
    port: Number(u.port || DEFAULT_PORTS[scheme]),
    ...(username !== undefined ? { username } : {}),
    ...(password !== undefined ? { password } : {}),
    bypass: (p.bypass ?? "")
      .split(/[,;]/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    untrusted,
  };
}

/** Chrome-style bypass rules, the common subset: exact host, `*.suffix` / `.suffix`, `*`, optional `:port`, `<local>`. */
export function bypassesUpstream(rules: readonly string[], host: string, port: number): boolean {
  const h = bareHost(host);
  for (const rule of rules) {
    if (rule === "<local>") {
      if (!h.includes(".") && !h.includes(":")) return true;
      continue;
    }
    const m = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(rule);
    if (!m) continue;
    if (m[2] && Number(m[2]) !== port) continue;
    const pattern = bareHost(m[1]);
    if (pattern === "*") return true;
    if (pattern.startsWith("*.") || pattern.startsWith(".")) {
      const suffix = pattern.slice(pattern.indexOf("."));
      if (h.endsWith(suffix) || h === suffix.slice(1)) return true;
      continue;
    }
    if (h === pattern) return true;
  }
  return false;
}

// ----- socket helpers -----
/** Buffered reads for proxy handshakes; release() hands unread bytes back to the socket. */
class Reader {
  private buf = Buffer.alloc(0);
  private wake: (() => void) | null = null;
  private failure: Error | null = null;
  private readonly onData = (chunk: Buffer) => {
    this.buf = Buffer.concat([this.buf, chunk]);
    this.wake?.();
  };
  private readonly onEnd = () => {
    this.failure ??= new Error("proxy closed the connection");
    this.wake?.();
  };
  private readonly onError = (err: Error) => {
    this.failure ??= err;
    this.wake?.();
  };

  constructor(private readonly sock: Duplex) {
    sock.on("data", this.onData);
    sock.on("end", this.onEnd);
    sock.on("close", this.onEnd);
    sock.on("error", this.onError);
  }

  private async more(): Promise<void> {
    if (this.failure) throw this.failure;
    await new Promise<void>((done) => (this.wake = done));
    this.wake = null;
  }

  async read(n: number): Promise<Buffer> {
    while (this.buf.length < n) await this.more();
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  async readHead(max = 16 * 1024): Promise<string> {
    let i: number;
    while ((i = this.buf.indexOf("\r\n\r\n")) === -1) {
      if (this.buf.length > max) throw new Error("proxy response header too large");
      await this.more();
    }
    const head = this.buf.subarray(0, i).toString("latin1");
    this.buf = this.buf.subarray(i + 4);
    return head;
  }

  release(): void {
    this.sock.off("data", this.onData);
    this.sock.off("end", this.onEnd);
    this.sock.off("close", this.onEnd);
    this.sock.off("error", this.onError);
    this.sock.pause();
    if (this.buf.length) this.sock.unshift(this.buf);
    resumeOnRead(this.sock);
  }
}

/**
 * A paused stream stays paused when a "data" listener is added (an http.Agent request, a TLS or
 * HTTP/2 wrapper). Resume it once the next consumer attaches; pipe() resumes on its own anyway.
 */
function resumeOnRead(sock: Duplex): void {
  const onListener = (event: string | symbol) => {
    if (event !== "data") return;
    sock.off("newListener", onListener);
    process.nextTick(() => sock.resume());
  };
  sock.on("newListener", onListener);
}

export const tcpDial: Dialer = (address, port) =>
  new Promise((resolve, reject) => {
    const sock = netConnect({ host: address, port });
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(`connection to ${authority(address, port)} timed out`));
    }, CONNECT_TIMEOUT_MS);
    sock.once("connect", () => {
      clearTimeout(timer);
      sock.setNoDelay(true);
      resolve(sock);
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

/** Connect to the first reachable address of an already-checked list. */
async function dialChecked(addresses: readonly string[], port: number, dial: Dialer): Promise<Socket> {
  let last: unknown;
  for (const address of addresses.slice(0, 4)) {
    try {
      return await dial(address, port);
    } catch (err) {
      last = err;
    }
  }
  throw last instanceof Error ? last : new Error(`could not connect to port ${port}`);
}

function withTimeout<T>(work: Promise<T>, ms: number, what: string, onTimeout: () => void): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    work,
    new Promise<T>((_, reject) => {
      timer = setTimeout(() => {
        onTimeout();
        reject(new Error(`${what} timed out`));
      }, ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

/** The upstream proxy answered but would not open this tunnel (so another address may still work). */
class UpstreamRefused extends Error {}

function ipv6Bytes(address: string): Buffer {
  const g = ipv6Groups(address.split("%")[0]);
  if (!g) throw new Error(`invalid IPv6 address ${address}`);
  return Buffer.from(g.flatMap((x) => [x >> 8, x & 255]));
}

async function httpConnectHandshake(sock: Duplex, up: UpstreamProxy, target: string): Promise<void> {
  const auth =
    up.username !== undefined
      ? `Proxy-Authorization: Basic ${Buffer.from(`${up.username}:${up.password ?? ""}`).toString("base64")}\r\n`
      : "";
  const reader = new Reader(sock);
  try {
    sock.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${auth}\r\n`);
    const head = await reader.readHead();
    const status = /^HTTP\/1\.[01] (\d{3})/.exec(head)?.[1];
    if (status === "407") throw new Error(`upstream proxy rejected the credentials: ${head.split("\r\n")[0]}`);
    if (status !== "200") throw new UpstreamRefused(`upstream proxy refused CONNECT ${target}: ${head.split("\r\n")[0]}`);
  } finally {
    reader.release();
  }
}

async function socks5Handshake(sock: Duplex, up: UpstreamProxy, host: string, port: number): Promise<void> {
  const reader = new Reader(sock);
  try {
    const methods = up.username !== undefined ? [0x00, 0x02] : [0x00];
    sock.write(Buffer.from([5, methods.length, ...methods]));
    const [version, method] = await reader.read(2);
    if (version !== 5) throw new Error("upstream proxy is not a SOCKS5 proxy");
    if (method === 0x02 && up.username !== undefined) {
      const user = Buffer.from(up.username);
      const pass = Buffer.from(up.password ?? "");
      if (user.length > 255 || pass.length > 255) throw new Error("SOCKS5 username or password is too long");
      sock.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass]));
      const [, status] = await reader.read(2);
      if (status !== 0) throw new Error("SOCKS5 proxy rejected the username or password");
    } else if (method !== 0x00) {
      throw new Error("SOCKS5 proxy offered no supported authentication method");
    }
    const bare = bareHost(host);
    const family = isIP(bare.split("%")[0]);
    let address: Buffer;
    if (family === 4) address = Buffer.from([1, ...bare.split(".").map(Number)]);
    else if (family === 6) address = Buffer.concat([Buffer.from([4]), ipv6Bytes(bare)]);
    else {
      const name = Buffer.from(bare);
      if (name.length > 255) throw new Error("host name too long for SOCKS5");
      address = Buffer.concat([Buffer.from([3, name.length]), name]);
    }
    sock.write(Buffer.concat([Buffer.from([5, 1, 0]), address, Buffer.from([port >> 8, port & 255])]));
    const [v, reply, , type] = await reader.read(4);
    if (v !== 5) throw new Error("SOCKS5 proxy sent an invalid reply");
    if (reply !== 0) throw new UpstreamRefused(`SOCKS5 proxy refused ${authority(host, port)} (code ${reply})`);
    const length = type === 1 ? 4 : type === 4 ? 16 : type === 3 ? (await reader.read(1))[0] : -1;
    if (length < 0) throw new Error("SOCKS5 proxy sent an invalid reply");
    await reader.read(length + 2);
  } finally {
    reader.release();
  }
}

/** http.Agent (keep-alive) whose connections come from `connect`, which applies the policy. */
function policyAgent(connect: (host: string, port: number) => Promise<Duplex>): Agent {
  const agent = new Agent({ keepAlive: true, maxSockets: 16, maxFreeSockets: 4, timeout: 60_000 });
  (agent as unknown as { createConnection: unknown }).createConnection = (
    options: { host?: string; port?: number | string },
    callback: (err: Error | null, socket?: Duplex) => void,
  ) => {
    connect(options.host ?? "", Number(options.port)).then(
      (socket) => callback(null, socket),
      (err: Error) => callback(err),
    );
    return undefined;
  };
  return agent;
}

// ----- DNS over HTTPS through the upstream -----
/** A DNS-over-HTTPS server, reached by IP address so that finding it needs no DNS. */
export type DohServer = { address: string; port: number; servername: string; path: string; tls?: boolean };
export const DEFAULT_DOH_SERVERS: readonly DohServer[] = [
  { address: "1.1.1.1", port: 443, servername: "cloudflare-dns.com", path: "/dns-query" },
  { address: "8.8.8.8", port: 443, servername: "dns.google", path: "/dns-query" },
];
const DOH_TIMEOUT_MS = 10_000;
const DOH_MIN_TTL_S = 30;
const DOH_MAX_TTL_S = 300;

/** RFC 1035 query for one name (A = 1, AAAA = 28), id 0 as RFC 8484 recommends. */
export function encodeDnsQuery(name: string, type: 1 | 28): Buffer {
  const parts = [Buffer.from([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])];
  for (const label of bareHost(name).split(".")) {
    const b = Buffer.from(label, "latin1");
    if (!b.length || b.length > 63 || /[^\x21-\x7e]/.test(label)) throw new Error(`invalid host name ${name}`);
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0, type >> 8, type & 255, 0, 1]));
  const out = Buffer.concat(parts);
  if (out.length > 12 + 255 + 4) throw new Error(`host name too long: ${name}`);
  return out;
}

/** The response code and the A/AAAA addresses (with the lowest TTL) in a DNS answer. */
export function decodeDnsAnswer(buf: Buffer): { rcode: number; addresses: string[]; ttl: number } {
  const need = (o: number, n: number) => {
    if (o + n > buf.length) throw new Error("truncated DNS answer");
  };
  const skipName = (start: number): number => {
    let o = start;
    for (let i = 0; i < 128; i++) {
      need(o, 1);
      const len = buf[o];
      if (len === 0) return o + 1;
      if ((len & 0xc0) === 0xc0) return need(o, 2), o + 2;
      if (len & 0xc0) throw new Error("invalid DNS label");
      o += len + 1;
    }
    throw new Error("invalid DNS name");
  };
  need(0, 12);
  const rcode = buf[3] & 0x0f;
  let o = 12;
  for (let i = buf.readUInt16BE(4); i > 0; i--) o = skipName(o) + 4;
  const addresses: string[] = [];
  let ttl = Infinity;
  for (let i = buf.readUInt16BE(6); i > 0; i--) {
    o = skipName(o);
    need(o, 10);
    const type = buf.readUInt16BE(o);
    const cls = buf.readUInt16BE(o + 2);
    const recordTtl = buf.readUInt32BE(o + 4);
    const len = buf.readUInt16BE(o + 8);
    o += 10;
    need(o, len);
    if (cls === 1 && type === 1 && len === 4) addresses.push([...buf.subarray(o, o + 4)].join("."));
    else if (cls === 1 && type === 28 && len === 16) {
      const groups: string[] = [];
      for (let k = 0; k < 16; k += 2) groups.push(buf.readUInt16BE(o + k).toString(16));
      addresses.push(groups.join(":"));
    } else {
      o += len;
      continue;
    }
    ttl = Math.min(ttl, recordTtl);
    o += len;
  }
  return { rcode, addresses, ttl: Number.isFinite(ttl) ? ttl : 0 };
}

/** A resolver failure worth showing to the agent (not just "does not exist"). */
export class ResolverError extends Error {}

type DohClient = { resolve: Resolver; close(): void };

/**
 * Resolver that asks DoH servers over HTTP/2 connections opened by `open` (tunnels through the
 * upstream), so the gateway's own DNS servers never see the names. Servers are tried in order; a
 * name that does not exist resolves to no addresses. Answers are cached for their TTL (30 s to 5 min).
 */
function dohClient(servers: readonly DohServer[], open: (address: string, port: number) => Promise<Duplex>): DohClient {
  const sessions = new Map<DohServer, Promise<ClientHttp2Session>>();
  const cache = new Map<string, { until: number; addresses: Promise<string[]> }>();
  let closed = false;

  function session(server: DohServer): Promise<ClientHttp2Session> {
    const existing = sessions.get(server);
    if (existing) return existing;
    const created = (async () => {
      const raw = await open(server.address, server.port);
      let sock: Duplex = raw;
      if (server.tls !== false) {
        sock = await new Promise<Duplex>((resolve, reject) => {
          const tls = tlsConnect({ socket: raw, servername: server.servername, ALPNProtocols: ["h2"] });
          tls.once("secureConnect", () => resolve(tls));
          tls.once("error", (err) => {
            raw.destroy();
            reject(err);
          });
        });
      }
      const h2 = http2Connect(`${server.tls === false ? "http" : "https"}://${server.servername}`, {
        createConnection: () => sock as unknown as Socket,
      });
      const forget = () => {
        if (sessions.get(server) === created) sessions.delete(server);
        h2.destroy();
      };
      h2.on("error", forget);
      h2.on("goaway", forget);
      h2.on("close", forget);
      h2.setTimeout(60_000, forget);
      return h2;
    })();
    sessions.set(server, created);
    created.catch(() => {
      if (sessions.get(server) === created) sessions.delete(server);
    });
    return created;
  }

  async function query(server: DohServer, name: string, type: 1 | 28) {
    const body = encodeDnsQuery(name, type);
    const h2 = await withTimeout(session(server), DOH_TIMEOUT_MS, `connection to DNS server ${server.servername}`, () => {});
    const req = h2.request({
      ":method": "POST",
      ":path": server.path,
      "content-type": "application/dns-message",
      accept: "application/dns-message",
      "content-length": body.length,
    });
    const answer = new Promise<ReturnType<typeof decodeDnsAnswer>>((resolve, reject) => {
      const chunks: Buffer[] = [];
      let status = 0;
      req.on("response", (headers) => (status = Number(headers[":status"])));
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        if (status !== 200) return reject(new Error(`DNS server ${server.servername} answered HTTP ${status}`));
        try {
          resolve(decodeDnsAnswer(Buffer.concat(chunks)));
        } catch (err) {
          reject(err);
        }
      });
      req.on("error", reject);
    });
    req.end(body);
    return await withTimeout(answer, DOH_TIMEOUT_MS, `DNS query to ${server.servername}`, () => req.close());
  }

  async function lookupUncached(host: string): Promise<{ addresses: string[]; ttl: number }> {
    let last: unknown;
    for (const server of servers) {
      try {
        const [a, aaaa] = await Promise.all([query(server, host, 1), query(server, host, 28).catch(() => null)]);
        if (a.rcode !== 0 && a.rcode !== 3) throw new Error(`DNS server ${server.servername} answered rcode ${a.rcode}`);
        const v6 = aaaa && aaaa.rcode === 0 ? aaaa : null;
        const ttls = [a, v6].filter((r) => r && r.addresses.length).map((r) => r!.ttl);
        return { addresses: [...a.addresses, ...(v6?.addresses ?? [])], ttl: ttls.length ? Math.min(...ttls) : DOH_MIN_TTL_S };
      } catch (err) {
        last = err;
      }
    }
    if (last instanceof BlockedDestination) throw last;
    throw new ResolverError(`DNS-over-HTTPS through the proxy failed: ${(last as Error)?.message ?? "no answer"}`);
  }

  const resolve: Resolver = (name) => {
    const host = bareHost(name);
    const hit = cache.get(host);
    if (hit && Date.now() < hit.until) return hit.addresses;
    const entry = { until: Date.now() + DOH_MIN_TTL_S * 1000, addresses: Promise.resolve([] as string[]) };
    entry.addresses = lookupUncached(host).then(({ addresses, ttl }) => {
      entry.until = Date.now() + Math.min(Math.max(ttl, DOH_MIN_TTL_S), DOH_MAX_TTL_S) * 1000;
      return addresses;
    });
    cache.set(host, entry);
    if (cache.size > 1000) cache.delete(cache.keys().next().value!);
    entry.addresses.catch(() => {
      if (cache.get(host) === entry) cache.delete(host);
    });
    return closed ? Promise.reject(new Error("egress proxy closed")) : entry.addresses;
  };

  return {
    resolve,
    close() {
      closed = true;
      for (const s of sessions.values()) s.then((h2) => h2.destroy(), () => {});
      sessions.clear();
      cache.clear();
    },
  };
}

// ----- the proxy -----
export class BlockedDestination extends Error {
  constructor(
    readonly host: string,
    readonly port: number,
    readonly reason: string,
  ) {
    super(`blocked ${authority(host, port)}: ${reason}`);
  }
}

export type EgressOptions = {
  net: NetSettings;
  upstream?: UpstreamProxy;
  /** The gateway's resolver: for the upstream's own address and destinations that do not use the upstream. */
  resolver?: Resolver;
  /** DoH servers reached through the upstream (default Cloudflare, then Google). */
  dohServers?: readonly DohServer[];
  dial?: Dialer;
  /** Called for every refused destination (for error reporting; enforcement does not depend on it). */
  onBlock?: (block: { host: string; port: number; reason: string }) => void;
};
export type EgressProxy = {
  url: string;
  port: number;
  /** Why this URL may not be loaded (same rule and resolver as the proxy), or null. */
  checkUrl(raw: string): Promise<string | null>;
  close(): Promise<void>;
};

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-connection",
  "proxy-authorization",
  "proxy-authenticate",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

function forwardHeaders(raw: readonly string[], keep: (name: string) => boolean): string[] {
  const out: string[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) if (keep(raw[i].toLowerCase())) out.push(raw[i], raw[i + 1]);
  return out;
}

function headersObject(raw: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const k = raw[i].toLowerCase();
    out[k] = k in out ? `${out[k]}${k === "cookie" ? "; " : ", "}${raw[i + 1]}` : raw[i + 1];
  }
  return out;
}

function connectionTokens(raw: readonly string[]): Set<string> {
  const tokens = new Set<string>();
  for (let i = 0; i + 1 < raw.length; i += 2) {
    if (raw[i].toLowerCase() === "connection") for (const t of raw[i + 1].split(",")) tokens.add(t.trim().toLowerCase());
  }
  return tokens;
}

function pipeBoth(a: Duplex, b: Duplex): void {
  const closeBoth = () => {
    a.destroy();
    b.destroy();
  };
  a.on("error", closeBoth);
  b.on("error", closeBoth);
  a.on("close", closeBoth);
  b.on("close", closeBoth);
  a.pipe(b);
  b.pipe(a);
}

function parseConnectTarget(raw: string): { host: string; port: number } | null {
  const m = /^(?:\[([0-9a-zA-Z:.%]+)\]|([^\s:/?#[\]@]+)):(\d{1,5})$/.exec(raw.trim());
  if (!m) return null;
  const port = Number(m[3]);
  if (!port || port > 65535) return null;
  return { host: bareHost(m[1] ?? m[2]), port };
}

/** Start a loopback-only proxy that enforces `net` on every connection Chrome makes. */
export async function startEgressProxy(opts: EgressOptions): Promise<EgressProxy> {
  const { net, upstream } = opts;
  /** Does this upstream resolve destination names itself? Only when the operator listed it. */
  const remoteDns = !!upstream && hostListed(net.remoteDnsProxies, upstream.host, upstream.port);
  const resolver = opts.resolver ?? systemResolver;
  const dial = opts.dial ?? tcpDial;
  const sockets = new Set<Duplex>();
  const own = <T extends Duplex>(s: T): T => {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
    return s;
  };

  const block = (host: string, port: number, reason: string): never => {
    opts.onBlock?.({ host: bareHost(host), port, reason });
    throw new BlockedDestination(host, port, reason);
  };

  /** DoH through the upstream for names whose connections go through it; the gateway's resolver otherwise. */
  const doh =
    upstream && net.dnsOverProxy !== false
      ? dohClient(opts.dohServers ?? DEFAULT_DOH_SERVERS, (address, port) => tunnel(upstream, address, port))
      : undefined;
  const resolverFor = (host: string, port: number): Resolver =>
    doh && !bypassesUpstream(upstream!.bypass, host, port) ? doh.resolve : resolver;

  /** Connected socket to the upstream proxy itself. */
  async function dialUpstream(up: UpstreamProxy): Promise<Duplex> {
    const d = await checkDestination(up.host, up.port, up.untrusted ? net : OPEN_NET, resolver);
    if (!d.ok) return block(up.host, up.port, `proxy address refused: ${d.reason}`);
    const tcp = own(await dialChecked(d.addresses, up.port, dial));
    if (up.protocol !== "https:") return tcp;
    return await new Promise<Duplex>((resolve, reject) => {
      const tls = tlsConnect({
        socket: tcp,
        host: up.host,
        ...(isIP(up.host) ? {} : { servername: up.host }),
        ALPNProtocols: ["http/1.1"],
      });
      tls.once("secureConnect", () => resolve(own(tls)));
      tls.once("error", (err) => {
        tcp.destroy();
        reject(err);
      });
    });
  }

  /** A tunnel through the upstream to target (a checked address, or a checked name for remoteDns upstreams). */
  async function tunnel(up: UpstreamProxy, target: string, port: number): Promise<Duplex> {
    const sock = await dialUpstream(up);
    const work =
      up.protocol === "socks5:" ? socks5Handshake(sock, up, target, port) : httpConnectHandshake(sock, up, authority(target, port));
    try {
      await withTimeout(work, HANDSHAKE_TIMEOUT_MS, "upstream proxy handshake", () => sock.destroy());
    } catch (err) {
      sock.destroy();
      throw err;
    }
    return sock;
  }

  /**
   * Tunnel to the first checked address the upstream accepts. IPv4 goes first: many residential
   * exits have no IPv6 and refuse IPv6 targets. Only a refusal moves on to the next address; an
   * unreachable upstream or a timeout fails at once.
   */
  async function tunnelChecked(up: UpstreamProxy, addresses: readonly string[], port: number): Promise<Duplex> {
    const ordered = [...addresses.filter((a) => isIP(a) === 4), ...addresses.filter((a) => isIP(a) !== 4)];
    let last: unknown;
    for (const address of ordered.slice(0, 4)) {
      try {
        return await tunnel(up, address, port);
      } catch (err) {
        if (!(err instanceof UpstreamRefused)) throw err;
        last = err;
      }
    }
    throw last instanceof Error ? last : new Error(`could not connect to port ${port}`);
  }

  /**
   * A byte stream to host:port that has passed the policy: direct to a checked address, or through the
   * upstream to a checked address. Only an upstream listed in remoteDnsProxies gets the name itself.
   */
  async function open(host: string, port: number): Promise<Duplex> {
    const d = await checkDestination(host, port, net, resolverFor(host, port));
    if (!d.ok) return block(host, port, d.reason);
    if (!upstream || bypassesUpstream(upstream.bypass, host, port)) return own(await dialChecked(d.addresses, port, dial));
    if (remoteDns) return await tunnel(upstream, host, port);
    return await tunnelChecked(upstream, d.addresses, port);
  }

  function refuse(socket: Duplex, err: unknown): void {
    const status = err instanceof BlockedDestination ? "403 Forbidden" : "502 Bad Gateway";
    const reason = err instanceof BlockedDestination ? err.reason : (err as Error)?.message ?? "connection failed";
    socket.end(
      `HTTP/1.1 ${status}\r\nX-Patchright-Blocked: ${reason.replace(/[^\x20-\x7e]/g, "?")}\r\n` +
        "Content-Length: 0\r\nConnection: close\r\n\r\n",
    );
  }

  async function onConnect(req: IncomingMessage, client: Duplex, head: Buffer): Promise<void> {
    own(client);
    client.on("error", () => client.destroy());
    const target = parseConnectTarget(req.url ?? "");
    if (!target) {
      client.end("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      return;
    }
    let remote: Duplex;
    try {
      remote = await open(target.host, target.port);
    } catch (err) {
      refuse(client, err);
      return;
    }
    if (client.destroyed) {
      remote.destroy();
      return;
    }
    client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head?.length) remote.write(head);
    pipeBoth(client, remote);
  }

  async function onUpgrade(req: IncomingMessage, client: Duplex, head: Buffer): Promise<void> {
    // Absolute-form upgrade (plain ws:// without CONNECT): tunnel to the destination, replay the request.
    own(client);
    client.on("error", () => client.destroy());
    let u: URL;
    try {
      u = new URL(req.url ?? "");
      if (u.protocol !== "http:" && u.protocol !== "ws:") throw new Error();
    } catch {
      client.end("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
      return;
    }
    let remote: Duplex;
    try {
      remote = await open(u.hostname, Number(u.port || 80));
    } catch (err) {
      refuse(client, err);
      return;
    }
    const headers = forwardHeaders(req.rawHeaders, (n) => !n.startsWith("proxy-"));
    let text = `${req.method} ${u.pathname}${u.search} HTTP/1.1\r\n`;
    for (let i = 0; i < headers.length; i += 2) text += `${headers[i]}: ${headers[i + 1]}\r\n`;
    remote.write(`${text}\r\n`);
    if (head?.length) remote.write(head);
    pipeBoth(client, remote);
  }

  /**
   * Keep-alive pools for plain http:// requests. A pooled connection was checked when it was opened and
   * stays bound to that address (direct or tunnelled); it is only reused for the same host and port.
   * remoteDns HTTP(S) upstreams take absolute-form requests on their own pool instead.
   */
  const directAgent = policyAgent((host, port) => open(host, port));
  const upstreamAgent = upstream && remoteDns && upstream.protocol !== "socks5:" ? policyAgent(() => dialUpstream(upstream)) : undefined;

  function sendError(res: ServerResponse, err: unknown): void {
    if (res.headersSent) {
      res.destroy();
      return;
    }
    const blocked = err instanceof BlockedDestination;
    const reason = blocked ? err.reason : (err as Error)?.message ?? "connection failed";
    res
      .writeHead(blocked ? 403 : 502, {
        "content-type": "text/plain; charset=utf-8",
        "x-patchright-blocked": reason.replace(/[^\x20-\x7e]/g, "?"),
      })
      .end(blocked ? `Blocked by the patchright-stealth plugin: ${reason}` : `Proxy error: ${reason}`);
  }

  async function onRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let u: URL;
    try {
      u = new URL(req.url ?? "");
      if (u.protocol !== "http:") throw new Error();
    } catch {
      res.writeHead(400, { "content-type": "text/plain; charset=utf-8" }).end("This proxy only forwards absolute http:// requests");
      return;
    }
    const host = bareHost(u.hostname);
    const port = Number(u.port || 80);
    // A remoteDns HTTP(S) upstream takes absolute-form requests (checked here first); everything else is a
    // connection to host:port opened by open(), which applies the policy and tunnels to a checked address.
    const viaUpstream = !!upstreamAgent && !bypassesUpstream(upstream!.bypass, host, port);
    if (viaUpstream) {
      const d = await checkDestination(host, port, net, resolverFor(host, port));
      if (!d.ok) {
        try {
          block(host, port, d.reason);
        } catch (err) {
          sendError(res, err);
        }
        return;
      }
    }
    const dropped = connectionTokens(req.rawHeaders);
    const headers = headersObject(forwardHeaders(req.rawHeaders, (n) => !HOP_BY_HOP.has(n) && !dropped.has(n)));
    if (viaUpstream && upstream!.username !== undefined) {
      headers["proxy-authorization"] = `Basic ${Buffer.from(`${upstream!.username}:${upstream!.password ?? ""}`).toString("base64")}`;
    }
    const out = httpRequest({
      agent: viaUpstream ? upstreamAgent : directAgent,
      host: viaUpstream ? upstream!.host : host,
      port: viaUpstream ? upstream!.port : port,
      method: req.method,
      path: viaUpstream ? u.href : `${u.pathname}${u.search}`,
      headers,
    });
    out.on("response", (upstreamRes) => {
      const drop = connectionTokens(upstreamRes.rawHeaders);
      const raw = forwardHeaders(
        upstreamRes.rawHeaders,
        (n) => !["connection", "keep-alive", "proxy-connection"].includes(n) && !drop.has(n),
      );
      res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.statusMessage, raw);
      upstreamRes.pipe(res);
      upstreamRes.on("error", () => res.destroy());
    });
    out.on("error", (err) => sendError(res, err));
    res.on("close", () => {
      if (!res.writableFinished) out.destroy();
    });
    req.pipe(out);
  }

  const server = createServer({ requestTimeout: 0 });
  server.on("connect", (req, socket, head) => void onConnect(req, socket, head));
  server.on("upgrade", (req, socket, head) => void onUpgrade(req, socket, head));
  server.on("request", (req, res) => void onRequest(req, res));
  server.on("clientError", (_err, socket) => socket.destroy());
  server.on("connection", (s) => own(s));

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const port = (server.address() as { port: number }).port;
  return {
    url: `http://127.0.0.1:${port}`,
    port,
    async checkUrl(raw: string) {
      let u: URL;
      try {
        u = new URL(raw);
      } catch {
        return "not a valid URL";
      }
      if (u.protocol !== "http:" && u.protocol !== "https:") return `${u.protocol} URLs are not allowed`;
      const p = Number(u.port || (u.protocol === "https:" ? 443 : 80));
      const d = await checkDestination(u.hostname, p, net, resolverFor(u.hostname, p));
      return d.ok ? null : d.reason;
    },
    close: () =>
      new Promise<void>((resolve) => {
        doh?.close();
        directAgent.destroy();
        upstreamAgent?.destroy();
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}
