import { type Socket } from "node:net";
export type NetSettings = {
    allowPrivate: boolean;
    allowHosts: readonly string[];
    /** Upstream proxies ("host" or "host:port") that may resolve destination names themselves. */
    remoteDnsProxies?: readonly string[];
};
export type Resolver = (host: string) => Promise<string[]>;
export type Dialer = (address: string, port: number) => Promise<Socket>;
/** True for loopback, private, link-local, CGNAT, multicast, reserved and other non-public addresses. */
export declare function isBlockedAddress(address: string): boolean;
/**
 * System resolver with a short cache. Caching is safe here because the proxy connects to the exact
 * address it checked; a cached answer is never re-resolved by Chrome or anyone else.
 */
export declare const systemResolver: Resolver;
/** "host:port", with IPv6 in brackets. */
export declare function authority(host: string, port: number): string;
/** Does a config list of "host" / "host:port" entries (IPv6 in brackets) name host:port? */
export declare function hostListed(list: readonly string[] | undefined, host: string, port: number): boolean;
export type Destination = {
    ok: true;
    addresses: string[];
} | {
    ok: false;
    reason: string;
};
/**
 * May a connection go to host:port? On success, returns the addresses that were checked; the caller
 * must connect to one of those and nothing else. DNS failures are refusals (fail closed).
 */
export declare function checkDestination(host: string, port: number, net: NetSettings, resolver?: Resolver): Promise<Destination>;
/**
 * Why Chrome may not load this URL, or null when it may. Only http(s) to allowed addresses passes;
 * hostnames are resolved and every address they map to is checked. Used for early, readable errors;
 * the egress proxy enforces the same rule on every connection.
 */
export declare function checkRemoteUrl(raw: string, net: NetSettings, resolver?: Resolver): Promise<string | null>;
/** A model-supplied inline proxy must not point at a local or private address (use a configured proxyProfile). */
export declare function checkProxyServer(server: string, net: NetSettings, resolver?: Resolver): Promise<string | null>;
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
export declare function parseUpstream(p: {
    server: string;
    username?: string;
    password?: string;
    bypass?: string;
}, untrusted: boolean): UpstreamProxy;
/** Chrome-style bypass rules, the common subset: exact host, `*.suffix` / `.suffix`, `*`, optional `:port`, `<local>`. */
export declare function bypassesUpstream(rules: readonly string[], host: string, port: number): boolean;
export declare const tcpDial: Dialer;
export declare class BlockedDestination extends Error {
    readonly host: string;
    readonly port: number;
    readonly reason: string;
    constructor(host: string, port: number, reason: string);
}
export type EgressOptions = {
    net: NetSettings;
    upstream?: UpstreamProxy;
    resolver?: Resolver;
    dial?: Dialer;
    /** Called for every refused destination (for error reporting; enforcement does not depend on it). */
    onBlock?: (block: {
        host: string;
        port: number;
        reason: string;
    }) => void;
};
export type EgressProxy = {
    url: string;
    port: number;
    close(): Promise<void>;
};
/** Start a loopback-only proxy that enforces `net` on every connection Chrome makes. */
export declare function startEgressProxy(opts: EgressOptions): Promise<EgressProxy>;
