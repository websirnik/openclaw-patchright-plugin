import { afterEach, describe, expect, it } from "vitest";
import { createServer as createHttpServer, request as httpRequest, type IncomingMessage } from "node:http";
import { createServer as createTcpServer, isIP, Socket, type Server } from "node:net";
import { createServer as createH2Server } from "node:http2";
import { once } from "node:events";
import {
  bypassesUpstream,
  checkDestination,
  decodeDnsAnswer,
  encodeDnsQuery,
  parseUpstream,
  startEgressProxy,
  tcpDial,
  type Dialer,
  type EgressProxy,
  type Resolver,
} from "./egress.js";

const closedNet = { allowPrivate: false, allowHosts: [] as string[] };
/** Upstream tests that resolve destinations with the injected resolver instead of DoH through the upstream. */
const localDns = { ...closedNet, dnsOverProxy: false };
const PUBLIC_IP = "93.184.215.14";

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
});

async function listen<T extends Server | ReturnType<typeof createHttpServer>>(server: T): Promise<number> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  cleanups.push(() => new Promise<void>((done) => server.close(() => done())));
  return (server.address() as { port: number }).port;
}

/** TCP server that echoes back what it receives. */
async function echoServer(): Promise<{ port: number; connections: () => number }> {
  let count = 0;
  const sockets = new Set<Socket>();
  const server = createTcpServer((s) => {
    count++;
    sockets.add(s);
    s.on("error", () => {});
    s.pipe(s);
  });
  cleanups.push(() => sockets.forEach((s) => s.destroy()));
  return { port: await listen(server), connections: () => count };
}

async function proxy(opts: Parameters<typeof startEgressProxy>[0]): Promise<EgressProxy> {
  const p = await startEgressProxy(opts);
  cleanups.push(() => p.close());
  return p;
}

/** Send CONNECT through the proxy; resolves with the status and the tunnel socket. */
function connectVia(p: EgressProxy, target: string): Promise<{ status: number; socket: Socket; blocked?: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port: p.port, method: "CONNECT", path: target });
    req.on("connect", (res: IncomingMessage, socket: Socket) => {
      cleanups.push(() => socket.destroy());
      resolve({ status: res.statusCode ?? 0, socket, blocked: res.headers["x-patchright-blocked"] as string | undefined });
    });
    req.on("error", reject);
    req.end();
  });
}

async function roundTrip(socket: Socket, text: string): Promise<string> {
  socket.write(text);
  const [chunk] = await once(socket, "data");
  return String(chunk);
}

function getVia(p: EgressProxy, url: string): Promise<{ status: number; body: string; headers: IncomingMessage["headers"] }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port: p.port, method: "GET", path: url, headers: { host: new URL(url).host } });
    req.on("response", (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body, headers: res.headers }));
    });
    req.on("error", reject);
    req.end();
  });
}

describe("checkDestination", () => {
  it("fails closed when DNS fails", async () => {
    const resolver: Resolver = async () => {
      throw new Error("ENOTFOUND");
    };
    const d = await checkDestination("nowhere.test", 443, closedNet, resolver);
    expect(d).toEqual({ ok: false, reason: "nowhere.test could not be resolved" });
  });

  it("refuses a name when any of its addresses is private (resolver disagreement)", async () => {
    const d = await checkDestination("mixed.test", 443, closedNet, async () => [PUBLIC_IP, "10.0.0.7"]);
    expect(d.ok).toBe(false);
  });

  it("returns the checked addresses for public names", async () => {
    expect(await checkDestination("ok.test", 443, closedNet, async () => [PUBLIC_IP])).toEqual({ ok: true, addresses: [PUBLIC_IP] });
  });

  it("honours allowedPrivateHosts by host and host:port", async () => {
    const net = { allowPrivate: false, allowHosts: ["127.0.0.1:5173", "[::1]"] };
    expect((await checkDestination("127.0.0.1", 5173, net)).ok).toBe(true);
    expect((await checkDestination("127.0.0.1", 5174, net)).ok).toBe(false);
    expect((await checkDestination("::1", 9, net)).ok).toBe(true);
  });
});

describe("egress proxy", () => {
  it("refuses CONNECT to local and private addresses without dialing", async () => {
    const dialed: string[] = [];
    const p = await proxy({
      net: closedNet,
      dial: async (a, port) => {
        dialed.push(a);
        return tcpDial(a, port);
      },
      resolver: async (h) => (h === "rebind.test" ? ["127.0.0.1"] : [PUBLIC_IP]),
    });
    for (const target of ["127.0.0.1:22", "[::1]:22", "169.254.169.254:80", "localhost:5173", "rebind.test:443", "10.1.2.3:443"]) {
      const r = await connectVia(p, target);
      expect(r.status, target).toBe(403);
      expect(r.blocked, target).toBeTruthy();
    }
    expect(dialed).toEqual([]);
  });

  it("connects only to the address it checked, so DNS rebinding cannot redirect a connection", async () => {
    const echo = await echoServer();
    const answers = [[PUBLIC_IP], ["127.0.0.1"], [PUBLIC_IP]];
    const dialed: string[] = [];
    const blocks: string[] = [];
    const p = await proxy({
      net: closedNet,
      resolver: async () => answers.shift() ?? ["127.0.0.1"],
      dial: async (address) => {
        dialed.push(address);
        return tcpDial("127.0.0.1", echo.port); // stands in for the public host
      },
      onBlock: (b) => blocks.push(`${b.host}:${b.port} ${b.reason}`),
    });
    const first = await connectVia(p, "rebind.test:443");
    expect(first.status).toBe(200);
    expect(await roundTrip(first.socket, "hello")).toBe("hello");
    expect((await connectVia(p, "rebind.test:443")).status).toBe(403);
    expect((await connectVia(p, "rebind.test:443")).status).toBe(200);
    expect(dialed).toEqual([PUBLIC_IP, PUBLIC_IP]);
    expect(blocks).toEqual(["rebind.test:443 rebind.test resolves to local or private address 127.0.0.1"]);
  });

  it("refuses names that do not resolve", async () => {
    const p = await proxy({
      net: closedNet,
      resolver: async () => {
        throw new Error("ENOTFOUND");
      },
    });
    expect((await connectVia(p, "gone.test:443")).status).toBe(403);
  });

  it("lets allowedPrivateHosts through, on the listed port only", async () => {
    const echo = await echoServer();
    const p = await proxy({ net: { allowPrivate: false, allowHosts: [`127.0.0.1:${echo.port}`] } });
    const ok = await connectVia(p, `127.0.0.1:${echo.port}`);
    expect(ok.status).toBe(200);
    expect(await roundTrip(ok.socket, "ping")).toBe("ping");
    expect((await connectVia(p, `127.0.0.1:${echo.port + 1}`)).status).toBe(403);
  });

  it("applies the policy to plain http:// requests", async () => {
    const site = createHttpServer((_req, res) => res.end("local secret"));
    const port = await listen(site);
    const closed = await proxy({ net: closedNet });
    const refused = await getVia(closed, `http://127.0.0.1:${port}/admin`);
    expect(refused.status).toBe(403);
    expect(refused.body).not.toContain("local secret");
    expect(refused.headers["x-patchright-blocked"]).toMatch(/local or private/);

    const open = await proxy({ net: { allowPrivate: false, allowHosts: [`127.0.0.1:${port}`] } });
    const allowed = await getVia(open, `http://127.0.0.1:${port}/`);
    expect(allowed).toMatchObject({ status: 200, body: "local secret" });
  });

  it("pools plain-http connections per host and never re-resolves a pooled one", async () => {
    const site = createHttpServer((req, res) => res.end(req.headers.host));
    const sitePort = await listen(site);
    const answers: Record<string, string[][]> = { "a.test": [[PUBLIC_IP], ["127.0.0.1"]], "b.test": [["127.0.0.1"]] };
    const dialed: string[] = [];
    const p = await proxy({
      net: closedNet,
      resolver: async (h) => answers[h]?.shift() ?? ["127.0.0.1"],
      dial: async (address) => {
        dialed.push(address);
        return tcpDial("127.0.0.1", sitePort); // stands in for the public host
      },
    });
    expect(await getVia(p, "http://a.test/1")).toMatchObject({ status: 200, body: "a.test" });
    await new Promise((d) => setTimeout(d, 50));
    expect(await getVia(p, "http://a.test/2")).toMatchObject({ status: 200, body: "a.test" });
    expect((await getVia(p, "http://b.test/")).status).toBe(403);
    expect(dialed).toEqual([PUBLIC_IP]);
  });

  it("applies the policy to WebSocket upgrades (CONNECT and absolute-form)", async () => {
    const echo = await echoServer();
    const ws = createHttpServer();
    let upgrades = 0;
    ws.on("upgrade", (_req, socket) => {
      upgrades++;
      socket.end("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    });
    const wsPort = await listen(ws);
    const p = await proxy({ net: closedNet });
    expect((await connectVia(p, `127.0.0.1:${echo.port}`)).status).toBe(403); // how Chrome tunnels ws:// and wss://

    const upgrade = (target: string) =>
      new Promise<number>((resolve, reject) => {
        const req = httpRequest({
          host: "127.0.0.1",
          port: p.port,
          path: target,
          headers: { host: new URL(target).host, connection: "Upgrade", upgrade: "websocket" },
        });
        req.on("upgrade", (res, socket) => {
          socket.destroy();
          resolve(res.statusCode ?? 0);
        });
        req.on("response", (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
        req.on("error", reject);
        req.end();
      });
    expect(await upgrade(`http://127.0.0.1:${wsPort}/socket`)).toBe(403);
    expect(upgrades).toBe(0);
    expect(echo.connections()).toBe(0);
  });

  /** HTTP CONNECT upstream that records targets and pipes every accepted tunnel to localPort. */
  async function connectUpstream(localPort: number, refuse: (target: string) => string | null = () => null) {
    const seen: Array<{ target?: string; auth?: string }> = [];
    const server = createHttpServer();
    server.on("connect", (req, socket: Socket) => {
      seen.push({ target: req.url, auth: req.headers["proxy-authorization"] });
      socket.on("error", () => {});
      const status = refuse(req.url ?? "");
      if (status) {
        socket.end(`HTTP/1.1 ${status}\r\nContent-Length: 0\r\n\r\n`);
        return;
      }
      const remote = new Socket();
      remote.connect(localPort, "127.0.0.1", () => {
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        socket.pipe(remote).pipe(socket);
      });
      socket.on("close", () => remote.destroy());
    });
    return { seen, port: await listen(server) };
  }

  it("checks the destination, then tunnels through an HTTP upstream to the checked address", async () => {
    const echo = await echoServer();
    const up = await connectUpstream(echo.port);
    const upstream = parseUpstream({ server: `http://127.0.0.1:${up.port}`, username: "country-US", password: "x" }, false);
    const p = await proxy({ net: localDns, upstream, resolver: async () => [PUBLIC_IP] });
    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(200);
    expect(await roundTrip(r.socket, "via upstream")).toBe("via upstream");
    expect((await connectVia(p, "192.168.1.1:443")).status).toBe(403);
    expect(up.seen).toEqual([{ target: `${PUBLIC_IP}:443`, auth: `Basic ${Buffer.from("country-US:x").toString("base64")}` }]);
  });

  it("tries the next checked address, IPv4 first, only when the upstream refuses one", async () => {
    const echo = await echoServer();
    const up = await connectUpstream(echo.port, (t) => (t === "93.184.215.14:443" ? "502 Bad Gateway" : null));
    const upstream = parseUpstream({ server: `http://127.0.0.1:${up.port}` }, false);
    const resolver: Resolver = async () => ["2606:2800:21f:cb07:6820:80da:af6b:8b2c", "93.184.215.14", "93.184.215.15"];
    const p = await proxy({ net: localDns, upstream, resolver });
    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(200);
    expect(up.seen.map((s) => s.target)).toEqual(["93.184.215.14:443", "93.184.215.15:443"]);

    const denied = await connectUpstream(echo.port, () => "407 Proxy Authentication Required");
    const p2 = await proxy({ net: localDns, upstream: parseUpstream({ server: `127.0.0.1:${denied.port}` }, false), resolver });
    const r2 = await connectVia(p2, "shop.test:443");
    expect(r2.status).toBe(502);
    expect(r2.blocked).toMatch(/rejected the credentials/);
    expect(denied.seen).toHaveLength(1);
  });

  it("sends the hostname only to upstreams listed in remoteDnsProxies, after the local check", async () => {
    const echo = await echoServer();
    const up = await connectUpstream(echo.port);
    const upstream = parseUpstream({ server: `http://127.0.0.1:${up.port}` }, true);
    const net = { ...localDns, allowHosts: [`127.0.0.1:${up.port}`], remoteDnsProxies: [`127.0.0.1:${up.port}`] };
    const resolver: Resolver = async (h) => (h === "rebind.test" ? ["127.0.0.1"] : [PUBLIC_IP]);
    const p = await proxy({ net, upstream, resolver });
    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(200);
    expect((await connectVia(p, "rebind.test:443")).status).toBe(403);
    expect(up.seen.map((s) => s.target)).toEqual(["shop.test:443"]);
  });

  it("tunnels plain http:// through an HTTP upstream to the checked address", async () => {
    const seen: Array<{ url?: string; host?: string }> = [];
    const origin = createHttpServer((req, res) => {
      seen.push({ url: req.url, host: req.headers.host });
      res.end("from origin");
    });
    const up = await connectUpstream(await listen(origin));
    const upstream = parseUpstream({ server: `127.0.0.1:${up.port}`, username: "u", password: "p" }, false);
    const p = await proxy({ net: localDns, upstream, resolver: async () => [PUBLIC_IP] });
    expect(await getVia(p, "http://shop.test/item?id=1")).toMatchObject({ status: 200, body: "from origin" });
    expect((await getVia(p, "http://10.0.0.1/")).status).toBe(403);
    expect(up.seen).toEqual([{ target: `${PUBLIC_IP}:80`, auth: `Basic ${Buffer.from("u:p").toString("base64")}` }]);
    expect(seen).toEqual([{ url: "/item?id=1", host: "shop.test" }]);
  });

  it("forwards plain http:// to a remoteDnsProxies upstream in absolute form with its credentials", async () => {
    const seen: Array<{ url?: string; auth?: string }> = [];
    const upstreamServer = createHttpServer((req, res) => {
      seen.push({ url: req.url, auth: req.headers["proxy-authorization"] as string | undefined });
      res.end("from upstream");
    });
    const upPort = await listen(upstreamServer);
    const upstream = parseUpstream({ server: `127.0.0.1:${upPort}`, username: "u", password: "p" }, false);
    const p = await proxy({ net: { ...localDns, remoteDnsProxies: ["127.0.0.1"] }, upstream, resolver: async () => [PUBLIC_IP] });
    expect(await getVia(p, "http://shop.test/item?id=1")).toMatchObject({ status: 200, body: "from upstream" });
    expect((await getVia(p, "http://10.0.0.1/")).status).toBe(403);
    expect(seen).toEqual([{ url: "http://shop.test/item?id=1", auth: `Basic ${Buffer.from("u:p").toString("base64")}` }]);
  });

  it("refuses an inline upstream proxy on a private address unless it is allowed", async () => {
    const echo = await echoServer();
    const upstream = parseUpstream({ server: `http://127.0.0.1:${echo.port}` }, true);
    const p = await proxy({ net: localDns, upstream, resolver: async () => [PUBLIC_IP] });
    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(403);
    expect(r.blocked).toMatch(/proxy address refused/);
    expect(echo.connections()).toBe(0);
  });

  it("tunnels through a SOCKS5 upstream with username and password, to the checked address by default", async () => {
    const echo = await echoServer();
    const seen: string[] = [];
    const socks = createTcpServer((s) => {
      s.on("error", () => {});
      s.once("data", (greeting: Buffer) => {
        expect([...greeting]).toEqual([5, 2, 0, 2]);
        s.write(Buffer.from([5, 2]));
        s.once("data", (auth: Buffer) => {
          const ulen = auth[1];
          const user = auth.subarray(2, 2 + ulen).toString();
          const pass = auth.subarray(3 + ulen, 3 + ulen + auth[2 + ulen]).toString();
          seen.push(`${user}:${pass}`);
          s.write(Buffer.from([1, 0]));
          s.once("data", (req: Buffer) => {
            if (req[3] === 1) seen.push(`${[...req.subarray(4, 8)].join(".")}:${req.readUInt16BE(8)}`);
            else seen.push(`${req.subarray(5, 5 + req[4]).toString()}:${req.readUInt16BE(5 + req[4])}`);
            const remote = new Socket();
            remote.connect(echo.port, "127.0.0.1", () => {
              s.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
              s.pipe(remote).pipe(s);
            });
            s.on("close", () => remote.destroy());
          });
        });
      });
    });
    const socksPort = await listen(socks);
    const upstream = parseUpstream({ server: `socks5h://127.0.0.1:${socksPort}`, username: "user", password: "pw" }, false);
    const p = await proxy({ net: localDns, upstream, resolver: async () => [PUBLIC_IP] });
    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(200);
    expect(await roundTrip(r.socket, "socks")).toBe("socks");
    expect(seen).toEqual(["user:pw", `${PUBLIC_IP}:443`]);

    const remote = await proxy({ net: { ...localDns, remoteDnsProxies: [`127.0.0.1:${socksPort}`] }, upstream, resolver: async () => [PUBLIC_IP] });
    expect((await connectVia(remote, "shop.test:443")).status).toBe(200);
    expect(seen.slice(2)).toEqual(["user:pw", "shop.test:443"]);
  });
});

/** A DNS answer for a query: one record per address (A or AAAA by family), names as pointers to the question. */
function dnsAnswer(query: Buffer, rcode: number, addresses: string[], ttl = 60): Buffer {
  let o = 12;
  while (query[o]) o += query[o] + 1;
  const type = query.readUInt16BE(o + 1);
  const question = query.subarray(12, o + 5);
  const records = addresses
    .filter((a) => (type === 1 ? isIP(a) === 4 : isIP(a) === 6))
    .map((a) => {
      const rdata =
        isIP(a) === 4
          ? Buffer.from(a.split(".").map(Number))
          : Buffer.from(a.split(":").flatMap((g) => [parseInt(g, 16) >> 8, parseInt(g, 16) & 255]));
      const head = Buffer.alloc(12);
      head.writeUInt16BE(0xc00c, 0);
      head.writeUInt16BE(type, 2);
      head.writeUInt16BE(1, 4);
      head.writeUInt32BE(ttl, 6);
      head.writeUInt16BE(rdata.length, 10);
      return Buffer.concat([head, rdata]);
    });
  const header = Buffer.from([0, 0, 0x81, 0x80 | rcode, 0, 1, 0, records.length, 0, 0, 0, 0]);
  return Buffer.concat([header, question, ...records]);
}

function queryName(query: Buffer): string {
  const labels: string[] = [];
  for (let o = 12; query[o]; o += query[o] + 1) labels.push(query.subarray(o + 1, o + 1 + query[o]).toString());
  return labels.join(".");
}

describe("DNS over HTTPS through the upstream", () => {
  it("encodes queries and decodes answers with compressed names and CNAMEs", () => {
    const q = encodeDnsQuery("Shop.Test.", 1);
    expect(queryName(q)).toBe("shop.test");
    expect(() => encodeDnsQuery("bad host.test", 1)).toThrow(/invalid host name/);
    const a = dnsAnswer(q, 0, ["93.184.215.14", "93.184.215.15"], 120);
    expect(decodeDnsAnswer(a)).toEqual({ rcode: 0, addresses: ["93.184.215.14", "93.184.215.15"], ttl: 120 });
    // a CNAME record before the address is skipped
    const cname = Buffer.concat([Buffer.from([0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30, 0, 2]), Buffer.from([0xc0, 0x0c])]);
    const withCname = Buffer.concat([a.subarray(0, 12 + q.length - 12), cname, a.subarray(12 + q.length - 12)]);
    withCname.writeUInt16BE(3, 6);
    expect(decodeDnsAnswer(withCname).addresses).toEqual(["93.184.215.14", "93.184.215.15"]);
    const v6 = dnsAnswer(encodeDnsQuery("shop.test", 28), 0, ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"]);
    expect(decodeDnsAnswer(v6).addresses).toEqual(["2606:2800:21f:cb07:6820:80da:af6b:8b2c"]);
    expect(decodeDnsAnswer(dnsAnswer(q, 3, [])).rcode).toBe(3);
    expect(() => decodeDnsAnswer(a.subarray(0, a.length - 2))).toThrow(/truncated/);
  });

  /** h2c DoH server with fixed records; counts sessions and queries. */
  async function dohServer(records: Record<string, string[]>) {
    const stats = { sessions: 0, queries: [] as string[] };
    const server = createH2Server();
    server.on("session", () => stats.sessions++);
    server.on("stream", (stream, headers) => {
      const chunks: Buffer[] = [];
      stream.on("data", (c: Buffer) => chunks.push(c));
      stream.on("end", () => {
        const q = Buffer.concat(chunks);
        const name = queryName(q);
        stats.queries.push(`${name}/${headers[":path"]}`);
        const known = name in records;
        stream.respond({ ":status": 200, "content-type": "application/dns-message" });
        stream.end(dnsAnswer(q, known ? 0 : 3, records[name] ?? []));
      });
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    cleanups.push(() => new Promise<void>((done) => server.close(() => done())));
    return { port: (server.address() as { port: number }).port, stats };
  }

  /** CONNECT upstream that routes by target: a port, or an HTTP status to refuse with. */
  async function routingUpstream(route: (target: string) => number | string) {
    const targets: string[] = [];
    const sockets = new Set<Socket>();
    const server = createHttpServer();
    server.on("connect", (req, socket: Socket) => {
      targets.push(req.url ?? "");
      sockets.add(socket);
      socket.on("error", () => {});
      const to = route(req.url ?? "");
      if (typeof to === "string") {
        socket.end(`HTTP/1.1 ${to}\r\nContent-Length: 0\r\n\r\n`);
        return;
      }
      const remote = new Socket();
      remote.connect(to, "127.0.0.1", () => {
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        socket.pipe(remote).pipe(socket);
      });
      remote.on("error", () => socket.destroy());
      socket.on("close", () => remote.destroy());
    });
    cleanups.push(() => sockets.forEach((s) => s.destroy()));
    return { targets, port: await listen(server) };
  }

  const DOH = { address: "9.9.9.9", port: 443, servername: "doh.test", path: "/dns-query", tls: false };

  it("resolves proxied names through the upstream, never with the gateway's resolver", async () => {
    const echo = await echoServer();
    const doh = await dohServer({ "shop.test": [PUBLIC_IP, "2606:2800:21f:cb07:6820:80da:af6b:8b2c"], "rebind.test": ["10.0.0.5"] });
    const up = await routingUpstream((t) => (t === "9.9.9.9:443" ? doh.port : echo.port));
    const asked: string[] = [];
    const resolver: Resolver = async (h) => (asked.push(h), [PUBLIC_IP]);
    const upstream = parseUpstream({ server: `http://127.0.0.1:${up.port}`, bypass: "direct.test" }, false);
    const offline: Dialer = (a, port) => (a === "127.0.0.1" ? tcpDial(a, port) : Promise.reject(new Error("offline")));
    const p = await proxy({ net: closedNet, upstream, resolver, dial: offline, dohServers: [DOH] });

    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(200);
    expect(await roundTrip(r.socket, "ok")).toBe("ok");
    expect((await connectVia(p, "shop.test:443")).status).toBe(200); // cached
    const bad = await connectVia(p, "rebind.test:443");
    expect(bad.status).toBe(403);
    expect(bad.blocked).toMatch(/rebind\.test resolves to local or private address 10\.0\.0\.5/);
    const missing = await connectVia(p, "missing.test:443");
    expect(missing.status).toBe(403);
    expect(missing.blocked).toMatch(/missing\.test could not be resolved/);
    expect(await p.checkUrl("https://rebind.test/")).toMatch(/private address/);
    expect(await p.checkUrl("https://shop.test/")).toBeNull();

    expect(asked).toEqual([]);
    expect(doh.stats.sessions).toBe(1);
    expect(doh.stats.queries.filter((q) => q.startsWith("shop.test"))).toHaveLength(2); // A + AAAA, once
    expect(up.targets.filter((t) => t === "9.9.9.9:443")).toHaveLength(1);
    expect(up.targets.filter((t) => t !== "9.9.9.9:443")).toEqual([`${PUBLIC_IP}:443`, `${PUBLIC_IP}:443`]);

    // a bypassed destination connects direct, so the gateway's resolver is the right one
    expect((await connectVia(p, "direct.test:443")).status).toBe(502);
    expect(asked).toEqual(["direct.test"]);
  });

  it("falls back to the next DoH server and reports why DNS failed", async () => {
    const echo = await echoServer();
    const doh = await dohServer({ "shop.test": [PUBLIC_IP] });
    const up = await routingUpstream((t) =>
      t === "9.9.9.9:443" ? "502 Bad Gateway" : t === "8.8.4.4:443" ? doh.port : t === "7.7.7.7:443" ? "403 Forbidden" : echo.port,
    );
    const upstream = parseUpstream({ server: `http://127.0.0.1:${up.port}` }, false);
    const p = await proxy({ net: closedNet, upstream, dohServers: [DOH, { ...DOH, address: "8.8.4.4" }] });
    expect((await connectVia(p, "shop.test:443")).status).toBe(200);

    const dead = await proxy({ net: closedNet, upstream, dohServers: [{ ...DOH, address: "7.7.7.7" }] });
    const r = await connectVia(dead, "shop.test:443");
    expect(r.status).toBe(403);
    expect(r.blocked).toMatch(/could not be resolved \(DNS-over-HTTPS through the proxy failed: upstream proxy refused CONNECT 7\.7\.7\.7:443/);
  });

  it("refuses an inline upstream on a private address before any DNS goes through it", async () => {
    const echo = await echoServer();
    const upstream = parseUpstream({ server: `http://127.0.0.1:${echo.port}` }, true);
    const p = await proxy({ net: closedNet, upstream, dohServers: [DOH] });
    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(403);
    expect(r.blocked).toMatch(/proxy address refused/);
    expect(echo.connections()).toBe(0);
  });
});

describe("upstream proxy settings", () => {
  it("parses schemes, ports and embedded credentials", () => {
    expect(parseUpstream({ server: "proxy.test:8000" }, true)).toMatchObject({ protocol: "http:", host: "proxy.test", port: 8000 });
    expect(parseUpstream({ server: "socks5h://u:p%40ss@proxy.test" }, false)).toMatchObject({
      protocol: "socks5:",
      port: 1080,
      username: "u",
      password: "p@ss",
    });
    expect(() => parseUpstream({ server: "socks4://proxy.test:1080" }, true)).toThrow(/unsupported proxy scheme/);
  });

  it("matches Chrome-style bypass rules", () => {
    const rules = ["*.internal.test", ".corp.test", "api.test:8443", "<local>"];
    expect(bypassesUpstream(rules, "a.internal.test", 443)).toBe(true);
    expect(bypassesUpstream(rules, "corp.test", 443)).toBe(true);
    expect(bypassesUpstream(rules, "api.test", 8443)).toBe(true);
    expect(bypassesUpstream(rules, "api.test", 443)).toBe(false);
    expect(bypassesUpstream(rules, "intranet", 80)).toBe(true);
    expect(bypassesUpstream(rules, "shop.test", 443)).toBe(false);
  });
});
