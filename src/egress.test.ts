import { afterEach, describe, expect, it } from "vitest";
import { createServer as createHttpServer, request as httpRequest, type IncomingMessage } from "node:http";
import { createServer as createTcpServer, Socket, type Server } from "node:net";
import { once } from "node:events";
import {
  bypassesUpstream,
  checkDestination,
  parseUpstream,
  startEgressProxy,
  tcpDial,
  type EgressProxy,
  type Resolver,
} from "./egress.js";

const closedNet = { allowPrivate: false, allowHosts: [] as string[] };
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
    const p = await proxy({ net: closedNet, upstream, resolver: async () => [PUBLIC_IP] });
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
    const p = await proxy({ net: closedNet, upstream, resolver });
    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(200);
    expect(up.seen.map((s) => s.target)).toEqual(["93.184.215.14:443", "93.184.215.15:443"]);

    const denied = await connectUpstream(echo.port, () => "407 Proxy Authentication Required");
    const p2 = await proxy({ net: closedNet, upstream: parseUpstream({ server: `127.0.0.1:${denied.port}` }, false), resolver });
    const r2 = await connectVia(p2, "shop.test:443");
    expect(r2.status).toBe(502);
    expect(r2.blocked).toMatch(/rejected the credentials/);
    expect(denied.seen).toHaveLength(1);
  });

  it("sends the hostname only to upstreams listed in remoteDnsProxies, after the local check", async () => {
    const echo = await echoServer();
    const up = await connectUpstream(echo.port);
    const upstream = parseUpstream({ server: `http://127.0.0.1:${up.port}` }, true);
    const net = { allowPrivate: false, allowHosts: [`127.0.0.1:${up.port}`], remoteDnsProxies: [`127.0.0.1:${up.port}`] };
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
    const p = await proxy({ net: closedNet, upstream, resolver: async () => [PUBLIC_IP] });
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
    const p = await proxy({ net: { ...closedNet, remoteDnsProxies: ["127.0.0.1"] }, upstream, resolver: async () => [PUBLIC_IP] });
    expect(await getVia(p, "http://shop.test/item?id=1")).toMatchObject({ status: 200, body: "from upstream" });
    expect((await getVia(p, "http://10.0.0.1/")).status).toBe(403);
    expect(seen).toEqual([{ url: "http://shop.test/item?id=1", auth: `Basic ${Buffer.from("u:p").toString("base64")}` }]);
  });

  it("refuses an inline upstream proxy on a private address unless it is allowed", async () => {
    const echo = await echoServer();
    const upstream = parseUpstream({ server: `http://127.0.0.1:${echo.port}` }, true);
    const p = await proxy({ net: closedNet, upstream, resolver: async () => [PUBLIC_IP] });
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
    const p = await proxy({ net: closedNet, upstream, resolver: async () => [PUBLIC_IP] });
    const r = await connectVia(p, "shop.test:443");
    expect(r.status).toBe(200);
    expect(await roundTrip(r.socket, "socks")).toBe("socks");
    expect(seen).toEqual(["user:pw", `${PUBLIC_IP}:443`]);

    const remote = await proxy({ net: { ...closedNet, remoteDnsProxies: [`127.0.0.1:${socksPort}`] }, upstream, resolver: async () => [PUBLIC_IP] });
    expect((await connectVia(remote, "shop.test:443")).status).toBe(200);
    expect(seen.slice(2)).toEqual(["user:pw", "shop.test:443"]);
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
