import http from "node:http";
import net from "node:net";
import type { UpstreamStats } from "./types";

export function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (addr && typeof addr === "object") {
        const port = addr.port;
        srv.close(() => resolve(port));
      } else {
        srv.close(() => reject(new Error("Failed to allocate free TCP port")));
      }
    });
  });
}

export function startLocalEchoServer(): Promise<{
  server: http.Server;
  port: number;
}> {
  const payload32k = "LARK_E2E_OK_".repeat(2800); // ~33.6 KB
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (req.url === "/generate_204") {
        res.writeHead(204, { "Content-Length": "0", Connection: "keep-alive" });
        res.end();
        return;
      }
      if (req.url === "/slow-stream") {
        res.writeHead(200, {
          "Content-Type": "text/plain",
          Connection: "close",
        });
        res.write("stream-start\n");
        const timer = setTimeout(() => {
          res.end("stream-end\n");
        }, 6_000);
        req.on("close", () => clearTimeout(timer));
        return;
      }
      const body = JSON.stringify({
        ok: true,
        path: req.url ?? "/",
        host: req.headers.host ?? "",
        bytes: payload32k.length,
        payload: payload32k,
      });
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
        Connection: "close",
      });
      res.end(body);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr !== "object") {
        reject(new Error("Echo server failed to bind"));
        return;
      }
      resolve({ server, port: addr.port });
    });
  });
}

interface ParsedSocks5Request {
  status: "ok" | "incomplete" | "unsupportedCmd" | "unsupportedAtyp";
  host?: string;
  port?: number;
  headerLen?: number;
}

interface ConnectSocks5RelayParams {
  client: net.Socket;
  host: string;
  port: number;
  trailing: Buffer;
  redirectTargetPort: number;
  stats: UpstreamStats;
}

function parseSocks5ConnectRequest(buf: Buffer): ParsedSocks5Request {
  if (buf.length < 4) return { status: "incomplete" };
  const ver = buf[0];
  const cmd = buf[1];
  const atyp = buf[3];
  if (ver !== 0x05 || cmd !== 0x01) {
    return { status: "unsupportedCmd" };
  }

  let host = "";
  let headerLen = 0;
  if (atyp === 0x01) {
    if (buf.length < 10) return { status: "incomplete" };
    host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
    headerLen = 10;
  } else if (atyp === 0x03) {
    if (buf.length < 5) return { status: "incomplete" };
    const len = buf[4];
    if (buf.length < 5 + len + 2) return { status: "incomplete" };
    host = buf.subarray(5, 5 + len).toString("utf8");
    headerLen = 5 + len + 2;
  } else if (atyp === 0x04) {
    if (buf.length < 22) return { status: "incomplete" };
    host = "::1";
    headerLen = 22;
  } else {
    return { status: "unsupportedAtyp" };
  }

  return {
    status: "ok",
    host,
    port: buf.readUInt16BE(headerLen - 2),
    headerLen,
  };
}

function connectSocks5Relay(params: ConnectSocks5RelayParams): void {
  const { client, host, port, trailing, redirectTargetPort, stats } = params;
  stats.proxiedConnections++;
  stats.targetsSeen.push(`${host}:${port}`);

  const shouldRedirect = host.endsWith(".lark.test") || host === "198.51.100.1";
  const dialHost = shouldRedirect ? "127.0.0.1" : host;
  const dialPort = shouldRedirect ? redirectTargetPort : port;

  const upstream = net.createConnection({ host: dialHost, port: dialPort }, () => {
    client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
    if (trailing.length > 0) {
      stats.proxiedBytes += trailing.length;
      upstream.write(trailing);
    }
    client.on("data", (d) => {
      stats.proxiedBytes += d.length;
    });
    upstream.on("data", (d) => {
      stats.proxiedBytes += d.length;
    });
    client.pipe(upstream);
    upstream.pipe(client);
  });

  upstream.on("error", () => {
    if (!client.destroyed) {
      client.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    }
  });
  client.on("error", () => upstream.destroy());
}

function handleSocks5Client(client: net.Socket, redirectTargetPort: number, stats: UpstreamStats): void {
  let stage: "greeting" | "request" | "relay" = "greeting";
  let buf = Buffer.alloc(0);

  const onData = (chunk: Buffer) => {
    if (stage === "relay") return;
    buf = Buffer.concat([buf, chunk]);

    if (stage === "greeting") {
      if (buf.length < 2) return;
      if (buf[0] !== 0x05) {
        client.destroy();
        return;
      }
      const nMethods = buf[1];
      if (buf.length < 2 + nMethods) return;
      buf = buf.subarray(2 + nMethods);
      client.write(Buffer.from([0x05, 0x00]));
      stage = "request";
    }

    if (stage === "request") {
      const parsed = parseSocks5ConnectRequest(buf);
      if (parsed.status === "incomplete") return;
      if (parsed.status === "unsupportedCmd") {
        client.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }
      if (parsed.status === "unsupportedAtyp") {
        client.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        return;
      }

      const trailing = buf.subarray(parsed.headerLen ?? 0);
      buf = Buffer.alloc(0);
      stage = "relay";
      client.off("data", onData);
      connectSocks5Relay({
        client,
        host: parsed.host ?? "",
        port: parsed.port ?? 0,
        trailing,
        redirectTargetPort,
        stats,
      });
    }
  };

  client.on("data", onData);
  client.on("error", () => {});
}

export function startLocalSocks5Upstream(
  redirectTargetPort: number,
): Promise<{ server: net.Server; port: number; stats: UpstreamStats }> {
  const stats: UpstreamStats = {
    proxiedConnections: 0,
    proxiedBytes: 0,
    targetsSeen: [],
  };

  return new Promise((resolve, reject) => {
    const server = net.createServer((client) => {
      handleSocks5Client(client, redirectTargetPort, stats);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr !== "object") {
        reject(new Error("SOCKS5 upstream failed to bind"));
        return;
      }
      resolve({ server, port: addr.port, stats });
    });
  });
}

export function httpGetViaProxy(
  proxyPort: number,
  targetUrl: string,
  timeoutMs = 8_000,
): Promise<{ statusCode: number; body: string }> {
  const parsed = new URL(targetUrl);
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      fn();
    };
    const req = http.request(
      {
        host: "127.0.0.1",
        port: proxyPort,
        method: "GET",
        path: targetUrl,
        headers: {
          Host: parsed.host,
          Connection: "close",
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        const resolveBody = () =>
          finish(() =>
            resolve({
              statusCode: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8"),
            }),
          );
        res.on("end", resolveBody);
        res.on("aborted", () => finish(() => reject(new Error("Proxy response aborted"))));
        res.on("error", (err) => finish(() => reject(err)));
        res.on("close", resolveBody);
      },
    );
    const hardTimer = setTimeout(() => {
      req.destroy();
      finish(() => reject(new Error(`Proxy request hard-timed out after ${timeoutMs}ms`)));
    }, timeoutMs);
    req.on("timeout", () => {
      req.destroy();
      finish(() => reject(new Error(`Proxy request timed out after ${timeoutMs}ms`)));
    });
    req.on("error", (err) => finish(() => reject(err)));
    req.end();
  });
}
