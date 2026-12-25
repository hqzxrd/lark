using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public class BenchResult {
    public long Bytes;
    public long ElapsedMs;
    public double MegaBytesPerSec;
    public double MegabitsPerSec;
    public bool Sha256Match;
    public int HttpStatus;
    public string Error;
}

public class ConcurrentBenchResult {
    public int Workers;
    public int Succeeded;
    public int Failed;
    public long TotalBytes;
    public long ElapsedMs;
    public double AggregateMBps;
    public string FirstError;
}

public partial class SandboxTrafficBench : IDisposable {
    private static readonly byte[] Chunk64K = BuildChunk64K();
    private TcpListener _socksListener;
    private TcpListener _httpListener;
    private volatile bool _running;
    private int _httpPort;
    private long _proxiedConnections;
    private long _proxiedBytes;
    private long _httpHits;
    private ConcurrentBag<string> _targets = new ConcurrentBag<string>();
    private ConcurrentBag<string> _httpHosts = new ConcurrentBag<string>();

    private static byte[] BuildChunk64K() {
        var b = new byte[65536];
        for (int i = 0; i < b.Length; i++) {
            b[i] = (byte)((i * 31 + 17) & 0xFF);
        }
        return b;
    }

    public static string ExpectedPatternSha256(int megabytes) {
        long total = (long)megabytes * 1024L * 1024L;
        using (var sha = SHA256.Create()) {
            long rem = total;
            while (rem > 0) {
                int step = (int)Math.Min(rem, Chunk64K.Length);
                sha.TransformBlock(Chunk64K, 0, step, null, 0);
                rem -= step;
            }
            sha.TransformFinalBlock(new byte[0], 0, 0);
            return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
        }
    }

    public long ProxiedConnections { get { return Interlocked.Read(ref _proxiedConnections); } }
    public long ProxiedBytes { get { return Interlocked.Read(ref _proxiedBytes); } }
    public long HttpHits { get { return Interlocked.Read(ref _httpHits); } }

    public bool SawUpstreamTarget(string host) {
        foreach (var t in _targets) {
            if (string.Equals(t, host, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public void ResetCounters() {
        Interlocked.Exchange(ref _proxiedConnections, 0);
        Interlocked.Exchange(ref _proxiedBytes, 0);
        Interlocked.Exchange(ref _httpHits, 0);
        _targets = new ConcurrentBag<string>();
        _httpHosts = new ConcurrentBag<string>();
    }

    public void Start(int socksPort, int httpPort) {
        int workerMin, ioMin;
        ThreadPool.GetMinThreads(out workerMin, out ioMin);
        ThreadPool.SetMinThreads(Math.Max(workerMin, 256), Math.Max(ioMin, 256));
        _httpPort = httpPort;
        _running = true;
        _httpListener = new TcpListener(IPAddress.Loopback, httpPort);
        _httpListener.Start(128);
        _socksListener = new TcpListener(IPAddress.Loopback, socksPort);
        _socksListener.Start(128);

        Task.Run(() => AcceptHttpLoop());
        Task.Run(() => AcceptSocksLoop());
    }

    private void AcceptHttpLoop() {
        while (_running) {
            try {
                var client = _httpListener.AcceptTcpClient();
                Task.Run(() => HandleHttpClient(client));
            } catch {
                if (!_running) break;
            }
        }
    }

    private void AcceptSocksLoop() {
        while (_running) {
            try {
                var client = _socksListener.AcceptTcpClient();
                Task.Run(() => HandleSocksClient(client));
            } catch {
                if (!_running) break;
            }
        }
    }

    private static int ReadExact(NetworkStream s, byte[] buf, int offset, int count) {
        int total = 0;
        while (total < count) {
            int n = s.Read(buf, offset + total, count - total);
            if (n <= 0) return total;
            total += n;
        }
        return total;
    }

    private static string ReadHeaders(NetworkStream s, out byte[] leftover) {
        var ms = new MemoryStream();
        var buf = new byte[4096];
        leftover = new byte[0];
        while (ms.Length < 65536) {
            int n = s.Read(buf, 0, buf.Length);
            if (n <= 0) break;
            ms.Write(buf, 0, n);
            var arr = ms.ToArray();
            int idx = FindHeaderEnd(arr);
            if (idx >= 0) {
                int bodyStart = idx + 4;
                if (bodyStart < arr.Length) {
                    leftover = new byte[arr.Length - bodyStart];
                    Buffer.BlockCopy(arr, bodyStart, leftover, 0, leftover.Length);
                }
                return Encoding.ASCII.GetString(arr, 0, idx);
            }
        }
        return Encoding.ASCII.GetString(ms.ToArray());
    }

    private static int FindHeaderEnd(byte[] arr) {
        for (int i = 0; i <= arr.Length - 4; i++) {
            if (arr[i] == 13 && arr[i + 1] == 10 && arr[i + 2] == 13 && arr[i + 3] == 10) {
                return i;
            }
        }
        return -1;
    }

    private static void WriteBlobResponse(NetworkStream ns, string path) {
        int mb = 1;
        int.TryParse(path.Substring(6), out mb);
        if (mb < 1) mb = 1;
        long totalBytes = (long)mb * 1024L * 1024L;
        byte[] hdr = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
            totalBytes + "\r\nConnection: close\r\n\r\n");
        ns.Write(hdr, 0, hdr.Length);
        long rem = totalBytes;
        while (rem > 0) {
            int step = (int)Math.Min(rem, Chunk64K.Length);
            ns.Write(Chunk64K, 0, step);
            rem -= step;
        }
    }

    private static void HandleUploadRequest(NetworkStream ns, byte[] leftover, long contentLength) {
        using (var sha = SHA256.Create()) {
            long readTotal = 0;
            if (leftover.Length > 0) {
                int take = (int)Math.Min(leftover.Length, contentLength);
                sha.TransformBlock(leftover, 0, take, null, 0);
                readTotal += take;
            }
            var rbuf = new byte[65536];
            while (readTotal < contentLength) {
                int toRead = (int)Math.Min(rbuf.Length, contentLength - readTotal);
                int n = ns.Read(rbuf, 0, toRead);
                if (n <= 0) break;
                sha.TransformBlock(rbuf, 0, n, null, 0);
                readTotal += n;
            }
            sha.TransformFinalBlock(new byte[0], 0, 0);
            string hex = BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
            string body = "{\"bytes\":" + readTotal + ",\"sha256\":\"" + hex + "\"}";
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
            byte[] hdr = Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                bodyBytes.Length + "\r\nConnection: close\r\n\r\n");
            ns.Write(hdr, 0, hdr.Length);
            ns.Write(bodyBytes, 0, bodyBytes.Length);
        }
    }

    private void HandleHttpClient(TcpClient client) {
        using (client) {
            try {
                client.NoDelay = true;
                client.ReceiveTimeout = 30000;
                client.SendTimeout = 30000;
                using (var ns = client.GetStream()) {
                    byte[] leftover;
                    string headerBlock = ReadHeaders(ns, out leftover);
                    if (string.IsNullOrEmpty(headerBlock)) return;

                    var lines = headerBlock.Split(new string[] { "\r\n" }, StringSplitOptions.None);
                    if (lines.Length == 0) return;
                    var reqParts = lines[0].Split(' ');
                    if (reqParts.Length < 2) return;
                    string method = reqParts[0];
                    string path = reqParts[1];
                    long contentLength = 0;
                    string hostHdr = "";
                    for (int i = 1; i < lines.Length; i++) {
                        int colon = lines[i].IndexOf(':');
                        if (colon > 0) {
                            string k = lines[i].Substring(0, colon).Trim();
                            string v = lines[i].Substring(colon + 1).Trim();
                            if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) {
                                long.TryParse(v, out contentLength);
                            } else if (k.Equals("Host", StringComparison.OrdinalIgnoreCase)) {
                                hostHdr = v;
                            }
                        }
                    }

                    Interlocked.Increment(ref _httpHits);
                    if (!string.IsNullOrEmpty(hostHdr)) _httpHosts.Add(hostHdr);

                    if (path.StartsWith("/generate_204")) {
                        byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        ns.Write(resp, 0, resp.Length);
                        return;
                    }
                    if (path.StartsWith("/blob/")) {
                        WriteBlobResponse(ns, path);
                        return;
                    }
                    if (method.Equals("POST", StringComparison.OrdinalIgnoreCase) && path.StartsWith("/upload")) {
                        HandleUploadRequest(ns, leftover, contentLength);
                        return;
                    }

                    byte[] okResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                    ns.Write(okResp, 0, okResp.Length);
                }
            } catch {}
        }
    }

    private static bool TryReadSocksTarget(NetworkStream cs, out string targetHost, out int targetPort) {
        targetHost = "";
        targetPort = 0;
        var req = new byte[4];
        if (ReadExact(cs, req, 0, 4) < 4 || req[0] != 5 || req[1] != 1) return false;
        byte atyp = req[3];
        if (atyp == 1) {
            var ipb = new byte[4];
            if (ReadExact(cs, ipb, 0, 4) < 4) return false;
            targetHost = new IPAddress(ipb).ToString();
        } else if (atyp == 3) {
            var lenb = new byte[1];
            if (ReadExact(cs, lenb, 0, 1) < 1) return false;
            var domb = new byte[lenb[0]];
            if (ReadExact(cs, domb, 0, domb.Length) < domb.Length) return false;
            targetHost = Encoding.ASCII.GetString(domb);
        } else if (atyp == 4) {
            var ip6 = new byte[16];
            if (ReadExact(cs, ip6, 0, 16) < 16) return false;
            targetHost = new IPAddress(ip6).ToString();
        } else {
            return false;
        }
        var portb = new byte[2];
        if (ReadExact(cs, portb, 0, 2) < 2) return false;
        targetPort = (portb[0] << 8) | portb[1];
        return true;
    }

    private void HandleSocksClient(TcpClient client) {
        using (client) {
            try {
                client.NoDelay = true;
                client.ReceiveTimeout = 30000;
                client.SendTimeout = 30000;
                using (var cs = client.GetStream()) {
                    var head = new byte[2];
                    if (ReadExact(cs, head, 0, 2) < 2 || head[0] != 5) return;
                    var methods = new byte[head[1]];
                    if (ReadExact(cs, methods, 0, methods.Length) < methods.Length) return;
                    cs.Write(new byte[] { 5, 0 }, 0, 2);

                    string targetHost;
                    int targetPort;
                    if (!TryReadSocksTarget(cs, out targetHost, out targetPort)) return;

                    // Reject external/unrelated destinations (e.g. background auto-ping inside offline Sandbox)
                    // so they never pollute local HTTP mock counters.
                    if (targetPort != _httpPort) {
                        cs.Write(new byte[] { 5, 4, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
                        return;
                    }

                    _targets.Add(targetHost);
                    Interlocked.Increment(ref _proxiedConnections);

                    using (var upstream = new TcpClient()) {
                        upstream.NoDelay = true;
                        upstream.Connect(IPAddress.Loopback, _httpPort);
                        cs.Write(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, 0, 10);

                        using (var us = upstream.GetStream()) {
                            var t1 = Task.Run(() => Relay(cs, us));
                            Relay(us, cs);
                            try { client.Client.Shutdown(SocketShutdown.Send); } catch {}
                            try { t1.Wait(2000); } catch {}
                        }
                    }
                }
            } catch {}
        }
    }

    private void Relay(NetworkStream src, NetworkStream dst) {
        var buf = new byte[65536];
        try {
            int n;
            while ((n = src.Read(buf, 0, buf.Length)) > 0) {
                dst.Write(buf, 0, n);
                Interlocked.Add(ref _proxiedBytes, n);
            }
        } catch {}
    }

    public void Dispose() {
        _running = false;
        try { if (_socksListener != null) _socksListener.Stop(); } catch {}
        try { if (_httpListener != null) _httpListener.Stop(); } catch {}
    }
}
