using System;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

public partial class SandboxTrafficBench {
    private static int ParseHttpStatus(string headerBlock) {
        if (string.IsNullOrEmpty(headerBlock)) return 0;
        var firstLine = headerBlock.Split(new string[] { "\r\n" }, StringSplitOptions.None)[0];
        var parts = firstLine.Split(' ');
        int status = 0;
        if (parts.Length >= 2) int.TryParse(parts[1], out status);
        return status;
    }

    public static int ProbeHttp204ViaProxy(string proxyHost, int proxyPort, string targetHost, int targetPort) {
        try {
            using (var tcp = new TcpClient()) {
                tcp.ReceiveTimeout = 6000;
                tcp.SendTimeout = 6000;
                tcp.Connect(proxyHost, proxyPort);
                using (var ns = tcp.GetStream()) {
                    string req = "GET http://" + targetHost + ":" + targetPort + "/generate_204 HTTP/1.1\r\n" +
                                 "Host: " + targetHost + ":" + targetPort + "\r\nConnection: close\r\n\r\n";
                    byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                    ns.Write(reqBytes, 0, reqBytes.Length);
                    byte[] leftover;
                    string hdr = ReadHeaders(ns, out leftover);
                    return ParseHttpStatus(hdr);
                }
            }
        } catch {
            return 0;
        }
    }

    public static BenchResult DownloadViaHttpProxy(string proxyHost, int proxyPort, string targetHost, int targetPort, int megabytes) {
        var res = new BenchResult();
        var sw = Stopwatch.StartNew();
        try {
            long expectedBytes = (long)megabytes * 1024L * 1024L;
            string expectedHash = ExpectedPatternSha256(megabytes);

            using (var tcp = new TcpClient()) {
                tcp.NoDelay = true;
                tcp.ReceiveTimeout = 30000;
                tcp.SendTimeout = 30000;
                tcp.Connect(proxyHost, proxyPort);
                using (var ns = tcp.GetStream()) {
                    string req = "GET http://" + targetHost + ":" + targetPort + "/blob/" + megabytes + " HTTP/1.1\r\n" +
                                 "Host: " + targetHost + ":" + targetPort + "\r\nConnection: close\r\n\r\n";
                    byte[] reqBytes = Encoding.ASCII.GetBytes(req);
                    ns.Write(reqBytes, 0, reqBytes.Length);

                    byte[] leftover;
                    string hdr = ReadHeaders(ns, out leftover);
                    var firstLine = hdr.Split(new string[] { "\r\n" }, StringSplitOptions.None)[0];
                    int status = ParseHttpStatus(hdr);
                    res.HttpStatus = status;
                    if (status != 200) {
                        res.Error = "Unexpected HTTP status: " + firstLine;
                        return res;
                    }

                    using (var sha = SHA256.Create()) {
                        long total = 0;
                        if (leftover.Length > 0) {
                            sha.TransformBlock(leftover, 0, leftover.Length, null, 0);
                            total += leftover.Length;
                        }
                        var buf = new byte[65536];
                        int n;
                        while ((n = ns.Read(buf, 0, buf.Length)) > 0) {
                            sha.TransformBlock(buf, 0, n, null, 0);
                            total += n;
                        }
                        sha.TransformFinalBlock(new byte[0], 0, 0);
                        sw.Stop();
                        string actualHash = BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
                        res.Bytes = total;
                        res.ElapsedMs = Math.Max(1, sw.ElapsedMilliseconds);
                        res.MegaBytesPerSec = (total / (1024.0 * 1024.0)) / (res.ElapsedMs / 1000.0);
                        res.MegabitsPerSec = res.MegaBytesPerSec * 8.0;
                        res.Sha256Match = (total == expectedBytes) && string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase);
                        if (!res.Sha256Match) {
                            res.Error = "Integrity mismatch: bytes=" + total + "/" + expectedBytes + ", sha=" + actualHash;
                        }
                    }
                }
            }
        } catch (Exception ex) {
            sw.Stop();
            res.ElapsedMs = sw.ElapsedMilliseconds;
            res.Error = ex.Message;
        }
        return res;
    }

    private static string PerformSocks5Connect(NetworkStream ns, string targetHost, int targetPort) {
        ns.Write(new byte[] { 5, 1, 0 }, 0, 3);
        var g = new byte[2];
        if (ReadExact(ns, g, 0, 2) < 2 || g[0] != 5 || g[1] != 0) {
            return "SOCKS5 greeting failed";
        }
        byte[] domBytes = Encoding.ASCII.GetBytes(targetHost);
        var creq = new byte[4 + 1 + domBytes.Length + 2];
        creq[0] = 5; creq[1] = 1; creq[2] = 0; creq[3] = 3;
        creq[4] = (byte)domBytes.Length;
        Buffer.BlockCopy(domBytes, 0, creq, 5, domBytes.Length);
        creq[5 + domBytes.Length] = (byte)((targetPort >> 8) & 0xFF);
        creq[6 + domBytes.Length] = (byte)(targetPort & 0xFF);
        ns.Write(creq, 0, creq.Length);

        var cresp = new byte[4];
        if (ReadExact(ns, cresp, 0, 4) < 4 || cresp[1] != 0) {
            return "SOCKS5 CONNECT rejected (rep=" + cresp[1] + ")";
        }
        int addrSkip = 0;
        if (cresp[3] == 1) {
            addrSkip = 4;
        } else if (cresp[3] == 4) {
            addrSkip = 16;
        } else if (cresp[3] == 3) {
            var lb = new byte[1];
            ReadExact(ns, lb, 0, 1);
            addrSkip = lb[0];
        }
        var tail = new byte[addrSkip + 2];
        ReadExact(ns, tail, 0, tail.Length);
        return null;
    }

    public static BenchResult UploadViaSocks5Proxy(string proxyHost, int proxyPort, string targetHost, int targetPort, int megabytes) {
        var res = new BenchResult();
        var sw = Stopwatch.StartNew();
        try {
            long totalBytes = (long)megabytes * 1024L * 1024L;
            string expectedHash = ExpectedPatternSha256(megabytes);

            using (var tcp = new TcpClient()) {
                tcp.NoDelay = true;
                tcp.ReceiveTimeout = 30000;
                tcp.SendTimeout = 30000;
                tcp.Connect(proxyHost, proxyPort);
                using (var ns = tcp.GetStream()) {
                    string socksErr = PerformSocks5Connect(ns, targetHost, targetPort);
                    if (socksErr != null) {
                        res.Error = socksErr;
                        return res;
                    }

                    string hdr = "POST /upload HTTP/1.1\r\nHost: " + targetHost + ":" + targetPort +
                                 "\r\nContent-Length: " + totalBytes + "\r\nConnection: close\r\n\r\n";
                    byte[] hdrBytes = Encoding.ASCII.GetBytes(hdr);
                    ns.Write(hdrBytes, 0, hdrBytes.Length);

                    long rem = totalBytes;
                    while (rem > 0) {
                        int step = (int)Math.Min(rem, Chunk64K.Length);
                        ns.Write(Chunk64K, 0, step);
                        rem -= step;
                    }

                    byte[] leftover;
                    string respHdr = ReadHeaders(ns, out leftover);
                    int status = ParseHttpStatus(respHdr);
                    res.HttpStatus = status;

                    var bodyMs = new MemoryStream();
                    if (leftover.Length > 0) bodyMs.Write(leftover, 0, leftover.Length);
                    var rbuf = new byte[4096];
                    int rn;
                    while ((rn = ns.Read(rbuf, 0, rbuf.Length)) > 0) {
                        bodyMs.Write(rbuf, 0, rn);
                    }
                    sw.Stop();

                    string bodyText = Encoding.UTF8.GetString(bodyMs.ToArray());
                    res.Bytes = totalBytes;
                    res.ElapsedMs = Math.Max(1, sw.ElapsedMilliseconds);
                    res.MegaBytesPerSec = (totalBytes / (1024.0 * 1024.0)) / (res.ElapsedMs / 1000.0);
                    res.MegabitsPerSec = res.MegaBytesPerSec * 8.0;
                    res.Sha256Match = (status == 200) && bodyText.Contains(expectedHash) && bodyText.Contains("\"bytes\":" + totalBytes);
                    if (!res.Sha256Match) {
                        res.Error = "Upload mismatch (status=" + status + ", body=" + bodyText + ")";
                    }
                }
            }
        } catch (Exception ex) {
            sw.Stop();
            res.ElapsedMs = sw.ElapsedMilliseconds;
            res.Error = ex.Message;
        }
        return res;
    }

    public static ConcurrentBenchResult RunConcurrentDownloads(string proxyHost, int proxyPort, string targetHost, int targetPort, int workers, int mbPerWorker) {
        var agg = new ConcurrentBenchResult();
        agg.Workers = workers;
        var sw = Stopwatch.StartNew();
        var tasks = new Task<BenchResult>[workers];
        for (int i = 0; i < workers; i++) {
            tasks[i] = Task.Run(() => DownloadViaHttpProxy(proxyHost, proxyPort, targetHost, targetPort, mbPerWorker));
        }
        Task.WaitAll(tasks);
        sw.Stop();

        agg.ElapsedMs = Math.Max(1, sw.ElapsedMilliseconds);
        foreach (var t in tasks) {
            var r = t.Result;
            if (r.Sha256Match) {
                agg.Succeeded++;
                agg.TotalBytes += r.Bytes;
            } else {
                agg.Failed++;
                if (string.IsNullOrEmpty(agg.FirstError)) agg.FirstError = r.Error;
            }
        }
        agg.AggregateMBps = (agg.TotalBytes / (1024.0 * 1024.0)) / (agg.ElapsedMs / 1000.0);
        return agg;
    }
}
