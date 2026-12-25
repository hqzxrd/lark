using System;
using System.Collections.Generic;
using System.IO;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class Win32Diag {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr hWndParent, EnumProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    public static string DumpProcessWindows(int pid) {
        var lines = new List<string>();
        EnumWindows((h, _) => {
            uint wpid = 0;
            GetWindowThreadProcessId(h, out wpid);
            if (wpid == (uint)pid) {
                var sb = new StringBuilder(512);
                GetWindowText(h, sb, sb.Capacity);
                var title = sb.ToString();
                if (!string.IsNullOrEmpty(title)) {
                    lines.Add("WIN: " + title);
                    EnumChildWindows(h, (ch, __) => {
                        var csb = new StringBuilder(1024);
                        GetWindowText(ch, csb, csb.Capacity);
                        var ct = csb.ToString();
                        if (!string.IsNullOrEmpty(ct)) lines.Add("  CHILD: " + ct);
                        return true;
                    }, IntPtr.Zero);
                }
            }
            return true;
        }, IntPtr.Zero);
        return string.Join(" | ", lines);
    }
}

public static class CdpClient {
    private static string JsonEscape(string s) {
        var sb = new StringBuilder(s.Length + 16);
        foreach (char c in s) {
            switch (c) {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\r': sb.Append("\\r"); break;
                case '\n': sb.Append("\\n"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.AppendFormat("\\u{0:x4}", (int)c);
                    else sb.Append(c);
                    break;
            }
        }
        return sb.ToString();
    }

    public static string EvalRaw(string wsUrl, string jsExpr, int timeoutMs) {
        using (var ws = new ClientWebSocket())
        using (var cts = new CancellationTokenSource(timeoutMs)) {
            ws.ConnectAsync(new Uri(wsUrl), cts.Token).GetAwaiter().GetResult();
            string payload = "{\"id\":1,\"method\":\"Runtime.evaluate\",\"params\":{\"expression\":\"" +
                             JsonEscape(jsExpr) +
                             "\",\"awaitPromise\":true,\"returnByValue\":true}}";
            byte[] sendBytes = Encoding.UTF8.GetBytes(payload);
            ws.SendAsync(new ArraySegment<byte>(sendBytes), WebSocketMessageType.Text, true, cts.Token).GetAwaiter().GetResult();

            var recvBuf = new byte[16384];
            while (true) {
                using (var ms = new MemoryStream()) {
                    WebSocketReceiveResult res;
                    do {
                        res = ws.ReceiveAsync(new ArraySegment<byte>(recvBuf), cts.Token).GetAwaiter().GetResult();
                        if (res.MessageType == WebSocketMessageType.Close) {
                            throw new Exception("CDP WebSocket closed before response");
                        }
                        ms.Write(recvBuf, 0, res.Count);
                    } while (!res.EndOfMessage);

                    string text = Encoding.UTF8.GetString(ms.ToArray());
                    if (text.Contains("\"id\":1")) {
                        try {
                            ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "ok", CancellationToken.None).Wait(250);
                        } catch {}
                        return text;
                    }
                }
            }
        }
    }
}
