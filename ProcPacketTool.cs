// 進程收發包工具：選一個進程，攔截它的 IPv4 TCP/UDP 封包，也可以對指定位址發包。
// 編譯：build.bat（用 Windows 內建的 .NET Framework csc，C# 5 語法）
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ProcPacketTool
{
    // 進程目前開著的一個 TCP/UDP 端點
    class ConnInfo
    {
        public string Proto;      // "TCP" 或 "UDP"
        public IPAddress LocalIp;
        public int LocalPort;
        public IPAddress RemoteIp; // UDP 沒有遠端
        public int RemotePort;
        public string State;
    }

    // 抓到的一個封包
    class PacketInfo
    {
        public DateTime Time;
        public string Direction;  // "收" 或 "發"
        public string Proto;
        public IPAddress SrcIp, DstIp;
        public int SrcPort, DstPort;
        public string Flags;      // TCP 旗標，例如 "ACK PSH"；UDP 為空字串
        public string Kind;       // GET、POST、HTTP 200、TLS 資料…；認不出來是空字串
        public byte[] Payload;
        public long Seq;          // 存進清單時編的流水號，CLI 用 --since 取新封包
    }

    static class NetTable
    {
        const int AF_INET = 2;
        const int TCP_TABLE_OWNER_PID_ALL = 5;
        const int UDP_TABLE_OWNER_PID = 1;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedTcpTable(IntPtr pTable, ref int size, bool order, int af, int tableClass, uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedUdpTable(IntPtr pTable, ref int size, bool order, int af, int tableClass, uint reserved);

        static readonly string[] TcpStates = {
            "?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1",
            "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"
        };

        static int Port(uint raw)
        {
            return (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));
        }

        delegate uint TableFn(IntPtr p, ref int size, bool order, int af, int cls, uint reserved);

        static byte[] ReadTable(TableFn fn, int cls)
        {
            int size = 0;
            fn(IntPtr.Zero, ref size, false, AF_INET, cls, 0);
            for (int attempt = 0; attempt < 5; attempt++)
            {
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint ret = fn(buf, ref size, false, AF_INET, cls, 0);
                    if (ret == 0)
                    {
                        byte[] data = new byte[size];
                        Marshal.Copy(buf, data, 0, size);
                        return data;
                    }
                    if (ret != 122) return new byte[4]; // 122 = ERROR_INSUFFICIENT_BUFFER，表格變大了就重試
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return new byte[4];
        }

        // 查本機某個埠目前屬於哪個進程；找不到回傳 0（例如連線已進入 TIME_WAIT）
        public static int OwnerOf(string proto, int localPort)
        {
            if (proto == "TCP")
            {
                byte[] tcp = ReadTable(GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL);
                int n = BitConverter.ToInt32(tcp, 0);
                for (int i = 0; i < n; i++)
                {
                    int o = 4 + i * 24;
                    if (Port(BitConverter.ToUInt32(tcp, o + 8)) != localPort) continue;
                    int pid = BitConverter.ToInt32(tcp, o + 20);
                    if (pid != 0) return pid;
                }
            }
            else
            {
                byte[] udp = ReadTable(GetExtendedUdpTable, UDP_TABLE_OWNER_PID);
                int n = BitConverter.ToInt32(udp, 0);
                for (int i = 0; i < n; i++)
                {
                    int o = 4 + i * 12;
                    if (Port(BitConverter.ToUInt32(udp, o + 4)) != localPort) continue;
                    int pid = BitConverter.ToInt32(udp, o + 8);
                    if (pid != 0) return pid;
                }
            }
            return 0;
        }

        public static List<ConnInfo> ForPid(int pid)
        {
            var list = new List<ConnInfo>();

            byte[] tcp = ReadTable(GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL);
            int n = BitConverter.ToInt32(tcp, 0);
            for (int i = 0; i < n; i++)
            {
                int o = 4 + i * 24; // MIB_TCPROW_OWNER_PID：6 個 DWORD
                if (BitConverter.ToInt32(tcp, o + 20) != pid) continue;
                uint state = BitConverter.ToUInt32(tcp, o);
                list.Add(new ConnInfo {
                    Proto = "TCP",
                    LocalIp = new IPAddress(BitConverter.ToUInt32(tcp, o + 4)),
                    LocalPort = Port(BitConverter.ToUInt32(tcp, o + 8)),
                    RemoteIp = new IPAddress(BitConverter.ToUInt32(tcp, o + 12)),
                    RemotePort = Port(BitConverter.ToUInt32(tcp, o + 16)),
                    State = state < TcpStates.Length ? TcpStates[state] : state.ToString()
                });
            }

            byte[] udp = ReadTable(GetExtendedUdpTable, UDP_TABLE_OWNER_PID);
            n = BitConverter.ToInt32(udp, 0);
            for (int i = 0; i < n; i++)
            {
                int o = 4 + i * 12; // MIB_UDPROW_OWNER_PID：3 個 DWORD
                if (BitConverter.ToInt32(udp, o + 8) != pid) continue;
                list.Add(new ConnInfo {
                    Proto = "UDP",
                    LocalIp = new IPAddress(BitConverter.ToUInt32(udp, o)),
                    LocalPort = Port(BitConverter.ToUInt32(udp, o + 4)),
                    State = ""
                });
            }
            return list;
        }
    }

    // 用 Windows 原始通訊端（SIO_RCVALL）抓一張網卡上的所有 IPv4 封包，再依進程的埠號篩選
    class RawCapture
    {
        readonly IPAddress bindIp;
        readonly Func<HashSet<string>> getPorts; // "TCP:80"、"UDP:53" 這種鍵，每秒由主畫面更新
        readonly Func<int> getPid;
        readonly ConcurrentQueue<PacketInfo> output;
        Socket sock;
        Thread thread;
        volatile bool running;

        // 每秒更新的埠清單會漏掉剛開的連線（1 秒內開完又關的會整條漏掉），
        // 所以遇到不認得的本機埠就當場查一次是誰的，結果暫存幾秒
        readonly Dictionary<string, KeyValuePair<int, DateTime>> ownerCache = new Dictionary<string, KeyValuePair<int, DateTime>>();
        static readonly TimeSpan OwnerCacheTtl = TimeSpan.FromSeconds(3);

        // 統計：網卡上看到的 TCP/UDP 封包數、屬於目標的封包數、當場查表才認出的封包數
        public long SeenTotal, SeenMatched, SeenByLookup;

        public RawCapture(IPAddress ip, Func<HashSet<string>> ports, Func<int> pid, ConcurrentQueue<PacketInfo> q)
        {
            bindIp = ip; getPorts = ports; getPid = pid; output = q;
        }

        bool BelongsToTarget(string proto, int localPort, HashSet<string> ports)
        {
            string key = proto + ":" + localPort;
            if (ports.Contains(key)) return true;
            int target = getPid();
            if (target < 0) return false;
            KeyValuePair<int, DateTime> cached;
            if (!ownerCache.TryGetValue(key, out cached) || DateTime.Now - cached.Value > OwnerCacheTtl)
            {
                int owner = 0;
                try { owner = NetTable.OwnerOf(proto, localPort); } catch { }
                cached = new KeyValuePair<int, DateTime>(owner, DateTime.Now);
                ownerCache[key] = cached;
                if (ownerCache.Count > 20000) ownerCache.Clear();
            }
            if (cached.Key == target) { SeenByLookup++; return true; }
            return false;
        }

        public void Start()
        {
            sock = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            sock.Bind(new IPEndPoint(bindIp, 0));
            sock.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
            sock.IOControl(IOControlCode.ReceiveAll, new byte[] { 1, 0, 0, 0 }, new byte[4]);
            sock.ReceiveBufferSize = 4 * 1024 * 1024;
            running = true;
            thread = new Thread(Loop) { IsBackground = true, Name = "capture" };
            thread.Start();
        }

        public void Stop()
        {
            running = false;
            try { sock.Close(); } catch { }
        }

        void Loop()
        {
            byte[] buf = new byte[65535];
            while (running)
            {
                int len;
                try { len = sock.Receive(buf); }
                catch { break; }
                PacketInfo p = Parse(buf, len);
                if (p != null) output.Enqueue(p);
            }
        }

        PacketInfo Parse(byte[] b, int len)
        {
            if (len < 20 || (b[0] >> 4) != 4) return null;
            int ihl = (b[0] & 0x0F) * 4;
            int ipLen = (b[2] << 8) | b[3];
            // 網卡開了大型傳送卸載（TSO）時，送出的封包 IP 長度欄位可能是 0，改用實際收到的長度
            int totalLen = ipLen == 0 ? len : Math.Min(ipLen, len);
            int proto = b[9];
            var src = new IPAddress(new[] { b[12], b[13], b[14], b[15] });
            var dst = new IPAddress(new[] { b[16], b[17], b[18], b[19] });

            string pname; int hdr;
            if (proto == 6)
            {
                if (totalLen < ihl + 20) return null;
                pname = "TCP"; hdr = ((b[ihl + 12] >> 4) & 0x0F) * 4;
            }
            else if (proto == 17)
            {
                if (totalLen < ihl + 8) return null;
                pname = "UDP"; hdr = 8;
            }
            else return null;

            int sport = (b[ihl] << 8) | b[ihl + 1];
            int dport = (b[ihl + 2] << 8) | b[ihl + 3];

            SeenTotal++;
            HashSet<string> ports = getPorts();
            string dir;
            if (src.Equals(bindIp) && BelongsToTarget(pname, sport, ports)) dir = "發";
            else if (dst.Equals(bindIp) && BelongsToTarget(pname, dport, ports)) dir = "收";
            else return null;
            SeenMatched++;

            string flags = "";
            if (proto == 6)
            {
                byte f = b[ihl + 13];
                var names = new List<string>();
                if ((f & 0x02) != 0) names.Add("SYN");
                if ((f & 0x10) != 0) names.Add("ACK");
                if ((f & 0x08) != 0) names.Add("PSH");
                if ((f & 0x01) != 0) names.Add("FIN");
                if ((f & 0x04) != 0) names.Add("RST");
                if ((f & 0x20) != 0) names.Add("URG");
                flags = string.Join(" ", names);
            }

            int start = ihl + hdr;
            int plen = Math.Max(0, totalLen - start);
            byte[] payload = new byte[plen];
            if (plen > 0) Buffer.BlockCopy(b, start, payload, 0, plen);

            return new PacketInfo {
                Time = DateTime.Now, Direction = dir, Proto = pname,
                SrcIp = src, SrcPort = sport, DstIp = dst, DstPort = dport, Flags = flags, Payload = payload,
                Kind = Http.Classify(pname, payload)
            };
        }
    }

    static class Hex
    {
        public static string Dump(byte[] data)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < data.Length; i += 16)
            {
                sb.Append(i.ToString("X4")).Append("  ");
                for (int j = 0; j < 16; j++)
                    sb.Append(i + j < data.Length ? data[i + j].ToString("X2") + " " : "   ");
                sb.Append(" ");
                for (int j = 0; j < 16 && i + j < data.Length; j++)
                {
                    byte c = data[i + j];
                    sb.Append(c >= 0x20 && c < 0x7F ? (char)c : '.');
                }
                sb.AppendLine();
            }
            return sb.ToString();
        }

        public static string Preview(byte[] data, int max)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < data.Length && i < max; i++)
            {
                byte c = data[i];
                sb.Append(c >= 0x20 && c < 0x7F ? (char)c : '.');
            }
            return sb.ToString();
        }

        public static byte[] Parse(string text)
        {
            string s = new string(text.Where(c => !char.IsWhiteSpace(c)).ToArray());
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s.Substring(2);
            if (s.Length % 2 != 0) throw new FormatException("十六進位字數必須是偶數");
            byte[] r = new byte[s.Length / 2];
            for (int i = 0; i < r.Length; i++) r[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return r;
        }
    }

    // 一筆 API 呼叫：HTTP 請求配上它的回應；HTTPS 只有主機名稱
    class ApiEntry
    {
        public DateTime Time;
        public string Method, Host, Path, Status = "";
        public string Flow;                       // 客戶端→伺服器 的 "ip:port>ip:port"
        public List<byte> Req = new List<byte>();
        public List<byte> Resp = new List<byte>();
        public ListViewItem Item;
        public long Id;                          // 流水號，CLI 用
        public string Source = "收包";            // "收包" 或 "代理"
        public string Scheme;                    // 代理記錄才有："http" 或 "https"
        public int Pid;
        public string ProcName = "";
        public string Note;                      // 錯誤或截斷說明

        public string Url
        {
            get
            {
                if (Scheme != null) return Scheme + "://" + Host + Path;
                if (Method == "HTTPS") return "https://" + Host;
                return "http://" + Host + Path;
            }
        }
    }

    static class Http
    {
        static readonly string[] Methods = { "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT" };

        static bool StartsWith(byte[] p, string s)
        {
            if (p.Length < s.Length) return false;
            for (int i = 0; i < s.Length; i++) if (p[i] != (byte)s[i]) return false;
            return true;
        }

        public static bool IsRequest(string kind) { return Methods.Contains(kind); }
        public static bool IsResponse(string kind) { return kind.StartsWith("HTTP"); }

        // 依封包開頭判斷類型
        public static string Classify(string proto, byte[] p)
        {
            if (proto != "TCP" || p.Length < 4) return "";
            foreach (var m in Methods) if (StartsWith(p, m + " ")) return m;
            if (StartsWith(p, "HTTP/1."))
                return p.Length >= 12 ? "HTTP " + Encoding.ASCII.GetString(p, 9, 3) : "HTTP";
            if (p.Length >= 6 && p[1] == 3 && p[2] <= 4)
            {
                if (p[0] == 0x16) return p[5] == 1 ? "TLS ClientHello" : "TLS 握手";
                if (p[0] == 0x17) return "TLS 資料";
                if (p[0] == 0x15) return "TLS 警示";
                if (p[0] == 0x14) return "TLS";
            }
            return "";
        }

        // 從 TLS ClientHello 讀出 SNI（連線的主機名稱）
        public static string Sni(byte[] p)
        {
            try
            {
                int o = 5;                      // 跳過 TLS record header
                if (p[o] != 1) return null;     // ClientHello
                o += 4 + 2 + 32;                // handshake header、版本、random
                o += 1 + p[o];                  // session id
                o += 2 + ((p[o] << 8) | p[o + 1]); // cipher suites
                o += 1 + p[o];                  // compression methods
                int extEnd = o + 2 + ((p[o] << 8) | p[o + 1]);
                o += 2;
                while (o + 4 <= extEnd && o + 4 <= p.Length)
                {
                    int type = (p[o] << 8) | p[o + 1];
                    int len = (p[o + 2] << 8) | p[o + 3];
                    o += 4;
                    if (type == 0) // server_name
                    {
                        int nameLen = (p[o + 3] << 8) | p[o + 4];
                        return Encoding.ASCII.GetString(p, o + 5, nameLen);
                    }
                    o += len;
                }
            }
            catch { }
            return null;
        }

        public static int HeaderEnd(byte[] p)
        {
            for (int i = 0; i + 3 < p.Length; i++)
                if (p[i] == 13 && p[i + 1] == 10 && p[i + 2] == 13 && p[i + 3] == 10) return i + 4;
            return -1;
        }

        public static string HeaderValue(string head, string name)
        {
            foreach (var line in head.Split('\n'))
            {
                int c = line.IndexOf(':');
                if (c > 0 && string.Equals(line.Substring(0, c).Trim(), name, StringComparison.OrdinalIgnoreCase))
                    return line.Substring(c + 1).Trim();
            }
            return null;
        }

        static byte[] Dechunk(byte[] body)
        {
            var ms = new System.IO.MemoryStream();
            int o = 0;
            while (o < body.Length)
            {
                int lineEnd = o;
                while (lineEnd + 1 < body.Length && !(body[lineEnd] == 13 && body[lineEnd + 1] == 10)) lineEnd++;
                if (lineEnd + 1 >= body.Length) break;
                string sizeText = Encoding.ASCII.GetString(body, o, lineEnd - o).Split(';')[0].Trim();
                int size = Convert.ToInt32(sizeText, 16);
                o = lineEnd + 2;
                if (size == 0) break;
                int n = Math.Min(size, body.Length - o);
                ms.Write(body, o, n);
                o += n + 2;
            }
            return ms.ToArray();
        }

        static byte[] Decompress(byte[] body, string encoding)
        {
            using (var input = new System.IO.MemoryStream(body))
            using (System.IO.Stream z = encoding.Contains("gzip")
                ? (System.IO.Stream)new System.IO.Compression.GZipStream(input, System.IO.Compression.CompressionMode.Decompress)
                : new System.IO.Compression.DeflateStream(input, System.IO.Compression.CompressionMode.Decompress))
            using (var output = new System.IO.MemoryStream())
            {
                try { z.CopyTo(output); } catch { } // 資料不完整時盡量解出前面的部分
                return output.ToArray();
            }
        }

        static bool LooksBinary(byte[] b)
        {
            int n = Math.Min(b.Length, 512), bad = 0;
            for (int i = 0; i < n; i++) if (b[i] < 9 || (b[i] > 13 && b[i] < 32)) bad++;
            return n > 0 && bad * 10 > n;
        }

        // 把一個 HTTP 請求或回應轉成可讀的文字：標頭原樣、內容依編碼解開
        public static string Decode(byte[] data)
        {
            if (data.Length == 0) return "(尚未收到)";
            int he = HeaderEnd(data);
            if (he < 0) return Encoding.UTF8.GetString(data) + "\r\n(標頭不完整)";
            string head = Encoding.UTF8.GetString(data, 0, he);
            byte[] body = new byte[data.Length - he];
            Buffer.BlockCopy(data, he, body, 0, body.Length);
            if (body.Length == 0) return head;

            string notes = "";
            try
            {
                string te = HeaderValue(head, "Transfer-Encoding");
                if (te != null && te.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0) { body = Dechunk(body); notes += "[已解 chunked] "; }
                string ce = HeaderValue(head, "Content-Encoding");
                if (ce != null && (ce.Contains("gzip") || ce.Contains("deflate"))) { body = Decompress(body, ce); notes += "[已解 " + ce + "] "; }
            }
            catch { notes += "[解碼失敗，顯示原始內容] "; }

            if (LooksBinary(body)) return head + notes + "\r\n" + Hex.Dump(body);

            Encoding enc = Encoding.UTF8;
            string ct = HeaderValue(head, "Content-Type");
            if (ct != null)
            {
                int i = ct.IndexOf("charset=", StringComparison.OrdinalIgnoreCase);
                if (i >= 0)
                {
                    try { enc = Encoding.GetEncoding(ct.Substring(i + 8).Trim(' ', '"', ';')); } catch { }
                }
            }
            return head + (notes.Length > 0 ? notes + "\r\n" : "") + enc.GetString(body);
        }

        public static string Normalize(string s)
        {
            return s.Replace("\r\n", "\n").Replace("\n", "\r\n");
        }
    }

    // 封包過濾條件：畫面上的過濾列和 CLI 的 packets 指令共用
    class PacketFilter
    {
        public string Dir = "全部";   // 全部、收、發
        public string Kind = "全部";  // 全部、HTTP、TLS、其他
        public string Proto;          // null 表示不限，否則 TCP 或 UDP
        public int Port;              // 0 表示不限，否則來源或目的埠其中之一
        public DateTime? From, To;    // 時間範圍（含頭尾）
        public long SeqFrom, SeqTo;   // 流水號範圍（含頭尾），0 表示不限
        public List<byte[]> Needles = new List<byte[]>();
        public bool IgnoreCase, HasText;

        // 回傳 false 表示十六進位格式錯（這時什麼都不會符合）
        public bool SetText(string q, bool hex)
        {
            Needles = new List<byte[]>();
            IgnoreCase = false;
            HasText = q != null && q.Trim().Length > 0;
            if (!HasText) return true;
            if (hex)
            {
                try { Needles.Add(Hex.Parse(q)); return true; }
                catch { return false; }
            }
            // 文字：同一段字用幾種常見編碼都找一次（遊戲常用 Big5）
            IgnoreCase = true;
            var encs = new List<Encoding> { Encoding.UTF8, Encoding.Unicode };
            try { encs.Add(Encoding.GetEncoding(950)); } catch { }
            foreach (var enc in encs)
            {
                byte[] b = enc.GetBytes(q);
                if (b.Length > 0 && !Needles.Any(x => x.SequenceEqual(b))) Needles.Add(b);
            }
            return true;
        }

        public bool Matches(PacketInfo p)
        {
            if (Dir != "全部" && p.Direction != Dir) return false;
            if (Kind == "HTTP" && !(Http.IsRequest(p.Kind) || Http.IsResponse(p.Kind))) return false;
            if (Kind == "TLS" && !p.Kind.StartsWith("TLS")) return false;
            if (Kind == "其他" && p.Kind != "") return false;
            if (Proto != null && p.Proto != Proto) return false;
            if (Port != 0 && p.SrcPort != Port && p.DstPort != Port) return false;
            if (From.HasValue && p.Time < From.Value) return false;
            if (To.HasValue && p.Time > To.Value) return false;
            if (SeqFrom != 0 && p.Seq < SeqFrom) return false;
            if (SeqTo != 0 && p.Seq > SeqTo) return false;
            if (HasText && !Needles.Any(n => IndexOf(p.Payload, n, IgnoreCase) >= 0)) return false;
            return true;
        }

        // 解析時間：可以只給時間（當天），或含日期。isEnd 為 true 時補到該精度的最後一刻，
        // 例如 --to 13:51:46 包含 13:51:46.999
        public static bool TryParseTime(string s, bool isEnd, out DateTime result)
        {
            string[] withDate = { "yyyy-MM-dd HH:mm:ss.fff", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd HH:mm" };
            string[] timeOnly = { "HH:mm:ss.fff", "HH:mm:ss", "HH:mm" };
            // 補到該精度的最後一刻（封包時間比毫秒更細，例如 19.0183 要算在 --to 19.018 裡）
            TimeSpan[] pad = {
                TimeSpan.FromTicks(TimeSpan.TicksPerMillisecond - 1),
                TimeSpan.FromTicks(TimeSpan.TicksPerSecond - 1),
                TimeSpan.FromTicks(TimeSpan.TicksPerMinute - 1)
            };
            var ci = System.Globalization.CultureInfo.InvariantCulture;
            s = s.Trim().Replace('T', ' ');
            for (int i = 0; i < 3; i++)
            {
                if (DateTime.TryParseExact(s, withDate[i], ci, System.Globalization.DateTimeStyles.None, out result))
                {
                    if (isEnd) result += pad[i];
                    return true;
                }
                if (DateTime.TryParseExact(s, timeOnly[i], ci, System.Globalization.DateTimeStyles.None, out result))
                {
                    result = DateTime.Today + result.TimeOfDay;
                    if (result > DateTime.Now.AddMinutes(1)) result = result.AddDays(-1); // 比現在還晚，就是指昨天
                    if (isEnd) result += pad[i];
                    return true;
                }
            }
            result = DateTime.MinValue;
            return false;
        }

        static int IndexOf(byte[] hay, byte[] needle, bool ignoreAsciiCase)
        {
            if (needle.Length == 0 || needle.Length > hay.Length) return -1;
            for (int i = 0; i <= hay.Length - needle.Length; i++)
            {
                int j = 0;
                for (; j < needle.Length; j++)
                {
                    byte a = hay[i + j], b = needle[j];
                    if (a == b) continue;
                    if (ignoreAsciiCase && a < 128 && b < 128 && char.ToLowerInvariant((char)a) == char.ToLowerInvariant((char)b)) continue;
                    break;
                }
                if (j == needle.Length) return i;
            }
            return -1;
        }
    }

    partial class MainForm : Form
    {
        // 進程選擇
        RadioButton rbProc = new RadioButton { Text = "依進程", AutoSize = true, Checked = true };
        RadioButton rbWin = new RadioButton { Text = "依視窗", AutoSize = true };
        Label lblPicker = new Label { Text = "◎ 按住拖到視窗上", AutoSize = true, BorderStyle = BorderStyle.FixedSingle, Padding = new Padding(4), Cursor = Cursors.Cross, BackColor = Color.LightYellow };
        Label lblTargetKind = new Label { Text = "進程：", AutoSize = true };
        CheckBox chkHiddenWin = new CheckBox { Text = "含隱藏視窗", AutoSize = true, Checked = true, Enabled = false };
        TextBox txtSearch = new TextBox { Width = 150 };
        CheckBox chkOnly32 = new CheckBox { Text = "只顯示 32 位元", AutoSize = true };
        Label lblCount = new Label { AutoSize = true, ForeColor = Color.Gray };
        ComboBox cboProc = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 340, MaxDropDownItems = 25 };
        Button btnRefresh = new Button { Text = "重新整理", AutoSize = true };
        Label lblPid = new Label { Text = "PID：-", AutoSize = true, Font = new Font("Microsoft JhengHei UI", 10f, FontStyle.Bold) };

        // 抓包
        ComboBox cboIface = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 260 };
        Button btnCapture = new Button { Text = "開始收包", AutoSize = true };
        Button btnClear = new Button { Text = "清除", AutoSize = true };
        CheckBox chkHideEmpty = new CheckBox { Text = "隱藏無資料封包", AutoSize = true, Checked = true };
        Label lblAdmin = new Label { AutoSize = true };
        Button btnElevate = new Button { Text = "以系統管理員重新啟動", AutoSize = true };

        ListView lvConn = new ListView { View = View.Details, FullRowSelect = true, Dock = DockStyle.Fill, HideSelection = false };
        ListView lvPkt = new ListView { View = View.Details, FullRowSelect = true, Dock = DockStyle.Fill, HideSelection = false };
        TextBox txtDetail = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Dock = DockStyle.Fill, Font = new Font("Consolas", 9f), MaxLength = 0 };

        // 封包過濾
        ComboBox cboFilterDir = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 60 };
        ComboBox cboFilterKind = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 70 };
        TextBox txtFilter = new TextBox { Width = 200 };
        CheckBox chkFilterHex = new CheckBox { Text = "十六進位", AutoSize = true };
        Button btnFilterReset = new Button { Text = "清除過濾", AutoSize = true };
        Button btnExport = new Button { Text = "匯出…", AutoSize = true };
        Label lblFilterCount = new Label { AutoSize = true, ForeColor = Color.Gray };
        System.Windows.Forms.Timer filterTimer = new System.Windows.Forms.Timer { Interval = 300 };

        // API 分頁
        TabControl tabs = new TabControl { Dock = DockStyle.Fill };
        ListView lvApi = new ListView { View = View.Details, FullRowSelect = true, Dock = DockStyle.Fill, HideSelection = false };
        TextBox txtApiFilter = new TextBox { Width = 220 };
        CheckBox chkApiOnlyTarget = new CheckBox { Text = "只看目標進程", AutoSize = true, Checked = true };

        // HTTPS 解密代理
        TextBox txtProxyPort = new TextBox { Width = 50, Text = "8888" };
        CheckBox chkDecryptOnlyTarget = new CheckBox { Text = "只解密目標進程", AutoSize = true, Checked = true };
        Button btnProxy = new Button { Text = "啟動解密代理", AutoSize = true };
        Button btnCert = new Button { Text = "移除根憑證", AutoSize = true };
        Label lblProxy = new Label { AutoSize = true, ForeColor = Color.DimGray };
        MitmProxy proxy;
        readonly ConcurrentQueue<ApiEntry> proxyQueue = new ConcurrentQueue<ApiEntry>();
        volatile bool decryptOnlyTarget = true;
        Label lblApiCount = new Label { AutoSize = true, ForeColor = Color.Gray };
        readonly List<ApiEntry> apiEntries = new List<ApiEntry>();
        readonly Dictionary<string, Queue<ApiEntry>> pendingResp = new Dictionary<string, Queue<ApiEntry>>();
        readonly Dictionary<string, KeyValuePair<ApiEntry, bool>> lastByFlow = new Dictionary<string, KeyValuePair<ApiEntry, bool>>(); // bool：true 表示請求方向
        const int MaxApi = 5000;
        const int MaxBody = 512 * 1024;

        // 目前生效的過濾條件（畫面上的過濾列）
        PacketFilter uiFilter = new PacketFilter();
        long packetSeq, apiSeq;

        // 發包
        ComboBox cboSendProto = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 135 };
        TextBox txtOpcode = new TextBox { Width = 60, Text = "1962" };
        TextBox txtHost = new TextBox { Width = 140, Text = "127.0.0.1" };
        TextBox txtPort = new TextBox { Width = 60, Text = "80" };
        CheckBox chkHex = new CheckBox { Text = "十六進位", AutoSize = true };
        TextBox txtPayload = new TextBox { Multiline = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Font = new Font("Consolas", 9f) };
        Button btnSend = new Button { Text = "發包", AutoSize = true };
        TextBox txtLog = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Dock = DockStyle.Fill, Font = new Font("Consolas", 9f) };

        System.Windows.Forms.Timer uiTimer = new System.Windows.Forms.Timer { Interval = 200 };
        System.Windows.Forms.Timer connTimer = new System.Windows.Forms.Timer { Interval = 1000 };

        readonly ConcurrentQueue<PacketInfo> queue = new ConcurrentQueue<PacketInfo>();
        readonly List<PacketInfo> packets = new List<PacketInfo>();
        volatile HashSet<string> portSet = new HashSet<string>();
        RawCapture capture;
        volatile int currentPid = -1; // 收包執行緒也會讀
        long hiddenEmpty;            // 被「隱藏無資料封包」藏掉的數量
        Label lblCapStats = new Label { AutoSize = true, ForeColor = Color.DimGray };
        const int MaxPackets = 20000;

        public MainForm(int preselectPid)
        {
            currentPid = preselectPid;
            Text = "進程收發包工具";
            Width = 1200; Height = 800;
            Font = new Font("Microsoft JhengHei UI", 9f);

            cboSendProto.Items.AddRange(new object[] { "Online 既有 Socket", "TCP 新連線", "UDP 新連線" });
            cboSendProto.SelectedIndex = 0;

            lvConn.Columns.Add("協定", 50);
            lvConn.Columns.Add("本機位址", 170);
            lvConn.Columns.Add("遠端位址", 170);
            lvConn.Columns.Add("狀態", 100);

            lvPkt.Columns.Add("時間", 90);
            lvPkt.Columns.Add("方向", 45);
            lvPkt.Columns.Add("協定", 50);
            lvPkt.Columns.Add("類型", 90);
            lvPkt.Columns.Add("來源", 160);
            lvPkt.Columns.Add("目的", 160);
            lvPkt.Columns.Add("旗標", 90);
            lvPkt.Columns.Add("長度", 55);
            lvPkt.Columns.Add("內容預覽", 300);

            lvApi.Columns.Add("時間", 90);
            lvApi.Columns.Add("方法", 60);
            lvApi.Columns.Add("狀態", 50);
            lvApi.Columns.Add("主機", 200);
            lvApi.Columns.Add("路徑", 320);
            lvApi.Columns.Add("請求", 60);
            lvApi.Columns.Add("回應", 70);
            lvApi.Columns.Add("進程", 120);
            lvApi.Columns.Add("來源", 45);

            cboFilterDir.Items.AddRange(new object[] { "全部", "收", "發" });
            cboFilterDir.SelectedIndex = 0;
            cboFilterKind.Items.AddRange(new object[] { "全部", "HTTP", "TLS", "其他" });
            cboFilterKind.SelectedIndex = 0;

            BuildLayout();

            // 過濾條件一變就重建清單；打字時等 0.3 秒停手再重建
            cboFilterDir.SelectedIndexChanged += (s, e) => RebuildPacketList();
            cboFilterKind.SelectedIndexChanged += (s, e) => RebuildPacketList();
            chkFilterHex.CheckedChanged += (s, e) => RebuildPacketList();
            txtFilter.TextChanged += (s, e) => { filterTimer.Stop(); filterTimer.Start(); };
            filterTimer.Tick += (s, e) => { filterTimer.Stop(); RebuildPacketList(); };
            btnExport.Click += (s, e) => ExportPackets(lvPkt.SelectedIndices.Count > 0); // 有選取就匯出選取的，否則匯出清單全部
            btnFilterReset.Click += (s, e) =>
            {
                cboFilterDir.SelectedIndex = 0; cboFilterKind.SelectedIndex = 0;
                chkFilterHex.Checked = false; txtFilter.Text = "";
                RebuildPacketList();
            };
            txtApiFilter.TextChanged += (s, e) => RebuildApiList();
            chkApiOnlyTarget.CheckedChanged += (s, e) => RebuildApiList();
            chkDecryptOnlyTarget.CheckedChanged += (s, e) => decryptOnlyTarget = chkDecryptOnlyTarget.Checked;
            btnProxy.Click += (s, e) => ToggleProxy();
            btnCert.Click += (s, e) => ToggleCert();
            Shown += (s, e) =>
            {
                // 上次工具沒正常關掉、系統代理還指著本工具：先還原
                try
                {
                    if (SystemProxy.Restore())
                        MessageBox.Show("上次結束時沒有還原系統代理設定，已經幫你還原了。", "解密代理");
                }
                catch (Exception ex) { MessageBox.Show("還原系統代理設定失敗：" + ex.Message, "解密代理"); }
                UpdateProxyUi();
            };
            lvApi.SelectedIndexChanged += (s, e) => ShowApiDetail();
            lvApi.KeyDown += (s, e) =>
            {
                if (e.Control && e.KeyCode == Keys.C) { CopyApi(!e.Shift); e.SuppressKeyPress = true; }
                else if (e.Control && e.KeyCode == Keys.A) { foreach (ListViewItem it in lvApi.Items) it.Selected = true; e.SuppressKeyPress = true; }
            };
            var apiMenu = new ContextMenuStrip();
            apiMenu.Items.Add("複製請求與回應 (Ctrl+C)", null, (s, e) => CopyApi(true));
            apiMenu.Items.Add("複製網址 (Ctrl+Shift+C)", null, (s, e) => CopyApi(false));
            lvApi.ContextMenuStrip = apiMenu;

            btnRefresh.Click += (s, e) => LoadProcesses();
            rbWin.CheckedChanged += (s, e) =>
            {
                lblTargetKind.Text = rbWin.Checked ? "視窗：" : "進程：";
                cboProc.Width = rbWin.Checked ? 460 : 340;
                chkHiddenWin.Enabled = rbWin.Checked;
                LoadProcesses();
            };
            chkHiddenWin.CheckedChanged += (s, e) => { if (rbWin.Checked) LoadProcesses(); };
            lblPicker.MouseDown += (s, e) => { if (e.Button == MouseButtons.Left) { lblPicker.Capture = true; Cursor.Current = Cursors.Cross; } };
            lblPicker.MouseMove += (s, e) => { if (lblPicker.Capture) Cursor.Current = Cursors.Cross; };
            lblPicker.MouseUp += (s, e) => { if (e.Button == MouseButtons.Left) { lblPicker.Capture = false; PickWindowAt(Cursor.Position); } };
            txtSearch.TextChanged += (s, e) => ApplyFilter();
            chkOnly32.CheckedChanged += (s, e) => ApplyFilter();
            txtSearch.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; SelectFirstMatch(); }
                else if (e.KeyCode == Keys.Down) { e.SuppressKeyPress = true; SelectFirstMatch(); }
            };
            Text += Environment.Is64BitProcess ? "（64 位元）" : "（32 位元）";
            cboProc.SelectedIndexChanged += (s, e) => OnProcessChanged();
            btnCapture.Click += (s, e) => ToggleCapture();
            btnClear.Click += (s, e) =>
            {
                packets.Clear(); lvPkt.Items.Clear(); txtDetail.Clear(); hiddenEmpty = 0;
                apiEntries.Clear(); lvApi.Items.Clear(); pendingResp.Clear(); lastByFlow.Clear();
                UpdateCounts();
            };
            btnElevate.Click += (s, e) => Elevate();
            btnSend.Click += (s, e) => Send();
            cboSendProto.SelectedIndexChanged += (s, e) =>
            {
                bool online = (string)cboSendProto.SelectedItem == "Online 既有 Socket";
                txtOpcode.Enabled = online;
                txtHost.Enabled = txtPort.Enabled = !online;
            };
            txtOpcode.Enabled = true;
            txtHost.Enabled = txtPort.Enabled = false;
            lvPkt.SelectedIndexChanged += (s, e) => ShowPacketDetail();
            lvPkt.DoubleClick += (s, e) => FillSendFromPacket();
            lvPkt.KeyDown += (s, e) =>
            {
                if (e.Control && e.KeyCode == Keys.C) { CopyPackets(e.Shift); e.SuppressKeyPress = true; }
                else if (e.Control && e.KeyCode == Keys.A)
                {
                    lvPkt.BeginUpdate();
                    foreach (ListViewItem it in lvPkt.Items) it.Selected = true;
                    lvPkt.EndUpdate();
                    e.SuppressKeyPress = true;
                }
            };
            var menu = new ContextMenuStrip();
            menu.Items.Add("複製位元組 (Ctrl+C)", null, (s, e) => CopyPackets(false));
            menu.Items.Add("複製位元組，含方向與位址 (Ctrl+Shift+C)", null, (s, e) => CopyPackets(true));
            menu.Items.Add("全選 (Ctrl+A)", null, (s, e) => { foreach (ListViewItem it in lvPkt.Items) it.Selected = true; });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("匯出選取的封包（txt）…", null, (s, e) => ExportPackets(true));
            menu.Items.Add("匯出目前清單全部（txt）…", null, (s, e) => ExportPackets(false));
            lvPkt.ContextMenuStrip = menu;
            lvConn.DoubleClick += (s, e) => FillSendFromConn();
            uiTimer.Tick += (s, e) => DrainQueue();
            connTimer.Tick += (s, e) => RefreshConnections();
            FormClosing += (s, e) => { if (capture != null) capture.Stop(); StopProxy(); StopCliServer(); };

            bool admin = IsAdmin();
            lblAdmin.Text = admin ? "系統管理員：是" : "系統管理員：否（收包需要系統管理員權限）";
            lblAdmin.ForeColor = admin ? Color.DarkGreen : Color.DarkRed;
            btnElevate.Visible = !admin;

            LoadInterfaces();
            LoadProcesses();
            uiTimer.Start();
            connTimer.Start();
            StartCliServer();
        }

        void BuildLayout()
        {
            var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = true };
            rbProc.Margin = new Padding(3, 5, 0, 0);
            rbWin.Margin = new Padding(3, 5, 0, 0);
            top.Controls.Add(rbProc);
            top.Controls.Add(rbWin);
            lblPicker.Margin = new Padding(3, 3, 10, 0);
            chkHiddenWin.Margin = new Padding(0, 5, 3, 0);
            top.Controls.Add(chkHiddenWin);
            top.Controls.Add(lblPicker);
            top.Controls.Add(new Label { Text = "搜尋：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            txtSearch.Margin = new Padding(3, 4, 3, 0);
            top.Controls.Add(txtSearch);
            chkOnly32.Margin = new Padding(3, 5, 3, 0);
            top.Controls.Add(chkOnly32);
            lblCli.Margin = new Padding(20, 7, 3, 0);
            top.Controls.Add(lblCli);
            top.SetFlowBreak(lblCli, true); // 第一行：選擇方式與搜尋
            lblTargetKind.Margin = new Padding(3, 7, 0, 0);
            top.Controls.Add(lblTargetKind);
            top.Controls.Add(cboProc);
            lblCount.Margin = new Padding(3, 7, 3, 0);
            top.Controls.Add(lblCount);
            top.Controls.Add(btnRefresh);
            top.Controls.Add(new Label { Width = 10 });
            lblPid.Margin = new Padding(3, 6, 3, 0);
            top.Controls.Add(lblPid);
            top.SetFlowBreak(lblPid, true); // 第二行：目標與 PID；第三行：收包控制
            top.Controls.Add(new Label { Width = 20 });
            top.Controls.Add(new Label { Text = "網卡：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            top.Controls.Add(cboIface);
            top.Controls.Add(btnCapture);
            top.Controls.Add(btnClear);
            chkHideEmpty.Margin = new Padding(3, 5, 3, 0);
            top.Controls.Add(chkHideEmpty);
            lblAdmin.Margin = new Padding(10, 7, 3, 0);
            top.Controls.Add(lblAdmin);
            top.Controls.Add(btnElevate);
            lblCapStats.Margin = new Padding(10, 7, 3, 0);
            top.Controls.Add(lblCapStats);

            // 左：連線清單；右：封包清單＋封包內容
            // 封包分頁：過濾列＋封包清單
            var filterBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
            filterBar.Controls.Add(new Label { Text = "方向：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            filterBar.Controls.Add(cboFilterDir);
            filterBar.Controls.Add(new Label { Text = "類型：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            filterBar.Controls.Add(cboFilterKind);
            filterBar.Controls.Add(new Label { Text = "內容：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            filterBar.Controls.Add(txtFilter);
            chkFilterHex.Margin = new Padding(3, 5, 3, 0);
            filterBar.Controls.Add(chkFilterHex);
            filterBar.Controls.Add(btnFilterReset);
            filterBar.Controls.Add(btnExport);
            lblFilterCount.Margin = new Padding(3, 7, 3, 0);
            filterBar.Controls.Add(lblFilterCount);
            var tpPkt = new TabPage("封包");
            tpPkt.Controls.Add(lvPkt);
            tpPkt.Controls.Add(filterBar);

            // API 分頁：搜尋列＋API 清單
            var apiBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
            apiBar.Controls.Add(new Label { Text = "搜尋主機／路徑：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            apiBar.Controls.Add(txtApiFilter);
            lblApiCount.Margin = new Padding(3, 7, 3, 0);
            apiBar.Controls.Add(lblApiCount);
            chkApiOnlyTarget.Margin = new Padding(10, 5, 3, 0);
            apiBar.Controls.Add(chkApiOnlyTarget);
            apiBar.SetFlowBreak(chkApiOnlyTarget, true);
            apiBar.Controls.Add(new Label { Text = "HTTPS 解密代理　埠：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            apiBar.Controls.Add(txtProxyPort);
            chkDecryptOnlyTarget.Margin = new Padding(3, 5, 3, 0);
            apiBar.Controls.Add(chkDecryptOnlyTarget);
            apiBar.Controls.Add(btnProxy);
            apiBar.Controls.Add(btnCert);
            lblProxy.Margin = new Padding(3, 7, 3, 0);
            apiBar.Controls.Add(lblProxy);
            var tpApi = new TabPage("API（HTTP）");
            tpApi.Controls.Add(lvApi);
            tpApi.Controls.Add(apiBar);

            tabs.TabPages.Add(tpPkt);
            tabs.TabPages.Add(tpApi);
            tabs.SelectedIndexChanged += (s, e) => { if (tabs.SelectedIndex == 0) ShowPacketDetail(); else ShowApiDetail(); };

            var pktSplit = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
            pktSplit.Panel1.Controls.Add(tabs);
            pktSplit.Panel2.Controls.Add(Group("內容", txtDetail));

            var mainSplit = new SplitContainer { Dock = DockStyle.Fill };
            mainSplit.Panel1.Controls.Add(Group("進程的連線（點兩下帶入發包目標）", lvConn));
            mainSplit.Panel2.Controls.Add(pktSplit);

            // 下方：發包
            var sendBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
            sendBar.Controls.Add(new Label { Text = "模式：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            sendBar.Controls.Add(cboSendProto);
            sendBar.Controls.Add(new Label { Text = "Opcode：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            sendBar.Controls.Add(txtOpcode);
            sendBar.Controls.Add(new Label { Text = "目標主機：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            sendBar.Controls.Add(txtHost);
            sendBar.Controls.Add(new Label { Text = "埠：", AutoSize = true, Margin = new Padding(3, 7, 0, 0) });
            sendBar.Controls.Add(txtPort);
            sendBar.Controls.Add(chkHex);
            sendBar.Controls.Add(btnSend);
            sendBar.Controls.Add(new Label { Text = "Online 模式會在目標進程呼叫遊戲 send，使用該 PID 已登入的 TCP socket；新連線模式只供一般測試", AutoSize = true, ForeColor = Color.Gray, Margin = new Padding(3, 7, 0, 0) });

            var payloadPanel = new Panel { Dock = DockStyle.Fill };
            payloadPanel.Controls.Add(txtPayload);
            payloadPanel.Controls.Add(sendBar);

            var sendSplit = new SplitContainer { Dock = DockStyle.Fill };
            sendSplit.Panel1.Controls.Add(Group("發包內容", payloadPanel));
            sendSplit.Panel2.Controls.Add(Group("發包紀錄與回應", txtLog));

            var outer = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
            outer.Panel1.Controls.Add(mainSplit);
            outer.Panel2.Controls.Add(sendSplit);

            Controls.Add(outer);
            Controls.Add(top);

            // 分割線要等視窗排版完才設，否則會被縮到最小。
            // 視窗最小化或太小時 SplitterDistance 會超出合法範圍而丟例外，所以延到視窗有實際大小再設。
            bool splittersSet = false;
            Action initSplitters = () =>
            {
                if (splittersSet || WindowState == FormWindowState.Minimized) return;
                splittersSet = true;
                SetSplit(outer, 0.62);
                SetSplit(mainSplit, 0.36);
                SetSplit(pktSplit, 0.6);
                SetSplit(sendSplit, 0.5);
            };
            Shown += (s, e) => initSplitters();
            Resize += (s, e) => initSplitters();
        }

        static void SetSplit(SplitContainer sc, double ratio)
        {
            int total = sc.Orientation == Orientation.Horizontal ? sc.Height : sc.Width;
            int min = sc.Panel1MinSize;
            int max = total - sc.Panel2MinSize - sc.SplitterWidth;
            if (max < min) return; // 空間不夠，保留預設位置
            sc.SplitterDistance = Math.Max(min, Math.Min(max, (int)(total * ratio)));
        }

        static GroupBox Group(string title, Control inner)
        {
            var g = new GroupBox { Text = title, Dock = DockStyle.Fill };
            g.Controls.Add(inner);
            return g;
        }

        internal static bool IsAdmin()
        {
            return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        }

        void Elevate()
        {
            try
            {
                Process.Start(new ProcessStartInfo(Application.ExecutablePath) { Verb = "runas", UseShellExecute = true });
                Close();
            }
            catch (Exception ex) { MessageBox.Show("無法以系統管理員啟動：" + ex.Message); }
        }

        internal class ProcItem
        {
            public string Name; public int Pid; public int Bits; // Bits：32、64，0 表示查不到
            public IntPtr Hwnd; public string Title; public bool Hidden; // 視窗模式才有
            public override string ToString()
            {
                string proc = Name + "  (PID " + Pid + ", " + (Bits == 0 ? "?" : Bits + " 位元") + ")";
                return Hwnd == IntPtr.Zero ? proc : (Hidden ? "[隱藏] " : "") + Title + "  —  " + proc;
            }
        }

        const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool IsWow64Process(IntPtr hProcess, out bool wow64);
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr h);

        static int ProcessBits(int pid)
        {
            if (!Environment.Is64BitOperatingSystem) return 32;
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return 0;
            try
            {
                bool wow64;
                if (!IsWow64Process(h, out wow64)) return 0;
                return wow64 ? 32 : 64; // 64 位元系統上跑在 WOW64 底下的就是 32 位元進程
            }
            finally { CloseHandle(h); }
        }

        List<ProcItem> allProcs = new List<ProcItem>();
        bool fillingCombo; // 重填清單時不要把目前選的進程清掉

        // ---- 視窗模式 ----
        delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
        [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hWnd);
        [DllImport("user32.dll")] static extern int GetWindowTextLength(IntPtr hWnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr hWnd, StringBuilder s, int max);
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hWnd, out int pid);
        [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr hWnd, uint cmd);
        [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr hWnd, uint flags);
        [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(POINT p);
        [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }
        const uint GW_OWNER = 4, GA_ROOT = 2;

        IntPtr currentHwnd = IntPtr.Zero; // 視窗模式下選中的視窗

        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr hWnd, StringBuilder s, int max);
        static string WindowClass(IntPtr h)
        {
            var sb = new StringBuilder(256);
            GetClassName(h, sb, sb.Capacity);
            return sb.ToString();
        }
        // 每個程式都有、對選目標沒幫助的隱藏系統視窗
        static readonly HashSet<string> IgnoredHiddenClasses = new HashSet<string> {
            "IME", "MSCTFIME UI", "tooltips_class32", "ComboLBox", "Internet Explorer_Hidden",
            "GDI+ Hook Window Class", "CicMarshalWndClass", "OleMainThreadWndClass", "Messaging", "Static"
        };

        static string WindowTitle(IntPtr h)
        {
            int n = GetWindowTextLength(h);
            if (n <= 0) return "";
            var sb = new StringBuilder(n + 1);
            GetWindowText(h, sb, sb.Capacity);
            return sb.ToString();
        }

        static string ProcName(int pid, Dictionary<int, string> cache)
        {
            string name;
            if (cache.TryGetValue(pid, out name)) return name;
            try { using (var p = Process.GetProcessById(pid)) name = p.ProcessName + ".exe"; }
            catch { name = "?"; }
            cache[pid] = name;
            return name;
        }

        List<ProcItem> ListWindows() { return ListWindowsCore(chkHiddenWin.Checked); }

        internal static List<ProcItem> ListWindowsCore(bool includeHidden)
        {
            int self = Process.GetCurrentProcess().Id;
            var names = new Dictionary<int, string>();
            var bits = new Dictionary<int, int>();
            var list = new List<ProcItem>();
            EnumWindows((h, l) =>
            {
                // 只列有標題、不是別的視窗附屬的頂層視窗；隱藏的視窗看勾選框決定
                if (GetWindow(h, GW_OWNER) != IntPtr.Zero) return true;
                bool visible = IsWindowVisible(h);
                if (!visible && !includeHidden) return true;
                string title = WindowTitle(h);
                if (title.Length == 0) return true;
                if (!visible && IgnoredHiddenClasses.Contains(WindowClass(h))) return true;
                int pid; GetWindowThreadProcessId(h, out pid);
                if (pid == self) return true;
                int b;
                if (!bits.TryGetValue(pid, out b)) { b = ProcessBits(pid); bits[pid] = b; }
                list.Add(new ProcItem { Hwnd = h, Title = title, Hidden = !visible, Pid = pid, Name = ProcName(pid, names), Bits = b });
                return true;
            }, IntPtr.Zero);
            return list.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ThenBy(i => i.Hidden).ThenBy(i => i.Title).ToList();
        }

        void PickWindowAt(Point screen)
        {
            IntPtr h = WindowFromPoint(new POINT { X = screen.X, Y = screen.Y });
            if (h == IntPtr.Zero) return;
            IntPtr root = GetAncestor(h, GA_ROOT);
            if (root != IntPtr.Zero) h = root;
            int pid; GetWindowThreadProcessId(h, out pid);
            if (pid == Process.GetCurrentProcess().Id) return; // 放在自己身上就當作取消

            currentHwnd = h;
            currentPid = pid;
            if (!rbWin.Checked) rbWin.Checked = true; // 會重新載入視窗清單並選回這個視窗
            else ApplyFilter();
            if (cboProc.SelectedItem == null)
            {
                // 這個視窗沒有標題、不在清單裡，直接當作目標
                SetTarget(pid, h, WindowTitle(h));
            }
        }

        void LoadProcesses()
        {
            if (rbWin.Checked)
            {
                allProcs = ListWindows();
                ApplyFilter();
                return;
            }
            allProcs = ListProcessesCore();
            ApplyFilter();
        }

        internal static List<ProcItem> ListProcessesCore()
        {
            var items = new List<ProcItem>();
            foreach (var p in Process.GetProcesses())
            {
                try { items.Add(new ProcItem { Name = p.ProcessName + ".exe", Pid = p.Id, Bits = ProcessBits(p.Id) }); }
                catch { }
                finally { p.Dispose(); }
            }
            return items.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ThenBy(i => i.Pid).ToList();
        }

        void ApplyFilter()
        {
            string q = txtSearch.Text.Trim();
            bool only32 = chkOnly32.Checked;
            var shown = allProcs.Where(i =>
                (!only32 || i.Bits == 32) &&
                (q.Length == 0
                 || i.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                 || (i.Title != null && i.Title.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                 || i.Pid.ToString().Contains(q))).ToList();

            fillingCombo = true;
            cboProc.BeginUpdate();
            cboProc.Items.Clear();
            foreach (var i in shown) cboProc.Items.Add(i);
            cboProc.EndUpdate();
            // 視窗模式優先選回同一個視窗，否則選回同一個 PID
            var again = shown.FirstOrDefault(i => i.Hwnd != IntPtr.Zero && i.Hwnd == currentHwnd)
                        ?? shown.FirstOrDefault(i => i.Pid == currentPid);
            if (again != null) cboProc.SelectedItem = again;
            fillingCombo = false;

            lblCount.Text = "符合 " + shown.Count + " / " + allProcs.Count;
        }

        void SelectFirstMatch()
        {
            if (cboProc.Items.Count == 0) return;
            if (cboProc.SelectedIndex < 0) cboProc.SelectedIndex = 0;
            cboProc.Focus();
            cboProc.DroppedDown = cboProc.Items.Count > 1;
        }

        void LoadInterfaces()
        {
            cboIface.Items.Clear();
            var withGateway = new List<IfaceItem>();
            var others = new List<IfaceItem>();
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var props = ni.GetIPProperties();
                bool hasGw = props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork
                                                          && !g.Address.Equals(IPAddress.Any));
                foreach (var ua in props.UnicastAddresses)
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                        (hasGw ? withGateway : others).Add(new IfaceItem { Ip = ua.Address, Name = ni.Name });
            }
            // 有預設閘道的（通常是對外的實體網卡）排前面，預設選它
            foreach (var i in withGateway.Concat(others)) cboIface.Items.Add(i);
            if (cboIface.Items.Count > 0) cboIface.SelectedIndex = 0;
        }

        class IfaceItem
        {
            public IPAddress Ip; public string Name;
            public override string ToString() { return Ip + "  " + Name; }
        }

        void OnProcessChanged()
        {
            if (fillingCombo && cboProc.SelectedItem == null) return;
            var item = cboProc.SelectedItem as ProcItem;
            if (item == null) SetTarget(-1, IntPtr.Zero, null);
            else SetTarget(item.Pid, item.Hwnd, item.Title);
        }

        void SetTarget(int pid, IntPtr hwnd, string title)
        {
            currentPid = pid;
            currentHwnd = hwnd;
            string text = "PID：" + (pid < 0 ? "-" : pid.ToString());
            if (hwnd != IntPtr.Zero)
            {
                string t = string.IsNullOrEmpty(title) ? "(無標題)" : title;
                if (t.Length > 24) t = t.Substring(0, 24) + "…";
                text += "  視窗：" + t + " [0x" + hwnd.ToInt64().ToString("X") + "]";
            }
            lblPid.Text = text;
            RefreshConnections();
        }

        void RefreshConnections()
        {
            if (currentPid < 0) { lvConn.Items.Clear(); portSet = new HashSet<string>(); return; }

            List<ConnInfo> conns;
            try { conns = NetTable.ForPid(currentPid); }
            catch { return; }

            var set = new HashSet<string>();
            foreach (var c in conns) set.Add(c.Proto + ":" + c.LocalPort);
            portSet = set;

            lvConn.BeginUpdate();
            lvConn.Items.Clear();
            foreach (var c in conns)
            {
                var it = new ListViewItem(c.Proto);
                it.SubItems.Add(c.LocalIp + ":" + c.LocalPort);
                it.SubItems.Add(c.RemoteIp == null ? "*:*" : c.RemoteIp + ":" + c.RemotePort);
                it.SubItems.Add(c.State);
                it.Tag = c;
                lvConn.Items.Add(it);
            }
            lvConn.EndUpdate();
        }

        void ToggleCapture()
        {
            if (capture != null) { StopCapture(); return; }
            if (IsAdmin() && cboIface.SelectedItem != null && currentPid >= 0) EnsureFirewallRule();
            string err = StartCapture();
            if (err != null) MessageBox.Show(err);
        }

        // 開始收包；成功回傳 null，失敗回傳原因（不跳視窗，畫面和 CLI 共用）
        string StartCapture()
        {
            if (capture != null) return null;
            var iface = cboIface.SelectedItem as IfaceItem;
            if (iface == null) return "沒有可用的網卡";
            if (currentPid < 0) return "請先選目標進程";
            try
            {
                var c = new RawCapture(iface.Ip, () => portSet, () => currentPid, queue);
                c.Start();
                capture = c;
                btnCapture.Text = "停止收包";
                cboIface.Enabled = false;
                return null;
            }
            catch (Exception ex)
            {
                return "無法開始收包：" + ex.Message + "（收包需要以系統管理員身分執行）";
            }
        }

        void StopCapture()
        {
            if (capture == null) return;
            capture.Stop();
            capture = null;
            btnCapture.Text = "開始收包";
            cboIface.Enabled = true;
        }

        static bool FirewallRuleExists()
        {
            return RunNetsh("advfirewall firewall show rule name=\"" + FirewallRuleName() + "\"");
        }

        static bool AddFirewallRule()
        {
            return RunNetsh("advfirewall firewall add rule name=\"" + FirewallRuleName() + "\" dir=in action=allow enable=yes profile=any program=\"" + Application.ExecutablePath + "\"");
        }

        // Windows 防火牆會擋掉送進原始通訊端的「收」封包（送出的不擋），所以需要一條允許本工具輸入的規則
        static string FirewallRuleName()
        {
            // 用完整路徑：不同位置的同名 exe 各要一條規則（規則是綁程式路徑的）
            return "ProcPacketTool capture (" + Application.ExecutablePath + ")";
        }

        static bool RunNetsh(string args)
        {
            var psi = new ProcessStartInfo("netsh", args) { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true };
            using (var p = Process.Start(psi))
            {
                p.StandardOutput.ReadToEnd();
                p.WaitForExit();
                return p.ExitCode == 0;
            }
        }

        void EnsureFirewallRule()
        {
            string name = FirewallRuleName();
            if (FirewallRuleExists()) return;

            var ans = MessageBox.Show(
                "Windows 防火牆會擋掉送進來的封包，沒有規則的話只看得到「發」，看不到「收」。\r\n\r\n" +
                "要新增一條防火牆規則，允許本工具接收輸入封包嗎？\r\n" +
                "規則名稱：" + name + "\r\n程式：" + Application.ExecutablePath + "\r\n\r\n" +
                "（之後不需要時，可在「具有進階安全性的 Windows Defender 防火牆」→ 輸入規則 刪除）",
                "防火牆規則", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (ans != DialogResult.Yes) return;

            if (!AddFirewallRule()) MessageBox.Show("新增防火牆規則失敗，請確認以系統管理員身分執行。");
        }

        void DrainQueue()
        {
            PacketInfo p;
            int taken = 0, shown = 0;
            lvPkt.BeginUpdate();
            lvApi.BeginUpdate();
            ApiEntry pe;
            while (taken < 1000 && proxyQueue.TryDequeue(out pe)) { AddApi(pe); taken++; }
            while (taken < 1000 && queue.TryDequeue(out p))
            {
                taken++;
                TrackHttp(p); // API 分頁看全部封包，不受過濾影響
                if (chkHideEmpty.Checked && p.Payload.Length == 0) { hiddenEmpty++; continue; } // 純 ACK 之類沒有資料的封包
                p.Seq = ++packetSeq;
                packets.Add(p);
                if (Matches(p)) { lvPkt.Items.Add(MakePacketItem(p)); shown++; }
            }
            while (packets.Count > MaxPackets)
            {
                var old = packets[0];
                packets.RemoveAt(0);
                if (lvPkt.Items.Count > 0 && lvPkt.Items[0].Tag == old) lvPkt.Items.RemoveAt(0);
            }
            lvApi.EndUpdate();
            lvPkt.EndUpdate();
            if (shown > 0 && lvPkt.SelectedItems.Count == 0 && lvPkt.Items.Count > 0)
                lvPkt.EnsureVisible(lvPkt.Items.Count - 1);
            if (taken > 0) UpdateCounts();

            var c = capture;
            if (c != null)
                lblCapStats.Text = "網卡上 TCP/UDP " + c.SeenTotal + " 包，屬於目標 " + c.SeenMatched
                    + "（其中 " + c.SeenByLookup + " 包是新連線當場查到的），隱藏的無資料封包 " + hiddenEmpty;
        }

        ListViewItem MakePacketItem(PacketInfo p)
        {
            var it = new ListViewItem(p.Time.ToString("HH:mm:ss.fff"));
            it.SubItems.Add(p.Direction);
            it.SubItems.Add(p.Proto);
            it.SubItems.Add(p.Kind);
            it.SubItems.Add(p.SrcIp + ":" + p.SrcPort);
            it.SubItems.Add(p.DstIp + ":" + p.DstPort);
            it.SubItems.Add(p.Flags);
            it.SubItems.Add(p.Payload.Length.ToString());
            it.SubItems.Add(Hex.Preview(p.Payload, 80));
            it.ForeColor = p.Direction == "收" ? Color.DarkBlue : Color.DarkRed;
            it.Tag = p;
            return it;
        }

        void UpdateCounts()
        {
            lblFilterCount.Text = "顯示 " + lvPkt.Items.Count + " / " + packets.Count;
            lblApiCount.Text = "顯示 " + lvApi.Items.Count + " / " + apiEntries.Count;
            if (tabs.TabPages.Count > 1) tabs.TabPages[1].Text = "API（HTTP）" + (apiEntries.Count > 0 ? " " + apiEntries.Count : "");
        }

        // ---- 封包過濾 ----
        void BuildFilter()
        {
            var f = new PacketFilter();
            f.Dir = (string)cboFilterDir.SelectedItem;
            f.Kind = (string)cboFilterKind.SelectedItem;
            bool ok = f.SetText(txtFilter.Text, chkFilterHex.Checked);
            txtFilter.BackColor = ok ? SystemColors.Window : Color.MistyRose; // 十六進位格式錯：什麼都不顯示
            uiFilter = f;
        }

        bool Matches(PacketInfo p) { return uiFilter.Matches(p); }

        void RebuildPacketList()
        {
            BuildFilter();
            lvPkt.BeginUpdate();
            lvPkt.Items.Clear();
            lvPkt.Items.AddRange(packets.Where(Matches).Select(MakePacketItem).ToArray());
            lvPkt.EndUpdate();
            UpdateCounts();
        }

        // ---- API（HTTP）----
        void TrackHttp(PacketInfo p)
        {
            if (p.Proto != "TCP" || p.Payload.Length == 0) return;
            string flow = p.SrcIp + ":" + p.SrcPort + ">" + p.DstIp + ":" + p.DstPort;
            string reverse = p.DstIp + ":" + p.DstPort + ">" + p.SrcIp + ":" + p.SrcPort;
            string k = p.Kind;

            if (Http.IsRequest(k))
            {
                var e = new ApiEntry { Time = p.Time, Method = k, Flow = flow, Host = p.DstIp + ":" + p.DstPort, Path = "" };
                e.Req.AddRange(p.Payload);
                int he = Http.HeaderEnd(p.Payload);
                string head = Encoding.UTF8.GetString(p.Payload, 0, he > 0 ? he : p.Payload.Length);
                string[] first = head.Split('\r', '\n')[0].Split(' ');
                if (first.Length > 1) e.Path = first[1];
                string host = Http.HeaderValue(head, "Host");
                if (!string.IsNullOrEmpty(host)) e.Host = host;
                Queue<ApiEntry> q;
                if (!pendingResp.TryGetValue(flow, out q)) { q = new Queue<ApiEntry>(); pendingResp[flow] = q; }
                q.Enqueue(e);
                lastByFlow[flow] = new KeyValuePair<ApiEntry, bool>(e, true);
                AddApi(e);
            }
            else if (Http.IsResponse(k))
            {
                ApiEntry e = null;
                Queue<ApiEntry> q;
                if (pendingResp.TryGetValue(reverse, out q) && q.Count > 0) e = q.Dequeue();
                if (e == null)
                {
                    // 沒看到請求（例如在開始收包前就送出了）
                    e = new ApiEntry { Time = p.Time, Method = "(回應)", Flow = reverse, Host = p.SrcIp + ":" + p.SrcPort, Path = "" };
                    AddApi(e);
                }
                e.Status = k.Length > 5 ? k.Substring(5) : "";
                e.Resp.AddRange(p.Payload);
                lastByFlow[flow] = new KeyValuePair<ApiEntry, bool>(e, false);
                UpdateApiItem(e);
            }
            else if (k == "TLS ClientHello")
            {
                string sni = Http.Sni(p.Payload);
                var e = new ApiEntry { Time = p.Time, Method = "HTTPS", Flow = flow, Host = sni ?? (p.DstIp + ":" + p.DstPort), Path = "(加密)" };
                AddApi(e);
                lastByFlow.Remove(flow);
            }
            else if (k == "")
            {
                // 同一條連線的後續片段（例如 POST 的內容、比較大的回應）接到上一筆
                KeyValuePair<ApiEntry, bool> last;
                if (lastByFlow.TryGetValue(flow, out last))
                {
                    var buf = last.Value ? last.Key.Req : last.Key.Resp;
                    if (buf.Count < MaxBody) buf.AddRange(p.Payload);
                    UpdateApiItem(last.Key);
                }
            }
            else lastByFlow.Remove(flow);
        }

        // ---- HTTPS 解密代理 ----
        void UpdateProxyUi()
        {
            bool certOk = false;
            try { certOk = CertAuthority.IsInstalled(); } catch { }
            btnCert.Text = certOk ? "移除根憑證" : "安裝根憑證";
            btnProxy.Text = proxy == null ? "啟動解密代理" : "停止解密代理";
            txtProxyPort.Enabled = proxy == null;
            if (proxy != null)
            {
                lblProxy.ForeColor = Color.DarkGreen;
                lblProxy.Text = "執行中：系統代理已指向 127.0.0.1:" + proxy.Port + "。已經開著的程式可能要重開才會走代理。";
            }
            else
            {
                lblProxy.ForeColor = Color.DimGray;
                lblProxy.Text = certOk ? "根憑證已安裝" : "根憑證未安裝（啟動時會先安裝）";
            }
        }

        void ToggleCert()
        {
            if (CertAuthority.IsInstalled())
            {
                if (MessageBox.Show("要移除本工具的根憑證嗎？\r\n私鑰檔也會一起刪除，之後再啟動代理會產生一張新的。",
                    "根憑證", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
                StopProxy();
                try { CertAuthority.Uninstall(); }
                catch (Exception ex) { MessageBox.Show("移除失敗：" + ex.Message); }
            }
            else InstallCert();
            UpdateProxyUi();
        }

        bool InstallCert()
        {
            var ans = MessageBox.Show(
                "解密 HTTPS 需要在「目前使用者」的受信任根憑證裡安裝一張本工具產生的根憑證：\r\n" +
                "  " + CertAuthority.CaCommonName + "\r\n\r\n" +
                "這張憑證只在這台電腦產生，私鑰用你的 Windows 帳號加密保存。\r\n" +
                "安裝後，持有這把私鑰的程式可以讓你的電腦信任任何網站的憑證，所以不用時建議按「移除根憑證」。\r\n\r\n" +
                "按「是」後 Windows 會再跳出一個確認視窗，請在那裡也按「是」。",
                "安裝根憑證", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (ans != DialogResult.Yes) return false;
            bool ok;
            try { ok = CertAuthority.Install(); }
            catch (Exception ex) { MessageBox.Show("安裝失敗：" + ex.Message); return false; }
            if (!ok) MessageBox.Show("根憑證沒有安裝（可能在 Windows 的確認視窗按了「否」）。");
            return ok;
        }

        void ToggleProxy()
        {
            if (proxy != null) { StopProxy(); UpdateProxyUi(); return; }

            int port;
            if (!int.TryParse(txtProxyPort.Text.Trim(), out port) || port < 1 || port > 65535) { MessageBox.Show("埠號不正確"); return; }
            if (!CertAuthority.IsInstalled() && !InstallCert()) { UpdateProxyUi(); return; }
            string err = StartProxy(port);
            if (err != null) MessageBox.Show(err);
        }

        // 啟動代理並把系統代理指過來；根憑證要先裝好。成功回傳 null（不跳視窗，畫面和 CLI 共用）
        string StartProxy(int port)
        {
            if (proxy != null) return null;
            if (!CertAuthority.IsInstalled()) return "根憑證還沒安裝：請在畫面 API 分頁按「安裝根憑證」（Windows 會跳確認視窗，要本人按）";
            var px = new MitmProxy(port, () => currentPid, () => decryptOnlyTarget, proxyQueue);
            try { px.Start(); }
            catch (Exception ex) { return "無法在 127.0.0.1:" + port + " 啟動代理：" + ex.Message; }
            try { SystemProxy.PointTo(port); }
            catch (Exception ex)
            {
                px.Stop();
                return "無法設定系統代理：" + ex.Message;
            }
            proxy = px;
            txtProxyPort.Text = port.ToString();
            UpdateProxyUi();
            return null;
        }

        void StopProxy()
        {
            if (proxy == null) return;
            try { SystemProxy.Restore(); }
            catch (Exception ex) { MessageBox.Show("還原系統代理設定失敗：" + ex.Message + "\r\n請到「網際網路選項 → 連線 → 區域網路設定」手動關閉代理。"); }
            proxy.Stop();
            proxy = null;
            UpdateProxyUi();
        }

        bool ApiMatches(ApiEntry e)
        {
            if (chkApiOnlyTarget.Checked && e.Pid > 0 && e.Pid != currentPid) return false;
            string q = txtApiFilter.Text.Trim();
            if (q.Length == 0) return true;
            return (e.Host ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                || (e.Path ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                || e.Method.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        readonly Dictionary<int, string> procNameCache = new Dictionary<int, string>();
        string ProcNameOf(int pid)
        {
            string n;
            if (procNameCache.TryGetValue(pid, out n)) return n;
            try { using (var p = Process.GetProcessById(pid)) n = p.ProcessName + ".exe"; } catch { n = "?"; }
            procNameCache[pid] = n;
            return n;
        }

        void AddApi(ApiEntry e)
        {
            if (e.Source == "收包" && e.Pid == 0 && currentPid > 0) { e.Pid = currentPid; e.ProcName = ProcNameOf(currentPid); }
            e.Id = ++apiSeq;
            apiEntries.Add(e);
            e.Item = new ListViewItem(new[] { e.Time.ToString("HH:mm:ss.fff"), e.Method, "", "", "", "", "", "", "" }) { Tag = e };
            e.Item.ForeColor = e.Method == "HTTPS" ? Color.Gray : e.Method == "(錯誤)" ? Color.DarkRed : Color.Black;
            FillApiItem(e);
            if (ApiMatches(e)) lvApi.Items.Add(e.Item);
            while (apiEntries.Count > MaxApi)
            {
                var old = apiEntries[0];
                apiEntries.RemoveAt(0);
                if (old.Item.ListView != null) lvApi.Items.Remove(old.Item);
            }
        }

        void FillApiItem(ApiEntry e)
        {
            e.Item.SubItems[2].Text = e.Status;
            e.Item.SubItems[3].Text = e.Host;
            e.Item.SubItems[4].Text = e.Path;
            e.Item.SubItems[5].Text = e.Req.Count == 0 ? "" : e.Req.Count.ToString();
            e.Item.SubItems[6].Text = e.Resp.Count == 0 ? "" : e.Resp.Count.ToString();
            e.Item.SubItems[7].Text = e.Pid > 0 ? e.ProcName + " (" + e.Pid + ")" : "";
            e.Item.SubItems[8].Text = e.Source;
            if (e.Status.StartsWith("4") || e.Status.StartsWith("5")) e.Item.ForeColor = Color.DarkRed;
        }

        void UpdateApiItem(ApiEntry e)
        {
            FillApiItem(e);
            if (lvApi.SelectedItems.Count == 1 && lvApi.SelectedItems[0] == e.Item && tabs.SelectedIndex == 1) ShowApiDetail();
        }

        void RebuildApiList()
        {
            lvApi.BeginUpdate();
            lvApi.Items.Clear();
            lvApi.Items.AddRange(apiEntries.Where(ApiMatches).Select(x => x.Item).ToArray());
            lvApi.EndUpdate();
            UpdateCounts();
        }

        static string ApiText(ApiEntry e)
        {
            if (e.Method == "HTTPS" && e.Source == "收包")
                return "HTTPS  " + e.Host + "\r\n\r\n內容是加密的，只能從 TLS 交握看到連線的主機名稱。\r\n要看內容請用「HTTPS 解密代理」。";
            string note = e.Note == null ? "" : "※ " + e.Note + "\r\n";
            if (e.Method == "(錯誤)") return Http.Normalize(e.Url + "\r\n\r\n" + note);
            return Http.Normalize(
                e.Method + " " + e.Url + "  " + e.Status + "   [" + (e.Source == "代理" ? "經由解密代理" : "收包") + "]\r\n" + note + "\r\n" +
                "==== 請求 ====\r\n" + Http.Decode(e.Req.ToArray()) + "\r\n\r\n" +
                "==== 回應 ====\r\n" + Http.Decode(e.Resp.ToArray()));
        }

        void ShowApiDetail()
        {
            if (lvApi.SelectedItems.Count == 0) return;
            txtDetail.Text = ApiText((ApiEntry)lvApi.SelectedItems[0].Tag);
        }

        void CopyApi(bool full)
        {
            var sel = lvApi.SelectedIndices.Cast<int>().OrderBy(i => i).Select(i => (ApiEntry)lvApi.Items[i].Tag).ToList();
            if (sel.Count == 0) return;
            string text = full
                ? string.Join("\r\n\r\n----------------------------------------\r\n\r\n", sel.Select(ApiText))
                : string.Join("\r\n", sel.Select(x => x.Url));
            try { Clipboard.SetText(text); }
            catch (Exception ex) { MessageBox.Show("複製失敗：" + ex.Message); return; }
            Text = Text.Split('—')[0].TrimEnd() + " — 已複製 " + sel.Count + " 筆 API";
        }

        void ShowPacketDetail()
        {
            if (lvPkt.SelectedItems.Count == 0) return;
            var p = (PacketInfo)lvPkt.SelectedItems[0].Tag;
            txtDetail.Text = p.Direction + "  " + p.Proto + " " + p.Kind + " " + p.Flags + "  " + p.SrcIp + ":" + p.SrcPort + " -> " + p.DstIp + ":" + p.DstPort
                + "  資料 " + p.Payload.Length + " bytes\r\n\r\n" + Hex.Dump(p.Payload);
        }

        // 把選取的封包依清單順序複製成十六進位，一個封包一行
        void CopyPackets(bool withHeader)
        {
            var sel = lvPkt.SelectedIndices.Cast<int>().OrderBy(i => i).ToList();
            if (sel.Count == 0) return;
            var sb = new StringBuilder();
            foreach (int idx in sel)
            {
                var p = (PacketInfo)lvPkt.Items[idx].Tag;
                if (withHeader)
                    sb.Append(p.Time.ToString("HH:mm:ss.fff")).Append(' ').Append(p.Direction).Append(' ')
                      .Append(p.Proto).Append(' ').Append(p.SrcIp).Append(':').Append(p.SrcPort)
                      .Append(" -> ").Append(p.DstIp).Append(':').Append(p.DstPort)
                      .Append(" [").Append(p.Payload.Length).Append("] ");
                sb.AppendLine(string.Join(" ", p.Payload.Select(b => b.ToString("X2"))));
            }
            try { Clipboard.SetText(sb.ToString()); }
            catch (Exception ex) { MessageBox.Show("複製失敗：" + ex.Message); return; }
            Text = Text.Split('—')[0].TrimEnd() + " — 已複製 " + sel.Count + " 個封包";
        }

        // 匯出格式：開頭幾行 # 說明，之後一筆一行、Tab 分隔、完整十六進位（畫面與 CLI 共用）
        internal string ExportText(IList<PacketInfo> list)
        {
            var sb = new StringBuilder();
            sb.Append("# ProcPacketTool 封包匯出\n");
            sb.Append("# 目標: ").Append(currentPid < 0 ? "-" : ProcNameOf(currentPid) + " (PID " + currentPid + ")");
            if (currentHwnd != IntPtr.Zero) sb.Append("  視窗: ").Append(WindowTitle(currentHwnd));
            sb.Append('\n');
            sb.Append("# 匯出時間: ").Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")).Append('\n');
            sb.Append("# 筆數: ").Append(list.Count).Append('\n');
            if (list.Count > 0)
                sb.Append("# 時間範圍: ").Append(list[0].Time.ToString("yyyy-MM-dd HH:mm:ss.fff"))
                  .Append(" ~ ").Append(list[list.Count - 1].Time.ToString("yyyy-MM-dd HH:mm:ss.fff")).Append('\n');
            sb.Append("# 欄位(Tab 分隔): seq\t時間\t方向(in=收,out=發)\t協定\t類型\t來源\t目的\t旗標\t長度\t十六進位位元組\n");
            foreach (var p in list)
            {
                sb.Append(p.Seq).Append('\t').Append(p.Time.ToString("yyyy-MM-dd HH:mm:ss.fff")).Append('\t')
                  .Append(p.Direction == "收" ? "in" : "out").Append('\t').Append(p.Proto).Append('\t')
                  .Append(p.Kind.Length == 0 ? "-" : p.Kind).Append('\t')
                  .Append(p.SrcIp).Append(':').Append(p.SrcPort).Append('\t').Append(p.DstIp).Append(':').Append(p.DstPort).Append('\t')
                  .Append(p.Flags.Length == 0 ? "-" : p.Flags).Append('\t').Append(p.Payload.Length).Append('\t')
                  .Append(string.Join(" ", p.Payload.Select(b => b.ToString("X2")))).Append('\n');
            }
            return sb.ToString();
        }

        void ExportPackets(bool selectedOnly)
        {
            var list = selectedOnly
                ? lvPkt.SelectedIndices.Cast<int>().OrderBy(i => i).Select(i => (PacketInfo)lvPkt.Items[i].Tag).ToList()
                : lvPkt.Items.Cast<ListViewItem>().Select(it => (PacketInfo)it.Tag).ToList();
            if (list.Count == 0) { MessageBox.Show(selectedOnly ? "沒有選取任何封包" : "清單是空的"); return; }

            using (var dlg = new SaveFileDialog
            {
                Filter = "文字檔 (*.txt)|*.txt|所有檔案 (*.*)|*.*",
                FileName = "packets_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".txt",
                Title = "匯出 " + list.Count + " 筆封包"
            })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    System.IO.File.WriteAllText(dlg.FileName, ExportText(list).Replace("\n", "\r\n"), new UTF8Encoding(false));
                    Text = Text.Split('—')[0].TrimEnd() + " — 已匯出 " + list.Count + " 筆封包";
                }
                catch (Exception ex) { MessageBox.Show("匯出失敗：" + ex.Message); }
            }
        }

        void FillSendFromPacket()
        {
            if (lvPkt.SelectedItems.Count == 0) return;
            var p = (PacketInfo)lvPkt.SelectedItems[0].Tag;
            bool outgoing = p.Direction == "發";
            if (outgoing && p.Proto == "TCP" && currentPid > 0 && p.Payload.Length >= 6)
            {
                int frameLength = (p.Payload[0] << 8) | p.Payload[1];
                int opcode = (p.Payload[2] << 8) | p.Payload[3];
                if (frameLength >= 6 && frameLength <= p.Payload.Length)
                {
                    // Online client frames end with its current messageIndex.  The
                    // in-process game sender appends a fresh index, so do not replay it.
                    int bodyLength = frameLength - 6;
                    byte[] body = new byte[bodyLength];
                    if (bodyLength != 0) Buffer.BlockCopy(p.Payload, 4, body, 0, bodyLength);
                    cboSendProto.SelectedItem = "Online 既有 Socket";
                    txtOpcode.Text = opcode.ToString();
                    chkHex.Checked = true;
                    txtPayload.Text = string.Join(" ", body.Select(b => b.ToString("X2")));
                    return;
                }
            }
            cboSendProto.SelectedItem = p.Proto == "TCP" ? "TCP 新連線" : "UDP 新連線";
            txtHost.Text = (outgoing ? p.DstIp : p.SrcIp).ToString();
            txtPort.Text = (outgoing ? p.DstPort : p.SrcPort).ToString();
            chkHex.Checked = true;
            txtPayload.Text = string.Join(" ", p.Payload.Select(b => b.ToString("X2")));
        }

        void FillSendFromConn()
        {
            if (lvConn.SelectedItems.Count == 0) return;
            var c = (ConnInfo)lvConn.SelectedItems[0].Tag;
            cboSendProto.SelectedItem = c.Proto == "TCP" ? "TCP 新連線" : "UDP 新連線";
            if (c.RemoteIp != null && c.RemotePort != 0)
            {
                txtHost.Text = c.RemoteIp.ToString(); txtPort.Text = c.RemotePort.ToString();
            }
            else
            {
                // 監聽中的埠：對它本身發包
                txtHost.Text = c.LocalIp.Equals(IPAddress.Any) ? "127.0.0.1" : c.LocalIp.ToString();
                txtPort.Text = c.LocalPort.ToString();
            }
        }

        void Log(string s)
        {
            if (InvokeRequired) { BeginInvoke(new Action<string>(Log), s); return; }
            txtLog.AppendText("[" + DateTime.Now.ToString("HH:mm:ss.fff") + "] " + s + "\r\n");
        }

        void Send()
        {
            string proto = (string)cboSendProto.SelectedItem;
            byte[] data;
            try { data = chkHex.Checked ? Hex.Parse(txtPayload.Text) : Encoding.UTF8.GetBytes(txtPayload.Text); }
            catch (Exception ex) { MessageBox.Show("內容格式錯誤：" + ex.Message); return; }

            if (proto == "Online 既有 Socket")
            {
                int opcode;
                if (!int.TryParse(txtOpcode.Text.Trim(), out opcode) || opcode < 1 || opcode > 65535)
                { MessageBox.Show("Opcode 必須介於 1 到 65535"); return; }
                btnSend.Enabled = false;
                var onlineThread = new Thread(() =>
                {
                    try
                    {
                        string result = OnlineProcessSender.Send(currentPid, opcode, data, 2000);
                        Log(result + "  opcode=" + opcode + " body=" + data.Length + " bytes\r\n" + Hex.Dump(data));
                    }
                    catch (Exception ex) { Log("錯誤：" + ex.Message); }
                    finally { BeginInvoke(new Action(() => btnSend.Enabled = true)); }
                }) { IsBackground = true };
                onlineThread.Start();
                return;
            }

            string host = txtHost.Text.Trim();
            int port;
            if (!int.TryParse(txtPort.Text.Trim(), out port) || port < 1 || port > 65535) { MessageBox.Show("埠號不正確"); return; }

            btnSend.Enabled = false;
            var t = new Thread(() =>
            {
                try
                {
                    if (proto == "TCP 新連線") SendTcp(host, port, data); else SendUdp(host, port, data);
                }
                catch (Exception ex) { Log("錯誤：" + ex.Message); }
                finally { BeginInvoke(new Action(() => btnSend.Enabled = true)); }
            }) { IsBackground = true };
            t.Start();
        }

        void SendTcp(string host, int port, byte[] data)
        {
            using (var client = new TcpClient())
            {
                var ar = client.BeginConnect(host, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(3000)) throw new TimeoutException("連線逾時");
                client.EndConnect(ar);
                var ns = client.GetStream();
                ns.Write(data, 0, data.Length);
                Log("發 TCP -> " + host + ":" + port + "  " + data.Length + " bytes\r\n" + Hex.Dump(data));

                ns.ReadTimeout = 2000;
                byte[] buf = new byte[65535];
                int total = 0;
                try
                {
                    int n;
                    while ((n = ns.Read(buf, 0, buf.Length)) > 0)
                    {
                        total += n;
                        byte[] got = new byte[n];
                        Buffer.BlockCopy(buf, 0, got, 0, n);
                        Log("收 TCP <- " + host + ":" + port + "  " + n + " bytes\r\n" + Hex.Dump(got));
                    }
                }
                catch (System.IO.IOException) { } // 2 秒內沒有新資料
                if (total == 0) Log("2 秒內沒有收到回應");
            }
        }

        void SendUdp(string host, int port, byte[] data)
        {
            using (var client = new UdpClient())
            {
                client.Client.ReceiveTimeout = 2000;
                client.Send(data, data.Length, host, port);
                Log("發 UDP -> " + host + ":" + port + "  " + data.Length + " bytes\r\n" + Hex.Dump(data));
                try
                {
                    var from = new IPEndPoint(IPAddress.Any, 0);
                    byte[] got = client.Receive(ref from);
                    Log("收 UDP <- " + from + "  " + got.Length + " bytes\r\n" + Hex.Dump(got));
                }
                catch (SocketException) { Log("2 秒內沒有收到回應"); }
            }
        }

        [STAThread]
        static void Main(string[] args)
        {
            // 可用 ProcPacketTool.exe --pid 1234 直接選好進程
            // --minimized：開啟時縮到最小（排程用系統管理員開啟時不搶前景）
            int pid = -1;
            for (int i = 0; i + 1 < args.Length; i++)
                if (args[i] == "--pid") int.TryParse(args[i + 1], out pid);
            bool minimized = args.Contains("--minimized");

            // 不管怎麼結束（包括當掉），都要把系統代理還原，不然使用者會上不了網
            Action restoreProxy = () => { try { SystemProxy.Restore(); } catch { } };
            AppDomain.CurrentDomain.ProcessExit += (s, e) => restoreProxy();
            AppDomain.CurrentDomain.UnhandledException += (s, e) => restoreProxy();
            Application.ThreadException += (s, e) =>
            {
                MessageBox.Show("發生未預期的錯誤：" + e.Exception.Message, "進程收發包工具");
            };

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            var form = new MainForm(pid);
            if (minimized) form.WindowState = FormWindowState.Minimized;
            Application.Run(form);
            restoreProxy();
        }
    }
}
