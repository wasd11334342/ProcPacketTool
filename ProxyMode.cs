// HTTPS 解密代理：本機根憑證、系統代理設定、MITM 代理本體
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace ProcPacketTool
{
    // ---- 本機根憑證：產生、安裝到「目前使用者」的受信任根憑證、替每個網站簽憑證 ----
    static class CertAuthority
    {
        public const string CaCommonName = "ProcPacketTool Local Root CA";
        static readonly string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProcPacketTool");
        static string CaFile { get { return Path.Combine(Dir, "rootCA.pfx.dpapi"); } } // 私鑰用 DPAPI 加密，只有這個 Windows 使用者解得開
        static readonly object gate = new object();
        static X509Certificate2 ca;
        static readonly Dictionary<string, X509Certificate2> leafCache = new Dictionary<string, X509Certificate2>(StringComparer.OrdinalIgnoreCase);

        static X509Certificate2 Ca
        {
            get
            {
                lock (gate)
                {
                    if (ca == null) ca = LoadOrCreate();
                    return ca;
                }
            }
        }

        static X509Certificate2 LoadOrCreate()
        {
            if (File.Exists(CaFile))
            {
                try
                {
                    byte[] pfx = ProtectedData.Unprotect(File.ReadAllBytes(CaFile), null, DataProtectionScope.CurrentUser);
                    return new X509Certificate2(pfx, (string)null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
                }
                catch { } // 壞掉就重做一張
            }
            using (var rsa = new RSACng(2048))
            {
                var req = new CertificateRequest("CN=" + CaCommonName + ", O=ProcPacketTool", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
                req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
                using (var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddYears(5)))
                {
                    byte[] pfx = cert.Export(X509ContentType.Pfx);
                    Directory.CreateDirectory(Dir);
                    File.WriteAllBytes(CaFile, ProtectedData.Protect(pfx, null, DataProtectionScope.CurrentUser));
                    return new X509Certificate2(pfx, (string)null, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
                }
            }
        }

        static List<X509Certificate2> InstalledCopies()
        {
            using (var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser))
            {
                store.Open(OpenFlags.ReadOnly);
                return store.Certificates.Cast<X509Certificate2>()
                    .Where(c => c.Subject.Contains("CN=" + CaCommonName)).ToList();
            }
        }

        // 已安裝，而且跟本機私鑰是同一張
        public static bool IsInstalled()
        {
            if (!File.Exists(CaFile)) return false;
            string thumb = Ca.Thumbprint;
            return InstalledCopies().Any(c => c.Thumbprint == thumb);
        }

        // Windows 會跳出確認視窗；使用者按「否」會丟例外，回傳 false
        public static bool Install()
        {
            try
            {
                using (var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser))
                {
                    store.Open(OpenFlags.ReadWrite);
                    store.Add(new X509Certificate2(Ca.RawData)); // 只放公鑰
                }
                return IsInstalled();
            }
            catch (CryptographicException) { return false; }
        }

        // 從受信任根憑證移除，並刪掉私鑰檔
        public static void Uninstall()
        {
            using (var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser))
            {
                store.Open(OpenFlags.ReadWrite);
                foreach (var c in store.Certificates.Cast<X509Certificate2>().Where(c => c.Subject.Contains("CN=" + CaCommonName)).ToList())
                {
                    try { store.Remove(c); } catch (CryptographicException) { }
                }
            }
            lock (gate)
            {
                if (File.Exists(CaFile)) File.Delete(CaFile);
                ca = null;
                leafCache.Clear();
            }
        }

        // 替某個主機簽一張伺服器憑證（快取起來重複用）
        public static X509Certificate2 For(string host)
        {
            lock (gate)
            {
                X509Certificate2 leaf;
                if (leafCache.TryGetValue(host, out leaf)) return leaf;
                var issuer = Ca;
                using (var rsa = new RSACng(2048))
                {
                    var req = new CertificateRequest("CN=" + host, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    var san = new SubjectAlternativeNameBuilder();
                    IPAddress ip;
                    if (IPAddress.TryParse(host, out ip)) san.AddIpAddress(ip); else san.AddDnsName(host);
                    req.CertificateExtensions.Add(san.Build());
                    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
                    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));

                    DateTimeOffset notAfter = DateTimeOffset.Now.AddYears(1);
                    if (notAfter > issuer.NotAfter.AddDays(-1)) notAfter = issuer.NotAfter.AddDays(-1);
                    byte[] serial = new byte[12];
                    using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(serial);
                    serial[0] &= 0x7F;

                    using (var signed = req.Create(issuer, DateTimeOffset.Now.AddDays(-1), notAfter, serial))
                    using (var withKey = signed.CopyWithPrivateKey(rsa))
                    {
                        // 重新匯入成一般的金鑰，SChannel（SslStream）才用得了
                        leaf = new X509Certificate2(withKey.Export(X509ContentType.Pfx), (string)null,
                            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
                    }
                }
                leafCache[host] = leaf;
                return leaf;
            }
        }
    }

    // ---- 系統代理（WinINet，也就是「網際網路選項」裡的代理設定）----
    static class SystemProxy
    {
        const int INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
        const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        const int INTERNET_OPTION_REFRESH = 37;
        const int PER_CONN_FLAGS = 1, PER_CONN_PROXY_SERVER = 2, PER_CONN_PROXY_BYPASS = 3, PER_CONN_AUTOCONFIG_URL = 4;
        const int PROXY_TYPE_DIRECT = 1, PROXY_TYPE_PROXY = 2;

        // 一定要用 W 版本：字串是 UTF-16，用 A 版本會只讀到第一個字元
        [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int length);
        [DllImport("wininet.dll", EntryPoint = "InternetQueryOptionW", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool InternetQueryOption(IntPtr hInternet, int option, IntPtr buffer, ref int length);
        [DllImport("kernel32.dll")]
        static extern IntPtr GlobalFree(IntPtr h);

        static readonly string BackupFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProcPacketTool", "proxy_backup.txt");

        public class Settings
        {
            public int Flags; public string Server, Bypass, AutoConfigUrl;
        }

        // INTERNET_PER_CONN_OPTION：DWORD + union（x64 對齊到 8）
        static int OptionSize { get { return IntPtr.Size == 8 ? 16 : 12; } }
        static int ValueOffset { get { return IntPtr.Size == 8 ? 8 : 4; } }
        // INTERNET_PER_CONN_OPTION_LIST：DWORD dwSize, LPWSTR pszConnection, DWORD count, DWORD error, ptr options
        static int ListSize { get { return IntPtr.Size == 8 ? 32 : 20; } }

        static IntPtr BuildList(int[] options, out IntPtr optArray)
        {
            optArray = Marshal.AllocHGlobal(OptionSize * options.Length);
            for (int i = 0; i < options.Length; i++)
            {
                IntPtr o = optArray + i * OptionSize;
                for (int b = 0; b < OptionSize; b++) Marshal.WriteByte(o, b, 0);
                Marshal.WriteInt32(o, options[i]);
            }
            IntPtr list = Marshal.AllocHGlobal(ListSize);
            for (int b = 0; b < ListSize; b++) Marshal.WriteByte(list, b, 0);
            int p = 0;
            Marshal.WriteInt32(list, p, ListSize); p += IntPtr.Size == 8 ? 8 : 4;   // dwSize（x64 後面補齊）
            Marshal.WriteIntPtr(list, p, IntPtr.Zero); p += IntPtr.Size;           // pszConnection = 預設區網連線
            Marshal.WriteInt32(list, p, options.Length); p += 4;                   // dwOptionCount
            p += 4;                                                                 // dwOptionError
            Marshal.WriteIntPtr(list, p, optArray);                                 // pOptions
            return list;
        }

        public static Settings Query()
        {
            int[] opts = { PER_CONN_FLAGS, PER_CONN_PROXY_SERVER, PER_CONN_PROXY_BYPASS, PER_CONN_AUTOCONFIG_URL };
            IntPtr optArray;
            IntPtr list = BuildList(opts, out optArray);
            try
            {
                int size = ListSize;
                if (!InternetQueryOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, list, ref size))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                var s = new Settings();
                s.Flags = Marshal.ReadInt32(optArray + ValueOffset);
                s.Server = ReadString(optArray + OptionSize * 1 + ValueOffset);
                s.Bypass = ReadString(optArray + OptionSize * 2 + ValueOffset);
                s.AutoConfigUrl = ReadString(optArray + OptionSize * 3 + ValueOffset);
                return s;
            }
            finally { Marshal.FreeHGlobal(list); Marshal.FreeHGlobal(optArray); }
        }

        static string ReadString(IntPtr slot)
        {
            IntPtr p = Marshal.ReadIntPtr(slot);
            if (p == IntPtr.Zero) return null;
            string s = Marshal.PtrToStringUni(p);
            GlobalFree(p);
            return s;
        }

        public static void Apply(Settings s)
        {
            int[] opts = { PER_CONN_FLAGS, PER_CONN_PROXY_SERVER, PER_CONN_PROXY_BYPASS, PER_CONN_AUTOCONFIG_URL };
            IntPtr optArray;
            IntPtr list = BuildList(opts, out optArray);
            var strings = new List<IntPtr>();
            try
            {
                Marshal.WriteInt32(optArray + ValueOffset, s.Flags);
                string[] values = { s.Server, s.Bypass, s.AutoConfigUrl };
                for (int i = 0; i < 3; i++)
                {
                    IntPtr str = values[i] == null ? IntPtr.Zero : Marshal.StringToHGlobalUni(values[i]);
                    if (str != IntPtr.Zero) strings.Add(str);
                    Marshal.WriteIntPtr(optArray + OptionSize * (i + 1) + ValueOffset, str);
                }
                if (!InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, list, ListSize))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
            }
            finally
            {
                foreach (var p in strings) Marshal.FreeHGlobal(p);
                Marshal.FreeHGlobal(list); Marshal.FreeHGlobal(optArray);
            }
        }

        // 先把原本的設定存到檔案，再把系統代理指向本工具
        public static void PointTo(int port)
        {
            var old = Query();
            Directory.CreateDirectory(Path.GetDirectoryName(BackupFile));
            if (!File.Exists(BackupFile)) // 已有備份代表上次沒還原，保留最原始的那份
                File.WriteAllLines(BackupFile, new[] { old.Flags.ToString(), old.Server ?? "\0", old.Bypass ?? "\0", old.AutoConfigUrl ?? "\0" }, Encoding.UTF8);
            Apply(new Settings
            {
                Flags = PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
                Server = "127.0.0.1:" + port,
                Bypass = "localhost;127.0.0.1;<local>",
                AutoConfigUrl = null
            });
        }

        public static bool HasBackup { get { return File.Exists(BackupFile); } }

        // 還原成備份的設定；沒有備份就什麼都不做
        public static bool Restore()
        {
            if (!File.Exists(BackupFile)) return false;
            string[] l = File.ReadAllLines(BackupFile, Encoding.UTF8);
            Func<int, string> v = i => i < l.Length && l[i] != "\0" ? l[i] : null;
            Apply(new Settings { Flags = int.Parse(l[0]), Server = v(1), Bypass = v(2), AutoConfigUrl = v(3) });
            File.Delete(BackupFile);
            return true;
        }
    }

    // ---- HTTP 標頭 ----
    class HttpHead
    {
        static readonly Encoding Latin1 = Encoding.GetEncoding(28591); // 位元組原樣保留
        public string StartLine;
        public List<KeyValuePair<string, string>> Headers = new List<KeyValuePair<string, string>>();

        public static HttpHead Parse(byte[] raw)
        {
            var h = new HttpHead();
            string[] lines = Latin1.GetString(raw).Split(new[] { "\r\n" }, StringSplitOptions.None);
            h.StartLine = lines[0];
            for (int i = 1; i < lines.Length; i++)
            {
                if (lines[i].Length == 0) continue;
                int c = lines[i].IndexOf(':');
                if (c <= 0) continue;
                h.Headers.Add(new KeyValuePair<string, string>(lines[i].Substring(0, c).Trim(), lines[i].Substring(c + 1).Trim()));
            }
            return h;
        }

        public string Get(string name)
        {
            foreach (var kv in Headers) if (string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase)) return kv.Value;
            return null;
        }

        public void Remove(string name) { Headers.RemoveAll(kv => string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase)); }

        public byte[] ToBytes()
        {
            var sb = new StringBuilder(StartLine).Append("\r\n");
            foreach (var kv in Headers) sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
            sb.Append("\r\n");
            return Latin1.GetBytes(sb.ToString());
        }

        public bool HeaderContains(string name, string token)
        {
            string v = Get(name);
            return v != null && v.IndexOf(token, StringComparison.OrdinalIgnoreCase) >= 0;
        }
    }

    // 轉送的同時，把前 MaxBody 位元組留下來給畫面顯示
    class Capture
    {
        public const int Max = 512 * 1024;
        public readonly MemoryStream Data = new MemoryStream();
        public bool Truncated;
        public void Add(byte[] buf, int offset, int count)
        {
            int room = Max - (int)Data.Length;
            if (count > room) { Truncated = true; count = Math.Max(0, room); }
            if (count > 0) Data.Write(buf, offset, count);
        }
    }

    // ---- 解密代理本體 ----
    class MitmProxy
    {
        readonly int port;
        readonly Func<int> targetPid;
        readonly Func<bool> onlyTarget;
        readonly ConcurrentQueue<ApiEntry> output;
        TcpListener listener;
        volatile bool running;
        readonly ConcurrentDictionary<IDisposable, bool> open = new ConcurrentDictionary<IDisposable, bool>();
        readonly ConcurrentDictionary<int, string> procNames = new ConcurrentDictionary<int, string>();

        public int Port { get { return port; } }

        public MitmProxy(int port, Func<int> targetPid, Func<bool> onlyTarget, ConcurrentQueue<ApiEntry> output)
        {
            this.port = port; this.targetPid = targetPid; this.onlyTarget = onlyTarget; this.output = output;
        }

        public void Start()
        {
            listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            running = true;
            new Thread(AcceptLoop) { IsBackground = true, Name = "proxy-accept" }.Start();
        }

        public void Stop()
        {
            running = false;
            try { listener.Stop(); } catch { }
            foreach (var d in open.Keys) { try { d.Dispose(); } catch { } }
        }

        void AcceptLoop()
        {
            while (running)
            {
                TcpClient c;
                try { c = listener.AcceptTcpClient(); }
                catch { break; }
                new Thread(() => Handle(c)) { IsBackground = true, Name = "proxy-client" }.Start();
            }
        }

        string ProcName(int pid)
        {
            if (pid <= 0) return "?";
            return procNames.GetOrAdd(pid, p =>
            {
                try { using (var pr = Process.GetProcessById(p)) return pr.ProcessName + ".exe"; }
                catch { return "?"; }
            });
        }

        void Record(ApiEntry e) { output.Enqueue(e); }

        ApiEntry NewEntry(int pid, string scheme, string host, string method, string path)
        {
            return new ApiEntry
            {
                Time = DateTime.Now, Source = "代理", Pid = pid, ProcName = ProcName(pid),
                Scheme = scheme, Host = host, Method = method, Path = path
            };
        }

        void Handle(TcpClient client)
        {
            open[client] = true;
            int pid = 0;
            try
            {
                client.ReceiveTimeout = 180000;
                int clientPort = ((IPEndPoint)client.Client.RemoteEndPoint).Port;
                try { pid = NetTable.OwnerOf("TCP", clientPort); } catch { }
                Stream cs = client.GetStream();

                byte[] raw = ReadHead(cs);
                if (raw == null) return;
                var head = HttpHead.Parse(raw);
                string[] parts = head.StartLine.Split(' ');
                if (parts.Length < 3) return;

                if (parts[0].Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
                {
                    string host; int hport;
                    SplitHostPort(parts[1], 443, out host, out hport);
                    if (IsSelf(host, hport)) return;
                    byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    cs.Write(ok, 0, ok.Length);

                    bool decrypt = !onlyTarget() || (pid != 0 && pid == targetPid());
                    if (!decrypt) { Tunnel(cs, host, hport); return; }
                    MitmTls(cs, host, hport, pid);
                }
                else
                {
                    RelayPlainHttp(cs, head, pid);
                }
            }
            catch (Exception) { }
            finally
            {
                bool dummy; open.TryRemove(client, out dummy);
                try { client.Close(); } catch { }
            }
        }

        bool IsSelf(string host, int hport)
        {
            return hport == port && (host == "127.0.0.1" || host.Equals("localhost", StringComparison.OrdinalIgnoreCase));
        }

        static void SplitHostPort(string s, int defaultPort, out string host, out int hport)
        {
            hport = defaultPort; host = s;
            if (s.StartsWith("[")) // IPv6
            {
                int end = s.IndexOf(']');
                host = s.Substring(1, end - 1);
                if (end + 2 < s.Length) int.TryParse(s.Substring(end + 2), out hport);
                return;
            }
            int c = s.LastIndexOf(':');
            if (c > 0) { host = s.Substring(0, c); int.TryParse(s.Substring(c + 1), out hport); }
        }

        // 不解密：兩邊原封不動對接
        void Tunnel(Stream cs, string host, int hport)
        {
            using (var up = new TcpClient())
            {
                open[up] = true;
                try
                {
                    up.Connect(host, hport);
                    Pipe(cs, up.GetStream());
                }
                finally { bool d; open.TryRemove(up, out d); }
            }
        }

        static void Pipe(Stream a, Stream b)
        {
            var t = new Thread(() => { try { a.CopyTo(b); } catch { } try { b.Close(); } catch { } }) { IsBackground = true };
            t.Start();
            try { b.CopyTo(a); } catch { }
            try { a.Close(); } catch { }
            t.Join(2000);
        }

        void MitmTls(Stream cs, string host, int hport, int pid)
        {
            var clientSsl = new SslStream(cs, false);
            try
            {
                clientSsl.AuthenticateAsServer(CertAuthority.For(host), false, SslProtocols.Tls12 | SslProtocols.Tls11 | SslProtocols.Tls, false);
            }
            catch (Exception ex)
            {
                var e = NewEntry(pid, "https", HostLabel(host, hport, 443), "(錯誤)", "(與程式的 TLS 握手失敗)");
                e.Note = "程式不接受本工具簽的憑證。可能原因：根憑證沒安裝、程式有做憑證綁定（certificate pinning），或程式只認自己的憑證。\r\n" + Flatten(ex);
                Record(e);
                return;
            }

            using (var up = new TcpClient())
            {
                open[up] = true;
                try
                {
                    string upstreamError = null;
                    SslStream upSsl;
                    try
                    {
                        up.Connect(host, hport);
                        upSsl = new SslStream(up.GetStream(), false, (s, cert, chain, errors) =>
                        {
                            if (errors == SslPolicyErrors.None) return true;
                            upstreamError = errors.ToString();
                            return false; // 上游憑證有問題就拒絕，不因為經過代理而放寬
                        });
                        upSsl.AuthenticateAsClient(host, null, SslProtocols.Tls12 | SslProtocols.Tls11 | SslProtocols.Tls, true);
                    }
                    catch (Exception ex)
                    {
                        var e = NewEntry(pid, "https", HostLabel(host, hport, 443), "(錯誤)", "(連不上真正的伺服器)");
                        e.Note = (upstreamError != null ? "真正伺服器的憑證無效：" + upstreamError + "，本工具拒絕連線。\r\n" : "") + Flatten(ex);
                        Record(e);
                        return;
                    }
                    Relay(clientSsl, () => upSsl, "https", HostLabel(host, hport, 443), pid);
                }
                finally { bool d; open.TryRemove(up, out d); }
            }
        }

        static string HostLabel(string host, int hport, int defaultPort)
        {
            return hport == defaultPort ? host : host + ":" + hport;
        }

        static string Flatten(Exception ex)
        {
            var sb = new StringBuilder();
            for (var e = ex; e != null; e = e.InnerException) sb.Append(e.GetType().Name).Append("：").Append(e.Message).Append("\r\n");
            return sb.ToString();
        }

        // 明文 HTTP 代理：每個請求的網址可能指向不同主機
        void RelayPlainHttp(Stream cs, HttpHead first, int pid)
        {
            TcpClient up = null;
            string curHost = null; int curPort = 0;
            try
            {
                HttpHead head = first;
                while (head != null)
                {
                    string[] parts = head.StartLine.Split(' ');
                    Uri uri;
                    if (!Uri.TryCreate(parts[1], UriKind.Absolute, out uri)) return;
                    if (IsSelf(uri.Host, uri.Port)) return;
                    if (up == null || uri.Host != curHost || uri.Port != curPort)
                    {
                        if (up != null) { bool d; open.TryRemove(up, out d); up.Close(); }
                        up = new TcpClient(); open[up] = true;
                        up.Connect(uri.Host, uri.Port);
                        curHost = uri.Host; curPort = uri.Port;
                    }
                    // 代理格式的網址改回一般格式再轉給伺服器
                    head.StartLine = parts[0] + " " + uri.PathAndQuery + " " + parts[2];
                    head.Remove("Proxy-Connection");
                    bool keepGoing = Exchange(cs, up.GetStream(), head, "http", HostLabel(uri.Host, uri.Port, 80), pid);
                    if (!keepGoing) return;
                    byte[] raw = ReadHead(cs);
                    head = raw == null ? null : HttpHead.Parse(raw);
                }
            }
            finally
            {
                if (up != null) { bool d; open.TryRemove(up, out d); up.Close(); }
            }
        }

        // 解密後的 HTTPS：同一條連線上可能有多個請求（keep-alive）
        void Relay(Stream client, Func<Stream> server, string scheme, string hostLabel, int pid)
        {
            Stream up = server();
            while (true)
            {
                byte[] raw = ReadHead(client);
                if (raw == null) return;
                var head = HttpHead.Parse(raw);
                if (!Exchange(client, up, head, scheme, hostLabel, pid)) return;
            }
        }

        // 轉送一組請求／回應並記錄；回傳 false 表示這條連線該結束了
        bool Exchange(Stream client, Stream server, HttpHead reqHead, string scheme, string hostLabel, int pid)
        {
            string[] rp = reqHead.StartLine.Split(' ');
            string method = rp[0];
            var e = NewEntry(pid, scheme, reqHead.Get("Host") ?? hostLabel, method, rp.Length > 1 ? rp[1] : "");
            var reqCap = new Capture();
            var respCap = new Capture();
            bool keep = true;
            try
            {
                // 程式先送標頭、等「100 Continue」才送內容：由代理直接回 100，並拿掉 Expect 再轉給伺服器，
                // 不然代理等內容、程式等 100，兩邊會卡住
                if (reqHead.HeaderContains("Expect", "100-continue"))
                {
                    byte[] cont = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");
                    client.Write(cont, 0, cont.Length);
                    reqHead.Remove("Expect");
                }
                byte[] reqBytes = reqHead.ToBytes();
                server.Write(reqBytes, 0, reqBytes.Length);
                reqCap.Add(reqBytes, 0, reqBytes.Length);
                CopyBody(client, server, reqHead, reqCap, false);

                HttpHead respHead;
                while (true)
                {
                    byte[] raw = ReadHead(server);
                    if (raw == null) throw new IOException("伺服器沒有回應就關閉了連線");
                    respHead = HttpHead.Parse(raw);
                    client.Write(raw, 0, raw.Length);
                    respCap.Add(raw, 0, raw.Length);
                    int code = StatusCode(respHead);
                    if (code >= 100 && code < 200 && code != 101) continue; // 100 Continue 之類，後面還有真正的回應
                    break;
                }
                int status = StatusCode(respHead);
                e.Status = status.ToString();

                if (status == 101) // 升級成 WebSocket 等：之後原樣對接
                {
                    e.Note = "連線已升級（" + respHead.Get("Upgrade") + "），之後的內容不再逐筆記錄。";
                    Finish(e, reqCap, respCap);
                    Pipe(client, server);
                    return false;
                }

                bool noBody = method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) || status == 204 || status == 304;
                if (!noBody) keep &= CopyBody(server, client, respHead, respCap, true);
                if (reqHead.HeaderContains("Connection", "close") || respHead.HeaderContains("Connection", "close")) keep = false;
            }
            catch (Exception ex)
            {
                e.Note = "轉送中斷：" + Flatten(ex);
                keep = false;
            }
            Finish(e, reqCap, respCap);
            return keep;
        }

        void Finish(ApiEntry e, Capture req, Capture resp)
        {
            e.Req.AddRange(req.Data.ToArray());
            e.Resp.AddRange(resp.Data.ToArray());
            if (req.Truncated || resp.Truncated)
                e.Note = (e.Note == null ? "" : e.Note + "\r\n") + "內容超過 " + (Capture.Max / 1024) + " KB，只保留前面的部分（轉送不受影響）。";
            Record(e);
        }

        static int StatusCode(HttpHead h)
        {
            string[] p = h.StartLine.Split(' ');
            int code;
            return p.Length > 1 && int.TryParse(p[1], out code) ? code : 0;
        }

        // 依標頭決定內容怎麼讀；回傳 false 表示內容讀到連線結束為止（連線不能再用）
        static bool CopyBody(Stream src, Stream dst, HttpHead head, Capture cap, bool isResponse)
        {
            if (head.HeaderContains("Transfer-Encoding", "chunked")) { CopyChunked(src, dst, cap); return true; }
            string cl = head.Get("Content-Length");
            long n;
            if (cl != null && long.TryParse(cl, out n)) { CopyExact(src, dst, n, cap); return true; }
            if (!isResponse) return true; // 請求沒說長度就是沒有內容
            CopyToEnd(src, dst, cap);
            return false;
        }

        static void CopyExact(Stream src, Stream dst, long n, Capture cap)
        {
            byte[] buf = new byte[65536];
            while (n > 0)
            {
                int r = src.Read(buf, 0, (int)Math.Min(buf.Length, n));
                if (r <= 0) throw new IOException("內容還沒傳完連線就斷了");
                dst.Write(buf, 0, r);
                cap.Add(buf, 0, r);
                n -= r;
            }
        }

        static void CopyToEnd(Stream src, Stream dst, Capture cap)
        {
            byte[] buf = new byte[65536];
            int r;
            while ((r = src.Read(buf, 0, buf.Length)) > 0) { dst.Write(buf, 0, r); cap.Add(buf, 0, r); }
        }

        static void CopyChunked(Stream src, Stream dst, Capture cap)
        {
            while (true)
            {
                string line = CopyLine(src, dst, cap);
                int size = Convert.ToInt32(line.Split(';')[0].Trim(), 16);
                if (size == 0)
                {
                    while (CopyLine(src, dst, cap).Length > 0) { } // trailer 到空行為止
                    return;
                }
                CopyExact(src, dst, size, cap);
                CopyLine(src, dst, cap); // 每塊後面的 CRLF
            }
        }

        // 讀一行（含 CRLF）原樣轉送，回傳去掉 CRLF 的內容
        static string CopyLine(Stream src, Stream dst, Capture cap)
        {
            var ms = new MemoryStream();
            while (true)
            {
                int b = src.ReadByte();
                if (b < 0) throw new IOException("內容還沒傳完連線就斷了");
                ms.WriteByte((byte)b);
                if (b == 10) break;
                if (ms.Length > 8192) throw new IOException("chunk 標頭太長");
            }
            byte[] line = ms.ToArray();
            dst.Write(line, 0, line.Length);
            cap.Add(line, 0, line.Length);
            return Encoding.ASCII.GetString(line).TrimEnd('\r', '\n');
        }

        // 讀到空行為止的 HTTP 標頭；連線一開始就關閉回傳 null
        static byte[] ReadHead(Stream s)
        {
            var ms = new MemoryStream();
            int state = 0; // 已經看到 \r \n \r \n 的哪一步
            while (true)
            {
                int b;
                try { b = s.ReadByte(); }
                catch (IOException) { if (ms.Length == 0) return null; throw; }
                if (b < 0)
                {
                    if (ms.Length == 0) return null;
                    throw new IOException("標頭還沒傳完連線就斷了");
                }
                ms.WriteByte((byte)b);
                if (ms.Length > 65536) throw new IOException("標頭太長");
                if (b == 13) state = state == 2 ? 3 : 1;
                else if (b == 10) state = state == 1 ? 2 : state == 3 ? 4 : 0;
                else state = 0;
                if (state == 4) return ms.ToArray();
            }
        }
    }
}
