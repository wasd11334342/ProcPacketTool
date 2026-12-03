// CLI：開著的工具（通常以系統管理員執行）透過 named pipe 接受指令；ppt.exe 是命令列那一端。
// 列進程、列視窗、查連線、發包不需要開著的工具，ppt.exe 自己做。
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ProcPacketTool
{
    static class CliProtocol
    {
        public const string PipeName = "ProcPacketTool.cli";
        public const char Sep = '\u001f'; // 參數之間用 unit separator 分開，參數本身可以有空白

        // 讀到 \n 為止（UTF-8）
        public static string ReadLine(Stream s)
        {
            var ms = new MemoryStream();
            while (true)
            {
                int b = s.ReadByte();
                if (b < 0) break;
                if (b == '\n') break;
                ms.WriteByte((byte)b);
                if (ms.Length > 1024 * 1024) throw new IOException("指令太長");
            }
            return Encoding.UTF8.GetString(ms.ToArray());
        }
    }

    class CliResult
    {
        public int Code;
        public readonly StringBuilder Out = new StringBuilder();
        public CliResult Line(string s) { Out.Append(s).Append('\n'); return this; }
        public static CliResult Fail(string msg) { var r = new CliResult { Code = 1 }; r.Line("錯誤：" + msg); return r; }
    }

    // 簡單的參數解析：--key value 或 --flag
    class CliArgs
    {
        static readonly HashSet<string> ValueKeys = new HashSet<string> {
            "since", "limit", "dir", "kind", "text", "hex", "port", "proto", "max-bytes", "seconds", "host", "timeout", "bits", "interval",
            "from", "to", "seq", "out", "pid", "opcode"
        };
        public readonly List<string> Pos = new List<string>();
        public readonly Dictionary<string, string> Opt = new Dictionary<string, string>();
        public readonly HashSet<string> Flags = new HashSet<string>();

        public CliArgs(IEnumerable<string> args)
        {
            var a = args.ToList();
            for (int i = 0; i < a.Count; i++)
            {
                if (a[i].StartsWith("--"))
                {
                    string k = a[i].Substring(2);
                    if (ValueKeys.Contains(k) && i + 1 < a.Count) { Opt[k] = a[i + 1]; i++; }
                    else Flags.Add(k);
                }
                else Pos.Add(a[i]);
            }
        }

        public string Get(string k) { string v; return Opt.TryGetValue(k, out v) ? v : null; }
        public long GetLong(string k, long def) { long v; return Opt.ContainsKey(k) && long.TryParse(Opt[k], out v) ? v : def; }
        public bool Has(string k) { return Flags.Contains(k); }
        public string P(int i) { return i < Pos.Count ? Pos[i] : null; }
    }

    // ---- 工具這一端：pipe 伺服器與指令處理（在 UI 執行緒上執行）----
    partial class MainForm
    {
        Label lblCli = new Label { AutoSize = true, ForeColor = Color.DimGray };
        volatile bool cliRunning;

        void StartCliServer()
        {
            cliRunning = true;
            lblCli.Text = "CLI：ppt.exe 可連線";
            new Thread(CliLoop) { IsBackground = true, Name = "cli-server" }.Start();
        }

        void StopCliServer()
        {
            if (!cliRunning) return;
            cliRunning = false;
            // 叫醒卡在 WaitForConnection 的執行緒
            try { using (var c = new NamedPipeClientStream(".", CliProtocol.PipeName, PipeDirection.InOut)) c.Connect(200); } catch { }
        }

        static PipeSecurity CliPipeSecurity()
        {
            // 只開放給目前這個 Windows 帳號（以系統管理員執行時也是同一個帳號），拒絕從網路連進來
            var ps = new PipeSecurity();
            ps.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User,
                PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance | PipeAccessRights.Synchronize, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            return ps;
        }

        void SetCliLabel(string text)
        {
            try { BeginInvoke(new Action(() => lblCli.Text = text)); } catch { }
        }

        void CliLoop()
        {
            PipeSecurity sec;
            try { sec = CliPipeSecurity(); }
            catch (Exception ex) { SetCliLabel("CLI 停用：" + ex.Message); return; }

            while (cliRunning)
            {
                NamedPipeServerStream s;
                try
                {
                    s = new NamedPipeServerStream(CliProtocol.PipeName, PipeDirection.InOut, 1,
                        PipeTransmissionMode.Byte, PipeOptions.None, 0, 0, sec);
                }
                catch (Exception ex)
                {
                    SetCliLabel("CLI 停用（可能有另一個工具視窗在用）：" + ex.Message);
                    return;
                }
                using (s)
                {
                    try
                    {
                        s.WaitForConnection();
                        if (!cliRunning) return;
                        string line = CliProtocol.ReadLine(s);
                        string[] args = line.Length == 0 ? new string[0] : line.Split(CliProtocol.Sep);
                        CliResult r;
                        try { r = (CliResult)Invoke(new Func<CliResult>(() => RunCli(args))); }
                        catch (Exception ex) { r = CliResult.Fail(ex.Message); }
                        byte[] outBytes = Encoding.UTF8.GetBytes(r.Code + "\n" + r.Out);
                        s.Write(outBytes, 0, outBytes.Length);
                        s.Flush();
                        s.WaitForPipeDrain();
                    }
                    catch { }
                }
            }
        }

        static string DirCode(PacketInfo p) { return p.Direction == "收" ? "in" : "out"; }

        CliResult RunCli(string[] argv)
        {
            if (argv.Length == 0) return CliResult.Fail("沒有指令");
            var a = new CliArgs(argv.Skip(1));
            switch (argv[0])
            {
                case "status": return CliStatus();
                case "target": return CliTarget(a);
                case "conns": return CliConns();
                case "iface": return CliIface(a);
                case "capture": return CliCapture(a);
                case "firewall": return CliFirewall(a);
                case "hide-empty": return CliToggle(a, chkHideEmpty, "hide-empty");
                case "packets": return CliPackets(a);
                case "export":
                {
                    string err;
                    var f = FilterFromArgs(a, out err);
                    if (f == null) return CliResult.Fail(err);
                    var list = packets.Where(p => f.Matches(p)).ToList();
                    var r = new CliResult();
                    r.Out.Append(ExportText(list));
                    return r;
                }
                case "api": return CliApi(a);
                case "clear": btnClear.PerformClick(); return new CliResult().Line("已清除封包與 API 紀錄");
                case "proxy": return CliProxy(a);
                case "quit":
                    // 回覆送出後再關（關閉時會停止收包、還原系統代理）
                    var t = new System.Windows.Forms.Timer { Interval = 300 };
                    t.Tick += (s, e) => { t.Stop(); Close(); };
                    t.Start();
                    return new CliResult().Line("工具即將關閉");
                default: return CliResult.Fail("不認得的指令：" + argv[0] + "（ppt help 看用法）");
            }
        }

        CliResult CliStatus()
        {
            var r = new CliResult();
            var c = capture;
            var iface = cboIface.SelectedItem as IfaceItem;
            r.Line("target       : " + (currentPid < 0 ? "-" : ProcNameOf(currentPid) + " (PID " + currentPid + ")"));
            r.Line("window       : " + (currentHwnd == IntPtr.Zero ? "-" : "0x" + currentHwnd.ToInt64().ToString("X") + " " + WindowTitle(currentHwnd)));
            r.Line("admin        : " + (IsAdmin() ? "yes" : "no"));
            r.Line("iface        : " + (iface == null ? "-" : iface.Ip + " " + iface.Name));
            r.Line("capture      : " + (c != null ? "on" : "off"));
            if (c != null) r.Line("stats        : seen=" + c.SeenTotal + " matched=" + c.SeenMatched + " by_lookup=" + c.SeenByLookup + " hidden_empty=" + hiddenEmpty);
            r.Line("hide-empty   : " + (chkHideEmpty.Checked ? "on" : "off"));
            r.Line("packets      : stored=" + packets.Count + " last_seq=" + packetSeq);
            r.Line("api          : entries=" + apiEntries.Count + " last_id=" + apiSeq);
            r.Line("proxy        : " + (proxy == null ? "off" : "on 127.0.0.1:" + proxy.Port) + "  decrypt-only-target=" + (decryptOnlyTarget ? "on" : "off"));
            bool ca = false; try { ca = CertAuthority.IsInstalled(); } catch { }
            r.Line("root-ca      : " + (ca ? "installed" : "not installed"));
            return r;
        }

        CliResult CliTarget(CliArgs a)
        {
            string how = a.P(0), val = a.P(1);
            if (how == null) return CliResult.Fail("用法：target pid <PID> | name <名稱片段> | title <視窗標題片段> | window <hwnd>  [--first]");
            if (val == null) return CliResult.Fail("缺少值");

            if (how == "pid" || how == "name")
            {
                MainForm.ProcItem pick;
                if (how == "pid")
                {
                    int pid;
                    if (!int.TryParse(val, out pid)) return CliResult.Fail("PID 不是數字");
                    pick = ListProcessesCore().FirstOrDefault(p => p.Pid == pid);
                    if (pick == null) return CliResult.Fail("找不到 PID " + pid);
                }
                else
                {
                    var hits = ListProcessesCore().Where(p => p.Name.IndexOf(val, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                    if (hits.Count == 0) return CliResult.Fail("找不到名稱含「" + val + "」的進程");
                    if (hits.Count > 1 && !a.Has("first"))
                    {
                        var r = CliResult.Fail("有 " + hits.Count + " 個符合，請改用 target pid，或加 --first：");
                        foreach (var h in hits) r.Line("  " + h.Pid + "\t" + h.Name + "\t" + h.Bits + "-bit");
                        return r;
                    }
                    pick = hits[0];
                }
                currentPid = pick.Pid; currentHwnd = IntPtr.Zero;
                if (rbWin.Checked) rbProc.Checked = true; else ApplyFilter();
                SetTarget(pick.Pid, IntPtr.Zero, null);
                return new CliResult().Line("target: " + pick.Name + " (PID " + pick.Pid + ", " + pick.Bits + "-bit)");
            }

            if (how == "title" || how == "window")
            {
                MainForm.ProcItem pick;
                var wins = ListWindowsCore(true);
                if (how == "window")
                {
                    long hv;
                    bool ok = val.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                        ? long.TryParse(val.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out hv)
                        : long.TryParse(val, out hv);
                    if (!ok) return CliResult.Fail("hwnd 格式不對（例如 0xB1562）");
                    pick = wins.FirstOrDefault(w => w.Hwnd.ToInt64() == hv);
                    if (pick == null) return CliResult.Fail("找不到視窗 " + val);
                }
                else
                {
                    var hits = wins.Where(w => w.Title.IndexOf(val, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                    if (hits.Count == 0) return CliResult.Fail("找不到標題含「" + val + "」的視窗（含隱藏視窗）");
                    if (hits.Count > 1 && !a.Has("first"))
                    {
                        var r = CliResult.Fail("有 " + hits.Count + " 個符合，請改用 target window，或加 --first：");
                        foreach (var h in hits) r.Line("  0x" + h.Hwnd.ToInt64().ToString("X") + "\t" + h.Pid + "\t" + h.Name + "\t" + (h.Hidden ? "[隱藏] " : "") + h.Title);
                        return r;
                    }
                    pick = hits[0];
                }
                currentPid = pick.Pid; currentHwnd = pick.Hwnd;
                if (!rbWin.Checked) rbWin.Checked = true; else ApplyFilter();
                SetTarget(pick.Pid, pick.Hwnd, pick.Title);
                return new CliResult().Line("target: " + pick.Name + " (PID " + pick.Pid + ")  視窗 0x" + pick.Hwnd.ToInt64().ToString("X") + " " + pick.Title);
            }
            return CliResult.Fail("不認得的方式：" + how);
        }

        CliResult CliConns()
        {
            if (currentPid < 0) return CliResult.Fail("還沒選目標");
            var r = new CliResult();
            foreach (var c in NetTable.ForPid(currentPid))
                r.Line(c.Proto + "\t" + c.LocalIp + ":" + c.LocalPort + "\t" + (c.RemoteIp == null ? "*:*" : c.RemoteIp + ":" + c.RemotePort) + "\t" + c.State);
            return r;
        }

        CliResult CliIface(CliArgs a)
        {
            string ip = a.P(0);
            if (ip != null)
            {
                if (capture != null) return CliResult.Fail("收包中不能換網卡，先 capture stop");
                var hit = cboIface.Items.Cast<IfaceItem>().FirstOrDefault(i => i.Ip.ToString() == ip);
                if (hit == null) return CliResult.Fail("沒有這個網卡位址：" + ip);
                cboIface.SelectedItem = hit;
            }
            var r = new CliResult();
            foreach (IfaceItem i in cboIface.Items) r.Line((cboIface.SelectedItem == i ? "* " : "  ") + i.Ip + "\t" + i.Name);
            return r;
        }

        CliResult CliCapture(CliArgs a)
        {
            string sub = a.P(0);
            if (sub == "stop") { StopCapture(); return new CliResult().Line("capture: off"); }
            if (sub != "start") return CliResult.Fail("用法：capture start|stop");
            var r = new CliResult();
            if (IsAdmin() && !FirewallRuleExists())
                r.Line("警告：沒有防火牆輸入規則，只收得到「發」。執行 ppt firewall add 新增。");
            string err = StartCapture();
            if (err != null) { r.Code = 1; r.Line("錯誤：" + err); return r; }
            var iface = (IfaceItem)cboIface.SelectedItem;
            return r.Line("capture: on  target PID " + currentPid + "  iface " + iface.Ip);
        }

        CliResult CliFirewall(CliArgs a)
        {
            string sub = a.P(0) ?? "status";
            if (sub == "status") return new CliResult().Line("firewall rule: " + (FirewallRuleExists() ? "yes" : "no") + "  (" + FirewallRuleName() + ")");
            if (sub == "add")
            {
                if (!IsAdmin()) return CliResult.Fail("工具不是以系統管理員執行，不能改防火牆");
                if (FirewallRuleExists()) return new CliResult().Line("規則已經存在");
                return AddFirewallRule() ? new CliResult().Line("已新增防火牆規則：" + FirewallRuleName()) : CliResult.Fail("新增失敗");
            }
            return CliResult.Fail("用法：firewall status|add");
        }

        CliResult CliToggle(CliArgs a, CheckBox box, string name)
        {
            string v = a.P(0);
            if (v == "on") box.Checked = true;
            else if (v == "off") box.Checked = false;
            else if (v != null) return CliResult.Fail("用法：" + name + " on|off");
            return new CliResult().Line(name + ": " + (box.Checked ? "on" : "off"));
        }

        static PacketFilter FilterFromArgs(CliArgs a, out string error)
        {
            error = null;
            var f = new PacketFilter();
            string dir = a.Get("dir");
            if (dir != null)
            {
                if (dir == "in" || dir == "收") f.Dir = "收";
                else if (dir == "out" || dir == "發") f.Dir = "發";
                else { error = "--dir 只能是 in 或 out"; return null; }
            }
            string kind = a.Get("kind");
            if (kind != null)
            {
                switch (kind.ToLowerInvariant())
                {
                    case "http": f.Kind = "HTTP"; break;
                    case "tls": f.Kind = "TLS"; break;
                    case "other": case "其他": f.Kind = "其他"; break;
                    default: error = "--kind 只能是 http、tls、other"; return null;
                }
            }
            string proto = a.Get("proto");
            if (proto != null) f.Proto = proto.ToUpperInvariant();
            f.Port = (int)a.GetLong("port", 0);
            DateTime t;
            if (a.Get("from") != null)
            {
                if (!PacketFilter.TryParseTime(a.Get("from"), false, out t)) { error = "--from 時間格式不對（例如 13:51:44、13:51:44.500、2026-12-03 13:51:44）"; return null; }
                f.From = t;
            }
            if (a.Get("to") != null)
            {
                if (!PacketFilter.TryParseTime(a.Get("to"), true, out t)) { error = "--to 時間格式不對（例如 13:51:46、2026-12-03 13:51:46）"; return null; }
                f.To = t;
            }
            string seq = a.Get("seq");
            if (seq != null)
            {
                // "16-29"、"16-"、"-29" 或單一個 "16"
                string[] parts = seq.Split('-');
                long lo = 0, hi = 0;
                bool ok = parts.Length == 1
                    ? long.TryParse(parts[0], out lo)
                    : parts.Length == 2 && (parts[0].Length == 0 || long.TryParse(parts[0], out lo)) && (parts[1].Length == 0 || long.TryParse(parts[1], out hi));
                if (!ok) { error = "--seq 格式不對（例如 16-29、16-、-29、16）"; return null; }
                f.SeqFrom = lo; f.SeqTo = parts.Length == 1 ? lo : hi;
            }
            if (a.Get("hex") != null) { if (!f.SetText(a.Get("hex"), true)) { error = "--hex 格式不對"; return null; } }
            else if (a.Get("text") != null) f.SetText(a.Get("text"), false);
            return f;
        }

        static string HexOf(byte[] b, int max)
        {
            int n = max > 0 ? Math.Min(max, b.Length) : b.Length;
            var sb = new StringBuilder(n * 3);
            for (int i = 0; i < n; i++) { if (i > 0) sb.Append(' '); sb.Append(b[i].ToString("X2")); }
            if (n < b.Length) sb.Append(" …(+" + (b.Length - n) + ")");
            return sb.ToString();
        }

        CliResult CliPackets(CliArgs a)
        {
            string err;
            var f = FilterFromArgs(a, out err);
            if (f == null) return CliResult.Fail(err);
            long since = a.GetLong("since", 0);
            int limit = (int)a.GetLong("limit", 100);
            int maxBytes = (int)a.GetLong("max-bytes", 0);
            bool ascii = a.Has("ascii");

            var matched = packets.Where(p => p.Seq > since && f.Matches(p)).ToList();
            var shown = limit > 0 && matched.Count > limit ? matched.Skip(matched.Count - limit).ToList() : matched;
            var r = new CliResult();
            foreach (var p in shown)
            {
                var line = new StringBuilder();
                line.Append(p.Seq).Append('\t').Append(p.Time.ToString("HH:mm:ss.fff")).Append('\t').Append(DirCode(p)).Append('\t')
                    .Append(p.Proto).Append('\t').Append(p.Kind.Length == 0 ? "-" : p.Kind).Append('\t')
                    .Append(p.SrcIp).Append(':').Append(p.SrcPort).Append('\t').Append(p.DstIp).Append(':').Append(p.DstPort).Append('\t')
                    .Append(p.Flags.Length == 0 ? "-" : p.Flags).Append('\t').Append(p.Payload.Length).Append('\t')
                    .Append(HexOf(p.Payload, maxBytes));
                if (ascii) line.Append('\t').Append(Hex.Preview(p.Payload, maxBytes > 0 ? maxBytes : p.Payload.Length));
                r.Line(line.ToString());
            }
            r.Line("# last_seq=" + packetSeq + " matched=" + matched.Count + " shown=" + shown.Count + " stored=" + packets.Count
                + (capture == null ? " capture=off" : " capture=on"));
            return r;
        }

        CliResult CliApi(CliArgs a)
        {
            if (a.P(0) == "show")
            {
                long id;
                if (!long.TryParse(a.P(1) ?? "", out id)) return CliResult.Fail("用法：api show <id>");
                var e = apiEntries.FirstOrDefault(x => x.Id == id);
                if (e == null) return CliResult.Fail("找不到 API 紀錄 " + id + "（可能已被清除或超出保留數量）");
                return new CliResult().Line(ApiText(e).Replace("\r\n", "\n"));
            }
            long since = a.GetLong("since", 0);
            int limit = (int)a.GetLong("limit", 100);
            bool all = a.Has("all");
            var matched = apiEntries.Where(e => e.Id > since && (all || e.Pid <= 0 || e.Pid == currentPid)).ToList();
            var shown = limit > 0 && matched.Count > limit ? matched.Skip(matched.Count - limit).ToList() : matched;
            var r = new CliResult();
            foreach (var e in shown)
                r.Line(e.Id + "\t" + e.Time.ToString("HH:mm:ss.fff") + "\t" + e.Method + "\t" + (e.Status.Length == 0 ? "-" : e.Status) + "\t"
                    + e.Host + "\t" + (string.IsNullOrEmpty(e.Path) ? "-" : e.Path) + "\t" + e.Req.Count + "\t" + e.Resp.Count + "\t"
                    + (e.Pid > 0 ? e.ProcName + "(" + e.Pid + ")" : "-") + "\t" + (e.Source == "代理" ? "proxy" : "capture")
                    + (e.Note != null ? "\t※ " + e.Note.Split('\n')[0].Trim() : ""));
            r.Line("# last_id=" + apiSeq + " matched=" + matched.Count + " shown=" + shown.Count);
            return r;
        }

        CliResult CliProxy(CliArgs a)
        {
            string sub = a.P(0) ?? "status";
            if (sub == "start")
            {
                int port = (int)a.GetLong("port", 0);
                if (port == 0 && !int.TryParse(txtProxyPort.Text, out port)) port = 8888;
                string err = StartProxy(port);
                return err == null ? new CliResult().Line("proxy: on 127.0.0.1:" + proxy.Port + "（系統代理已指向本工具）") : CliResult.Fail(err);
            }
            if (sub == "stop") { StopProxy(); return new CliResult().Line("proxy: off（系統代理已還原）"); }
            if (sub == "only-target")
            {
                string v = a.P(1);
                if (v == "on") chkDecryptOnlyTarget.Checked = true;
                else if (v == "off") chkDecryptOnlyTarget.Checked = false;
                return new CliResult().Line("decrypt-only-target: " + (chkDecryptOnlyTarget.Checked ? "on" : "off"));
            }
            if (sub == "status")
            {
                bool ca = false; try { ca = CertAuthority.IsInstalled(); } catch { }
                return new CliResult().Line("proxy: " + (proxy == null ? "off" : "on 127.0.0.1:" + proxy.Port))
                    .Line("root-ca: " + (ca ? "installed" : "not installed"))
                    .Line("decrypt-only-target: " + (decryptOnlyTarget ? "on" : "off"));
            }
            return CliResult.Fail("用法：proxy start [--port N] | stop | status | only-target on|off");
        }
    }

    // ---- 命令列那一端：ppt.exe ----
    static class CliMain
    {
        const string Usage =
@"ppt — ProcPacketTool 命令列

啟動／關閉工具：
  ppt start-admin                          用排程以系統管理員開啟工具（縮到最小，不跳 UAC；排程要先裝好）
  ppt quit                                 關閉工具（會停止收包、還原系統代理）

需要開著的工具（建議以系統管理員執行，放背景即可）：
  ppt status                               目前目標、收包、代理狀態
  ppt target pid <PID>                     選目標進程
  ppt target name <名稱片段> [--first]
  ppt target title <視窗標題片段> [--first]   含隱藏視窗
  ppt target window <hwnd>
  ppt conns                                目標的連線
  ppt iface [<ip>]                         列出／切換收包網卡
  ppt capture start|stop
  ppt firewall status|add                  防火牆輸入規則（沒有的話只收得到「發」）
  ppt hide-empty on|off                    是否丟掉無資料封包
  ppt packets [選項]                       列出封包
      --since <seq>  只要編號大於 seq 的     --limit <N>  最多幾筆（預設 100，取最新）
      --dir in|out   --kind http|tls|other  --proto tcp|udp  --port <N>
      --text <文字>  （UTF-8/Big5/UTF-16 都比對）   --hex ""DE AD""
      --from <時間> --to <時間>   時間範圍（含頭尾），例如 13:51:44、13:51:44.500、2026-12-03 13:51:44
      --seq 16-29    流水號範圍
      --max-bytes <N>  十六進位只印前 N bytes   --ascii  多印一欄可讀字元
      --follow [--seconds N] [--interval ms]   持續印出新封包（預設 30 秒）
      輸出欄位：seq 時間 方向 協定 類型 來源 目的 旗標 長度 十六進位
  ppt export [--out <檔案.txt>] [packets 的過濾選項]   匯出封包（完整時間與十六進位，不限筆數）
  ppt api [--since <id>] [--limit N] [--all] [--follow ...]   API 紀錄
  ppt api show <id>                        某筆 API 的完整請求與回應
  ppt clear                                清除封包與 API 紀錄
  ppt proxy start [--port N] | stop | status | only-target on|off
                                           HTTPS 解密代理（根憑證要先在畫面上安裝）

不需要開著的工具：
  ppt procs [<名稱片段>] [--bits 32|64]
  ppt windows [<標題或名稱片段>] [--no-hidden]
  ppt conns <PID>
  ppt send --pid <Online PID> --opcode <編號> (--text <body> | --hex ""..."") [--timeout ms]
                                           透過該 Online.exe 已登入的既有 socket
  ppt send --proto tcp|udp --host <主機> --port <埠> (--text <文字> | --hex ""..."") [--timeout ms]
                                           另開新連線（一般網路測試）
";

        static int Main(string[] args)
        {
            Console.OutputEncoding = new UTF8Encoding(false);
            if (args.Length == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h") { Console.Write(Usage); return 0; }
            var a = new CliArgs(args.Skip(1));
            try
            {
                switch (args[0])
                {
                    case "procs": return Procs(a);
                    case "windows": return Windows(a);
                    case "send": return Send(a);
                    case "conns": if (a.P(0) != null) return Conns(a.P(0)); break;
                    case "start-admin": return StartAdmin(a);
                }
                if ((args[0] == "packets" || args[0] == "api") && a.Has("follow")) return Follow(args, a);
                if (args[0] == "export") return Export(args, a);
                return Remote(args);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("錯誤：" + ex.Message);
                return 1;
            }
        }

        static int Remote(string[] args)
        {
            string text;
            int code = Call(args, out text);
            Console.Write(text);
            return code;
        }

        static int Call(string[] args, out string output)
        {
            using (var c = new NamedPipeClientStream(".", CliProtocol.PipeName, PipeDirection.InOut))
            {
                try { c.Connect(3000); }
                catch (TimeoutException)
                {
                    output = "錯誤：連不到工具。請先開啟 ProcPacketTool.exe（收包要以系統管理員執行），開著放背景即可。\n";
                    return 2;
                }
                byte[] req = Encoding.UTF8.GetBytes(string.Join(CliProtocol.Sep.ToString(), args) + "\n");
                c.Write(req, 0, req.Length);
                c.Flush();
                var ms = new MemoryStream();
                c.CopyTo(ms);
                string all = Encoding.UTF8.GetString(ms.ToArray());
                int nl = all.IndexOf('\n');
                int code;
                if (nl < 0 || !int.TryParse(all.Substring(0, nl), out code)) { output = all; return 1; }
                output = all.Substring(nl + 1);
                return code;
            }
        }

        // 一直用 --since 輪詢，印出新的封包／API 紀錄
        static int Follow(string[] args, CliArgs a)
        {
            double seconds = a.GetLong("seconds", 30);
            int interval = (int)a.GetLong("interval", 500);
            string sinceKey = args[0] == "packets" ? "# last_seq=" : "# last_id=";
            long since = a.GetLong("since", -1);
            var baseArgs = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--follow") continue;
                if (args[i] == "--seconds" || args[i] == "--interval" || args[i] == "--since") { i++; continue; }
                baseArgs.Add(args[i]);
            }
            var end = DateTime.Now.AddSeconds(seconds);
            long shownTotal = 0;
            while (true)
            {
                var call = new List<string>(baseArgs);
                if (since >= 0) { call.Add("--since"); call.Add(since.ToString()); }
                else { call.Add("--limit"); call.Add("0"); call.Add("--since"); call.Add("999999999999"); } // 第一次只拿目前的編號
                string text;
                int code = Call(call.ToArray(), out text);
                if (code != 0) { Console.Write(text); return code; }
                foreach (var line in text.Split('\n'))
                {
                    if (line.StartsWith(sinceKey))
                    {
                        string v = line.Substring(sinceKey.Length).Split(' ')[0];
                        long last; if (long.TryParse(v, out last)) since = last;
                    }
                    else if (line.Length > 0) { Console.WriteLine(line); shownTotal++; }
                }
                Console.Out.Flush();
                if (DateTime.Now >= end) break;
                Thread.Sleep(interval);
            }
            Console.WriteLine("# follow 結束：" + seconds + " 秒內共 " + shownTotal + " 筆，last=" + since);
            return 0;
        }

        // 匯出：工具產生內容，由 ppt 這端寫檔（相對路徑以目前目錄為準）；沒給 --out 就印到畫面
        static int Export(string[] args, CliArgs a)
        {
            string outPath = a.Get("out");
            var call = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--out") { i++; continue; }
                call.Add(args[i]);
            }
            string text;
            int code = Call(call.ToArray(), out text);
            if (code != 0 || outPath == null) { Console.Write(text); return code; }

            string full = Path.GetFullPath(outPath);
            string dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(full, text.Replace("\n", "\r\n"), new UTF8Encoding(false));
            string count = text.Split('\n').Where(l => l.StartsWith("# 筆數: ")).Select(l => l.Substring(6)).FirstOrDefault() ?? "?";
            string range = text.Split('\n').Where(l => l.StartsWith("# 時間範圍: ")).Select(l => l.Substring(8)).FirstOrDefault();
            Console.WriteLine("已匯出 " + count + " 筆到 " + full + (range != null ? "（" + range + "）" : ""));
            return 0;
        }

        public const string AdminTaskName = "ProcPacketTool (admin)";

        // 用排程工作以系統管理員開啟工具（排程由 install-admin-task.ps1 建立，建立時要按一次 UAC）
        static int StartAdmin(CliArgs a)
        {
            string text;
            if (Call(new[] { "status" }, out text) == 0)
            {
                bool admin = text.Contains("admin        : yes");
                Console.Write(text);
                if (admin) { Console.WriteLine("# 已經有以系統管理員執行的工具"); return 0; }
                Console.Error.WriteLine("錯誤：已經有一個「不是」系統管理員的工具開著，pipe 被它占用。先執行 ppt quit 再 ppt start-admin。");
                return 1;
            }
            var psi = new System.Diagnostics.ProcessStartInfo("schtasks", "/run /tn \"" + AdminTaskName + "\"")
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            using (var p = System.Diagnostics.Process.Start(psi))
            {
                string err = p.StandardError.ReadToEnd() + p.StandardOutput.ReadToEnd();
                p.WaitForExit();
                if (p.ExitCode != 0)
                {
                    Console.Error.WriteLine("錯誤：無法執行排程「" + AdminTaskName + "」。請使用者先以系統管理員執行 install-admin-task.ps1。\n" + err.Trim());
                    return 1;
                }
            }
            var end = DateTime.Now.AddSeconds(a.GetLong("timeout", 15));
            while (DateTime.Now < end)
            {
                Thread.Sleep(500);
                if (Call(new[] { "status" }, out text) == 0) { Console.Write(text); return 0; }
            }
            Console.Error.WriteLine("錯誤：排程已執行，但等不到工具的 pipe");
            return 1;
        }

        static int Procs(CliArgs a)
        {
            string q = a.P(0);
            string bits = a.Get("bits");
            foreach (var p in MainForm.ListProcessesCore())
            {
                if (q != null && p.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && p.Pid.ToString() != q) continue;
                if (bits != null && p.Bits.ToString() != bits) continue;
                Console.WriteLine(p.Pid + "\t" + p.Name + "\t" + (p.Bits == 0 ? "?" : p.Bits + "-bit"));
            }
            return 0;
        }

        static int Windows(CliArgs a)
        {
            string q = a.P(0);
            foreach (var w in MainForm.ListWindowsCore(!a.Has("no-hidden")))
            {
                if (q != null && w.Title.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && w.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                Console.WriteLine("0x" + w.Hwnd.ToInt64().ToString("X") + "\t" + w.Pid + "\t" + w.Name + "\t" + (w.Bits == 0 ? "?" : w.Bits + "-bit") + "\t" + (w.Hidden ? "[隱藏] " : "") + w.Title);
            }
            return 0;
        }

        static int Conns(string pidText)
        {
            int pid;
            if (!int.TryParse(pidText, out pid)) { Console.Error.WriteLine("錯誤：PID 不是數字"); return 1; }
            foreach (var c in NetTable.ForPid(pid))
                Console.WriteLine(c.Proto + "\t" + c.LocalIp + ":" + c.LocalPort + "\t" + (c.RemoteIp == null ? "*:*" : c.RemoteIp + ":" + c.RemotePort) + "\t" + c.State);
            return 0;
        }

        static int Send(CliArgs a)
        {
            int timeout = (int)a.GetLong("timeout", 2000);
            byte[] data;
            if (a.Get("hex") != null) data = Hex.Parse(a.Get("hex"));
            else if (a.Get("text") != null) data = Encoding.UTF8.GetBytes(a.Get("text"));
            else { Console.Error.WriteLine("錯誤：需要 --text 或 --hex"); return 1; }

            string pidText = a.Get("pid");
            if (pidText != null)
            {
                int pid;
                int opcode = (int)a.GetLong("opcode", 0);
                if (!int.TryParse(pidText, out pid) || pid <= 0) { Console.Error.WriteLine("錯誤：PID 不是正整數"); return 1; }
                if (opcode < 1 || opcode > 65535) { Console.Error.WriteLine("錯誤：需要 --opcode 1..65535"); return 1; }
                string result = OnlineProcessSender.Send(pid, opcode, data, timeout);
                Console.WriteLine("queued\tPID=" + pid + "\topcode=" + opcode + "\tbody=" + data.Length + "\t" + MainFormHex(data));
                Console.WriteLine("# " + result);
                return 0;
            }

            string proto = (a.Get("proto") ?? "tcp").ToLowerInvariant();
            string host = a.Get("host");
            int port = (int)a.GetLong("port", 0);
            if (host == null || port < 1 || port > 65535) { Console.Error.WriteLine("錯誤：需要 --pid/--opcode，或 --host/--port"); return 1; }

            if (proto == "udp")
            {
                using (var u = new UdpClient())
                {
                    u.Client.ReceiveTimeout = timeout;
                    u.Send(data, data.Length, host, port);
                    Console.WriteLine("out\tUDP\t" + host + ":" + port + "\t" + data.Length + "\t" + MainFormHex(data));
                    try
                    {
                        var from = new IPEndPoint(IPAddress.Any, 0);
                        byte[] got = u.Receive(ref from);
                        Console.WriteLine("in\tUDP\t" + from + "\t" + got.Length + "\t" + MainFormHex(got));
                    }
                    catch (SocketException) { Console.WriteLine("# " + timeout + " ms 內沒有回應"); }
                }
                return 0;
            }

            using (var c = new TcpClient())
            {
                var ar = c.BeginConnect(host, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(timeout)) { Console.Error.WriteLine("錯誤：連線逾時"); return 1; }
                c.EndConnect(ar);
                var ns = c.GetStream();
                ns.Write(data, 0, data.Length);
                Console.WriteLine("out\tTCP\t" + host + ":" + port + "\t" + data.Length + "\t" + MainFormHex(data));
                ns.ReadTimeout = timeout;
                byte[] buf = new byte[65535];
                int total = 0;
                try
                {
                    int n;
                    while ((n = ns.Read(buf, 0, buf.Length)) > 0)
                    {
                        total += n;
                        Console.WriteLine("in\tTCP\t" + host + ":" + port + "\t" + n + "\t" + MainFormHex(buf.Take(n).ToArray()));
                    }
                }
                catch (IOException) { }
                if (total == 0) Console.WriteLine("# " + timeout + " ms 內沒有回應");
            }
            return 0;
        }

        static string MainFormHex(byte[] b) { return string.Join(" ", b.Select(x => x.ToString("X2"))); }
    }
}
