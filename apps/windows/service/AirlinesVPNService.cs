using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace AirlinesVPN.Service
{
    public class TunnelService : ServiceBase
    {
        public const string SERVICE_NAME = "AirlinesVPNService";
        public const string PIPE_NAME = "AirlinesVPNService";
        public const string TUN_IF_NAME = "AirlinesVPN";
        public const string TUN_IP = "198.19.10.1";
        public const string TUN_PREFIX = "30";
        public const string TUN_GW = "198.19.10.2";
        public const string TUN_IPV6 = "fdfe:dcba:9876::1";
        public const string NRPT_COMMENT = "AirlinesVPN-DNS-Guard";
        public const string KS_RULE_BLOCK_ALL = "AirlinesVPN-KillSwitch-BlockAll";
        public const string LAN_RULE_NAME = "AirlinesVPN-AllowLAN";

        // Pinned SHA-256 hashes (verified before EVERY tun2socks spawn — zero binary swap LPE!)
        private const string EXPECTED_T2S_SHA256 = "076b3c3d6a372bae3f49f2b415a4105f70c30a3ed3caaed7979390e649892559";
        private const string EXPECTED_WINTUN_SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

        private static readonly string System32 = Path.Combine(
            Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows", "System32");
        private static readonly string BinNetsh = Path.Combine(System32, "netsh.exe");
        private static readonly string BinRoute = Path.Combine(System32, "route.exe");
        private static readonly string BinTaskkill = Path.Combine(System32, "taskkill.exe");
        private static readonly string BinPowershell = Path.Combine(System32, @"WindowsPowerShell\v1.0\powershell.exe");

        private readonly bool _devMode;
        private readonly string _binDir;
        private readonly string _expectedClientExe;
        private readonly object _opLock = new object();
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();

        private volatile bool _running;
        private Thread _pipeThread;
        private Thread _watchThread;

        private Process _tunProc;
        private int _activeClientPid;
        private bool _killSwitchArmed;
        private bool _killSwitchEngaged;
        private bool _stoppingTun;
        private List<string> _addedHostRoutes = new List<string>();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(IntPtr pipeHandle, out uint clientProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        public TunnelService(bool devMode)
        {
            ServiceName = SERVICE_NAME;
            CanStop = true;
            CanShutdown = true;
            _devMode = devMode;
            _binDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            // Installed layout: <Program Files>\AirlinesVPN\resources\bin\AirlinesVPNService.exe
            // Expected UI exe:  <Program Files>\AirlinesVPN\AirlinesVPN.exe
            _expectedClientExe = Path.GetFullPath(Path.Combine(_binDir, @"..\..\AirlinesVPN.exe"));
        }

        public static void Main(string[] args)
        {
            bool devMode = false;
            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    if (string.Equals(args[i], "--dev", StringComparison.OrdinalIgnoreCase))
                        devMode = true;
                }
            }

            if (Environment.UserInteractive && devMode)
            {
                TunnelService svc = new TunnelService(true);
                svc.StartInternal();
                Console.WriteLine("AIRLINESVPN_SERVICE_DEV_READY");
                Console.Out.Flush();
                ManualResetEvent quit = new ManualResetEvent(false);
                Console.CancelKeyPress += delegate(object s, ConsoleCancelEventArgs e)
                {
                    e.Cancel = true;
                    quit.Set();
                };
                quit.WaitOne();
                svc.StopInternal();
            }
            else
            {
                ServiceBase.Run(new TunnelService(false));
            }
        }

        protected override void OnStart(string[] args)
        {
            StartInternal();
        }

        protected override void OnStop()
        {
            StopInternal();
        }

        protected override void OnShutdown()
        {
            StopInternal();
        }

        private void StartInternal()
        {
            _running = true;
            // Clean any orphaned state from a prior abrupt power loss
            lock (_opLock)
            {
                CleanupAllLocked(false);
            }
            _pipeThread = new Thread(PipeAcceptLoop);
            _pipeThread.IsBackground = true;
            _pipeThread.Start();

            _watchThread = new Thread(ClientWatchLoop);
            _watchThread.IsBackground = true;
            _watchThread.Start();
        }

        private void StopInternal()
        {
            _running = false;
            lock (_opLock)
            {
                CleanupAllLocked(false);
            }
            // Wake any blocked WaitForConnection
            try
            {
                using (NamedPipeClientStream wake = new NamedPipeClientStream(".", PIPE_NAME, PipeDirection.InOut))
                {
                    wake.Connect(150);
                }
            }
            catch { }
        }

        private PipeSecurity BuildPipeSecurity()
        {
            PipeSecurity ps = new PipeSecurity();
            // Explicitly deny remote SMB network access (defense-in-depth)
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            // Authenticated local users can connect; every connection is further verified by client EXE path!
            ps.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
            return ps;
        }

        private static string GetProcessImagePath(uint pid)
        {
            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) return null;
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int size = sb.Capacity;
                if (QueryFullProcessImageName(hProc, 0, sb, ref size))
                    return sb.ToString(0, size);
                return null;
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        private bool IsAuthorizedClient(NamedPipeServerStream pipe, out int clientPid, out string reason)
        {
            clientPid = 0;
            reason = "";
            uint pid;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out pid) || pid == 0)
            {
                reason = "Cannot identify caller PID";
                return false;
            }
            clientPid = (int)pid;
            if (_devMode) return true;

            string callerPath = GetProcessImagePath(pid);
            if (string.IsNullOrEmpty(callerPath))
            {
                reason = "Cannot resolve caller image path";
                return false;
            }
            string normCaller = Path.GetFullPath(callerPath);
            if (!string.Equals(normCaller, _expectedClientExe, StringComparison.OrdinalIgnoreCase))
            {
                reason = "Unauthorized client binary";
                return false;
            }
            return true;
        }

        private void PipeAcceptLoop()
        {
            PipeSecurity ps = _devMode ? null : BuildPipeSecurity();
            while (_running)
            {
                NamedPipeServerStream pipe = null;
                try
                {
                    if (ps != null)
                    {
                        pipe = new NamedPipeServerStream(
                            PIPE_NAME,
                            PipeDirection.InOut,
                            4,
                            PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous,
                            65536,
                            65536,
                            ps);
                    }
                    else
                    {
                        pipe = new NamedPipeServerStream(
                            PIPE_NAME,
                            PipeDirection.InOut,
                            4,
                            PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous,
                            65536,
                            65536);
                    }

                    pipe.WaitForConnection();
                    if (!_running)
                    {
                        pipe.Dispose();
                        break;
                    }
                    NamedPipeServerStream accepted = pipe;
                    pipe = null;
                    ThreadPool.QueueUserWorkItem(delegate { HandleClient(accepted); });
                }
                catch
                {
                    if (pipe != null) { try { pipe.Dispose(); } catch { } }
                    if (_running) Thread.Sleep(250);
                }
            }
        }

        private void HandleClient(NamedPipeServerStream pipe)
        {
            using (pipe)
            {
                try
                {
                    int clientPid;
                    string authErr;
                    if (!IsAuthorizedClient(pipe, out clientPid, out authErr))
                    {
                        WriteLine(pipe, SerializeResp(false, authErr, null));
                        return;
                    }

                    // Cap request size to 64 KB to prevent memory DoS
                    byte[] buf = new byte[65536];
                    int total = 0;
                    int nlIdx = -1;
                    while (total < buf.Length)
                    {
                        int n = pipe.Read(buf, total, buf.Length - total);
                        if (n <= 0) break;
                        for (int i = total; i < total + n; i++)
                        {
                            if (buf[i] == (byte)'\n') { nlIdx = i; break; }
                        }
                        total += n;
                        if (nlIdx >= 0) break;
                    }
                    if (total == 0) return;
                    int len = nlIdx >= 0 ? nlIdx : total;
                    string line = Encoding.UTF8.GetString(buf, 0, len).Trim();
                    if (string.IsNullOrEmpty(line)) return;

                    Dictionary<string, object> req = _json.Deserialize<Dictionary<string, object>>(line);
                    if (req == null || !req.ContainsKey("cmd"))
                    {
                        WriteLine(pipe, SerializeResp(false, "Invalid request", null));
                        return;
                    }
                    string cmd = Convert.ToString(req["cmd"] ?? "").Trim();
                    Dictionary<string, object> prm = req.ContainsKey("params")
                        ? req["params"] as Dictionary<string, object>
                        : new Dictionary<string, object>();
                    if (prm == null) prm = new Dictionary<string, object>();

                    string respJson;
                    lock (_opLock)
                    {
                        respJson = DispatchCommandLocked(cmd, prm, clientPid);
                    }
                    WriteLine(pipe, respJson);
                }
                catch (Exception ex)
                {
                    try { WriteLine(pipe, SerializeResp(false, ex.Message, null)); } catch { }
                }
            }
        }

        private static void WriteLine(Stream s, string text)
        {
            byte[] data = Encoding.UTF8.GetBytes(text + "\n");
            s.Write(data, 0, data.Length);
            s.Flush();
        }

        private string SerializeResp(bool ok, string error, Dictionary<string, object> data)
        {
            Dictionary<string, object> obj = new Dictionary<string, object>();
            obj["ok"] = ok;
            if (!string.IsNullOrEmpty(error)) obj["error"] = error;
            if (data != null) obj["data"] = data;
            return _json.Serialize(obj);
        }

        private string DispatchCommandLocked(string cmd, Dictionary<string, object> prm, int clientPid)
        {
            if (cmd == "ping")
            {
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["version"] = "2.0.0";
                d["service"] = SERVICE_NAME;
                d["tunAlive"] = (_tunProc != null && !_tunProc.HasExited);
                d["killSwitch"] = _killSwitchEngaged;
                return SerializeResp(true, null, d);
            }
            if (cmd == "start_tun")
            {
                Dictionary<string, object> res = StartTunLocked(prm, clientPid);
                return SerializeResp(true, null, res);
            }
            if (cmd == "stop_tun")
            {
                bool preserveKs = GetBool(prm, "preserveKillSwitch", false);
                StopTunLocked(preserveKs);
                return SerializeResp(true, null, null);
            }
            if (cmd == "killswitch_on")
            {
                List<string> excl = GetStringList(prm, "excludeIps", 64);
                EnableKillSwitchLocked(excl);
                return SerializeResp(true, null, null);
            }
            if (cmd == "killswitch_off")
            {
                DisableKillSwitchLocked();
                return SerializeResp(true, null, null);
            }
            if (cmd == "lan_rule")
            {
                bool enable = GetBool(prm, "enable", false);
                List<int> ports = GetPortList(prm, "ports", 4);
                EnsureLanRuleLocked(enable, ports);
                return SerializeResp(true, null, null);
            }
            if (cmd == "cleanup_all")
            {
                CleanupAllLocked(false);
                return SerializeResp(true, null, null);
            }
            return SerializeResp(false, "Unknown command: " + cmd, null);
        }

        // ===== DEAD-MAN'S SWITCH (if UI crashes or is killed, clean up TUN/NRPT/routes automatically!) =====
        private void ClientWatchLoop()
        {
            while (_running)
            {
                Thread.Sleep(1500);
                int watchPid;
                lock (_opLock)
                {
                    watchPid = _activeClientPid;
                }
                if (watchPid <= 0) continue;

                bool alive = false;
                try
                {
                    using (Process p = Process.GetProcessById(watchPid))
                    {
                        alive = !p.HasExited;
                    }
                }
                catch
                {
                    alive = false;
                }

                if (!alive)
                {
                    lock (_opLock)
                    {
                        if (_activeClientPid == watchPid)
                        {
                            _activeClientPid = 0;
                            CleanupAllLocked(false);
                        }
                    }
                }
            }
        }

        // ===== SHA-256 VERIFICATION =====
        private static string ComputeSha256(string filePath)
        {
            using (FileStream fs = File.OpenRead(filePath))
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        // ===== TUN START / STOP =====
        private Dictionary<string, object> StartTunLocked(Dictionary<string, object> prm, int clientPid)
        {
            int socksPort = GetInt(prm, "socksPort", 0);
            int ifIndex = GetInt(prm, "ifIndex", 0);
            string nextHop = GetStr(prm, "nextHop", "");
            bool killSwitch = GetBool(prm, "killSwitch", false);
            List<string> bypassIps = GetStringList(prm, "bypassIps", 64);

            if (socksPort < 1024 || socksPort > 65535) throw new ArgumentException("Invalid socksPort");
            if (ifIndex <= 0 || ifIndex > 100000) throw new ArgumentException("Invalid ifIndex");
            if (!IsValidIpv4(nextHop)) throw new ArgumentException("Invalid nextHop IPv4");

            string t2sBin = Path.Combine(_binDir, "tun2socks.exe");
            string wintunDll = Path.Combine(_binDir, "wintun.dll");
            if (!File.Exists(t2sBin) || !File.Exists(wintunDll))
                throw new FileNotFoundException("Missing tun2socks.exe or wintun.dll in service directory");

            if (!string.Equals(ComputeSha256(t2sBin), EXPECTED_T2S_SHA256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("SHA-256 mismatch for tun2socks.exe");
            if (!string.Equals(ComputeSha256(wintunDll), EXPECTED_WINTUN_SHA256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("SHA-256 mismatch for wintun.dll");

            StopTunLocked(true); // clean old TUN without dropping an active reconnect Kill Switch

            _stoppingTun = false;
            _killSwitchArmed = killSwitch;
            _activeClientPid = clientPid;

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = t2sBin;
            psi.Arguments = string.Format("--device tun://{0} --proxy socks5://127.0.0.1:{1} --mtu 1420 --loglevel warn", TUN_IF_NAME, socksPort);
            psi.WorkingDirectory = _binDir;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;

            Process proc = new Process();
            proc.StartInfo = psi;
            proc.EnableRaisingEvents = true;
            proc.OutputDataReceived += delegate { };
            proc.ErrorDataReceived += delegate { };
            proc.Exited += delegate
            {
                bool shouldEngageKs = false;
                lock (_opLock)
                {
                    if (!_stoppingTun && _tunProc == proc)
                    {
                        shouldEngageKs = _killSwitchArmed;
                        if (shouldEngageKs)
                        {
                            EnableKillSwitchLocked(new List<string>());
                        }
                        StopTunLocked(shouldEngageKs);
                    }
                }
            };

            if (!proc.Start()) throw new InvalidOperationException("Failed to start tun2socks.exe");
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            _tunProc = proc;

            try
            {
                // Wait up to 8 seconds for WinTUN adapter to appear (Stopwatch avoids 24.9d TickCount overflow!)
                bool adapterUp = false;
                Stopwatch sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < 8000)
                {
                    if (proc.HasExited)
                        throw new InvalidOperationException("tun2socks.exe exited during startup (code " + proc.ExitCode + ")");
                    if (FindInterfaceIndexByName(TUN_IF_NAME) > 0) { adapterUp = true; break; }
                    Thread.Sleep(200);
                }
                if (!adapterUp) throw new System.TimeoutException("WinTUN adapter did not appear within 8s");

                // Configure WinTUN IPv4, DNS, MTU & InterfaceMetric=1
                RunCmd(BinNetsh, string.Format("interface ip set address name=\"{0}\" static {1} 255.255.255.252 none", TUN_IF_NAME, TUN_IP), 8000, true);
                RunCmd(BinNetsh, string.Format("interface ip set dnsservers name=\"{0}\" static 1.1.1.1 primary validate=no", TUN_IF_NAME), 8000, false);
                RunCmd(BinNetsh, string.Format("interface ip add dnsservers name=\"{0}\" 1.0.0.1 index=2 validate=no", TUN_IF_NAME), 8000, false);
                RunCmd(BinNetsh, string.Format("interface ipv4 set subinterface \"{0}\" mtu=1420 store=active", TUN_IF_NAME), 6000, false);
                RunCmd(BinNetsh, string.Format("interface ipv4 set interface \"{0}\" metric=1", TUN_IF_NAME), 5000, false);

                // Add /32 bypass routes for VPN endpoints via physical NIC
                List<string> added = new List<string>();
                for (int i = 0; i < bypassIps.Count; i++)
                {
                    string ip = bypassIps[i];
                    if (!IsValidIpv4(ip) || ip.StartsWith("127.") || ip.StartsWith("198.19.")) continue;
                    RunCmd(BinRoute, string.Format("DELETE {0} MASK 255.255.255.255", ip), 4000, false);
                    RunCmd(BinRoute, string.Format("ADD {0} MASK 255.255.255.255 {1} METRIC 5 IF {2}", ip, nextHop, ifIndex), 5000, false);
                    added.Add(ip);
                }
                _addedHostRoutes = added;

                // Split default IPv4 routes (0.0.0.0/1 + 128.0.0.0/1) -> WinTUN
                int tunIdx = FindInterfaceIndexByName(TUN_IF_NAME);
                if (tunIdx <= 0) throw new InvalidOperationException("Cannot resolve WinTUN interface index");

                RunCmd(BinRoute, "DELETE 0.0.0.0 MASK 128.0.0.0", 4000, false);
                RunCmd(BinRoute, "DELETE 128.0.0.0 MASK 128.0.0.0", 4000, false);
                RunCmd(BinRoute, string.Format("ADD 0.0.0.0 MASK 128.0.0.0 {0} METRIC 5 IF {1}", TUN_GW, tunIdx), 5000, true);
                RunCmd(BinRoute, string.Format("ADD 128.0.0.0 MASK 128.0.0.0 {0} METRIC 5 IF {1}", TUN_GW, tunIdx), 5000, true);

                // Capture IPv6 (::/1 + 8000::/1) + IPv6 DNS -> WinTUN (zero IPv6 leak!)
                RunCmd(BinNetsh, string.Format("interface ipv6 add address \"{0}\" {1}/128 store=active", TUN_IF_NAME, TUN_IPV6), 4000, false);
                RunCmd(BinNetsh, string.Format("interface ipv6 set dnsservers name=\"{0}\" static 2606:4700:4700::1111 primary validate=no", TUN_IF_NAME), 4000, false);
                RunCmd(BinNetsh, string.Format("interface ipv6 add dnsservers name=\"{0}\" 2606:4700:4700::1001 index=2 validate=no", TUN_IF_NAME), 4000, false);
                RunCmd(BinNetsh, string.Format("interface ipv6 set interface \"{0}\" metric=1", TUN_IF_NAME), 4000, false);
                RunCmd(BinNetsh, string.Format("interface ipv6 delete route ::/1 interface=\"{0}\"", TUN_IF_NAME), 3000, false);
                RunCmd(BinNetsh, string.Format("interface ipv6 delete route 8000::/1 interface=\"{0}\"", TUN_IF_NAME), 3000, false);
                RunCmd(BinNetsh, string.Format("interface ipv6 add route ::/1 interface=\"{0}\" metric=5 store=active", TUN_IF_NAME), 4000, false);
                RunCmd(BinNetsh, string.Format("interface ipv6 add route 8000::/1 interface=\"{0}\" metric=5 store=active", TUN_IF_NAME), 4000, false);

                // Enable Windows NRPT DNS Guard (blocks SMHNR DNS leaks completely!)
                EnableNrptLocked();

                Dictionary<string, object> res = new Dictionary<string, object>();
                res["tunIfIndex"] = tunIdx;
                res["addedRoutes"] = added;
                return res;
            }
            catch
            {
                StopTunLocked(false);
                throw;
            }
        }

        private void StopTunLocked(bool preserveKillSwitch)
        {
            _stoppingTun = true;
            Process p = _tunProc;
            _tunProc = null;
            if (p != null)
            {
                try
                {
                    if (!p.HasExited)
                    {
                        RunCmd(BinTaskkill, string.Format("/F /T /PID {0}", p.Id), 3000, false);
                    }
                }
                catch { }
                try { p.Dispose(); } catch { }
            }

            ClearNrptLocked();

            RunCmd(BinRoute, "DELETE 0.0.0.0 MASK 128.0.0.0", 3000, false);
            RunCmd(BinRoute, "DELETE 128.0.0.0 MASK 128.0.0.0", 3000, false);
            RunCmd(BinNetsh, string.Format("interface ipv6 delete route ::/1 interface=\"{0}\"", TUN_IF_NAME), 3000, false);
            RunCmd(BinNetsh, string.Format("interface ipv6 delete route 8000::/1 interface=\"{0}\"", TUN_IF_NAME), 3000, false);

            for (int i = 0; i < _addedHostRoutes.Count; i++)
            {
                string ip = _addedHostRoutes[i];
                if (IsValidIpv4(ip))
                    RunCmd(BinRoute, string.Format("DELETE {0} MASK 255.255.255.255", ip), 3000, false);
            }
            _addedHostRoutes.Clear();

            if (!preserveKillSwitch && _killSwitchEngaged)
            {
                DisableKillSwitchLocked();
            }
            _stoppingTun = false;
        }

        private void CleanupAllLocked(bool preserveKillSwitch)
        {
            StopTunLocked(preserveKillSwitch);
            if (!preserveKillSwitch) DisableKillSwitchLocked();
            EnsureLanRuleLocked(false, new List<int>());
        }

        // ===== NRPT DNS GUARD =====
        private void EnableNrptLocked()
        {
            string ps = string.Format(
                "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Comment -eq '{0}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; " +
                "Add-DnsClientNrptRule -Namespace '.' -NameServers '1.1.1.1' -Comment '{0}' -ErrorAction SilentlyContinue | Out-Null",
                NRPT_COMMENT);
            RunPowershell(ps, 8000);
        }

        private void ClearNrptLocked()
        {
            string ps = string.Format(
                "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Comment -eq '{0}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue",
                NRPT_COMMENT);
            RunPowershell(ps, 6000);
        }

        // ===== WINDOWS FIREWALL KILL SWITCH (PUBLIC RANGES EXCLUDING LOOPBACK/LAN/VPN SERVERS) =====
        private static uint Ipv4ToUint(string ip)
        {
            IPAddress addr;
            if (!IPAddress.TryParse(ip, out addr) || addr.AddressFamily != AddressFamily.InterNetwork)
                throw new ArgumentException("Invalid IPv4: " + ip);
            byte[] b = addr.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private static string UintToIpv4(uint v)
        {
            return string.Format("{0}.{1}.{2}.{3}", (v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255);
        }

        private static List<string> ComputeBlockedPublicRanges(List<string> excludeIps)
        {
            List<uint[]> excluded = new List<uint[]>
            {
                new uint[] { Ipv4ToUint("0.0.0.0"), Ipv4ToUint("0.255.255.255") },
                new uint[] { Ipv4ToUint("10.0.0.0"), Ipv4ToUint("10.255.255.255") },
                new uint[] { Ipv4ToUint("100.64.0.0"), Ipv4ToUint("100.127.255.255") },
                new uint[] { Ipv4ToUint("127.0.0.0"), Ipv4ToUint("127.255.255.255") },
                new uint[] { Ipv4ToUint("169.254.0.0"), Ipv4ToUint("169.254.255.255") },
                new uint[] { Ipv4ToUint("172.16.0.0"), Ipv4ToUint("172.31.255.255") },
                new uint[] { Ipv4ToUint("192.168.0.0"), Ipv4ToUint("192.168.255.255") },
                new uint[] { Ipv4ToUint("198.18.0.0"), Ipv4ToUint("198.19.255.255") },
                new uint[] { Ipv4ToUint("224.0.0.0"), Ipv4ToUint("255.255.255.255") }
            };
            if (excludeIps != null)
            {
                for (int i = 0; i < excludeIps.Count; i++)
                {
                    if (IsValidIpv4(excludeIps[i]))
                    {
                        uint v = Ipv4ToUint(excludeIps[i]);
                        excluded.Add(new uint[] { v, v });
                    }
                }
            }
            excluded.Sort(delegate(uint[] a, uint[] b) { return a[0].CompareTo(b[0]); });

            List<uint[]> merged = new List<uint[]>();
            for (int i = 0; i < excluded.Count; i++)
            {
                uint s = excluded[i][0];
                uint e = excluded[i][1];
                if (merged.Count == 0 || (ulong)s > (ulong)merged[merged.Count - 1][1] + 1UL)
                    merged.Add(new uint[] { s, e });
                else if (e > merged[merged.Count - 1][1])
                    merged[merged.Count - 1][1] = e;
            }

            List<string> blocked = new List<string>();
            ulong cursor = 0;
            for (int i = 0; i < merged.Count; i++)
            {
                uint s = merged[i][0];
                uint e = merged[i][1];
                if (cursor < s) blocked.Add(UintToIpv4((uint)cursor) + "-" + UintToIpv4(s - 1));
                cursor = (ulong)e + 1UL;
            }
            if (cursor <= 0xFFFFFFFFUL)
                blocked.Add(UintToIpv4((uint)cursor) + "-" + UintToIpv4(0xFFFFFFFFU));
            return blocked;
        }

        private void EnableKillSwitchLocked(List<string> excludeIps)
        {
            DisableKillSwitchLocked();
            List<string> ranges = ComputeBlockedPublicRanges(excludeIps);
            ranges.Add("2000::/3");
            string spec = string.Join(",", ranges.ToArray());
            RunCmd(BinNetsh, string.Format(
                "advfirewall firewall add rule name={0} dir=out action=block remoteip={1} enable=yes",
                KS_RULE_BLOCK_ALL, spec), 6000, true);
            _killSwitchEngaged = true;
        }

        private void DisableKillSwitchLocked()
        {
            string[] names = new string[] {
                KS_RULE_BLOCK_ALL,
                "AirlinesVPN-KillSwitch-AllowXray",
                "AirlinesVPN-KillSwitch-AllowLoop",
                "AirlinesVPN-KillSwitch-AllowLan"
            };
            for (int i = 0; i < names.Length; i++)
                RunCmd(BinNetsh, string.Format("advfirewall firewall delete rule name={0}", names[i]), 3000, false);
            _killSwitchEngaged = false;
        }

        private void EnsureLanRuleLocked(bool enable, List<int> ports)
        {
            RunCmd(BinNetsh, string.Format("advfirewall firewall delete rule name={0}", LAN_RULE_NAME), 3000, false);
            if (enable && ports != null && ports.Count > 0)
            {
                List<string> pStrs = new List<string>();
                for (int i = 0; i < ports.Count; i++) pStrs.Add(ports[i].ToString());
                RunCmd(BinNetsh, string.Format(
                    "advfirewall firewall add rule name={0} dir=in action=allow protocol=TCP localport={1} profile=private remoteip=localsubnet enable=yes",
                    LAN_RULE_NAME, string.Join(",", pStrs.ToArray())), 4000, false);
            }
        }

        // ===== UTILS =====
        private static int FindInterfaceIndexByName(string name)
        {
            NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
            for (int i = 0; i < nics.Length; i++)
            {
                if (string.Equals(nics[i].Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    IPv4InterfaceProperties v4 = nics[i].GetIPProperties().GetIPv4Properties();
                    if (v4 != null && v4.Index > 0) return v4.Index;
                }
            }
            return 0;
        }

        private static bool IsValidIpv4(string s)
        {
            IPAddress addr;
            return !string.IsNullOrEmpty(s) && IPAddress.TryParse(s, out addr) && addr.AddressFamily == AddressFamily.InterNetwork;
        }

        private static int GetInt(Dictionary<string, object> d, string key, int def)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return def;
            int v;
            return int.TryParse(Convert.ToString(d[key]), out v) ? v : def;
        }

        private static bool GetBool(Dictionary<string, object> d, string key, bool def)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return def;
            if (d[key] is bool) return (bool)d[key];
            bool v;
            return bool.TryParse(Convert.ToString(d[key]), out v) ? v : def;
        }

        private static string GetStr(Dictionary<string, object> d, string key, string def)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return def;
            return Convert.ToString(d[key]).Trim();
        }

        private static List<string> GetStringList(Dictionary<string, object> d, string key, int maxLen)
        {
            List<string> list = new List<string>();
            if (d == null || !d.ContainsKey(key) || d[key] == null) return list;
            object[] arr = d[key] as object[];
            if (arr == null)
            {
                System.Collections.ArrayList al = d[key] as System.Collections.ArrayList;
                if (al != null) arr = al.ToArray();
            }
            if (arr == null) return list;
            for (int i = 0; i < arr.Length && list.Count < maxLen; i++)
            {
                string s = Convert.ToString(arr[i] ?? "").Trim();
                if (!string.IsNullOrEmpty(s)) list.Add(s);
            }
            return list;
        }

        private static List<int> GetPortList(Dictionary<string, object> d, string key, int maxLen)
        {
            List<int> list = new List<int>();
            List<string> raw = GetStringList(d, key, maxLen);
            for (int i = 0; i < raw.Count; i++)
            {
                int p;
                if (int.TryParse(raw[i], out p) && p >= 1024 && p <= 65535) list.Add(p);
            }
            return list;
        }

        private static void RunPowershell(string script, int timeoutMs)
        {
            string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            RunCmd(BinPowershell, "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand " + enc, timeoutMs, false);
        }

        private static void RunCmd(string exe, string args, int timeoutMs, bool throwOnFail)
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = exe;
            psi.Arguments = args;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;

            using (Process p = Process.Start(psi))
            {
                StringBuilder outSb = new StringBuilder();
                StringBuilder errSb = new StringBuilder();
                p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
                {
                    if (e.Data != null && outSb.Length < 4096) outSb.AppendLine(e.Data);
                };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
                {
                    if (e.Data != null && errSb.Length < 4096) errSb.AppendLine(e.Data);
                };
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();

                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch { }
                    if (throwOnFail) throw new System.TimeoutException("Command timed out: " + Path.GetFileName(exe));
                    return;
                }
                p.WaitForExit();
                if (throwOnFail && p.ExitCode != 0)
                {
                    throw new InvalidOperationException(string.Format("{0} exited {1}: {2} {3}",
                        Path.GetFileName(exe), p.ExitCode, outSb.ToString().Trim(), errSb.ToString().Trim()));
                }
            }
        }
    }
}
