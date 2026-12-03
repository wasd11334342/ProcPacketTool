using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace ProcPacketTool
{
    // Sends through Online.exe's own network manager.  No target DLL is added
    // or changed: the tool allocates one short x86 call stub, waits for it, and
    // releases the allocation after the game send routine returns.
    static class OnlineProcessSender
    {
        const string SupportedOnlineSha256 = "2D745A28A0B30E6BC5B7A7F1537966D752B02E8931FD2217FEDB0E93F27AA4CA";
        const uint GameSendOffset = 0x4A360;
        const int MaxBody = 4096;

        const uint PROCESS_CREATE_THREAD = 0x0002;
        const uint PROCESS_QUERY_INFORMATION = 0x0400;
        const uint PROCESS_VM_OPERATION = 0x0008;
        const uint PROCESS_VM_WRITE = 0x0020;
        const uint PROCESS_VM_READ = 0x0010;
        const uint MEM_COMMIT = 0x1000;
        const uint MEM_RESERVE = 0x2000;
        const uint MEM_RELEASE = 0x8000;
        const uint PAGE_EXECUTE_READWRITE = 0x40;
        const uint WAIT_OBJECT_0 = 0;
        const uint WAIT_TIMEOUT = 0x102;

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr VirtualAllocEx(IntPtr process, IntPtr address, UIntPtr size, uint allocationType, uint protect);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool VirtualFreeEx(IntPtr process, IntPtr address, UIntPtr size, uint freeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool WriteProcessMemory(IntPtr process, IntPtr address, byte[] buffer, int size, out UIntPtr written);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr CreateRemoteThread(IntPtr process, IntPtr attributes, UIntPtr stackSize,
            IntPtr startAddress, IntPtr parameter, uint flags, out uint threadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);

        static string Sha256(string path)
        {
            using (var stream = File.OpenRead(path))
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
        }

        static void AddPushImm32(List<byte> code, uint value)
        {
            code.Add(0x68);
            code.AddRange(BitConverter.GetBytes(value));
        }

        static byte[] BuildCallStub(uint sendAddress, uint opcode, uint bodyAddress, uint bodyLength)
        {
            var code = new List<byte>();
            AddPushImm32(code, bodyLength);
            AddPushImm32(code, bodyAddress);
            AddPushImm32(code, opcode);
            code.Add(0xB8); // mov eax, sendAddress
            code.AddRange(BitConverter.GetBytes(sendAddress));
            code.Add(0xFF); code.Add(0xD0); // call eax
            code.Add(0x33); code.Add(0xC0); // xor eax,eax
            code.Add(0xC2); code.Add(0x04); code.Add(0x00); // ret 4 (LPTHREAD_START_ROUTINE)
            return code.ToArray();
        }

        static void WriteRemote(IntPtr process, IntPtr address, byte[] data)
        {
            UIntPtr written;
            if (!WriteProcessMemory(process, address, data, data.Length, out written) ||
                written.ToUInt64() != (ulong)data.Length)
                throw new InvalidOperationException("寫入目標進程失敗，Win32=" + Marshal.GetLastWin32Error());
        }

        public static string Send(int pid, int opcode, byte[] body, int timeout)
        {
            if (pid <= 0) throw new ArgumentException("請先選擇目標進程");
            if (opcode < 1 || opcode > 65535) throw new ArgumentException("opcode 必須介於 1 到 65535");
            if (body == null) body = new byte[0];
            if (body.Length > MaxBody) throw new ArgumentException("body 不可超過 " + MaxBody + " bytes");
            if (timeout < 100) timeout = 100;

            Process target;
            try { target = Process.GetProcessById(pid); }
            catch { throw new InvalidOperationException("PID " + pid + " 不存在"); }
            if (!target.ProcessName.Equals("Online", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("PID " + pid + " 不是 Online.exe");

            string imagePath;
            long moduleBase;
            try
            {
                imagePath = target.MainModule.FileName;
                moduleBase = target.MainModule.BaseAddress.ToInt64();
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("無法讀取 Online.exe 模組；請以系統管理員執行工具：" + ex.Message);
            }
            string digest = Sha256(imagePath);
            if (!digest.Equals(SupportedOnlineSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Online.exe 版本不符，拒絕使用固定 send offset；SHA256=" + digest);
            if (moduleBase <= 0 || moduleBase > uint.MaxValue)
                throw new InvalidOperationException("目標不是支援的 32 位元 Online.exe");

            var established = NetTable.ForPid(pid)
                .Where(c => c.Proto == "TCP" && c.State == "ESTABLISHED" && c.RemoteIp != null)
                .ToList();
            if (established.Count == 0)
                throw new InvalidOperationException("目標 Online.exe 沒有已建立的 TCP 連線");
            if (established.Count != 1)
                throw new InvalidOperationException("目標有 " + established.Count + " 條已建立 TCP 連線，無法唯一判定遊戲 socket");

            IntPtr process = OpenProcess(
                PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                false, pid);
            if (process == IntPtr.Zero)
                throw new InvalidOperationException("OpenProcess 失敗；請以系統管理員執行工具，Win32=" + Marshal.GetLastWin32Error());

            IntPtr remote = IntPtr.Zero;
            IntPtr thread = IntPtr.Zero;
            bool safeToFree = true;
            try
            {
                const int stubReserve = 64;
                int totalSize = stubReserve + body.Length;
                remote = VirtualAllocEx(process, IntPtr.Zero, (UIntPtr)totalSize,
                    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (remote == IntPtr.Zero)
                    throw new InvalidOperationException("VirtualAllocEx 失敗，Win32=" + Marshal.GetLastWin32Error());

                uint remoteBase = unchecked((uint)remote.ToInt64());
                uint bodyAddress = body.Length == 0 ? 0 : remoteBase + stubReserve;
                uint sendAddress = unchecked((uint)(moduleBase + GameSendOffset));
                byte[] stub = BuildCallStub(sendAddress, (uint)opcode, bodyAddress, (uint)body.Length);
                WriteRemote(process, remote, stub);
                if (body.Length != 0) WriteRemote(process, new IntPtr(remote.ToInt64() + stubReserve), body);

                uint threadId;
                thread = CreateRemoteThread(process, IntPtr.Zero, UIntPtr.Zero, remote, IntPtr.Zero, 0, out threadId);
                if (thread == IntPtr.Zero)
                    throw new InvalidOperationException("CreateRemoteThread 失敗，Win32=" + Marshal.GetLastWin32Error());

                uint wait = WaitForSingleObject(thread, (uint)timeout);
                if (wait == WAIT_TIMEOUT)
                {
                    safeToFree = false; // The target could still be executing this allocation.
                    throw new TimeoutException("目標 send 呼叫逾時；為避免破壞執行中的程式碼，本次遠端記憶體未釋放");
                }
                if (wait != WAIT_OBJECT_0)
                {
                    safeToFree = false;
                    throw new InvalidOperationException("等待目標 send 呼叫失敗，Win32=" + Marshal.GetLastWin32Error());
                }

                var connection = established[0];
                return "已由 PID " + pid + " 呼叫遊戲 send，既有連線 " +
                    connection.LocalIp + ":" + connection.LocalPort + " -> " +
                    connection.RemoteIp + ":" + connection.RemotePort;
            }
            finally
            {
                if (thread != IntPtr.Zero) CloseHandle(thread);
                if (remote != IntPtr.Zero && safeToFree) VirtualFreeEx(process, remote, UIntPtr.Zero, MEM_RELEASE);
                CloseHandle(process);
            }
        }
    }
}
