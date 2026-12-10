'use strict';

const childProcess = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { createServer } = require('node:net');
const path = require('node:path');
const { promisify } = require('node:util');

const execFile = promisify(childProcess.execFile);
const HOST = '127.0.0.1';

function resolveBinaryPath({ isPackaged = false, resourcesPath = process.resourcesPath, appPath } = {}) {
  return isPackaged
    ? path.join(resourcesPath, 'core', 'mihomo.exe')
    : path.join(appPath || path.resolve(__dirname, '../..'), 'resources', 'core', 'mihomo.exe');
}

function bind(port) {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen({ host: HOST, port, exclusive: true }, () => resolve(server));
  });
}

async function allocatePorts({ preferredMixedPort = 7890 } = {}) {
  const mixed = await bind(preferredMixedPort).catch((error) => {
    if (error.code !== 'EADDRINUSE' && error.code !== 'EACCES') throw error;
    return bind(0);
  });
  let controller;
  try {
    controller = await bind(0);
    return {
      mixedPort: mixed.address().port,
      controllerPort: controller.address().port,
      controllerSecret: randomBytes(32).toString('hex'),
    };
  } finally {
    await Promise.all([mixed, controller].filter(Boolean).map((socket) => new Promise((resolve) => socket.close(resolve))));
  }
}

// Start Mihomo in a hidden console so Ctrl+C reaches Go's shutdown handler. The
// Job Object cleans up its process tree if Electron or the supervisor crashes.
const supervisorScript = String.raw`
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

public static class LunelleJob {
  [StructLayout(LayoutKind.Sequential)]
  struct StartupInfo {
    public int Size;
    public IntPtr Reserved, Desktop, Title;
    public int X, Y, Width, Height, CharsX, CharsY, Fill, Flags;
    public short ShowWindow, ReservedSize;
    public IntPtr ReservedData, Input, Output, Error;
  }

  [StructLayout(LayoutKind.Sequential)]
  struct ProcessInfo {
    public IntPtr Process, Thread;
    public int ProcessId, ThreadId;
  }

  [DllImport("kernel32.dll", SetLastError = true)]
  static extern IntPtr CreateJobObject(IntPtr security, string name);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool SetInformationJobObject(IntPtr job, int type, byte[] data, int length);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [DllImport("kernel32.dll")]
  static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll")]
  static extern IntPtr GetStdHandle(int id);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool SetHandleInformation(IntPtr handle, int mask, int flags);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CreateProcess(string program, StringBuilder command, IntPtr processSecurity,
    IntPtr threadSecurity, bool inheritHandles, int flags, IntPtr environment, string directory,
    ref StartupInfo startup, out ProcessInfo process);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern uint ResumeThread(IntPtr thread);
  [DllImport("kernel32.dll")]
  static extern uint WaitForSingleObject(IntPtr handle, uint timeout);
  [DllImport("kernel32.dll")]
  static extern bool GetExitCodeProcess(IntPtr process, out int status);
  [DllImport("kernel32.dll")]
  static extern bool TerminateProcess(IntPtr process, uint status);
  [DllImport("kernel32.dll")]
  static extern bool AttachConsole(int pid);
  [DllImport("kernel32.dll")]
  static extern bool FreeConsole();
  [DllImport("kernel32.dll")]
  static extern bool SetConsoleCtrlHandler(IntPtr handler, bool ignore);
  [DllImport("kernel32.dll")]
  static extern bool GenerateConsoleCtrlEvent(int control, int group);

  static IntPtr Inherit(int id) {
    var handle = GetStdHandle(id);
    if (!SetHandleInformation(handle, 1, 1)) throw new Win32Exception();
    return handle;
  }

  static string Quote(string path) {
    return "\"" + path + "\"";
  }

  static void Interrupt(int pid) {
    FreeConsole();
    if (AttachConsole(pid)) {
      try {
        SetConsoleCtrlHandler(IntPtr.Zero, true);
        GenerateConsoleCtrlEvent(0, 0);
      } finally {
        FreeConsole();
      }
    }
  }

  public static int Run(int parentId, string binary, string coreDir, string config) {
    using (var parent = Process.GetProcessById(parentId)) {
      var parentHandle = parent.Handle;
      var job = CreateJobObject(IntPtr.Zero, null);
      if (job == IntPtr.Zero) throw new Win32Exception();
      ProcessInfo child = new ProcessInfo();
      bool assigned = false;
      try {
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
        var info = new byte[IntPtr.Size == 8 ? 144 : 112];
        Buffer.BlockCopy(BitConverter.GetBytes(0x2000), 0, info, 16, 4);
        if (!SetInformationJobObject(job, 9, info, info.Length)) throw new Win32Exception();

        var startup = new StartupInfo();
        startup.Size = Marshal.SizeOf(typeof(StartupInfo));
        startup.Flags = 0x101; // STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW with SW_HIDE.
        startup.Input = Inherit(-10);
        startup.Output = Inherit(-11);
        startup.Error = Inherit(-12);
        var command = new StringBuilder(Quote(binary) + " -d " + Quote(coreDir) + " -f " + Quote(config));
        // CREATE_SUSPENDED | CREATE_NEW_CONSOLE. Register the job before executing any core code.
        if (!CreateProcess(binary, command, IntPtr.Zero, IntPtr.Zero, true, 0x14,
            IntPtr.Zero, coreDir, ref startup, out child)) throw new Win32Exception();
        if (!AssignProcessToJobObject(job, child.Process)) throw new Win32Exception();
        assigned = true;
        Console.WriteLine("LUNELLE_CORE_PID " + child.ProcessId);
        Console.Out.Flush();
        if (ResumeThread(child.Thread) == uint.MaxValue) throw new Win32Exception();
        var commandInput = Task.Factory.StartNew(() => Console.ReadLine());
        bool interruptSent = false;
        while (WaitForSingleObject(child.Process, 100) == 258 && !parent.HasExited) {
          if (interruptSent || !commandInput.IsCompleted) continue;
          if (commandInput.Result != "STOP") break;
          Interrupt(child.ProcessId);
          interruptSent = true;
        }
        int exitCode;
        return GetExitCodeProcess(child.Process, out exitCode) ? exitCode : 1;
      } finally {
        if (child.Thread != IntPtr.Zero) CloseHandle(child.Thread);
        if (child.Process != IntPtr.Zero) {
          if (!assigned) TerminateProcess(child.Process, 1);
          CloseHandle(child.Process);
        }
        CloseHandle(job);
      }
    }
  }
}
"@
`;

function spawnSupervised(binaryPath, coreDir, configPath) {
  const input = [binaryPath, coreDir, configPath].map((value) =>
    "[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('"
      + Buffer.from(path.resolve(value), 'utf16le').toString('base64') + "'))");
  const script = supervisorScript + '\nexit ([LunelleJob]::Run(' + [process.pid, ...input].join(', ') + '))\n';
  const executable = path.join(process.env.SystemRoot || 'C:\\Windows',
    'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return childProcess.spawn(executable, [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(script, 'utf16le').toString('base64'),
  ], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
}

function waitForCorePid(child) {
  return new Promise((resolve, reject) => {
    let response = '';
    const error = new Error('无法启动 Windows 内核进程保护。');
    const finish = (pid) => {
      clearTimeout(timer);
      child.stdout.off('data', read);
      child.off('close', failed);
      if (pid) resolve(pid);
      else reject(error);
    };
    const failed = () => finish();
    const read = (chunk) => {
      response = (response + chunk).slice(-4096);
      const match = /^LUNELLE_CORE_PID (\d+)\r?$/m.exec(response);
      if (match) finish(Number(match[1]));
    };
    const timer = setTimeout(failed, 8000);
    child.stdout.on('data', read);
    child.once('close', failed);
  });
}

function captureTail(stream, tail) {
  if (!stream) return;
  let remainder = '';
  const record = (line) => {
    if (!line.trim() || /^LUNELLE_CORE_PID \d+$/.test(line)) return;
    // Keep the log category and common failure reason. All free-form upstream text is omitted.
    const level = /\blevel=["']?(trace|debug|info|warning|warn|error|fatal|panic)\b/i.exec(line)?.[1];
    const reason = [
      /address already in use/i, /permission denied/i, /access is denied/i, /configuration file/i,
      /initial configuration/i, /initialization complete/i, /connection refused/i, /i\/o timeout/i,
      /invalid configuration/i, /failed to start/i, /start tun/i, /wintun/i, /tun.*error/i, /dns.*error/i,
    ].find((pattern) => pattern.test(line));
    tail.push((level?.toLowerCase() ?? 'core') + (reason ? ' ' + reason.source.replace('\\/', '/') : ' [redacted]'));
    if (tail.length > 40) tail.shift();
  };
  stream.setEncoding('utf8');
  stream.on('data', (chunk) => {
    const lines = (remainder + chunk).split(/\r?\n/);
    remainder = lines.pop().slice(-4096);
    for (const line of lines) record(line);
  });
  stream.once('end', () => record(remainder));
}

function exitsWithin(exit, timeoutMs) {
  let timer;
  return Promise.race([
    exit.then(() => true),
    new Promise((resolve) => { timer = setTimeout(() => resolve(false), timeoutMs); }),
  ]).finally(() => clearTimeout(timer));
}

async function forceStopTree(pid, child) {
  if (process.platform !== 'win32') return child.kill('SIGKILL');
  const taskkill = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe');
  await execFile(taskkill, ['/PID', String(pid), '/T', '/F'], { windowsHide: true, timeout: 5_000 });
}

function createCoreRunner({
  spawn = childProcess.spawn,
  forceStop = forceStopTree,
  graceMs = 1500,
  onExit = () => {},
} = {}) {
  let current = null;
  const tail = [];
  const supervised = process.platform === 'win32' && spawn === childProcess.spawn;

  async function start({ configPath, coreDir, binaryPath }) {
    if (current) throw new Error('Mihomo 已在运行或正在停止。');
    tail.length = 0;
    const child = supervised
      ? spawnSupervised(binaryPath, coreDir, configPath)
      : spawn(binaryPath, ['-d', coreDir, '-f', configPath], {
        windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
      });
    child.stdin?.on('error', () => {});
    const session = { child, pid: null, stopping: null, expected: false, closed: false };
    current = session;
    session.exit = new Promise((resolve) => {
      child.once('close', (code, signal) => {
        session.closed = true;
        if (current === session) current = null;
        resolve();
        if (!session.expected) onExit({ code, signal });
      });
    });
    captureTail(child.stdout, tail);
    captureTail(child.stderr, tail);
    try {
      await new Promise((resolve, reject) => {
        child.once('spawn', resolve);
        child.on('error', reject);
      });
      session.pid = supervised ? await waitForCorePid(child) : child.pid;
      if (session.closed) throw new Error('Mihomo 在启动期间退出。');
      return { pid: session.pid };
    } catch (error) {
      if (current === session) {
        if (child.pid) await stop();
        else current = null;
      }
      throw error;
    }
  }

  function stop() {
    const session = current;
    if (!session) return Promise.resolve();
    if (session.stopping) return session.stopping;
    session.expected = true;
    session.stopping = (async () => {
      const { child, exit, pid } = session;
      try {
        if (supervised && pid) child.stdin.write('STOP\n');
        else child.kill('SIGTERM');
      } catch {
        // Continue to the process-tree fallback if the graceful request could not be delivered.
      }
      if (await exitsWithin(exit, graceMs)) return;
      try {
        await forceStop(pid || child.pid, child);
      } catch (error) {
        if (!await exitsWithin(exit, 500)) throw error;
      }
      if (!await exitsWithin(exit, 3000)) throw new Error('Mihomo 进程未退出。');
    })().finally(() => { session.stopping = null; });
    return session.stopping;
  }

  return { start, stop, getTail: () => [...tail], get running() { return Boolean(current); } };
}

const runner = createCoreRunner();
module.exports = {
  allocatePorts, createCoreRunner, resolveBinaryPath,
  start: runner.start, stop: runner.stop, getTail: runner.getTail,
};
