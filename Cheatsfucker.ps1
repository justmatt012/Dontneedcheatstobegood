<#
.SYNOPSIS
  Cheat Fucker - escaner de ejecutores / inyectores / overlays para Roblox (Windows, PowerShell puro).

.DESCRIPTION
  Busca por comportamiento y evidencia forense (no por una sola marca) y lo CORRELACIONA con las
  sesiones de Roblox: lo que paso antes / durante / despues de abrir Roblox sube de puntaje.

  Revisa:
   - Overlays ESP (ventanas transparentes, topmost y click-through)
   - Procesos sin firma, nombre aleatorio, ejecutables empaquetados, DLLs ajenas dentro de Roblox
   - Herramientas de memoria/inyeccion (System Informer, Process Hacker, Cheat Engine, x64dbg,
     inyectores de DLL, kdmapper...) abiertas, ejecutadas (BAM / Prefetch), drivers y carpetas
   - Claves GENERICAS en memoria (como la busqueda de strings de System Informer): funciones del
     entorno Lua de ejecutores (getgenv, hookfunction...), strings de aimbot/ESP y de inyectores
   - Estructura de carpetas tipica de ejecutores (autoexec / workspace / scripts)
   - Ejecutados recientemente (BAM, aunque ya hayan borrado el archivo) y USN Journal
   - Amcache, Shimcache y SRUM: fuentes independientes de BAM de lo que se ejecuto (aunque ya lo hayan borrado)
   - Hooks en el proceso de Roblox: IAT hacia DLLs ajenas y desvios al inicio de APIs criticas
   - DLL sideloading: dxgi.dll/version.dll/etc. dentro de la carpeta de instalacion de Roblox, sin firma de Roblox/Microsoft
   - Defender: exclusiones activas y amenazas detectadas (aunque las hayan puesto en cuarentena o permitido)
   - Anti-forense del entorno: Test Signing, Secure Boot, Memory Integrity (HVCI), servicio SysMain/Prefetch
   - USB conectados/desconectados y Event Viewer (logs borrados, exclusiones de Defender, drivers)
   - YARA opcional (necesita yara64.exe)

.PARAMETER Horas     Solo de respaldo: la ventana real va desde que se encendio la PC.
.PARAMETER Margen    Minutos antes/despues de Roblox que cuentan como "cerca" (15).
.PARAMETER SinUsn    Omite el USN Journal.
.PARAMETER SinMemoria Omite la busqueda de cadenas en memoria (mas rapido).
.PARAMETER SinHuellas Omite Amcache / Shimcache / SRUM (mas rapido; esos usan una copia VSS).
.PARAMETER IncluirHistorial Tambien reporta rastros fechados ANTES del ultimo boot (por defecto se ignoran: lo anterior al reinicio no cuenta).
.PARAMETER YaraExe   Ruta de yara64.exe (opcional).
.PARAMETER Reglas    Carpeta con reglas .yar extra, y opcionalmente claves.txt, hashes.txt e ignorar.txt (uno por linea).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Cheatsfucker.ps1
  powershell -ExecutionPolicy Bypass -File .\Cheatsfucker.ps1 -Horas 12 -Margen 20 -SinMemoria

.NOTES
  Ejecutar como ADMINISTRADOR, idealmente con Roblox abierto o recien cerrado.
  Solo escanea TU PC. Si es para revisar a otra persona, que sea con su consentimiento.
#>
param(
    [int]$Horas = 24,
    [int]$Margen = 15,
    [switch]$SinUsn,
    [switch]$SinMemoria,
    [switch]$SinHuellas,
    [switch]$IncluirHistorial,
    [string]$YaraExe,
    [string]$Reglas
)
function Avisar([string]$msg, [string]$titulo = 'Cheatsfucker') {
    Microsoft.PowerShell.Utility\Write-Host $msg -ForegroundColor Red
    if (-not $Host.UI.RawUI -or $Host.Name -notmatch 'Console') {
        try {
            Add-Type -AssemblyName PresentationFramework -ErrorAction Stop
            [Windows.MessageBox]::Show($msg, $titulo, 'OK', 'Error') | Out-Null
            return
        } catch { }
    }
    try { Read-Host "`n$msg`nPresiona Enter para salir" } catch { }
}

# --- Auto-elevacion: si no eres administrador, se relanza solo como admin (ventana que NO se cierra)
$esAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
# Carpeta base: la del script, o la actual si se ejecuta desde un link (irm)
$Base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $Reglas) { $Reglas = Join-Path $Base 'reglas' }
if (-not $esAdmin -and -not $PSCommandPath) {
    Write-Host 'Abre PowerShell como ADMINISTRADOR y vuelve a pegar el comando.' -ForegroundColor Red
    return
}
if (-not $esAdmin) {
    Write-Host 'Pidiendo permisos de administrador...' -ForegroundColor Yellow
    $a = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -Horas $Horas -Margen $Margen"
    if ($SinUsn) { $a += ' -SinUsn' }
    if ($SinMemoria) { $a += ' -SinMemoria' }
    if ($IncluirHistorial) { $a += ' -IncluirHistorial' }
    if ($SinHuellas) { $a += ' -SinHuellas' }
    if ($YaraExe) { $a += " -YaraExe `"$YaraExe`"" }
    if ($Reglas) { $a += " -Reglas `"$Reglas`"" }
    try { Start-Process powershell -Verb RunAs -ArgumentList $a } catch { Avisar 'No se concedieron permisos de administrador.' }
    exit
}

# Errores graves: se muestran y la ventana espera, en vez de cerrarse
trap {
    Microsoft.PowerShell.Utility\Write-Host "  [!] Aviso (linea $($_.InvocationInfo.ScriptLineNumber)): $($_.Exception.Message)" -ForegroundColor DarkYellow
    continue
}
$ErrorActionPreference = 'SilentlyContinue'
$sw = [Diagnostics.Stopwatch]::StartNew()
$Ahora = [datetime]::UtcNow
# Corte: desde que se encendio la PC (-Horas queda solo como respaldo si no se puede leer el arranque)
try { $BootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() } catch { $BootTime = $Ahora.AddHours(-$Horas) }
$Corte = $BootTime
$Horas = [Math]::Max(1, [int][Math]::Ceiling(($Ahora - $BootTime).TotalHours))

# ---------------------------------------------------------------- helper C# (rapido)
$cs = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class Nativo
{
    // ---------- ventanas overlay ----------
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] static extern int GetWindowLong(IntPtr h, int i);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int L, T, R, B; }

    // Devuelve {pid, ancho, alto} de ventanas transparentes + topmost + click-through (ESP de externos)
    public static List<int[]> Overlays()
    {
        var res = new List<int[]>();
        EnumWindows(delegate (IntPtr h, IntPtr l)
        {
            if (!IsWindowVisible(h)) return true;
            int ex = GetWindowLong(h, -20);
            if ((ex & 0x8) != 0 && (ex & 0x20) != 0 && (ex & 0x80000) != 0)
            {
                RECT r; GetWindowRect(h, out r);
                int w = r.R - r.L, hh = r.B - r.T;
                if (w >= 800 && hh >= 500)
                {
                    uint pid; GetWindowThreadProcessId(h, out pid);
                    res.Add(new int[] { (int)pid, w, hh });
                }
            }
            return true;
        }, IntPtr.Zero);
        return res;
    }

    // ---------- \Device\HarddiskVolumeN -> C: ----------
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern uint QueryDosDevice(string d, StringBuilder b, int n);
    public static Dictionary<string, string> Dispositivos()
    {
        var m = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (char c = 'A'; c <= 'Z'; c++)
        {
            var sb = new StringBuilder(1024);
            if (QueryDosDevice(c + ":", sb, 1024) != 0) m[sb.ToString()] = c + ":";
        }
        return m;
    }

    // ---------- USN Journal ----------
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFile(string f, uint acc, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inb, int inl, byte[] outb, int outl, out int ret, IntPtr ov);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    public class UsnRec { public long Ft; public uint Reason; public string Name; public ulong Parent; }

    // Borrados (0x200) y renombrados/movidos (0x1000) de .exe/.dll/.sys/.bat/.cmd/.ps1/.pf desde corteFt
    public static List<UsnRec> Usn(string drive, long corteFt, out string error)
    {
        error = null;
        var res = new List<UsnRec>();
        IntPtr h = CreateFile("\\\\.\\" + drive, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == (IntPtr)(-1)) { error = "No pude abrir el volumen (administrador?)"; return res; }
        int ret; byte[] q = new byte[56];
        if (!DeviceIoControl(h, 0x000900F4, null, 0, q, 56, out ret, IntPtr.Zero))
        {
            error = "El USN Journal no esta activo o fue borrado";
            CloseHandle(h); return res;
        }
        ulong jid = BitConverter.ToUInt64(q, 0);
        long first = BitConverter.ToInt64(q, 8), next = BitConverter.ToInt64(q, 16);
        byte[] buf = new byte[1 << 16];
        string[] ext = { ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".pf" };
        long start = first;
        while (start < next)
        {
            byte[] req = new byte[40];
            BitConverter.GetBytes(start).CopyTo(req, 0);
            BitConverter.GetBytes(0xFFFFFFFFu).CopyTo(req, 8);
            BitConverter.GetBytes(jid).CopyTo(req, 32);
            if (!DeviceIoControl(h, 0x000900BB, req, 40, buf, buf.Length, out ret, IntPtr.Zero) || ret <= 8) break;
            long sig = BitConverter.ToInt64(buf, 0);
            int off = 8;
            while (off + 60 <= ret)
            {
                int rl = (int)BitConverter.ToUInt32(buf, off);
                if (rl == 0) break;
                if (BitConverter.ToUInt16(buf, off + 4) == 2)
                {
                    long ts = BitConverter.ToInt64(buf, off + 32);
                    uint reason = BitConverter.ToUInt32(buf, off + 40);
                    if (ts >= corteFt && (reason & 0x3200) != 0)
                    {
                        int nl = BitConverter.ToUInt16(buf, off + 56), no = BitConverter.ToUInt16(buf, off + 58);
                        string name = Encoding.Unicode.GetString(buf, off + no, nl);
                        string low = name.ToLowerInvariant();
                        foreach (var e in ext)
                            if (low.EndsWith(e)) { res.Add(new UsnRec { Ft = ts, Reason = reason, Name = name, Parent = BitConverter.ToUInt64(buf, off + 16) }); break; }
                    }
                }
                off += rl;
            }
            if (sig <= start) break;
            start = sig;
        }
        CloseHandle(h);
        return res;
    }

    // ---------- ruta de una carpeta a partir de su File Reference Number (el "padre" que trae el USN) ----------
    [StructLayout(LayoutKind.Sequential)]
    struct FILE_ID_DESCRIPTOR { public int dwSize; public int Type; public long FileId; public long Pad; }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenFileById(IntPtr hint, ref FILE_ID_DESCRIPTOR d, uint access, uint share, IntPtr sec, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandle(IntPtr h, StringBuilder buf, uint len, uint flags);
    // null si la carpeta ya no existe (o no se pudo resolver)
    public static string RutaDeFrn(string drive, ulong frn)
    {
        IntPtr vol = CreateFile("\\\\.\\" + drive, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (vol == (IntPtr)(-1) || vol == IntPtr.Zero) return null;
        try
        {
            var d = new FILE_ID_DESCRIPTOR();
            d.dwSize = Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)); d.Type = 0; d.FileId = (long)frn;
            IntPtr h = OpenFileById(vol, ref d, 0x80, 7, IntPtr.Zero, 0x02000000);
            if (h == (IntPtr)(-1) || h == IntPtr.Zero) return null;
            var sb = new StringBuilder(1024);
            uint n = GetFinalPathNameByHandle(h, sb, 1024, 0);
            CloseHandle(h);
            if (n == 0 || n >= 1024) return null;
            string p = sb.ToString();
            return p.StartsWith("\\\\?\\") ? p.Substring(4) : p;
        }
        finally { CloseHandle(vol); }
    }

    // ---------- heuristica de ejecutable empaquetado/protegido (solo cabeceras, muy rapido) ----------
    public static string PackedHint(string path)
    {
        try
        {
            using (var fs = new System.IO.FileStream(path, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite))
            {
                byte[] h = new byte[4096];
                int n = fs.Read(h, 0, h.Length);
                if (n < 0x100 || h[0] != 0x4D || h[1] != 0x5A) return null;
                int pe = BitConverter.ToInt32(h, 0x3C);
                if (pe < 0 || pe + 24 > n || h[pe] != 0x50 || h[pe + 1] != 0x45) return null;
                int nsec = BitConverter.ToUInt16(h, pe + 6);
                int osz = BitConverter.ToUInt16(h, pe + 20);
                int so = pe + 24 + osz;
                string[] std = { ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".idata", ".edata", ".tls", ".bss", ".didat", ".gfids", ".00cfg", ".crt", ".xdata", ".retplne", ".detourc", ".detourd" };
                int raros = 0; bool vaciaGrande = false;
                for (int i = 0; i < nsec && so + 40 * (i + 1) <= n; i++)
                {
                    string name = Encoding.ASCII.GetString(h, so + 40 * i, 8).TrimEnd('\0').ToLowerInvariant();
                    uint vs = BitConverter.ToUInt32(h, so + 40 * i + 8);
                    uint rs = BitConverter.ToUInt32(h, so + 40 * i + 16);
                    if (Array.IndexOf(std, name) < 0) raros++;
                    if (rs == 0 && vs >= 0x100000 && name != ".bss") vaciaGrande = true;
                }
                if (raros >= 2 && vaciaGrande)
                    return "empaquetado/protegido (" + raros + " secciones atipicas + seccion virtual grande vacia)";
            }
        }
        catch { }
        return null;
    }

    // ---------- exe/dll/sys modificados recientemente (rápido, con límite de profundidad) ----------
    public static List<string> Recientes(string[] roots, long corteFt, int maxDepth, int tope)
    {
        var res = new List<string>();
        foreach (var r in roots)
        {
            if (!string.IsNullOrEmpty(r) && System.IO.Directory.Exists(r)) Walk(r, 0, maxDepth, corteFt, tope, res);
            if (res.Count >= tope) break;
        }
        return res;
    }
    static void Walk(string dir, int d, int max, long corte, int tope, List<string> res)
    {
        if (res.Count >= tope) return;
        try
        {
            foreach (var f in System.IO.Directory.GetFiles(dir))
            {
                string l = f.ToLowerInvariant();
                if (l.EndsWith(".exe") || l.EndsWith(".dll") || l.EndsWith(".sys"))
                {
                    try { if (System.IO.File.GetLastWriteTimeUtc(f).ToFileTimeUtc() >= corte) res.Add(f); } catch { }
                }
            }
            if (d >= max) return;
            foreach (var s in System.IO.Directory.GetDirectories(dir))
            {
                string n = System.IO.Path.GetFileName(s).ToLowerInvariant();
                if (n == "cache" || n == "code cache" || n == "gpucache" || n == "node_modules" || n == ".git" || n == "roblox") continue;
                Walk(s, d + 1, max, corte, tope, res);
            }
        }
        catch { }
    }

    // ---------- fecha de ultima escritura de una clave de registro (para Amcache) ----------
    [DllImport("advapi32.dll")]
    static extern int RegQueryInfoKey(IntPtr hKey, IntPtr cls, IntPtr clsLen, IntPtr res, IntPtr subKeys, IntPtr maxSubKey, IntPtr maxClass, IntPtr values, IntPtr maxValueName, IntPtr maxValueLen, IntPtr secDesc, out long lastWrite);
    public static string KeyLastWrite(Microsoft.Win32.RegistryKey k)
    {
        long ft;
        if (RegQueryInfoKey(k.Handle.DangerousGetHandle(), IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft) == 0 && ft > 0)
            return ft.ToString();
        return "";
    }

    // ---------- Shimcache (AppCompatCache) formato Windows 10/11: devuelve {ruta, filetime de modificacion} ----------
    public static List<string[]> Shimcache(byte[] d)
    {
        var res = new List<string[]>();
        if (d == null || d.Length < 0x34) return res;
        int pos = -1;
        for (int i = 0; i + 4 < d.Length && i < 0x400; i++)
            if (d[i] == (byte)'1' && d[i + 1] == (byte)'0' && d[i + 2] == (byte)'t' && d[i + 3] == (byte)'s') { pos = i; break; }
        if (pos < 0) return res;
        while (pos + 14 <= d.Length)
        {
            if (!(d[pos] == (byte)'1' && d[pos + 1] == (byte)'0' && d[pos + 2] == (byte)'t' && d[pos + 3] == (byte)'s')) break;
            int size = BitConverter.ToInt32(d, pos + 8);
            int plen = BitConverter.ToUInt16(d, pos + 12);
            if (size < 0 || pos + 14 + plen + 8 > d.Length) break;
            string path = System.Text.Encoding.Unicode.GetString(d, pos + 14, plen);
            long ft = BitConverter.ToInt64(d, pos + 14 + plen);
            res.Add(new string[] { path, ft.ToString() });
            pos += 12 + size;
        }
        return res;
    }

    // ---------- extrae rutas .exe/.dll/.sys (UTF-16) de un archivo binario (SRUDB.dat sin parser ESE) ----------
    static void FlushRun(System.Text.StringBuilder sb, System.Text.RegularExpressions.Regex rx, HashSet<string> vistos, List<string> res, int tope)
    {
        if (sb.Length >= 8)
        {
            string s = sb.ToString();
            if (s.IndexOf('\\') >= 0)
                foreach (System.Text.RegularExpressions.Match m in rx.Matches(s))
                    if (res.Count < tope && vistos.Add(m.Value)) res.Add(m.Value);
        }
        sb.Length = 0;
    }
    public static List<string> CarvePaths(string file, int tope)
    {
        var res = new List<string>();
        var vistos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        byte[] b;
        try { b = System.IO.File.ReadAllBytes(file); } catch { return res; }
        var rx = new System.Text.RegularExpressions.Regex(@"(\\Device\\HarddiskVolume\d+|[A-Za-z]:)\\[^\x00-\x1f""<>|*?]{3,260}?\.(exe|dll|sys)", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        for (int al = 0; al < 2; al++)
        {
            var sb = new System.Text.StringBuilder();
            for (int i = al; i + 1 < b.Length; i += 2)
            {
                char c = (char)(b[i] | (b[i + 1] << 8));
                if (c >= 0x20 && c != 0x7F && !(c >= 0xD800 && c <= 0xDFFF))
                {
                    sb.Append(c);
                    if (sb.Length > 2000) FlushRun(sb, rx, vistos, res, tope);
                }
                else FlushRun(sb, rx, vistos, res, tope);
                if (res.Count >= tope) return res;
            }
            FlushRun(sb, rx, vistos, res, tope);
        }
        return res;
    }

    // ---------- carpetas tipo "autoexec + workspace" (estructura comun de ejecutores) ----------
    public static List<string> Carpetas(string[] roots, string[] subs, int minHits, int maxDepth, int tope)
    {
        var res = new List<string>();
        foreach (var r in roots)
        {
            if (!string.IsNullOrEmpty(r) && System.IO.Directory.Exists(r)) WalkDirs(r, 0, maxDepth, subs, minHits, tope, res);
            if (res.Count >= tope) break;
        }
        return res;
    }
    static void WalkDirs(string dir, int d, int max, string[] subs, int minHits, int tope, List<string> res)
    {
        if (res.Count >= tope) return;
        try
        {
            string[] hijos = System.IO.Directory.GetDirectories(dir);
            var nombres = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var s in hijos) nombres.Add(System.IO.Path.GetFileName(s));
            int hits = 0;
            foreach (var x in subs) if (nombres.Contains(x)) hits++;
            if (hits >= minHits) { res.Add(dir); return; }
            if (d >= max) return;
            foreach (var s in hijos)
            {
                string n = System.IO.Path.GetFileName(s).ToLowerInvariant();
                if (n == "cache" || n == "code cache" || n == "gpucache" || n == "node_modules" || n == ".git" || n == "roblox" || n == "packages" || n == "temp" || n == "microsoft" || n == "google" || n == "windowsapps") continue;
                WalkDirs(s, d + 1, max, subs, minHits, tope, res);
            }
        }
        catch { }
    }
}
'@
if (-not ('Nativo' -as [type])) {
    try { Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Stop }
    catch {
        Avisar "No se pudo compilar un componente interno:`n$($_.Exception.Message)"
        exit 1
    }
}

# ---------------------------------------------------------------- helper C#: cadenas en memoria
$csMem = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class Memoria
{
    [StructLayout(LayoutKind.Sequential)]
    struct MBI { public IntPtr Base, AllocBase; public uint AllocProtect; public IntPtr Size; public uint State, Protect, Type; }

    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint acc, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI m, IntPtr len);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    // Devuelve "cadena|direccion" (primera aparicion de cada una), o null si no se pudo abrir
    public static List<string> Buscar(int pid, string[] cadenas, int timeoutMs)
    {
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) return null;
        var res = new List<string>();
        var faltan = new List<string>(cadenas);
        Encoding latin = Encoding.GetEncoding(28591);
        byte[] buf = new byte[4 << 20];
        long addr = 0;
        MBI m;
        IntPtr tam = (IntPtr)Marshal.SizeOf(typeof(MBI));
        var reloj = System.Diagnostics.Stopwatch.StartNew();
        while (faltan.Count > 0 && reloj.ElapsedMilliseconds < timeoutMs && VirtualQueryEx(h, (IntPtr)addr, out m, tam) != IntPtr.Zero)
        {
            long ini = m.Base.ToInt64(), len = m.Size.ToInt64();
            // memoria confirmada, legible y sin PAGE_GUARD
            if (m.State == 0x1000 && (m.Protect & 0x101) == 0)
            {
                for (long off = 0; off < len && faltan.Count > 0; off += buf.Length - 512)
                {
                    IntPtr leidos;
                    long pedir = Math.Min(buf.Length, len - off);
                    ReadProcessMemory(h, (IntPtr)(ini + off), buf, (IntPtr)pedir, out leidos);
                    int n = (int)leidos.ToInt64();
                    if (n <= 0) continue;
                    string s = latin.GetString(buf, 0, n);
                    for (int i = faltan.Count - 1; i >= 0; i--)
                    {
                        string c = faltan[i];
                        int p = s.IndexOf(c, StringComparison.Ordinal);
                        if (p < 0) p = s.IndexOf(string.Join("\0", Array.ConvertAll(c.ToCharArray(), x => x.ToString())), StringComparison.Ordinal);
                        if (p >= 0) { res.Add(c + "|0x" + (ini + off + p).ToString("x")); faltan.RemoveAt(i); }
                    }
                }
            }
            long sig = ini + len;
            if (sig <= addr) break;
            addr = sig;
        }
        CloseHandle(h);
        return res;
    }
}
'@
if (-not ('Memoria' -as [type])) { Add-Type -TypeDefinition $csMem -ErrorAction Stop }
$csHook = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

// Busca hooks dentro de un proceso (Roblox): IAT hacia DLLs ajenas y desvios (jmp) al inicio de APIs criticas.
// Resultado: lineas "S|texto" (fuerte), "I|texto" (informativo) y "E|texto" (no se pudo / estado).
public static class Hooks
{
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr module, string name);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandle(string name);

    class Mod { public long Base; public long Size; public string Path; public string Name; }

    static string[] Raices = new string[] {
        (Environment.GetEnvironmentVariable("WINDIR") ?? "").ToLowerInvariant(),
        (Environment.GetEnvironmentVariable("ProgramFiles") ?? "").ToLowerInvariant(),
        (Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? "").ToLowerInvariant() };

    static string[][] Apis = new string[][] {
        new string[] { "ntdll.dll", "NtReadVirtualMemory" }, new string[] { "ntdll.dll", "NtWriteVirtualMemory" },
        new string[] { "ntdll.dll", "NtProtectVirtualMemory" }, new string[] { "ntdll.dll", "NtQueryVirtualMemory" },
        new string[] { "ntdll.dll", "NtOpenProcess" }, new string[] { "ntdll.dll", "NtCreateThreadEx" },
        new string[] { "ntdll.dll", "NtQueryInformationProcess" }, new string[] { "ntdll.dll", "NtSetInformationThread" },
        new string[] { "kernelbase.dll", "ReadProcessMemory" }, new string[] { "kernelbase.dll", "WriteProcessMemory" },
        new string[] { "kernelbase.dll", "VirtualProtect" }, new string[] { "kernelbase.dll", "LoadLibraryExW" },
        new string[] { "user32.dll", "SetWindowsHookExW" }, new string[] { "user32.dll", "GetAsyncKeyState" },
        new string[] { "user32.dll", "GetCursorPos" } };

    static byte[] Leer(IntPtr h, long addr, int n)
    {
        if (n <= 0) return null;
        var b = new byte[n]; IntPtr rd;
        if (!ReadProcessMemory(h, (IntPtr)addr, b, (IntPtr)n, out rd)) return null;
        if ((long)rd < n) return null;
        return b;
    }
    static Mod Contiene(List<Mod> mods, long a)
    {
        foreach (var m in mods) if (a >= m.Base && a < m.Base + m.Size) return m;
        return null;
    }
    // "ajena" = fuera de Windows, Program Files y la carpeta del propio proceso
    static bool Ajena(Mod m, string dirExe)
    {
        string p = (m.Path ?? "").ToLowerInvariant();
        foreach (var r in Raices) if (r.Length > 0 && p.StartsWith(r)) return false;
        if (dirExe.Length > 0 && p.StartsWith(dirExe)) return false;
        return true;
    }
    static string LeerAscii(IntPtr h, long addr)
    {
        var b = Leer(h, addr, 64);
        if (b == null) b = Leer(h, addr, 16);
        if (b == null) return "?";
        int n = 0; while (n < b.Length && b[n] != 0) n++;
        return System.Text.Encoding.ASCII.GetString(b, 0, n);
    }
    // destino de un salto al inicio de una funcion; 0 = patron no reconocido, -1 = no se pudo leer
    static long Destino(IntPtr h, long addr, byte[] c)
    {
        if (c[0] == 0xE9) return addr + 5 + BitConverter.ToInt32(c, 1);
        if (c[0] == 0xEB) return addr + 2 + (sbyte)c[1];
        if (c[0] == 0xFF && c[1] == 0x25)
        {
            var p = Leer(h, addr + 6 + BitConverter.ToInt32(c, 2), 8);
            return p == null ? -1 : BitConverter.ToInt64(p, 0);
        }
        if (c[0] == 0x48 && c[1] == 0xB8 && c[10] == 0xFF && c[11] == 0xE0) return BitConverter.ToInt64(c, 2);
        if (c[0] == 0x49 && c[1] == 0xBB && c[10] == 0x41 && c[11] == 0xFF && c[12] == 0xE3) return BitConverter.ToInt64(c, 2);
        return 0;
    }

    public static List<string> Revisar(int pid)
    {
        var res = new List<string>();
        var mods = new List<Mod>(); string exe = null; long bas = 0;
        try
        {
            var p = Process.GetProcessById(pid);
            foreach (ProcessModule m in p.Modules)
                mods.Add(new Mod { Base = m.BaseAddress.ToInt64(), Size = m.ModuleMemorySize, Path = m.FileName, Name = m.ModuleName });
            exe = p.MainModule.FileName; bas = p.MainModule.BaseAddress.ToInt64();
        }
        catch (Exception e) { res.Add("E|no pude leer los modulos (" + e.Message + ")"); return res; }
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) { res.Add("E|sin acceso de lectura a la memoria del proceso (anti-tamper o permisos)"); return res; }
        string dirExe = (System.IO.Path.GetDirectoryName(exe) ?? "").ToLowerInvariant();
        try { Iat(h, bas, mods, dirExe, res); } catch (Exception e) { res.Add("E|IAT: " + e.Message); }
        try { Prologos(h, mods, dirExe, res); } catch (Exception e) { res.Add("E|prologos: " + e.Message); }
        CloseHandle(h);
        return res;
    }

    static void Iat(IntPtr h, long bas, List<Mod> mods, string dirExe, List<string> res)
    {
        var hdr = Leer(h, bas, 0x400);
        if (hdr == null || hdr[0] != 0x4D || hdr[1] != 0x5A) { res.Add("E|no pude leer el encabezado PE"); return; }
        int pe = BitConverter.ToInt32(hdr, 0x3C);
        if (pe <= 0 || pe + 0x18 + 0x80 > hdr.Length || BitConverter.ToUInt16(hdr, pe + 0x18) != 0x20B) { res.Add("E|el ejecutable no es PE64"); return; }
        uint impRva = BitConverter.ToUInt32(hdr, pe + 0x18 + 0x78);
        uint impSize = BitConverter.ToUInt32(hdr, pe + 0x18 + 0x7C);
        if (impRva == 0) return;
        int n = (int)Math.Min(impSize == 0 ? 0x2000u : impSize, 0x10000u);
        var imp = Leer(h, bas + impRva, n);
        if (imp == null) { res.Add("E|no pude leer la tabla de importaciones"); return; }
        int fuera = 0, total = 0;
        var ejemplos = new List<string>(); var ajenas = new HashSet<string>();
        for (int d = 0; d + 20 <= imp.Length; d += 20)
        {
            uint nameRva = BitConverter.ToUInt32(imp, d + 12);
            uint ft = BitConverter.ToUInt32(imp, d + 16);
            if (nameRva == 0 || ft == 0) break;
            string dll = LeerAscii(h, bas + nameRva);
            for (int chunk = 0; chunk < 8; chunk++)
            {
                var th = Leer(h, bas + ft + chunk * 4096, 4096);
                if (th == null) break;
                bool fin = false;
                for (int i = 0; i + 8 <= th.Length; i += 8)
                {
                    long v = BitConverter.ToInt64(th, i);
                    if (v == 0) { fin = true; break; }
                    total++;
                    var m = Contiene(mods, v);
                    if (m == null) { fuera++; if (ejemplos.Count < 3) ejemplos.Add(dll + " -> 0x" + v.ToString("X")); }
                    else if (Ajena(m, dirExe) && ajenas.Add(dll + "|" + m.Path)) res.Add("S|el IAT de " + dll + " apunta a una DLL ajena: " + m.Path);
                }
                if (fin) break;
            }
        }
        if (fuera > 0) res.Add("I|" + fuera + " de " + total + " entradas del IAT apuntan fuera de los modulos cargados (ej: " + string.Join(", ", ejemplos.ToArray()) + ")");
    }

    static void Prologos(IntPtr h, List<Mod> mods, string dirExe, List<string> res)
    {
        int saltadas = 0;
        foreach (var a in Apis)
        {
            Mod rm = null;
            foreach (var m in mods) if (string.Equals(m.Name, a[0], StringComparison.OrdinalIgnoreCase)) { rm = m; break; }
            IntPtr lm = GetModuleHandle(a[0]);
            if (rm == null || lm == IntPtr.Zero || lm.ToInt64() != rm.Base) { saltadas++; continue; }
            IntPtr fn = GetProcAddress(lm, a[1]);
            if (fn == IntPtr.Zero) continue;
            var loc = new byte[16]; Marshal.Copy(fn, loc, 0, 16);
            var rem = Leer(h, fn.ToInt64(), 16);
            if (rem == null) continue;
            bool igual = true;
            for (int i = 0; i < 16; i++) if (loc[i] != rem[i]) { igual = false; break; }
            if (igual) continue;
            long t = Destino(h, fn.ToInt64(), rem);
            string que = a[0] + "!" + a[1];
            if (t > 0)
            {
                var tm = Contiene(mods, t);
                if (tm == null) res.Add("I|" + que + " desviada a memoria privada 0x" + t.ToString("X"));
                else if (Ajena(tm, dirExe)) res.Add("S|" + que + " desviada (hook) hacia una DLL ajena: " + tm.Path);
            }
            else res.Add("I|" + que + " con el inicio modificado (sin destino reconocible)");
        }
        if (saltadas > 0) res.Add("E|" + saltadas + " funciones no comparables (el modulo esta en otra direccion en ese proceso)");
    }
}
'@
if (-not ('Hooks' -as [type])) { try { Add-Type -TypeDefinition $csHook -ErrorAction Stop } catch { } }

# ---------------------------------------------------------------- configuracion
# Nombres genericos de ejecutores/inyectores (se comparan con el archivo y su carpeta, no con la ruta completa)
$FIRMAS = 'matcha', 'potassium', 'synapse', 'krnl', 'solara', 'xeno', 'jjsploit', 'macsploit', 'fluxus', 'sirhurt', 'scriptware', 'wearedevs', 'injector', 'executor', 'lagswitch'
$reFirmas = ($FIRMAS | ForEach-Object { [regex]::Escape($_) }) -join '|'

# Hashes SHA256 de muestras analizadas (builds exactos; cambian en cada version, por eso hay heuristicas)
$IOC_Hashes = @{
    'f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1' = 'Potassium.exe (cliente/UI)'
    '624c3360ce78619b7ecd43fe9bf5dbe2345e9e0973414749c1245ca0cf4cb46d' = 'Potassium bin\Potassium.exe (inyector empaquetado)'
    '2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5' = 'Potassium.dll'
    'eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f' = 'Potassium Decompiler.exe'
    'fc35ece35f81b712ad18f2f7580b5d80c3800e39791e0daa82b55feef9950abf' = 'loader app.exe (muestra conocida)'
    '41e42d138a63848cb421892c770a3842cfca4e3e44a7bb4701e10aadfe1e3520' = 'loader usermode\app.exe (muestra conocida)'
    '3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b' = 'loader.exe (muestra conocida)'
    '87626a126256bdfd04f9fe5ae1e3dfdd25ef12d7cf752dbf3db5069022cb0a11' = 'map.exe (muestra conocida)'
}
# Hashes propios del usuario: reglas\hashes.txt, una linea por archivo: sha256,descripcion
$fHashes = Join-Path $Reglas 'hashes.txt'
if (Test-Path -LiteralPath $fHashes) {
    foreach ($linea in (Get-Content -LiteralPath $fHashes)) {
        $t = $linea.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $partes = $t -split ',', 2
        $hh = $partes[0].Trim().ToLower()
        if ($hh -match '^[0-9a-f]{64}$') { $IOC_Hashes[$hh] = $(if ($partes.Count -gt 1) { $partes[1].Trim() } else { 'hash propio (hashes.txt)' }) }
    }
}
# Nombres de archivo de loaders ya analizados (se usan junto con otras senales, nunca solos)
$NombresLoaderIoc = 'loader.exe', 'map.exe', 'app.exe', 'usermode.exe', 'kdmapper.exe'
$IOC_Sizes = @{}
foreach ($s in 28502528, 14516224, 10582016, 2788352, 54162432, 53396480, 14841344, 12617216) { $IOC_Sizes[[long]$s] = $true }
$Confiables = @($env:WINDIR, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | ForEach-Object { $_.ToLower() }
$RutasUsuario = @("$HOME\Downloads", "$HOME\Desktop", "$HOME\Documents", $env:APPDATA, $env:LOCALAPPDATA, $env:TEMP, $env:ProgramData) |
    Where-Object { $_ } | ForEach-Object { $_.ToLower() }

# Herramientas de memoria / depuracion / inyeccion. Re se prueba contra el nombre del exe (sin .exe) y de su carpeta.
$HERRAMIENTAS = @(
    @{ N = 'System Informer / Process Hacker'; Re = 'system ?informer|process ?hacker'; B = 5 },
    @{ N = 'Cheat Engine'; Re = 'cheat ?engine|^dbk(32|64)$'; B = 6 },
    @{ N = 'x64dbg / x32dbg'; Re = '^x(32|64|96)dbg'; B = 4 },
    @{ N = 'ReClass'; Re = 'reclass'; B = 4 },
    @{ N = 'Inyector de DLL / driver mapper'; Re = 'extreme ?injector|^xenos(64)?$|gh ?injector|ghinjector|dll ?inject|^injector$|kdmapper|^kdu$|drvmap'; B = 7 },
    @{ N = 'Clumsy (lag switch)'; Re = 'clumsy'; B = 4 }
)
# Drivers vulnerables usados para mapear drivers/cheats en kernel (BYOVD)
$DriversAbuso = 'iqvw64e', 'capcom', 'gdrv', 'dbutil_2_3', 'asrdrv', 'asmmap64', 'atszio64', 'physmem', 'glckio2'
# Titulos de ventana tipicos de ejecutores/cheats (se ignoran navegadores y chats)
$TitulosRe = 'executor|injector|script ?hub|aimbot|silent aim|triggerbot|esp overlay|krnl|synapse|solara|jjsploit|macsploit|fluxus|sirhurt|scriptware|roblox exploit'
# Estructura de carpetas tipica de ejecutores
$CarpetaClaves = [string[]]@('autoexec', 'workspace', 'scripts')

# ---- CLAVES GENERICAS EN MEMORIA (como la busqueda de strings de System Informer) ----
# 1) Funciones del entorno Lua/Luau que casi todos los ejecutores exponen
$cadLua = [string[]]@('getgenv', 'getrenv', 'getinstances', 'getnilinstances', 'getloadedmodules', 'getsenv',
    'getrawmetatable', 'setrawmetatable', 'hookfunction', 'hookmetamethod', 'newcclosure', 'checkcaller',
    'firetouchinterest', 'fireclickdetector', 'fireproximityprompt', 'setreadonly', 'getconnections',
    'identifyexecutor', 'getthreadidentity', 'setthreadidentity', 'queue_on_teleport', 'cloneref',
    'getcallingscript', 'isexecutorclosure', 'saveinstance', 'getscriptbytecode', 'getcustomasset', 'loadstring', 'getexecutorname', 'is_sirhurt_closure', 'iswindowactive')
# Ejecutores conocidos por su nombre propio en memoria (cada uno cuenta como prueba)
$cadOtros = @{
    'MATCHA'     = [string[]]@('get_aimbot_target', 'get_silent_aim_target', 'aimbot_wallcheck', 'aimbot_hitpart', 'aimkeymethod', 'auto_team_detection', 'backtrack_interval', 'Silent Aim Target', 'Sticky Aim', 'Script Hub for matcha')
    'POTASSIUM'  = [string[]]@('potassium_tauri_lib::', '<title>Potassium</title>', 'connected Potassium client')
    'SYNAPSE X'  = [string[]]@('synapse_v3', 'synapsegodmode', 'Synapse X', 'synapsezse')
    'KRNL'       = [string[]]@('KRNL_LOADER', 'krnl.lol', 'KRNL - ')
    'SOLARA'     = [string[]]@('solara.lol', 'Solara | ', 'getsolara')
    'XENO'       = [string[]]@('xeno_executor', 'Xeno | Dashboard', 'xenoexploits')
    'VALYSIUM'   = [string[]]@('valysium_tauri_lib::', '<title>Valysium</title>')
    'WAVE'       = [string[]]@('wave_tauri_lib::', 'getwave', 'Wave | Dashboard')
    'ARCEUS X'   = [string[]]@('ArceusX', 'arceus_x', 'Arceus X Neo')
    'SWIFT'      = [string[]]@('swift_tauri_lib::', '<title>Swift</title>')
    'SEAWEED'    = [string[]]@('seaweed_tauri_lib::', '<title>Seaweed</title>')
    'CELERY'     = [string[]]@('celery_tauri_lib::', '<title>Celery</title>')
    'REAL EXECUTOR' = [string[]]@('Real Executor', 'discord.gg/realexecutor')
    'DELTA'      = [string[]]@('Delta Executor', 'delta_executor', 'getdelta', 'deltaexploits')
    'CRYPTO'     = [string[]]@('CryptoExecutor', 'crypto_executor')
    'FLUXUS'     = [string[]]@('fluxus_executor', 'Fluxus | ', 'getfluxus')
    'EVON'       = [string[]]@('evon_executor', 'Evon | ', 'getevon')
    'CODEX'      = [string[]]@('codex_executor', 'Codex | Dashboard')
    'HYDROGEN'   = [string[]]@('hydrogen_executor', 'gethydrogen')
}
# 2) Aimbot / ESP / overlays
$cadAim = [string[]]@('aimbot', 'Aimbot', 'Silent Aim', 'silent_aim', 'triggerbot', 'Triggerbot', 'wallcheck', 'WallCheck',
    'aim_assist', 'esp_box', 'fov_circle', 'Keybind List', 'hitbox_expander', 'Sticky Aim', 'aimkeymethod')
# 3) Mensajes tipicos de inyectores / loaders
$cadInj = [string[]]@('Failed to inject', 'Injected successfully', 'Injection failed', 'Injection successful', 'Inject DLL',
    'Waiting for Roblox', 'Roblox process not found', 'Roblox is not running', 'Attached to Roblox', 'Attach to Roblox', 'Manual Map')
# Claves extra del usuario: reglas\claves.txt (una cadena por linea) -> se tratan como entorno de ejecutor
$fClaves = Join-Path $Reglas 'claves.txt'
if (Test-Path -LiteralPath $fClaves) {
    $extra = @(Get-Content -LiteralPath $fClaves | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
    if ($extra.Count) { $cadLua = [string[]]($cadLua + $extra) }
}
# Programas donde estas palabras pueden aparecer solo como texto (chats, paginas web, editores)
$ignorar = [System.Collections.Generic.List[string]]@('chrome', 'msedge', 'firefox', 'brave', 'opera', 'vivaldi', 'discord', 'telegram', 'whatsapp', 'SystemInformer', 'ProcessHacker',
    'notepad', 'notepad++', 'powershell', 'pwsh', 'WindowsTerminal', 'Code', 'Cursor', 'sublime_text', 'devenv', 'idea64', 'obsidian',
    'steam', 'steamwebhelper', 'steamservice', 'EpicGamesLauncher', 'EpicWebHelper', 'Battle.net', 'Agent', 'Spotify',
    'EADesktop', 'EABackgroundService', 'Origin', 'GalaxyClient', 'UbisoftGameLauncher', 'upc', 'RiotClientServices', 'RiotClientUx',
    'LeagueClient', 'Teams', 'ms-teams', 'slack', 'Zoom', 'OneDrive', 'Dropbox', 'GoogleDriveFS', 'nvcontainer', 'obs64')
# Nombres de proceso propios del usuario: reglas\ignorar.txt, uno por linea, para tus falsos positivos
$fIgnorar = Join-Path $Reglas 'ignorar.txt'
if (Test-Path -LiteralPath $fIgnorar) {
    foreach ($linea in (Get-Content -LiteralPath $fIgnorar)) {
        $t = $linea.Trim()
        if ($t -and -not $t.StartsWith('#')) { $ignorar.Add($t) }
    }
}

# Reglas YARA genericas (heuristicas, NO son firmas exactas de ningun ejecutor)
$REGLAS_YARA = @'
import "pe"
import "math"

rule Roblox_External_Memory_Access
{
    meta: description = "PE que referencia Roblox y usa APIs de memoria de otros procesos"
    strings:
        $r1 = "RobloxPlayerBeta" ascii wide nocase
        $r2 = "Roblox" ascii wide nocase
        $a1 = "ReadProcessMemory" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "NtReadVirtualMemory" ascii
        $a4 = "NtWriteVirtualMemory" ascii
        $a5 = "VirtualAllocEx" ascii
        $a6 = "CreateRemoteThread" ascii
        $a7 = "NtQueryVirtualMemory" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($r*) and 2 of ($a*)
}
rule Executor_Lua_Env_Strings
{
    meta: description = "Funciones del entorno de scripts que casi todos los ejecutores exponen"
    strings:
        $s1 = "getgenv" ascii wide
        $s2 = "getrenv" ascii wide
        $s3 = "getrawmetatable" ascii wide
        $s4 = "hookfunction" ascii wide
        $s5 = "hookmetamethod" ascii wide
        $s6 = "newcclosure" ascii wide
        $s7 = "checkcaller" ascii wide
        $s8 = "firetouchinterest" ascii wide
        $s9 = "fireclickdetector" ascii wide
        $s10 = "setreadonly" ascii wide
        $s11 = "getconnections" ascii wide
        $s12 = "getnilinstances" ascii wide
        $s13 = "identifyexecutor" ascii wide
        $s14 = "queue_on_teleport" ascii wide
        $s15 = "loadstring" ascii wide
    condition:
        5 of them
}
rule Aimbot_ESP_Strings
{
    meta: description = "Strings tipicos de aimbot / ESP / silent aim"
    strings:
        $a1 = "aimbot" ascii wide nocase
        $a2 = "silent aim" ascii wide nocase
        $a3 = "silent_aim" ascii wide nocase
        $a4 = "triggerbot" ascii wide nocase
        $a5 = "wallcheck" ascii wide nocase
        $a6 = "esp_box" ascii wide nocase
        $a7 = "fov_circle" ascii wide nocase
        $a8 = "Keybind List" ascii wide
        $a9 = "hitbox_expander" ascii wide nocase
    condition:
        3 of them
}
rule Overlay_ESP_Roblox
{
    meta: description = "Overlay/ESP que busca la ventana de Roblox"
    strings:
        $w1 = "Roblox" ascii wide
        $o1 = "WS_EX_LAYERED" ascii wide
        $o2 = "SetLayeredWindowAttributes" ascii
        $o3 = "DwmExtendFrameIntoClientArea" ascii
        $o4 = "ImGui" ascii wide
        $o5 = "FindWindowA" ascii
        $o6 = "FindWindowW" ascii
    condition:
        uint16(0) == 0x5A4D and $w1 and 3 of ($o*)
}
rule Injector_DLL_Generic
{
    meta: description = "Inyector de DLL generico (manual map / remote thread)"
    strings:
        $s1 = "Manual Map" ascii wide nocase
        $s2 = "Inject" ascii wide
        $a1 = "CreateRemoteThread" ascii
        $a2 = "LoadLibrary" ascii
        $a3 = "WriteProcessMemory" ascii
        $a4 = "NtCreateThreadEx" ascii
    condition:
        uint16(0) == 0x5A4D and $s1 and $s2 and 2 of ($a*)
}
rule Tool_System_Informer_Or_Process_Hacker
{
    meta: description = "System Informer / Process Hacker (herramienta de memoria y procesos)"
    strings:
        $a = "SystemInformer" ascii wide
        $b = "KSystemInformer" ascii wide
        $c = "Process Hacker" ascii wide
        $d = "processhacker.sourceforge" ascii wide
        $e = "systeminformer.sourceforge" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
rule ImGui_Ini_Cheat_Overlay_Windows
{
    meta: description = "imgui.ini con ventanas watermark / Keybind List / main_gui (overlay de cheat)"
    strings:
        $w1 = "[Window][watermark]" ascii
        $w2 = "[Window][Keybind List]" ascii
        $w3 = "[Window][main_gui]" ascii
    condition:
        2 of them
}
rule Packed_Protected_Loader_Heuristic
{
    meta: description = "PE x64 con varias secciones atipicas, una virtual grande vacia (para desempaquetar) y otra cifrada. Heuristica: puede dar falsos positivos con protectores comerciales."
    condition:
        uint16(0) == 0x5A4D and pe.is_64bit() and pe.number_of_sections >= 7 and
        for any i in (0 .. pe.number_of_sections - 1) : (
            pe.sections[i].raw_data_size == 0 and pe.sections[i].virtual_size > 0x400000
        ) and
        for any j in (0 .. pe.number_of_sections - 1) : (
            pe.sections[j].raw_data_size > 0x400000 and
            math.entropy(pe.sections[j].raw_data_offset, pe.sections[j].raw_data_size) > 7.5
        )
}
'@

# ---------------------------------------------------------------- utilidades
function Fmt-Dur([int]$min) {
    if ($min -lt 1) { return '<1 min' }
    if ($min -lt 60) { return "$min min" }
    $h = [Math]::Floor($min / 60); $m = $min % 60
    if ($h -lt 24) { return "${h}h ${m}min" }
    $d = [Math]::Floor($h / 24); return "${d}d $($h % 24)h"
}
function Fmt($d) { if ($d) { $d.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } else { '' } }
function En-Usuario([string]$p) { $l = $p.ToLower(); foreach ($r in $RutasUsuario) { if ($l.StartsWith($r)) { return $true } }; $false }
function En-Confiable([string]$p) { $l = $p.ToLower(); foreach ($r in $Confiables) { if ($l.StartsWith($r)) { return $true } }; $false }
function Es-Roblox([string]$p) { $p.ToLower().Contains('\roblox\') }

function Test-NombreAleatorio([string]$stem) {
    # DLLs normales de Windows / nombres compuestos por varias palabras
    if ($stem -match '^(api|ext)-ms-' -or ($stem -split '[_\-]').Count -ge 4) { return $false }
    $s = $stem -replace '[_\-]', ''
    if ($s.Length -lt 7 -or $s -notmatch '^[A-Za-z0-9]+$') { return $false }
    $ent = 0.0
    foreach ($g in ($s.ToCharArray() | Group-Object -CaseSensitive)) {
        $p = $g.Count / $s.Length
        $ent -= $p * [math]::Log($p, 2)
    }
    if (($s -cmatch '[0-9]') -and ($s -cmatch '[A-Za-z]')) {
        if ($ent -gt 2.8) { return $true }
        # nombres cortos como ypjxd2pz, dlco010h, x3v1zpsp: numeros entre letras y casi sin vocales (la entropia no alcanza en 8 caracteres)
        $trans = ([regex]::Matches($s, '(?<=[A-Za-z])(?=[0-9])|(?<=[0-9])(?=[A-Za-z])')).Count
        $letras = $s -replace '[^A-Za-z]', ''
        $vocales = ([regex]::Matches($letras, '[aeiouAEIOU]')).Count
        return ($s.Length -le 12 -and $trans -ge 2 -and $letras.Length -gt 0 -and (($vocales / $letras.Length) -le 0.25))
    }
    return ((($s -cmatch '^[a-z]+$') -or ($s -cmatch '^[A-Z]+$')) -and ($ent -gt 3.3))
}

# Nombre del exe + nombre de su carpeta (para comparar contra listas de nombres sin usar el usuario de Windows)
function Get-LeafPar([string]$ruta) {
    $leaf = ''; $par = ''
    try {
        $leaf = [IO.Path]::GetFileNameWithoutExtension($ruta).ToLower()
        $dir = [IO.Path]::GetDirectoryName($ruta)
        if ($dir) { $par = [IO.Path]::GetFileName($dir).ToLower() }
    } catch { }
    [pscustomobject]@{ Leaf = $leaf; Par = $par }
}
function Get-Herramienta([string]$ruta) {
    if (-not $ruta) { return $null }
    $lp = Get-LeafPar $ruta
    foreach ($h in $HERRAMIENTAS) {
        if ($lp.Leaf -match $h.Re -or ($lp.Par -and $lp.Par -match $h.Re)) { return $h }
    }
    $null
}

function Get-PapeleraHashes {
    # $Rxxxxxx.ext = contenido original; $Ixxxxxx.ext = metadatos (ruta y hora de borrado)
    $res = @{}
    foreach ($u in @(Get-ChildItem "$env:SystemDrive\`$Recycle.Bin" -Directory -Force -ErrorAction SilentlyContinue)) {
        foreach ($rf in @(Get-ChildItem $u.FullName -Filter '$R*' -File -Force -ErrorAction SilentlyContinue)) {
            if ($rf.Name -notmatch '\.(exe|dll)$') { continue }
            $iFile = Join-Path $u.FullName ('$I' + $rf.Name.Substring(2))
            $orig = $null; $borradoEn = $rf.LastWriteTimeUtc
            if (Test-Path $iFile) {
                try {
                    $b = [IO.File]::ReadAllBytes($iFile)
                    $borradoEn = [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($b, 16))
                    $len = [BitConverter]::ToInt32($b, 24)
                    $orig = [Text.Encoding]::Unicode.GetString($b, 28, [Math]::Min($len * 2, $b.Length - 28)).TrimEnd([char]0)
                } catch { }
            }
            try {
                $hh = (Get-FileHash -LiteralPath $rf.FullName -Algorithm SHA256).Hash.ToLower()
                $res[$hh] = [pscustomobject]@{ Original = $(if ($orig) { $orig } else { $rf.Name }); Borrado = $borradoEn; EnPapelera = $rf.FullName }
            } catch { }
        }
    }
    $res
}

# ---------------------------------------------------------------- huellas de ejecucion (Amcache, Shimcache, SRUM)
# Copia un archivo bloqueado por Windows usando una copia VSS (esentutl); si falla, intenta copiar normal
function Copy-Bloqueado([string]$src, [string]$dst) {
    try { & esentutl.exe /y /vss $src /d $dst /o 2>&1 | Out-Null } catch { }
    if (-not (Test-Path -LiteralPath $dst)) { try { Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop } catch { } }
    Test-Path -LiteralPath $dst
}
# Amcache.hve: rutas de programas vistos, con fecha (ultima escritura de la clave) y SHA1
function Get-Amcache {
    $res = New-Object System.Collections.Generic.List[object]
    $src = Join-Path $env:WINDIR 'appcompat\Programs\Amcache.hve'
    if (-not (Test-Path -LiteralPath $src)) { return $res }
    $tmp = Join-Path $env:TEMP ('cf_amc_{0}.hve' -f [guid]::NewGuid().ToString('N'))
    $mount = 'CF_AMC_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $cargado = $false
    try {
        if (-not (Copy-Bloqueado $src $tmp)) { Nota 'Amcache: no pude copiar el hive (VSS no disponible)'; return $res }
        & reg.exe load "HKLM\$mount" $tmp 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Nota 'Amcache: no pude cargar el hive'; return $res }
        $cargado = $true
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$mount\Root\InventoryApplicationFile")
        if ($k) {
            foreach ($n in $k.GetSubKeyNames()) {
                $s = $k.OpenSubKey($n)
                if (-not $s) { continue }
                $ruta = [string]$s.GetValue('LowerCaseLongPath')
                $os = $s.GetValue('IsOsComponent')
                if ($ruta -and "$os" -ne '1') {
                    $dt = $null
                    try { $ft = [Nativo]::KeyLastWrite($s); if ($ft) { $dt = [datetime]::FromFileTimeUtc([long]$ft) } } catch { }
                    $sha = ([string]$s.GetValue('FileId')) -replace '^0000', ''
                    $res.Add([pscustomobject]@{ Ruta = $ruta; Dt = $dt; Sha1 = $sha })
                }
                $s.Close()
            }
            $k.Close()
        }
    }
    catch { Nota "Amcache: $($_.Exception.Message)" }
    finally {
        if ($cargado) {
            [gc]::Collect(); [gc]::WaitForPendingFinalizers()
            & reg.exe unload "HKLM\$mount" 2>&1 | Out-Null
        }
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
    $res
}
# Shimcache (AppCompatCache): rutas que Windows vio ejecutar/existir. Se escribe al apagar: refleja hasta el ultimo apagado
function Get-ShimcacheRutas {
    $res = New-Object System.Collections.Generic.List[string]
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache')
        $d = $k.GetValue('AppCompatCache')
        foreach ($e in @([Nativo]::Shimcache([byte[]]$d) | Select-Object -First 500)) { $res.Add([string]$e[0]) }
    } catch { }
    $res
}
# SRUM (SRUDB.dat): programas que usaron red/CPU en los ultimos ~30 dias. Sin parser ESE: se extraen las rutas del archivo
function Get-SrumRutas {
    $res = New-Object System.Collections.Generic.List[string]
    $src = Join-Path $env:WINDIR 'System32\sru\SRUDB.dat'
    if (-not (Test-Path -LiteralPath $src)) { return $res }
    $tmp = Join-Path $env:TEMP ('cf_srum_{0}.dat' -f [guid]::NewGuid().ToString('N'))
    try {
        if (Copy-Bloqueado $src $tmp) {
            $dev = [Nativo]::Dispositivos()
            $vistos = @{}
            foreach ($p in @([Nativo]::CarvePaths($tmp, 4000))) {
                $ruta = [string]$p
                foreach ($kv in $dev.GetEnumerator()) {
                    if ($p.StartsWith($kv.Key + '\', [StringComparison]::OrdinalIgnoreCase)) { $ruta = $kv.Value + $p.Substring($kv.Key.Length); break }
                }
                if ($ruta -match '^([A-Za-z]:\\|\\Device\\HarddiskVolume)' -and $ruta -match '\.exe$' -and -not $vistos[$ruta.ToLower()]) { $vistos[$ruta.ToLower()] = $true; $res.Add($ruta) }
            }
        } else { Nota 'SRUM: no pude copiar SRUDB.dat (VSS no disponible)' }
    }
    catch { Nota "SRUM: $($_.Exception.Message)" }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    $res
}

$Bloqueados = @{}   # archivos que el antivirus no deja leer
function Get-Firmas($rutas) {
    $h = @{}
    $r = @($rutas | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
    foreach ($x in $r) {
        # uno por uno: si Defender bloquea un archivo, no se corta el escaneo
        try { $h[$x.ToLower()] = [string](Get-AuthenticodeSignature -LiteralPath $x -ErrorAction Stop).Status }
        catch { $h[$x.ToLower()] = 'BloqueadoAV'; $Bloqueados[$x] = $true }
    }
    $h
}
# Puntaje base por caracteristicas del ejecutable (sin contar el tiempo)
function Get-PuntosArchivo([string]$ruta, [string]$firma, [bool]$existe) {
    $pts = 0; $mot = @()
    if (-not $existe) { $pts += 4; $mot += 'ARCHIVO YA NO EXISTE (borrado/movido tras ejecutarse)' }
    elseif ($firma -ne 'Valid') { $pts += 2; $mot += "sin firma ($firma)" }
    $stem = [IO.Path]::GetFileNameWithoutExtension($ruta)
    if ((Test-NombreAleatorio $stem) -and ((-not $existe) -or $firma -ne 'Valid')) { $pts += 2; $mot += 'nombre aleatorio' }
    $lp = Get-LeafPar $ruta
    if ($ruta -notmatch 'razer') {
        $nombreMatch = $FIRMAS | Where-Object { -not ($existe -and $firma -eq 'Valid' -and $_ -in 'executor', 'injector', 'xeno') } | Where-Object { $lp.Leaf -match [regex]::Escape($_) -or $lp.Par -match [regex]::Escape($_) } | Select-Object -First 1
        if ($nombreMatch) { $pts += 4; $mot += "nombre conocido: $nombreMatch" }
    }
    if ($existe -and $firma -ne 'Valid') {
        $ph = [Nativo]::PackedHint($ruta)
        if ($ph) { $pts += 3; $mot += $ph }
        try {
            $len = [long](Get-Item -LiteralPath $ruta -Force).Length
            if ($len -lt 100MB) {
                $hh = (Get-FileHash -LiteralPath $ruta -Algorithm SHA256).Hash.ToLower()
                if ($IOC_Hashes.ContainsKey($hh)) { $pts += 10; $mot += "COINCIDE HASH CONOCIDO: $($IOC_Hashes[$hh])" }
            }
        } catch { }
    }
    [pscustomobject]@{ Pts = $pts; Motivos = ($mot -join ', ') }
}

# ---------------------------------------------------------------- items, puntaje, correlacion
function New-Hallazgo($dt, [string]$texto, [int]$base, [string]$ruta, [string]$tag = '', [string]$etq = '') {
    [pscustomobject]@{ Dt = $dt; Texto = $texto; Base = $base; Ruta = $ruta; Score = 0; Rel = ''; Tag = $tag; Etq = $etq; Sec = $script:SecActual }
}

function Get-Rel($dt) {
    $best = [pscustomobject]@{ P = 0; T = '' }
    if (-not $dt -or -not $Ses.Count) { return $best }
    $m = [timespan]::FromMinutes($Margen)
    foreach ($s in $Ses) {
        $c = $null
        if ($dt -ge ($s.Ini - $m) -and $dt -lt $s.Ini) {
            $mins = [int][math]::Floor(($s.Ini - $dt).TotalMinutes)
            $c = [pscustomobject]@{ P = $(if ($mins -le 5) { 5 } else { 4 }); T = "Pre-launch: $mins min antes de abrir Roblox ($(Fmt $s.Ini))" }
        }
        elseif ($dt -ge $s.Ini -and $dt -le $s.Fin) {
            $mins = [int][math]::Floor(($dt - $s.Ini).TotalMinutes)
            $c = [pscustomobject]@{ P = $(if ($mins -le 3) { 5 } else { 4 }); T = "In-instance: minuto $mins de la sesion de Roblox" }
        }
        elseif ($dt -gt $s.Fin -and $dt -le ($s.Fin + $m)) {
            $mins = [int][math]::Floor(($dt - $s.Fin).TotalMinutes)
            $c = [pscustomobject]@{ P = 3; T = "Post-close: $mins min despues de cerrar Roblox ($(Fmt $s.Fin))" }
        }
        if ($c -and $c.P -gt $best.P) { $best = $c }
    }
    $best
}

function Get-Nivel([int]$s) { if ($s -ge 9) { 'ALTO' } elseif ($s -ge 6) { 'MEDIO' } else { 'bajo' } }

# La cercania a Roblox solo suma si el item ya tenia algo raro (Base > 0)
function Set-Score($items) {
    $items = @($items | ForEach-Object { $_ })
    foreach ($i in $items) {
        $r = Get-Rel $i.Dt
        $i.Rel = $r.T
        $i.Score = $i.Base + $(if ($i.Base -gt 0) { $r.P } else { 0 })
    }
    @($items | Sort-Object @{ Expression = 'Score'; Descending = $true }, @{ Expression = { if ($_.Dt) { $_.Dt.Ticks } else { 0 } }; Descending = $true })
}

function Write-Linea($i) {
    $n = Get-Nivel $i.Score
    $col = switch ($n) { 'ALTO' { 'Red' } 'MEDIO' { 'Yellow' } default { 'Gray' } }
    Write-Host ('[{0,-5}] ({1,2}) {2} {3}' -f $n, $i.Score, (Fmt $i.Dt), $i.Texto) -ForegroundColor $col
    if ($i.Rel -and $i.Base -gt 0) { Write-Host "         ! $($i.Rel)" -ForegroundColor $col }
}

# Detalle -> reporte .txt ; en pantalla solo un resumen de una linea por seccion
function Show-Items($items, [int]$tope = 40) {
    $items = @($items | ForEach-Object { $_ } | Where-Object { $_ })
    if (-not $items.Count) {
        Write-Host 'Sin hallazgos'
        Microsoft.PowerShell.Utility\Write-Host '      ' -NoNewline
        Microsoft.PowerShell.Utility\Write-Host ([string][char]0x2714 + ' limpio') -ForegroundColor Green
        return
    }
    $items | Select-Object -First $tope | ForEach-Object { Write-Linea $_ }
    if ($items.Count -gt $tope) { Write-Host "... y $($items.Count - $tope) mas" }
    $alto = @($items | Where-Object { $_.Score -ge 9 }).Count
    $medio = @($items | Where-Object { $_.Score -ge 6 -and $_.Score -lt 9 }).Count
    $col = if ($alto) { 'Red' } elseif ($medio) { 'Yellow' } else { 'DarkGray' }
    $ico = if ($alto -or $medio) { [string][char]0x26A0 } else { [string][char]0x2022 }
    Microsoft.PowerShell.Utility\Write-Host '      ' -NoNewline
    Microsoft.PowerShell.Utility\Write-Host ("$ico {0} hallazgo(s)   ALTO: {1}   MEDIO: {2}" -f $items.Count, $alto, $medio) -ForegroundColor $col
}

$script:Paso = 0
$script:PreBoot = 0
$script:SecActual = ''
$script:SecOrden = New-Object System.Collections.Generic.List[string]
$script:Notas = New-Object System.Collections.Generic.List[object]
# Nota: texto informativo de una seccion (no es un hallazgo); se ve en el detalle de la ventana
function Nota([string]$t) { $script:Notas.Add([pscustomobject]@{ Sec = $script:SecActual; Texto = $t }); Write-Host $t }
function Seccion([string]$t, [switch]$Detalle) {
    Write-Host ''; Write-Host "======== $t ========"
    if ($Detalle) { return }
    $script:SecActual = $t; [void]$script:SecOrden.Add($t)
    $pct = [Math]::Min(100, [int](100 * $script:Paso / [Math]::Max(1, $script:TotalPasos)))
    $script:Paso++
    $llenas = [int]($pct / 5)
    $barra = (([string][char]0x2588) * $llenas) + (([string][char]0x2591) * (20 - $llenas))
    Microsoft.PowerShell.Utility\Write-Host ("  [{0}] {1,3}%  " -f $barra, $pct) -ForegroundColor DarkMagenta -NoNewline
    Microsoft.PowerShell.Utility\Write-Host ("{0}/{1}  " -f $script:Paso, $script:TotalPasos) -ForegroundColor DarkGray -NoNewline
    Microsoft.PowerShell.Utility\Write-Host $t -ForegroundColor White
}

# ---------------------------------------------------------------- recolección rápida
$cim = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath, CreationDate)
$Corriendo = @{}   # exe_lower -> objeto
$PorPid = @{}
foreach ($p in $cim) {
    if ($p.ExecutablePath) {
        $o = [pscustomobject]@{ Pid = [int]$p.ProcessId; Exe = $p.ExecutablePath; Ini = $p.CreationDate.ToUniversalTime(); Name = $p.Name }
        $Corriendo[$p.ExecutablePath.ToLower()] = $o
        $PorPid[[int]$p.ProcessId] = $o
    }
}

# Procesos de Roblox: por nombre, por paquete de Microsoft Store o por titulo de ventana
$RobloxProcs = @($cim | Where-Object { $_.Name -match '^Roblox(Player(Beta)?)?\.exe$' -or $_.ExecutablePath -match 'ROBLOXCORPORATION' })
foreach ($w in @(Get-Process | Where-Object { $_.MainWindowTitle -eq 'Roblox' })) {
    if (-not ($RobloxProcs | Where-Object { $_.ProcessId -eq $w.Id })) {
        $c = $cim | Where-Object { $_.ProcessId -eq $w.Id } | Select-Object -First 1
        if ($c) { $RobloxProcs += $c }
    }
}
# Logs de Roblox: usuario actual + todos los perfiles + version Microsoft Store
$LogDirs = @(Join-Path $env:LOCALAPPDATA 'Roblox\logs')
$LogDirs += @(Get-ChildItem "$env:SystemDrive\Users" -Directory | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Roblox\logs' })
$LogDirs += @(Get-ChildItem "$env:SystemDrive\Users" -Directory | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Packages\ROBLOXCORPORATION.ROBLOX_55nm5eh3cm0pr\LocalState\logs' })
$LogDirs = @($LogDirs | Select-Object -Unique)
$LogFiles = @($LogDirs | Where-Object { Test-Path $_ } | ForEach-Object { Get-ChildItem $_ -Filter *.log -File })
$RobloxVerDirs = @(Join-Path $env:LOCALAPPDATA 'Roblox\Versions')
$RobloxVerDirs += @(Get-ChildItem "$env:SystemDrive\Users" -Directory | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Roblox\Versions' })
$RobloxVerDirs += @(Get-ChildItem "$env:SystemDrive\Users" -Directory | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Packages\ROBLOXCORPORATION.ROBLOX_55nm5eh3cm0pr\LocalCache\Local\Roblox\Versions' })
$RobloxVerDirs = @($RobloxVerDirs | Where-Object { Test-Path $_ } | Select-Object -Unique)

function Get-Bam {
    $dev = [Nativo]::Dispositivos()
    $res = New-Object System.Collections.Generic.List[object]
    foreach ($base in 'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'SYSTEM\CurrentControlSet\Services\bam\UserSettings') {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($base)
        if (-not $k) { continue }
        foreach ($sid in $k.GetSubKeyNames()) {
            $sk = $k.OpenSubKey($sid)
            if (-not $sk) { continue }
            foreach ($n in $sk.GetValueNames()) {
                $d = $sk.GetValue($n)
                if ($d -is [byte[]] -and $d.Length -ge 8) {
                    $ft = [BitConverter]::ToInt64($d, 0)
                    if ($ft -le 0) { continue }
                    $ruta = $n
                    foreach ($kv in $dev.GetEnumerator()) {
                        if ($n.StartsWith($kv.Key + '\', [StringComparison]::OrdinalIgnoreCase)) { $ruta = $kv.Value + $n.Substring($kv.Key.Length); break }
                    }
                    try { $res.Add([pscustomobject]@{ Dt = [datetime]::FromFileTimeUtc($ft); Ruta = $ruta }) } catch { }
                }
            }
        }
    }
    $res
}

function Get-SesionesRoblox($bam) {
    $ses = New-Object System.Collections.Generic.List[object]
    foreach ($p in $RobloxProcs) {
        $ses.Add([pscustomobject]@{ Ini = $p.CreationDate.ToUniversalTime(); Fin = $Ahora; Src = 'abierto' })
    }
    if ($LogFiles.Count) {
        $LogFiles | Where-Object { $_.Name -match 'player' } | ForEach-Object {
            $fin = $_.LastWriteTimeUtc
            if ($_.Name -match '_(\d{8}T\d{6}Z)_') {
                $ini = [datetime]::ParseExact($Matches[1], 'yyyyMMdd\THHmmss\Z', [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)
            } else { $ini = $_.CreationTimeUtc }
            if ($fin -ge $Corte -and $fin -ge $ini) { $ses.Add([pscustomobject]@{ Ini = $ini; Fin = $fin; Src = 'log' }) }
        }
    }
    # Respaldo aproximado: BAM de RobloxPlayerBeta si ningún log cubre esa hora
    foreach ($b in $bam) {
        if ($b.Dt -ge $Corte -and [IO.Path]::GetFileName($b.Ruta) -ieq 'RobloxPlayerBeta.exe') {
            $cubierto = $ses | Where-Object { $b.Dt -ge $_.Ini.AddMinutes(-2) -and $b.Dt -le $_.Fin.AddMinutes(2) }
            if (-not $cubierto) { $ses.Add([pscustomobject]@{ Ini = $b.Dt; Fin = $b.Dt; Src = 'bam (aprox.)' }) }
        }
    }
    $unidas = New-Object System.Collections.Generic.List[object]
    foreach ($s in ($ses | Sort-Object Ini)) {
        if ($unidas.Count -and $s.Ini -le $unidas[$unidas.Count - 1].Fin.AddMinutes(2)) {
            if ($s.Fin -gt $unidas[$unidas.Count - 1].Fin) { $unidas[$unidas.Count - 1].Fin = $s.Fin }
        } else { $unidas.Add($s) }
    }
    $unidas.ToArray()
}


# ---------------------------------------------------------------- inicio
$admin = $true
# Pantalla limpia: el detalle se ve en la ventana de resultados (no se guarda ningun .txt); en consola solo progreso y veredicto
$Log = New-Object System.Text.StringBuilder
function Write-Host {
    param([Parameter(Position = 0, ValueFromRemainingArguments = $true)]$Object, $ForegroundColor, $BackgroundColor, [switch]$NoNewline)
    [void]$Log.AppendLine([string]($Object -join ' '))
}
function Show($t, $c = 'Gray') { [void]$Log.AppendLine($t); Microsoft.PowerShell.Utility\Write-Host $t -ForegroundColor $c }
$Host.UI.RawUI.WindowTitle = 'Cheat Fucker'
Clear-Host
Show ''
Show '   ████ █   █ █████  ███  █████   █████ █   █  ████ █   █ █████ ████ ' 'Magenta'
Show '  █     █   █ █     █   █   █     █     █   █ █     █  █  █     █   █' 'Magenta'
Show '  █     █████ ████  █████   █     ████  █   █ █     ███   ████  ████ ' 'DarkMagenta'
Show '  █     █   █ █     █   █   █     █     █   █ █     █  █  █     █  █ ' 'DarkCyan'
Show '   ████ █   █ █████ █   █   █     █      ███   ████ █   █ █████ █   █' 'Cyan'
Show ''
Show '    by fflagsmade' 'DarkGray'
$minsDesdeBoot = [int]($Ahora - $BootTime).TotalMinutes
Show ('    v2.4  |  Boot time: ' + (Fmt $BootTime) + '  (' + (Fmt-Dur $minsDesdeBoot) + ' ago)') 'DarkGray'
Show ('  ' + ([string][char]0x2500 * 72)) 'DarkMagenta'
Show ''
if ($minsDesdeBoot -le 20) {
    Show '  ! Boot reciente: BAM y USB previos a este arranque ya no son legibles. Reinicio justo antes del scan = posible limpieza, o simplemente prendieron la PC.' 'Yellow'
}
Show ''
$script:TotalPasos = 13 - [int][bool]$SinUsn - [int][bool]$SinMemoria - [int][bool]$SinHuellas

$Bam = @(Get-Bam)
$Ses = @(Get-SesionesRoblox $Bam)
$Todos = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------- 0. SESIONES
Seccion 'Sesiones de Roblox detectadas'

# --- Roblox: PID, tiempo de ejecucion y ultimo reinicio de la PC ---
$RobloxLineas = New-Object System.Collections.Generic.List[string]
$minBoot = [int]($Ahora - $BootTime).TotalMinutes
$RobloxLineas.Add(('Boot time: {0}  ({1} ago)' -f (Fmt $BootTime), (Fmt-Dur $minBoot)))
$RobloxLineas.Add('Scope: solo artefactos posteriores a ese boot. Cerrar Roblox no limpia nada, sus rastros siguen contando.')
$rbAbiertos = @($RobloxProcs | Sort-Object CreationDate)
$script:RbInfo = [pscustomobject]@{ Abierto = $false; Pid = 0; Nombre = ''; Ini = $null; Min = 0; Padre = ''; UltFin = $null; MinBoot = $minBoot }
if ($rbAbiertos.Count) {
    $p0 = $rbAbiertos[0]
    $pd0 = $cim | Where-Object { $_.ProcessId -eq $p0.ParentProcessId } | Select-Object -First 1
    $script:RbInfo.Abierto = $true; $script:RbInfo.Pid = [int]$p0.ProcessId; $script:RbInfo.Nombre = $p0.Name
    $script:RbInfo.Ini = $p0.CreationDate.ToUniversalTime(); $script:RbInfo.Min = [int]($Ahora - $script:RbInfo.Ini).TotalMinutes
    $script:RbInfo.Padre = $(if ($pd0) { '{0} ({1})' -f $pd0.Name, $pd0.ProcessId } else { 'gone' })
    foreach ($rp0 in $rbAbiertos) {
        $ini0 = $rp0.CreationDate.ToUniversalTime()
        $padre = $cim | Where-Object { $_.ProcessId -eq $rp0.ParentProcessId } | Select-Object -First 1
        $padreTxt = if ($padre) { '{0} (PID {1})' -f $padre.Name, $padre.ProcessId } else { 'gone (PID {0})' -f $rp0.ParentProcessId }
        $RobloxLineas.Add(('Roblox: OPEN | {0} | PID {1} | Started: {2} | Uptime: {3} | Parent: {4}' -f $rp0.Name, $rp0.ProcessId, (Fmt $ini0), (Fmt-Dur ([int]($Ahora - $ini0).TotalMinutes)), $padreTxt))
    }
    $script:RobloxResumen = 'Roblox: PID {0} | Uptime: {1}' -f $rbAbiertos[0].ProcessId, (Fmt-Dur ([int]($Ahora - $rbAbiertos[0].CreationDate.ToUniversalTime()).TotalMinutes))
} else {
    $ultima = @($Ses | Sort-Object Fin | Select-Object -Last 1)
    if ($ultima.Count) { $script:RbInfo.UltFin = $ultima[0].Fin
        $RobloxLineas.Add(('Roblox: CLOSED | Last session: {0} -> {1}  (ended {2} ago)' -f (Fmt $ultima[0].Ini), (Fmt $ultima[0].Fin), (Fmt-Dur ([int]($Ahora - $ultima[0].Fin).TotalMinutes))))
        $script:RobloxResumen = 'Roblox: closed | Last session ended {0} ago' -f (Fmt-Dur ([int]($Ahora - $ultima[0].Fin).TotalMinutes))
    } else {
        $RobloxLineas.Add('Roblox: CLOSED | Sessions since boot: 0')
        $script:RobloxResumen = 'Roblox: closed | No sessions since boot'
    }
}
foreach ($l in $RobloxLineas) { Nota $l }

if ($Ses.Count) {
    foreach ($s in $Ses) { Nota ('{0} -> {1}  ({2} min, fuente: {3})' -f (Fmt $s.Ini), (Fmt $s.Fin), [int]($s.Fin - $s.Ini).TotalMinutes, $s.Src) }
    Nota "Correlation window: +/-$Margen min"
    Microsoft.PowerShell.Utility\Write-Host '      ' -NoNewline
    Microsoft.PowerShell.Utility\Write-Host ([string][char]0x2714 + " $($Ses.Count) sesion(es) de Roblox") -ForegroundColor Green
} else {
    Nota 'Sin sesiones de Roblox desde el ultimo boot: no hay correlacion temporal;'
    Nota 'el score depende solo del artefacto. Con Roblox abierto el resultado es mas fiable.'
    Nota '--- Diagnostico (para ver que esta detectando el script) ---'
    $rv = @($cim | Where-Object { $_.Name -match 'roblox' -or $_.ExecutablePath -match 'roblox' })
    Nota ("Procesos con 'roblox' en nombre/ruta: {0}" -f $rv.Count)
    $rv | Select-Object -First 8 | ForEach-Object { Nota "   $($_.Name) (PID $($_.ProcessId)) $($_.ExecutablePath)" }
    $wt = @(Get-Process | Where-Object { $_.MainWindowTitle -match 'roblox' })
    Nota ("Ventanas con 'Roblox' en el titulo: {0}" -f $wt.Count)
    $wt | Select-Object -First 5 | ForEach-Object { Nota "   $($_.ProcessName) (PID $($_.Id)) '$($_.MainWindowTitle)'" }
    Nota ("Archivos .log de Roblox encontrados: {0}" -f $LogFiles.Count)
    $LogDirs | Select-Object -First 6 | ForEach-Object { Nota ("   {0} -> {1}" -f $_, $(if (Test-Path $_) { 'existe' } else { 'no existe' })) }
    Microsoft.PowerShell.Utility\Write-Host '      ' -NoNewline
    Microsoft.PowerShell.Utility\Write-Host ([string][char]0x26A0 + ' 0 sesiones de Roblox desde el boot') -ForegroundColor Yellow
}

# ---------------------------------------------------------------- 1. EN VIVO
Seccion 'EN VIVO'
$vivo = New-Object System.Collections.Generic.List[object]

$ov = @([Nativo]::Overlays())
$ovExe = @($ov | ForEach-Object { $PorPid[$_[0]].Exe } | Where-Object { $_ })
$ovFirm = Get-Firmas $ovExe
foreach ($o in $ov) {
    $pr = $PorPid[$o[0]]
    if (-not $pr -or $pr.Exe.ToLower().StartsWith($env:WINDIR.ToLower())) { continue }
    $f = $ovFirm[$pr.Exe.ToLower()]; if (-not $f) { $f = '?' }
    $vivo.Add((New-Hallazgo $Ahora "OVERLAY transparente PID $($o[0]): $($pr.Exe) ($($o[1])x$($o[2])) firma: $f" $(5 + $(if ($f -ne 'Valid') { 2 } else { 0 })) $pr.Exe.ToLower()))
}

$cand = @($Corriendo.Values | Where-Object { (En-Usuario $_.Exe) -and -not (Es-Roblox $_.Exe) -and $_.Pid -ne $PID })
$estProc = Get-Firmas ($cand | ForEach-Object { $_.Exe })
foreach ($c in $cand) {
    $f = $estProc[$c.Exe.ToLower()]; if (-not $f) { $f = 'Desconocido' }
    $r = Get-PuntosArchivo $c.Exe $f $true
    if ($r.Pts -gt 0) { $vivo.Add((New-Hallazgo $c.Ini "[ABIERTO] PID $($c.Pid): $($c.Exe) -> $($r.Motivos)" $r.Pts $c.Exe.ToLower())) }
}

# Ventanas con titulos tipicos de ejecutores / cheats
foreach ($gp in @(Get-Process | Where-Object { $_.MainWindowTitle -and $_.Id -ne $PID })) {
    if ($ignorar -contains $gp.ProcessName) { continue }
    if ($gp.MainWindowTitle -notmatch $TitulosRe) { continue }
    $pr = $PorPid[[int]$gp.Id]
    if (-not $pr -or (En-Confiable $pr.Exe)) { continue }
    $vivo.Add((New-Hallazgo $pr.Ini "VENTANA sospechosa '$($gp.MainWindowTitle)' PID $($gp.Id): $($pr.Exe)" 5 $pr.Exe.ToLower()))
}

foreach ($rp in @($RobloxProcs | ForEach-Object { Get-Process -Id $_.ProcessId } | Where-Object { $_ })) {
    $mods = $null
    try { $mods = $rp.Modules } catch { }
    if (-not $mods) { $vivo.Add((New-Hallazgo $null "No pude leer modulos de Roblox PID $($rp.Id) (administrador / proteccion anti-tamper)" 0 $null)); continue }
    foreach ($m in $mods) {
        $f = $m.FileName
        if ($f -and $f.ToLower().EndsWith('.dll') -and -not (Es-Roblox $f) -and -not (En-Confiable $f)) {
            $vivo.Add((New-Hallazgo $Ahora "DLL fuera de rutas normales cargada en Roblox: $f" 6 $f.ToLower()))
        }
    }
}
# Hooks dentro de Roblox: IAT hacia DLLs ajenas y desvios (jmp) al inicio de APIs criticas
if ('Hooks' -as [type]) {
    foreach ($rp in @($RobloxProcs)) {
        foreach ($l in @([Hooks]::Revisar([int]$rp.ProcessId))) {
            $tipo, $txt = ([string]$l) -split '\|', 2
            switch ($tipo) {
                'S' { $vivo.Add((New-Hallazgo $Ahora "HOOK en Roblox PID $($rp.ProcessId): $txt" 6 $null 'ALERTA')) }
                'I' { $vivo.Add((New-Hallazgo $Ahora "Parche/hook en Roblox PID $($rp.ProcessId) (revisar: puede ser el anti-tamper de Roblox): $txt" 2 $null 'HOOK')) }
                default { Nota "Hooks Roblox PID $($rp.ProcessId): $txt" }
            }
        }
    }
}
# DLL sideloading: nombres clasicos de secuestro de busqueda de DLL dentro de la instalacion de Roblox
$DllHijack = 'dxgi.dll', 'version.dll', 'winhttp.dll', 'dwmapi.dll', 'wininet.dll', 'dbghelp.dll', 'd3d11.dll', 'msimg32.dll', 'uxtheme.dll', 'winmm.dll', 'vcruntime140.dll'
$dllCand = New-Object System.Collections.Generic.List[string]
foreach ($vd in $RobloxVerDirs) {
    foreach ($ver in @(Get-ChildItem $vd -Directory -Filter 'version-*' -ErrorAction SilentlyContinue)) {
        foreach ($dn in $DllHijack) {
            $dp = Join-Path $ver.FullName $dn
            if (Test-Path -LiteralPath $dp) { $dllCand.Add($dp) }
        }
    }
}
$dllFirm = Get-Firmas $dllCand
foreach ($dp in ($dllCand | Select-Object -Unique)) {
    $f = $dllFirm[$dp.ToLower()]
    $firmante = $null
    if ($f -eq 'Valid') {
        try { $firmante = (Get-AuthenticodeSignature -LiteralPath $dp).SignerCertificate.Subject } catch { }
    }
    if ($f -ne 'Valid' -or ($firmante -and $firmante -notmatch 'Roblox|Microsoft')) {
        $vivo.Add((New-Hallazgo (Get-Item -LiteralPath $dp).LastWriteTimeUtc "POSIBLE DLL SIDELOADING en Roblox: $dp -> firma: $f$(if ($firmante) { " ($firmante)" })" 8 $dp.ToLower() 'ALERTA'))
    }
}

$vivo = Set-Score $vivo
Show-Items $vivo
foreach ($h in $vivo) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 2. HERRAMIENTAS (System Informer, Cheat Engine, inyectores...)
Seccion 'HERRAMIENTAS'
$herr = New-Object System.Collections.Generic.List[object]
$visto = @{}
function Add-Herr($h, $dt, [string]$texto, [int]$base, [string]$ruta) {
    $k = "$($h.N)|$ruta|$(if ($dt) { $dt.ToString('yyyyMMddHHmm') })"
    if ($visto[$k]) { return }; $visto[$k] = $true
    $herr.Add((New-Hallazgo $dt "[HERRAMIENTA] $($h.N) - $texto" $base $ruta 'HERR' $h.N))
}
# a) abiertas ahora
foreach ($c in @($Corriendo.Values)) {
    if ($c.Pid -eq $PID) { continue }
    $h = Get-Herramienta $c.Exe
    if ($h) { Add-Herr $h $c.Ini "ABIERTO ahora (PID $($c.Pid)): $($c.Exe)" $h.B $c.Exe.ToLower() }
}
# b) ejecutadas en la ventana (BAM, incluso desde Program Files)
foreach ($b in @($Bam | Where-Object { $_.Dt -ge $Corte })) {
    $h = Get-Herramienta $b.Ruta
    if ($h) { Add-Herr $h $b.Dt "ejecutado (BAM): $($b.Ruta)$(if (-not (Test-Path -LiteralPath $b.Ruta)) { '  [el archivo ya no existe]' })" ($h.B + $(if (-not (Test-Path -LiteralPath $b.Ruta)) { 2 } else { 0 })) $b.Ruta.ToLower() }
}
# c) Prefetch: prueba de que se ejecuto alguna vez (los tramposos suelen borrarlo)
$pfDir = Join-Path $env:WINDIR 'Prefetch'
if (Test-Path $pfDir) {
    foreach ($pf in @(Get-ChildItem -LiteralPath $pfDir -Filter *.pf -File)) {
        $nom = $pf.Name -replace '-[0-9A-Fa-f]{8}\.pf$', ''
        $h = Get-Herramienta $nom
        $lp = Get-LeafPar $nom
        $dt = $pf.LastWriteTimeUtc
        $reciente = $dt -ge $Corte
        if ($h) {
            Add-Herr $h $dt "ejecutado (Prefetch) ultima vez $(Fmt $dt): $nom" $(if ($reciente) { $h.B } else { 2 }) $pf.FullName.ToLower()
        }
        elseif ($lp.Leaf -match $reFirmas -and $reciente) {
            $herr.Add((New-Hallazgo $dt "[HERRAMIENTA] Ejecutor/inyector conocido - ejecutado (Prefetch) ultima vez $(Fmt $dt): $nom" 5 $pf.FullName.ToLower() 'HERR' 'Ejecutor/inyector conocido'))
        }
    }
}
# d) drivers/servicios registrados (rastro de uso: KSystemInformer, dbk64, drivers vulnerables...)
$svcRoot = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
if ($svcRoot) {
    foreach ($sn in $svcRoot.GetSubKeyNames()) {
        $h = Get-Herramienta $sn
        if ($h) { Add-Herr $h $null "driver/servicio registrado en Windows: $sn" ($h.B + 1) "servicio:$sn"; continue }
        if ($DriversAbuso -contains $sn.ToLower()) {
            $img = ''; try { $img = [string]$svcRoot.OpenSubKey($sn).GetValue('ImagePath') } catch { }
            $herr.Add((New-Hallazgo $null "[HERRAMIENTA] Driver vulnerable usado para cargar cheats en kernel - servicio '$sn' $img" 4 "servicio:$sn" 'HERR' 'Driver vulnerable (BYOVD)'))
        }
    }
}
# e) instaladores / carpetas / descargas
$dirsBusca = @("$HOME\Downloads", "$HOME\Desktop", "$HOME\Documents", "$env:LOCALAPPDATA\Programs", $env:APPDATA, $env:LOCALAPPDATA, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ -and (Test-Path $_) }
foreach ($d in @(Get-ChildItem -Path $dirsBusca -Directory -Recurse -Depth 1)) {
    $h = Get-Herramienta ($d.FullName + '\_.exe')
    if ($h) { Add-Herr $h $d.LastWriteTimeUtc "carpeta en disco: $($d.FullName)" ($h.B - 2) $d.FullName.ToLower() }
}
$rootsArch = @("$HOME\Downloads", "$HOME\Desktop") | Where-Object { Test-Path $_ }
foreach ($a in @(Get-ChildItem -Path $rootsArch -Recurse -Depth 2 -File -Include *.exe, *.zip, *.rar, *.7z, *.msi)) {
    $h = Get-Herramienta $a.FullName
    if ($h) { Add-Herr $h $a.LastWriteTimeUtc "archivo descargado: $($a.FullName)" ($h.B - 2) $a.FullName.ToLower() }
}
$herr = Set-Score $herr
Show-Items $herr
foreach ($h in $herr) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 3. EJECUTADOS (BAM) + YARA
Seccion 'EJECUTADOS (BAM + YARA)'
$recientes = @($Bam | Where-Object { $_.Dt -ge $Corte } | Sort-Object Dt -Descending)
$existentes = @($recientes | Where-Object { Test-Path -LiteralPath $_.Ruta } | ForEach-Object { $_.Ruta })
$estBam = Get-Firmas $existentes
$ejec = New-Object System.Collections.Generic.List[object]
foreach ($b in $recientes) {
    $low = $b.Ruta.ToLower()
    if ((En-Confiable $low) -or (Es-Roblox $low)) { continue }
    $existe = Test-Path -LiteralPath $b.Ruta
    $f = $estBam[$low]; if (-not $f) { $f = '?' }
    $r = Get-PuntosArchivo $b.Ruta $f $existe
    if ($r.Pts -gt 0) {
        $estado = if ($Corriendo.ContainsKey($low)) { 'ABIERTO' } else { 'cerrado' }
        $ejec.Add((New-Hallazgo $b.Dt "[$estado] $($b.Ruta) -> $($r.Motivos)" $r.Pts $low))
    }
}

# Archivos exe/dll recientes (no en BAM) con nombre aleatorio y sin firma: "dropped files"
$corteFt = $Corte.ToFileTimeUtc()
$recArch = @([Nativo]::Recientes($RutasUsuario, $corteFt, 4, 800))
$enBam = @{}; foreach ($e in $ejec) { $enBam[$e.Ruta] = $true }
$extra = @($recArch | Where-Object { $_.ToLower().EndsWith('.exe') -and -not $enBam[$_.ToLower()] -and -not (Es-Roblox $_) -and (Test-NombreAleatorio ([IO.Path]::GetFileNameWithoutExtension($_))) })
$estExtra = Get-Firmas $extra
foreach ($x in $extra) {
    $f = $estExtra[$x.ToLower()]; if (-not $f) { $f = '?' }
    if ($f -ne 'Valid') {
        $r = Get-PuntosArchivo $x $f $true
        $ejec.Add((New-Hallazgo (Get-Item -LiteralPath $x).LastWriteTimeUtc "[archivo reciente] $x -> $($r.Motivos)" $r.Pts $x.ToLower()))
    }
}

# YARA (opcional)
$yara = $null
if ($YaraExe -and (Test-Path $YaraExe)) { $yara = $YaraExe }
if ($yara) {
    $rf = Join-Path $env:TEMP ('cf_rules_{0}.yar' -f [guid]::NewGuid().ToString('N'))
    $txt = $REGLAS_YARA
    if (Test-Path $Reglas) { Get-ChildItem -Path "$Reglas\*" -Include *.yar, *.yara -File | Where-Object { $_.Name -ne 'executores_apeo.yar' } | ForEach-Object { $txt += "`n" + (Get-Content -Raw $_.FullName) } }
    Set-Content -Path $rf -Value $txt -Encoding ASCII
    $objetivos = @($existentes) + @($recArch) + @($Corriendo.Values | Where-Object { En-Usuario $_.Exe } | ForEach-Object { $_.Exe })
    $objetivos = @($objetivos | Where-Object { $_ -and -not (Es-Roblox $_) -and -not (En-Confiable $_) } | Select-Object -Unique | Select-Object -First 250)
    foreach ($f in $objetivos) {
        $o = & $yara -w -a 30 $rf $f 2>$null
        $reglasHit = @($o | ForEach-Object { ($_ -split ' ', 2)[0] } | Where-Object { $_ })
        if ($reglasHit.Count) {
            $low = $f.ToLower()
            $ex = $ejec | Where-Object { $_.Ruta -eq $low } | Select-Object -First 1
            if ($ex) { $ex.Base += 6; $ex.Texto += " | YARA: $($reglasHit -join ', ')" }
            else { $ejec.Add((New-Hallazgo (Get-Item -LiteralPath $f).LastWriteTimeUtc "YARA en archivo: $f -> $($reglasHit -join ', ')" 6 $low)) }
        }
    }
    foreach ($c in ($Corriendo.Values | Where-Object { (En-Usuario $_.Exe) -and $_.Pid -ne $PID -and -not (Es-Roblox $_.Exe) })) {
        $o = & $yara -w -a 60 $rf $c.Pid 2>$null
        $reglasHit = @($o | ForEach-Object { ($_ -split ' ', 2)[0] } | Where-Object { $_ })
        if ($reglasHit.Count) { $ejec.Add((New-Hallazgo $c.Ini "YARA EN MEMORIA PID $($c.Pid) ($($c.Exe)) -> $($reglasHit -join ', ')" 7 $c.Exe.ToLower())) }
    }
    Remove-Item -LiteralPath $rf -Force
} else {
    Nota '(YARA omitido: descarga yara64.exe de https://github.com/VirusTotal/yara/releases y usa -YaraExe ruta)'
}
# Recuperar de la Papelera lo que ya no esta en su ruta original: confirma por hash aunque lo hayan borrado
$papelera = Get-PapeleraHashes
foreach ($e in $ejec) {
    if ($e.Texto -notmatch '^\[(cerrado|BORRADO)\]' -and $e.Texto -notmatch 'ARCHIVO YA NO EXISTE') { continue }
    if ($e.Texto -match 'COINCIDE HASH CONOCIDO') { continue }
    $nom = [IO.Path]::GetFileName($(if ($e.Ruta) { $e.Ruta } else { '' }))
    $m = $papelera.Values | Where-Object { [IO.Path]::GetFileName($_.Original) -ieq $nom } | Select-Object -First 1
    if (-not $m) { continue }
    foreach ($kv in $papelera.GetEnumerator()) {
        if ($kv.Value -eq $m -and $IOC_Hashes.ContainsKey($kv.Key)) {
            $e.Base += 10
            $e.Texto = $e.Texto -replace '\[cerrado\]', '[DELETED]'
            $e.Texto += " | COINCIDE HASH CONOCIDO (papelera): $($IOC_Hashes[$kv.Key])"
        }
    }
}
# Lo borrado que no aparece en la papelera (Shift+Supr, o papelera vaciada): no se puede confirmar por hash
foreach ($e in $ejec) {
    if ($e.Texto -match 'ARCHIVO YA NO EXISTE' -and $e.Texto -notmatch 'papelera|COINCIDE HASH') {
        $e.Texto = $e.Texto -replace '\[cerrado\]', '[DELETED]'
    }
}
# Papelera: ejecutores/herramientas conocidos por nombre que borraron (aunque el hash no sea conocido)
foreach ($pv in $papelera.Values) {
    if ($pv.Borrado -lt $Corte) { continue }
    $hT = Get-Herramienta $pv.Original
    $lp = Get-LeafPar $pv.Original
    if ($hT -or $lp.Leaf -match $reFirmas -or $lp.Par -match $reFirmas) {
        $ejec.Add((New-Hallazgo $pv.Borrado "[BORRADO - en la papelera] $($pv.Original) (borrado $(Fmt $pv.Borrado))" 6 $pv.EnPapelera.ToLower()))
    }
}
$ejec = Set-Score $ejec
Show-Items $ejec
foreach ($h in $ejec) { if ($h) { $Todos.Add($h) } }


# ---------------------------------------------------------------- 3b. HUELLAS: Amcache, Shimcache y SRUM
if (-not $SinHuellas) {
    Seccion 'HUELLAS: Amcache, Shimcache y SRUM (independientes de BAM)'
    $hu = New-Object System.Collections.Generic.List[object]
    $fuentes = New-Object System.Collections.Generic.List[object]
    $am = @(Get-Amcache)
    foreach ($x in $am) { $fuentes.Add([pscustomobject]@{ Fuente = 'Amcache'; Ruta = $x.Ruta; Dt = $x.Dt }) }
    $sh = @(Get-ShimcacheRutas)
    foreach ($x in $sh) { $fuentes.Add([pscustomobject]@{ Fuente = 'Shimcache'; Ruta = $x; Dt = $null }) }
    $sr = @(Get-SrumRutas)
    foreach ($x in $sr) { $fuentes.Add([pscustomobject]@{ Fuente = 'SRUM'; Ruta = $x; Dt = $null }) }
    Nota ("Entradas leidas -> Amcache: {0} | Shimcache: {1} | SRUM: {2}" -f $am.Count, $sh.Count, $sr.Count)
    Nota 'Nota: Amcache/Shimcache/SRUM prueban que el archivo existio o se uso en esta PC; Shimcache solo se actualiza al apagar.'

    $porRuta = @{}
    $vistoHu = @{}
    $yaEjec = @{}; foreach ($e in $ejec) { if ($e.Ruta) { $yaEjec[$e.Ruta] = $true } }
    foreach ($f in $fuentes) {
        if (-not $f.Ruta) { continue }
        $low = $f.Ruta.ToLower()
        # a) herramientas de memoria / inyeccion: en cualquier carpeta, aunque ya las hayan borrado
        $hT = Get-Herramienta $f.Ruta
        if ($hT) {
            $k = "$($hT.N)|$low"
            if (-not $vistoHu[$k]) {
                $vistoHu[$k] = $true
                $gone = -not (Test-Path -LiteralPath $f.Ruta)
                $hu.Add((New-Hallazgo $f.Dt "[HERRAMIENTA] $($hT.N) - visto en $($f.Fuente): $($f.Ruta)$(if ($gone) { '  [el archivo ya no existe]' })" ($hT.B + $(if ($gone) { 2 } else { 0 })) $low 'HERR' $hT.N))
            }
            continue
        }
        # b) resto: solo carpetas de usuario, y lo que BAM ya reviso no se repite
        if (-not (En-Usuario $low) -or (Es-Roblox $low) -or (En-Confiable $low) -or $yaEjec[$low]) { continue }
        if (-not $porRuta[$low]) { $porRuta[$low] = [pscustomobject]@{ Ruta = $f.Ruta; Fuentes = @(); Dt = $null } }
        $u = $porRuta[$low]
        if ($u.Fuentes -notcontains $f.Fuente) { $u.Fuentes += $f.Fuente }
        if ($f.Dt -and (-not $u.Dt -or $f.Dt -gt $u.Dt)) { $u.Dt = $f.Dt }
    }
    $uniq = @($porRuta.Values | Select-Object -First 400)
    $estHu = Get-Firmas @($uniq | Where-Object { Test-Path -LiteralPath $_.Ruta } | ForEach-Object { $_.Ruta })
    foreach ($u in $uniq) {
        $low = $u.Ruta.ToLower()
        $ex = Test-Path -LiteralPath $u.Ruta
        $fi = $estHu[$low]; if (-not $fi) { $fi = '?' }
        # fecha de referencia: la del artefacto; Shimcache/SRUM no traen hora, entonces se usa la del archivo si sigue en disco
        $dtRef = $u.Dt
        if (-not $dtRef -and $ex) {
            try { $itH = Get-Item -LiteralPath $u.Ruta -Force; $dtRef = (@($itH.CreationTimeUtc, $itH.LastWriteTimeUtc) | Sort-Object -Descending | Select-Object -First 1) } catch { }
        }
        $antesBoot = (-not $dtRef) -or ($dtRef -lt $Corte)
        if ($antesBoot -and -not $IncluirHistorial) { $script:PreBoot++; continue }
        $u.Dt = $dtRef
        $r = Get-PuntosArchivo $u.Ruta $fi $ex
        # dentro de este boot basta algo raro; con -IncluirHistorial lo anterior solo cuenta si es claramente sospechoso
        $umbral = if (-not $antesBoot) { 1 } else { 6 }
        if ($r.Pts -ge $umbral) { $hu.Add((New-Hallazgo $u.Dt "[$($u.Fuentes -join ' + ')] $($u.Ruta) -> $($r.Motivos)" $r.Pts $low 'HUELLA')) }
    }
    $hu = Set-Score $hu
    Show-Items $hu
    foreach ($h in $hu) { if ($h) { $Todos.Add($h) } }
}

# ---------------------------------------------------------------- 3c. EJECUCION: UserAssist, MuiCache, LNK recientes, JumpLists
Seccion 'EJECUCION'
$ex3 = New-Object System.Collections.Generic.List[object]
$fx = New-Object System.Collections.Generic.List[object]
$guidMap = @{
    '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}' = "$env:WINDIR\System32"
    '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}' = "$env:WINDIR\SysWOW64"
    '{6D809377-6AF0-444B-8957-A3773F02200E}' = $env:ProgramFiles
    '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}' = ${env:ProgramFiles(x86)}
    '{F38BF404-1D43-42F2-9305-67DE0B28FC23}' = $env:WINDIR
    '{374DE290-123F-4565-9164-39C4925E467B}' = "$HOME\Downloads"
    '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}' = "$HOME\Desktop"
    '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}' = "$HOME\Documents"
    '{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}' = $env:APPDATA
    '{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}' = $env:LOCALAPPDATA
    '{5E6C858F-0E22-4760-9AFE-EA3317B67173}' = $HOME
    '{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}' = $env:ProgramData
}
function Rot13([string]$s) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $s.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 65 -and $c -le 90) { $c = ((($c - 65) + 13) % 26) + 65 }
        elseif ($c -ge 97 -and $c -le 122) { $c = ((($c - 97) + 13) % 26) + 97 }
        [void]$sb.Append([char]$c)
    }
    $sb.ToString()
}

# a) UserAssist: nombre en ROT13, ultima ejecucion (FILETIME) y contador dentro del valor binario
$nUa = 0
foreach ($k in @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist')) {
    $cp = "$($k.PSPath)\Count"
    if (-not (Test-Path -LiteralPath $cp)) { continue }
    $props = Get-ItemProperty -LiteralPath $cp
    foreach ($pn in $props.PSObject.Properties) {
        if ($pn.Name -like 'PS*') { continue }
        $nm = Rot13 $pn.Name
        foreach ($g in $guidMap.Keys) {
            if ($guidMap[$g] -and $nm.StartsWith($g, [StringComparison]::OrdinalIgnoreCase)) { $nm = $guidMap[$g] + $nm.Substring($g.Length); break }
        }
        if ($nm -notmatch '^[A-Za-z]:\\.+\.exe$') { continue }
        $bytes = $pn.Value
        if (-not ($bytes -is [byte[]]) -or $bytes.Length -lt 68) { continue }
        $runs = [BitConverter]::ToUInt32($bytes, 4)
        $ftU = [BitConverter]::ToInt64($bytes, 60)
        if ($ftU -le 0 -or $ftU -gt 2650467743999999999) { continue }
        $dtU = [datetime]::FromFileTimeUtc($ftU)
        if ($dtU -lt $Corte) { $script:PreBoot++; continue }
        $fx.Add([pscustomobject]@{ Fuente = 'UserAssist'; Ruta = $nm; Dt = $dtU; Extra = "$runs ejecucion(es)" })
        $nUa++
    }
}

# b) MuiCache: sin hora propia; solo se usa si el archivo sigue en disco y llego despues del boot
$nMui = 0
try {
    $mk = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
    $mp = Get-ItemProperty -LiteralPath $mk
    foreach ($pn in $mp.PSObject.Properties) {
        if ($pn.Name -notmatch '^(?<p>[A-Za-z]:\\.+\.exe)\.FriendlyAppName$') { continue }
        $rutaM = $Matches['p']
        if (-not (Test-Path -LiteralPath $rutaM)) { continue }
        $itM = Get-Item -LiteralPath $rutaM -Force
        $dtM = (@($itM.CreationTimeUtc, $itM.LastWriteTimeUtc) | Sort-Object -Descending | Select-Object -First 1)
        if ($dtM -lt $Corte) { $script:PreBoot++; continue }
        $fx.Add([pscustomobject]@{ Fuente = 'MuiCache'; Ruta = $rutaM; Dt = $dtM; Extra = 'sin hora propia: fecha del archivo' })
        $nMui++
    }
} catch { }

# c) LNK de Recent: sobreviven al borrado del archivo original
$nLnk = 0
try {
    $rec = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    $wsh = New-Object -ComObject WScript.Shell
    $lnks = @(Get-ChildItem -LiteralPath $rec -Filter '*.lnk' -File | Where-Object { $_.LastWriteTimeUtc -ge $Corte } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 300)
    foreach ($l in $lnks) {
        $tg = $null
        try { $tg = $wsh.CreateShortcut($l.FullName).TargetPath } catch { }
        if ($tg -and $tg -match '\.(exe|dll|sys|lua|luau)$') {
            $fx.Add([pscustomobject]@{ Fuente = 'LNK reciente'; Ruta = $tg; Dt = $l.LastWriteTimeUtc; Extra = '' })
            $nLnk++
        }
    }
} catch { }

# d) JumpLists (AutomaticDestinations): busqueda de rutas en el binario; la hora es la del archivo .automaticDestinations-ms
$nJl = 0
try {
    $jlDir = Join-Path $env:APPDATA 'Microsoft\Windows\Recent\AutomaticDestinations'
    $jlVisto = @{}
    foreach ($j in @(Get-ChildItem -LiteralPath $jlDir -File | Where-Object { $_.LastWriteTimeUtc -ge $Corte -and $_.Length -lt 4MB })) {
        $raw = [IO.File]::ReadAllBytes($j.FullName)
        $cadenas = New-Object System.Collections.Generic.List[string]
        $cadenas.Add([Text.Encoding]::Unicode.GetString($raw))
        if ($raw.Length -gt 3) { $cadenas.Add([Text.Encoding]::Unicode.GetString($raw, 1, (($raw.Length - 1) -band -2))) }
        foreach ($s in $cadenas) {
            foreach ($m in [regex]::Matches($s, '[A-Za-z]:\\[^\x00-\x1F"<>|?*]{3,220}?\.(?:exe|dll|lua|luau|sys)')) {
                $pj = $m.Value
                $kj = $pj.ToLower()
                if ($jlVisto.ContainsKey($kj)) { continue }
                $jlVisto[$kj] = $true
                $fx.Add([pscustomobject]@{ Fuente = 'JumpList (aprox.)'; Ruta = $pj; Dt = $j.LastWriteTimeUtc; Extra = 'hora = la del jumplist' })
                $nJl++
            }
        }
    }
} catch { }
Nota ("Entradas desde el boot -> UserAssist: {0} | MuiCache: {1} | LNK Recent: {2} | JumpLists: {3}" -f $nUa, $nMui, $nLnk, $nJl)
Nota 'UserAssist da hora y conteo de ejecuciones del usuario; LNK y JumpList sobreviven al borrado del archivo (prueba de que se abrio).'

# Misma logica de puntaje que HUELLAS: herramientas en cualquier carpeta, el resto solo en carpetas de usuario
$porRuta3 = @{}
$vistoH3 = @{}
foreach ($f in $fx) {
    $low = $f.Ruta.ToLower()
    $hT = Get-Herramienta $f.Ruta
    if ($hT) {
        $k3 = "$($hT.N)|$low"
        if (-not $vistoH3[$k3]) {
            $vistoH3[$k3] = $true
            $gone = -not (Test-Path -LiteralPath $f.Ruta)
            $ex3.Add((New-Hallazgo $f.Dt "[HERRAMIENTA] $($hT.N) - visto en $($f.Fuente): $($f.Ruta)$(if ($gone) { '  [el archivo ya no existe]' })" ($hT.B + $(if ($gone) { 2 } else { 0 })) $low 'HERR' $hT.N))
        }
        continue
    }
    if ((Es-Roblox $low) -or (En-Confiable $low)) { continue }
    $enUsrF = En-Usuario $low
    $esScript = $low -match '\.(lua|luau)$'
    if (-not $enUsrF -and -not $esScript) { continue }
    if (-not $porRuta3[$low]) { $porRuta3[$low] = [pscustomobject]@{ Ruta = $f.Ruta; Fuentes = @(); Dt = $null; Extra = '' } }
    $u3 = $porRuta3[$low]
    if ($u3.Fuentes -notcontains $f.Fuente) { $u3.Fuentes += $f.Fuente }
    if ($f.Dt -and (-not $u3.Dt -or $f.Dt -gt $u3.Dt)) { $u3.Dt = $f.Dt }
    if ($f.Extra -and $f.Fuente -eq 'UserAssist') { $u3.Extra = $f.Extra }
}
$uniq3 = @($porRuta3.Values | Select-Object -First 250)
$estEx = Get-Firmas @($uniq3 | Where-Object { $_.Ruta -match '\.(exe|dll|sys)$' -and (Test-Path -LiteralPath $_.Ruta) } | ForEach-Object { $_.Ruta })
foreach ($u in $uniq3) {
    $low = $u.Ruta.ToLower()
    if ($low -match '\.(lua|luau)$') {
        # un .lua suelto no prueba nada; dentro de workspace/autoexec/scripts es el layout de un ejecutor
        $bS = 0
        $mS = 'script Lua abierto (sin otra senal, no puntua)'
        if ($low -match '\\(workspace|autoexec|scripts)\\') { $bS = 6; $mS = 'script Lua dentro de carpeta workspace/autoexec/scripts (layout de ejecutor)' }
        $ex3.Add((New-Hallazgo $u.Dt "[$($u.Fuentes -join ' + ')] $($u.Ruta) -> $mS" $bS $low 'HUELLA'))
        continue
    }
    $exF = Test-Path -LiteralPath $u.Ruta
    $fi = $estEx[$low]; if (-not $fi) { $fi = '?' }
    $r = Get-PuntosArchivo $u.Ruta $fi $exF
    if ($r.Pts -ge 1) {
        $extraTx = ''
        if ($u.Extra) { $extraTx = " | $($u.Extra)" }
        $ex3.Add((New-Hallazgo $u.Dt "[$($u.Fuentes -join ' + ')] $($u.Ruta) -> $($r.Motivos)$extraTx" $r.Pts $low 'HUELLA'))
    }
}
$ex3 = Set-Score $ex3
Show-Items $ex3
foreach ($h in $ex3) { if ($h) { $Todos.Add($h) } }

Nota ("Artefactos fechados antes del ultimo boot: {0} ignorados (no cuentan; -IncluirHistorial los muestra)" -f $script:PreBoot)

# ---------------------------------------------------------------- 4. ARTEFACTOS GENERICOS
Seccion 'ARTEFACTOS'
$art = New-Object System.Collections.Generic.List[object]

# Estructura tipica de ejecutores: una carpeta con autoexec + workspace (+ scripts)
$raicesCarp = @("$HOME\Downloads", "$HOME\Desktop", "$HOME\Documents", $env:LOCALAPPDATA, $env:APPDATA, $env:ProgramData) | Where-Object { $_ -and (Test-Path $_) }
foreach ($d in @([Nativo]::Carpetas([string[]]$raicesCarp, $CarpetaClaves, 2, 2, 40))) {
    if (-not (Test-Path -LiteralPath (Join-Path $d 'autoexec'))) { continue }
    $subs = (@($CarpetaClaves | Where-Object { Test-Path -LiteralPath (Join-Path $d $_) })) -join ', '
    $art.Add((New-Hallazgo (Get-Item -LiteralPath $d).LastWriteTimeUtc "Carpeta con estructura de ejecutor (contiene: $subs): $d" 8 $d.ToLower() 'ART'))
}

# imgui.ini con ventanas tipicas de overlays de cheats
$raicesIni = @("$HOME\Downloads", "$HOME\Desktop", "$HOME\Documents", $env:TEMP) | Where-Object { $_ -and (Test-Path $_) }
foreach ($ini in @(Get-ChildItem -Path $raicesIni -Filter imgui.ini -Recurse -Depth 5 -File | Where-Object { $_.LastWriteTimeUtc -ge $Corte })) {
    $c = Get-Content -Raw -LiteralPath $ini.FullName
    if ($c -match 'Window\]\[(watermark|Keybind List|main_gui)\]') {
        $art.Add((New-Hallazgo $ini.LastWriteTimeUtc "imgui.ini con ventanas de overlay de cheat (watermark/Keybind List/main_gui): $($ini.FullName)" 5 $ini.FullName.ToLower() 'ART'))
    }
}

# Procesos de usuario escuchando en localhost (ej: servidores auxiliares de ejecutores)
$escuchando = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -in '127.0.0.1', '::1' })
foreach ($cn in $escuchando) {
    $pr = $PorPid[[int]$cn.OwningProcess]
    if ($pr -and (En-Usuario $pr.Exe) -and -not (Es-Roblox $pr.Exe)) {
        $f = (Get-Firmas @($pr.Exe))[$pr.Exe.ToLower()]
        if ($f -ne 'Valid') { $art.Add((New-Hallazgo $pr.Ini "Servidor local 127.0.0.1:$($cn.LocalPort) abierto por programa sin firma: $($pr.Exe)" 3 $pr.Exe.ToLower() 'ART')) }
    }
}
$art = Set-Score $art
Show-Items $art
foreach ($h in $art) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 4b. ROBLOX CLIENT: FFlags, Modifications y binarios del cliente
Seccion 'ROBLOX CLIENT'
$rc = New-Object System.Collections.Generic.List[object]
$rcRoots = New-Object System.Collections.Generic.List[string]
foreach ($vd in $RobloxVerDirs) {
    foreach ($ver in @(Get-ChildItem -LiteralPath $vd -Directory -Filter 'version-*')) { $rcRoots.Add($ver.FullName) }
}
$flagRedRe = 'physics|raknet|network|timestep|desync|latency|sender|packet|ping|replicat'
$flagVisRe = 'render|texture|wireframe|occlusion|transparen|shadow|fog|lighting|terrain|grass|water|particle|decal|cull|bloom'
# Lista propia: reglas\fflags.txt, una regex por linea (ej: ^DFIntS2PhysicsSenderRate$)
$flagPropios = New-Object System.Collections.Generic.List[string]
$fFl = Join-Path $Reglas 'fflags.txt'
if (Test-Path -LiteralPath $fFl) {
    foreach ($ln in (Get-Content -LiteralPath $fFl)) { $tt = $ln.Trim(); if ($tt -and -not $tt.StartsWith('#')) { $flagPropios.Add($tt) } }
}

# a) ClientAppSettings.json: en el cliente directo y en las carpetas de los launchers (Bloxstrap y forks)
$jsonFiles = New-Object System.Collections.Generic.List[string]
foreach ($rv in $rcRoots) {
    $jf = Join-Path $rv 'ClientSettings\ClientAppSettings.json'
    if (Test-Path -LiteralPath $jf) { $jsonFiles.Add($jf) }
}
$launchers = @('Bloxstrap', 'Fishstrap', 'Voidstrap') | ForEach-Object { Join-Path $env:LOCALAPPDATA $_ } | Where-Object { Test-Path -LiteralPath $_ }
foreach ($ld in $launchers) {
    foreach ($jf in @(Get-ChildItem -LiteralPath $ld -Filter 'ClientAppSettings.json' -Recurse -Depth 4 -File)) { $jsonFiles.Add($jf.FullName) }
}
foreach ($ld in $launchers) { Nota ("Launcher presente: {0}" -f $ld) }
foreach ($jf in ($jsonFiles | Select-Object -Unique)) {
    $mt = (Get-Item -LiteralPath $jf -Force).LastWriteTimeUtc
    $fl = @()
    try { $fl = @((Get-Content -Raw -LiteralPath $jf | ConvertFrom-Json).PSObject.Properties) } catch { $rc.Add((New-Hallazgo $mt "ClientAppSettings.json ilegible o con JSON roto: $jf" 1 $jf.ToLower() 'ROBLOX')); continue }
    if (-not $fl.Count) { continue }
    $nombres = @($fl | ForEach-Object { $_.Name })
    $red = @($nombres | Where-Object { $_ -match $flagRedRe })
    $vis = @($nombres | Where-Object { $_ -match $flagVisRe -and $_ -notmatch $flagRedRe })
    $prop = @(); try { $prop = @($nombres | Where-Object { $n = $_; @($flagPropios | Where-Object { $n -match $_ }).Count -gt 0 }) } catch { }
    $rc.Add((New-Hallazgo $mt "FFlags activos: $($fl.Count) en $jf (modificado $(Fmt $mt))" 0 $jf.ToLower() 'ROBLOX'))
    if ($red.Count) { $rc.Add((New-Hallazgo $mt "FFlags de red/fisica (clase lag/desync): $(($red | Select-Object -First 8) -join ', ')$(if ($red.Count -gt 8) { " (+$($red.Count - 8))" })  [$jf]" 5 $jf.ToLower() 'ALERTA')) }
    if ($vis.Count) { $rc.Add((New-Hallazgo $mt "FFlags de render/visibilidad: $(($vis | Select-Object -First 8) -join ', ')$(if ($vis.Count -gt 8) { " (+$($vis.Count - 8))" })  [$jf]" 3 $jf.ToLower() 'ROBLOX')) }
    if ($prop.Count) { $rc.Add((New-Hallazgo $mt "FFlags de tu lista (fflags.txt): $($prop -join ', ')  [$jf]" 7 $jf.ToLower() 'ALERTA')) }
}

# b) Modifications de los launchers: reemplazan archivos del cliente. Un binario aqui no es normal
foreach ($ld in $launchers) {
    $md = Join-Path $ld 'Modifications'
    if (-not (Test-Path -LiteralPath $md)) { continue }
    $mfiles = @(Get-ChildItem -LiteralPath $md -Recurse -File -Depth 6 | Select-Object -First 600)
    foreach ($mf in $mfiles) {
        $ext = $mf.Extension.ToLower()
        if ($ext -in '.dll', '.exe', '.sys', '.asi') {
            $rc.Add((New-Hallazgo $mf.LastWriteTimeUtc "BINARIO dentro de Modifications ($ext): $($mf.FullName)" 9 $mf.FullName.ToLower() 'ALERTA'))
        } elseif ($ext -in '.lua', '.luau') {
            $rc.Add((New-Hallazgo $mf.LastWriteTimeUtc "Script Lua dentro de Modifications: $($mf.FullName)" 6 $mf.FullName.ToLower() 'ALERTA'))
        }
    }
    if ($mfiles.Count) {
        $recientes3 = @($mfiles | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1)
        $rc.Add((New-Hallazgo $recientes3[0].LastWriteTimeUtc "$($mfiles.Count) archivo(s) reemplazados via Modifications en $md (assets/texturas/fuentes)" 0 $md.ToLower() 'ROBLOX'))
    }
}

# c) Binarios del cliente: todo .dll/.exe junto a RobloxPlayerBeta.exe debe estar firmado
$binC = New-Object System.Collections.Generic.List[string]
foreach ($rv in $rcRoots) {
    foreach ($bf in @(Get-ChildItem -LiteralPath $rv -File | Where-Object { $_.Extension -in '.dll', '.exe' })) { $binC.Add($bf.FullName) }
}
$binFirm = Get-Firmas @($binC | Select-Object -First 200)
foreach ($bp in $binC) {
    if ($DllHijack -contains ([IO.Path]::GetFileName($bp).ToLower())) { continue }   # ya revisadas en EN VIVO
    $f = $binFirm[$bp.ToLower()]
    if (-not $f) { continue }
    $mtb = (Get-Item -LiteralPath $bp -Force).LastWriteTimeUtc
    if ($f -ne 'Valid') {
        $rc.Add((New-Hallazgo $mtb "Binario del cliente de Roblox SIN firma valida ($f): $bp" 8 $bp.ToLower() 'ALERTA'))
    } else {
        $firm = $null
        try { $firm = (Get-AuthenticodeSignature -LiteralPath $bp).SignerCertificate.Subject } catch { }
        if ($firm -and $firm -notmatch 'Roblox|Microsoft') { $rc.Add((New-Hallazgo $mtb "Binario del cliente de Roblox firmado por un tercero ($firm): $bp" 5 $bp.ToLower() 'ALERTA')) }
    }
}
Nota ("Cliente de Roblox: {0} version(es), {1} binario(s) revisados, {2} ClientAppSettings.json" -f $rcRoots.Count, $binC.Count, @($jsonFiles | Select-Object -Unique).Count)
$rc = Set-Score $rc
Show-Items $rc
foreach ($h in $rc) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 5. CADENAS EN MEMORIA
if (-not $SinMemoria) {
    Seccion 'MEMORIA: claves genericas de ejecutores, aimbot e inyectores'
    $mem = New-Object System.Collections.Generic.List[object]
    $cadNombres = [string[]]@($cadOtros.Values | ForEach-Object { $_ })
    $todasClaves = [string[]]($cadLua + $cadAim + $cadInj + $cadNombres)
    $sinAcceso = @()
    $cands = @($Corriendo.Values | Where-Object { $_.Pid -ne $PID -and -not (En-Confiable $_.Exe) -and -not (Es-Roblox $_.Exe) })
    # Los programas "ignorados" (Steam, Spotify, Discord...) solo se saltan si su firma es valida: un cheat renombrado "steam.exe" igual se escanea
    $ign = @($cands | Where-Object { $ignorar -contains [IO.Path]::GetFileNameWithoutExtension($_.Name) })
    $firIgn = Get-Firmas ($ign | ForEach-Object { $_.Exe })
    $cands = @($cands | Where-Object { ($ignorar -notcontains [IO.Path]::GetFileNameWithoutExtension($_.Name)) -or ($firIgn[$_.Exe.ToLower()] -ne 'Valid') })
    $nProc = 0
    foreach ($c in $cands) {
        $nProc++
        Microsoft.PowerShell.Utility\Write-Progress -Activity 'Cheat Fucker - memoria' -Status "$($c.Name) (PID $($c.Pid))" -PercentComplete ([int](100 * $nProc / [math]::Max(1, $cands.Count)))
        Microsoft.PowerShell.Utility\Write-Host "`r  memoria: $nProc/$($cands.Count) procesos ($($c.Name))                " -NoNewline -ForegroundColor DarkGray
        $r = [Memoria]::Buscar($c.Pid, $todasClaves, 4000)
        if ($null -eq $r) { $sinAcceso += "$($c.Name) ($($c.Pid))"; continue }
        if (-not $r.Count) { continue }
        $hit = @($r | ForEach-Object { ($_ -split '\|')[0] })
        # cuenta conceptos distintos (aimbot/Aimbot cuentan como uno)
        $nLua = @($hit | Where-Object { $cadLua -ccontains $_ } | ForEach-Object { $_.ToLower() } | Select-Object -Unique).Count
        $nAim = @($hit | Where-Object { $cadAim -ccontains $_ } | ForEach-Object { $_.ToLower() } | Select-Object -Unique).Count
        $nInj = @($hit | Where-Object { $cadInj -ccontains $_ } | ForEach-Object { $_.ToLower() } | Select-Object -Unique).Count
        $que = @()
        if ($nLua -ge 5 -or ($nLua -ge 3 -and $nInj -ge 1)) { $que += 'EJECUTOR' }
        if ($nAim -ge 3) { $que += 'AIMBOT/ESP' }
        if ($nInj -ge 2) { $que += 'INYECTOR' }
        $nombrado = $false
        foreach ($kv in $cadOtros.GetEnumerator()) {
            if (@($hit | Where-Object { $kv.Value -ccontains $_ }).Count -ge 2) { $que += $kv.Key; $nombrado = $true }
        }
        if (-not $nombrado) { $que = @($que | ForEach-Object { if ($_ -eq 'EJECUTOR') { 'EJECUTOR SIN IDENTIFICAR' } else { $_ } }) }
        if (-not $que -and ($nLua + $nAim + $nInj) -lt 2) { continue }
        $pbase = if ($que) { 10 } else { 2 }
        $tit = if ($que) { $que -join ' + ' } else { 'revisar' }
        $mem.Add((New-Hallazgo $c.Ini "[$tit] PID $($c.Pid): $($c.Exe) -> $(($hit | Select-Object -First 10) -join ', ')" $pbase $c.Exe.ToLower() 'MEM'))
    }
    Microsoft.PowerShell.Utility\Write-Progress -Activity 'Cheat Fucker - memoria' -Completed
    Microsoft.PowerShell.Utility\Write-Host ("`r" + (' ' * 70) + "`r") -NoNewline
    foreach ($rp in $RobloxProcs) {
        $r = [Memoria]::Buscar([int]$rp.ProcessId, [string[]]$cadLua, 4000)
        if ($null -eq $r) { $sinAcceso += "Roblox ($($rp.ProcessId))"; continue }
        $hit = @($r | ForEach-Object { ($_ -split '\|')[0] })
        $n = @($hit | ForEach-Object { $_.ToLower() } | Select-Object -Unique).Count
        if ($n -ge 5) { $mem.Add((New-Hallazgo $Ahora "[EJECUTOR SIN IDENTIFICAR] PID $($rp.ProcessId): $n funciones de ejecutor en la memoria de Roblox -> $(($hit | Select-Object -First 10) -join ', ')" 10 $null 'MEM')) }
        elseif ($n -ge 3) { $mem.Add((New-Hallazgo $Ahora "Memoria de Roblox PID $($rp.ProcessId) con funciones de ejecutor: $($hit -join ', ')" 6 $null 'MEM')) }
    }
    $mem = Set-Score $mem
    Show-Items $mem
    foreach ($h in $mem) { if ($h) { $Todos.Add($h) } }
    if ($sinAcceso) { Nota "No se pudo leer: $($sinAcceso -join ', ')" }
}

# ---------------------------------------------------------------- 6. USN JOURNAL
if (-not $SinUsn) {
    Seccion 'USN JOURNAL'
    $usn = New-Object System.Collections.Generic.List[object]
    $err = $null
    $recs = [Nativo]::Usn('C:', $corteFt, [ref]$err)
    if ($err) { $usn.Add((New-Hallazgo $null $err $(if ($err -like '*borrado*') { 3 } else { 0 }) $null)) }
    $vistos = @{}; $pf = 0; $ultPf = $null
    $delItems = New-Object System.Collections.Generic.List[object]
    $padreCache = @{}
    $RenombradosNuevos = New-Object System.Collections.Generic.List[object]
    foreach ($r in $recs) {
        $dt = [datetime]::FromFileTimeUtc($r.Ft)
        # Limpieza defensiva: a veces el USN trae caracteres de control o nulos pegados al nombre, que rompen la busqueda exacta
        $nombre = ($r.Name -replace '[\x00-\x1F]', '').Trim()
        if (-not $nombre) { continue }
        $low = $nombre.ToLower()
        $borrado = ($r.Reason -band 0x200) -ne 0
        if ($low.EndsWith('.pf')) { if ($borrado) { $pf++; if (-not $ultPf -or $dt -gt $ultPf) { $ultPf = $dt } }; continue }
        $clave = "$low|$($dt.ToString('yyyyMMddHHmm'))|$borrado"
        if ($vistos[$clave]) { continue }; $vistos[$clave] = $true
        $sosp = (Test-NombreAleatorio ([IO.Path]::GetFileNameWithoutExtension($nombre))) -or ($low -match $reFirmas)
        $esBorrado = ($r.Reason -band 0x200) -ne 0
        $esNombreNuevo = ($r.Reason -band 0x2000) -ne 0
        $ioc = $NombresLoaderIoc -contains $low
        if ($esBorrado) {
            # carpeta donde estaba (si todavia existe); las limpiezas dentro de Roblox son actualizaciones normales
            $padre = $null
            if (($sosp -or $ioc) -and $r.Parent) {
                if (-not $padreCache.ContainsKey($r.Parent)) { $padreCache[$r.Parent] = $null; try { $padreCache[$r.Parent] = [Nativo]::RutaDeFrn('C:', $r.Parent) } catch { } }
                $padre = $padreCache[$r.Parent]
            }
            if ($padre -and $padre -match '\\Roblox\\') { continue }
            $extra = ''
            if ($sosp) { $extra = '  (nombre sospechoso)' } elseif ($ioc) { $extra = '  (nombre de loader conocido)' }
            if ($padre) { $extra += "  [en $padre]" }
            $hz = New-Hallazgo $dt ("BORRADO: $nombre" + $extra) $(if ($sosp) { 4 } elseif ($ioc) { 3 } else { 0 }) $null
            $usn.Add($hz)
            if ($low -match '\.(exe|dll|sys)$') { $delItems.Add([pscustomobject]@{ Dt = $dt; Nombre = $nombre; Low = $low; Sosp = $sosp; Ioc = $ioc; Hz = $hz; Padre = $padre }) }
        }
        elseif ($esNombreNuevo) {
            # Nombre DESPUES de renombrar: el archivo sigue existiendo, lo buscamos y lo confirmamos por hash
            $RenombradosNuevos.Add([pscustomobject]@{ Dt = $dt; Nombre = $nombre; Sosp = $sosp })
        }
        elseif ($sosp) { $usn.Add((New-Hallazgo $dt "nombre ANTERIOR (antes de renombrar): $nombre  (nombre sospechoso)" 2 $null)) }
    }
    # Rutas conocidas de esos nombres (BAM, Amcache, Shimcache, SRUM): dicen de donde se ejecutaron aunque ya esten borrados
    $rutasPorNombre = @{}
    function Add-RutaConocida([string]$ruta, [string]$fuente) {
        if (-not $ruta) { return }
        $k = [IO.Path]::GetFileName($ruta).ToLower()
        if (-not $rutasPorNombre[$k]) { $rutasPorNombre[$k] = New-Object System.Collections.Generic.List[string] }
        $t = "$ruta [$fuente]"
        if (-not $rutasPorNombre[$k].Contains($t)) { $rutasPorNombre[$k].Add($t) }
    }
    foreach ($b in $Bam) { Add-RutaConocida $b.Ruta 'BAM' }
    if ($fuentes) { foreach ($fu in $fuentes) { Add-RutaConocida $fu.Ruta $fu.Fuente } }
    # Limpieza en rafaga: varios ejecutables/DLL borrados en pocos minutos con nombres de loader o aleatorios
    $dels = @($delItems | Sort-Object Dt)
    $i0 = 0
    while ($i0 -lt $dels.Count) {
        $j0 = $i0
        while ($j0 + 1 -lt $dels.Count -and ($dels[$j0 + 1].Dt - $dels[$i0].Dt).TotalMinutes -le 5) { $j0++ }
        $grupo = @($dels[$i0..$j0])
        $nSosp = @($grupo | Where-Object { $_.Sosp -or $_.Ioc }).Count
        $nIoc = @($grupo | Where-Object { $_.Ioc } | ForEach-Object { $_.Low } | Select-Object -Unique).Count
        $nRand = @($grupo | Where-Object { $_.Sosp -and -not $_.Ioc }).Count
        if ($grupo.Count -ge 4 -and $nSosp -ge 2 -and ($nSosp / $grupo.Count) -ge 0.3) {
            $ini = $grupo[0].Dt; $fin = $grupo[$grupo.Count - 1].Dt
            $r1 = Get-Rel $ini; $r2 = Get-Rel $fin
            $dtB = if ($r1.P -ge $r2.P) { $ini } else { $fin }
            $nombresG = (($grupo | Select-Object -First 10 | ForEach-Object { $_.Nombre }) -join ', ')
            $conocidas = @()
            foreach ($mG in ($grupo | Where-Object { $_.Sosp -or $_.Ioc } | Select-Object -First 6)) {
                if ($rutasPorNombre[$mG.Low]) { $conocidas += ($rutasPorNombre[$mG.Low] | Select-Object -First 2) }
            }
            $rutasTxt = if ($conocidas.Count) { " | rutas donde se ejecutaron: " + (($conocidas | Select-Object -Unique) -join ' ; ') } else { '' }
            if ($nIoc -ge 2 -and $nRand -ge 1) {
                $txt = "[PATRON DE LOADER BORRADO] $($grupo.Count) ejecutables/DLL borrados entre $(Fmt $ini) y $(Fmt $fin): $nombresG (nombres de loader conocidos + DLL de nombre aleatorio)$rutasTxt"
                $hzB = New-Hallazgo $dtB $txt 10 $null 'USN'
            } else {
                $txt = "LIMPIEZA en rafaga: $($grupo.Count) ejecutables/DLL borrados entre $(Fmt $ini) y $(Fmt $fin): $nombresG ($nSosp con nombre sospechoso)$rutasTxt"
                $hzB = New-Hallazgo $dtB $txt 7 $null 'ALERTA'
            }
            $usn.Add($hzB)
            foreach ($mG in $grupo) { if ($mG.Hz.Base -lt 4 -and ($mG.Sosp -or $mG.Ioc -or $nSosp -ge 2)) { $mG.Hz.Base = 4 }; $mG.Hz.Texto += '  [parte de una limpieza en rafaga]' }
        }
        $i0 = $j0 + 1
    }
    if ($pf -gt 5) { $usn.Add((New-Hallazgo $ultPf "$pf archivos Prefetch (.pf) borrados: posible limpieza de rastros" 4 $null)) }
    # Para cada nombre NUEVO (tras un renombrado), buscar el archivo actual en carpetas de usuario y confirmarlo por hash
    foreach ($rn in ($RenombradosNuevos | Sort-Object Nombre -Unique)) {
        # Filter primero (rapido); si no encuentra nada, respaldo: listar todo y comparar el nombre exacto a mano
        # (por si -Filter falla con algun caracter raro del nombre que trajo el USN Journal)
        $hallados = @(Get-ChildItem -Path $RutasUsuario -Filter $rn.Nombre -Recurse -Depth 8 -File -ErrorAction SilentlyContinue | Select-Object -First 3)
        if (-not $hallados.Count) {
            $hallados = @(Get-ChildItem -Path $RutasUsuario -Recurse -Depth 8 -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq $rn.Nombre } | Select-Object -First 3)
        }
        if (-not $hallados.Count) {
            $usn.Add((New-Hallazgo $rn.Dt "RENOMBRADO A: $($rn.Nombre) -> no encontre ningun archivo con ese nombre ahora (puede estar fuera de las carpetas revisadas, o haberlo borrado/renombrado de nuevo despues)" $(if ($rn.Sosp) { 3 } else { 0 }) $null))
            continue
        }
        foreach ($h in $hallados) {
            if ((Es-Roblox $h.FullName) -or (En-Confiable $h.FullName)) { continue }
            $f = (Get-Firmas @($h.FullName))[$h.FullName.ToLower()]; if (-not $f) { $f = '?' }
            $r2 = Get-PuntosArchivo $h.FullName $f $true
            $usn.Add((New-Hallazgo $h.LastWriteTimeUtc "RENOMBRADO A: $($rn.Nombre) -> encontrado ahora en: $($h.FullName) -> $($r2.Motivos)" ([math]::Max($r2.Pts, 2)) $h.FullName.ToLower()))
        }
    }
    $usn = Set-Score $usn
    foreach ($x in $usn) { if ($x.Texto -match 'archivos Prefetch|USN Journal') { $x.Tag = 'ALERTA' } }
    Show-Items $usn 25
    foreach ($h in $usn) { if ($h) { $Todos.Add($h) } }
}

# ---------------------------------------------------------------- 4. USB
Seccion 'USB'
$usb = New-Object System.Collections.Generic.List[object]
$G = 'Properties\{83da6326-97a6-4088-9453-a1923f573b29}'
function Read-FtReg($key, $sub) {
    try { $k = $key.OpenSubKey($sub); if ($k) { $d = $k.GetValue(''); if ($d -is [byte[]] -and $d.Length -ge 8) { return [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($d, 0)) } } } catch { }
    $null
}
$raiz = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Enum\USBSTOR')
if ($raiz) {
    foreach ($cls in $raiz.GetSubKeyNames()) {
        $ck = $raiz.OpenSubKey($cls)
        foreach ($inst in $ck.GetSubKeyNames()) {
            $ik = $ck.OpenSubKey($inst)
            $nombre = $ik.GetValue('FriendlyName'); if (-not $nombre) { $nombre = $cls }
            $llegada = Read-FtReg $ik "$G\0066"; $salida = Read-FtReg $ik "$G\0067"
            if ($llegada -and $llegada -ge $Corte) { $usb.Add((New-Hallazgo $llegada "USB '$nombre' conectado" 1 $null)) }
            if ($salida -and $salida -ge $Corte) { $usb.Add((New-Hallazgo $salida "USB '$nombre' DESCONECTADO" 2 $null)) }
        }
    }
}
$setup = Join-Path $env:WINDIR 'INF\setupapi.dev.log'
if (Test-Path $setup) {
    $lin = Get-Content $setup -ReadCount 0
    for ($i = 0; $i -lt $lin.Count; $i++) {
        if ($lin[$i] -match 'Device Install' -and $lin[$i] -match 'USB\\VID|USBSTOR') {
            for ($j = $i + 1; $j -le [math]::Min($i + 3, $lin.Count - 1); $j++) {
                if ($lin[$j] -match 'Section start (\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)') {
                    $dt = ([datetime]"$($Matches[1])-$($Matches[2])-$($Matches[3]) $($Matches[4]):$($Matches[5]):$($Matches[6])").ToUniversalTime()
                    if ($dt -ge $Corte) { $usb.Add((New-Hallazgo $dt ('USB primera instalacion: ' + ($lin[$i] -replace '^.*? - ', '').Trim(' ]')) 1 $null)) }
                    break
                }
            }
        }
    }
}
# --- USB conectados ahora, historial completo y ejecuciones desde unidades externas
$letrasUsb = @()
try {
    $letrasUsb += @(Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' } |
        Get-CimAssociatedInstance -ResultClassName Win32_DiskPartition |
        Get-CimAssociatedInstance -ResultClassName Win32_LogicalDisk | ForEach-Object { $_.DeviceID })
} catch { }
$discos = @(Get-CimInstance Win32_LogicalDisk)
$letrasUsb += @($discos | Where-Object { $_.DriveType -eq 2 } | ForEach-Object { $_.DeviceID })
$letrasUsb = @($letrasUsb | Where-Object { $_ } | Select-Object -Unique)
# Discos internos y de red; todo lo demas se trata como externo o ya desconectado
$fijas = @($discos | Where-Object { $_.DriveType -in 3, 4 -and $letrasUsb -notcontains $_.DeviceID } | ForEach-Object { $_.DeviceID })
if (-not $fijas.Count) { $fijas = @($env:SystemDrive) }
function Es-Externa([string]$p) {
    if ($p -match '^\\Device\\HarddiskVolume') { return $true }
    ($p -match '^([A-Za-z]:)\\') -and ($fijas -notcontains $Matches[1])
}

$ahoraUsb = @(Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' })
Nota ("USB de almacenamiento conectados AHORA: {0} | letras: {1}" -f $ahoraUsb.Count, $(if ($letrasUsb.Count) { $letrasUsb -join ', ' } else { 'ninguna' }))
foreach ($d in $ahoraUsb) { Nota "   [AHORA] $($d.Model)" }

Nota 'Historial de USB registrados en Windows (incluye anteriores al ultimo boot):'
if ($raiz) {
    foreach ($cls in $raiz.GetSubKeyNames()) {
        $ck = $raiz.OpenSubKey($cls)
        foreach ($inst in $ck.GetSubKeyNames()) {
            $ik = $ck.OpenSubKey($inst)
            $nombre = $ik.GetValue('FriendlyName'); if (-not $nombre) { $nombre = $cls }
            $primera = Read-FtReg $ik "$G\0064"; $llegada = Read-FtReg $ik "$G\0066"; $salida = Read-FtReg $ik "$G\0067"
            Nota ("   {0} | primera vez: {1} | ultima conexion: {2} | ultima desconexion: {3}" -f $nombre, (Fmt $primera), (Fmt $llegada), (Fmt $salida))
        }
    }
}

$extArt = New-Object System.Collections.Generic.List[object]
foreach ($c in $Corriendo.Values) { $extArt.Add([pscustomobject]@{ Ruta = $c.Exe; Dt = $c.Ini; Fuente = 'proceso abierto'; Base = 5 }) }
foreach ($b in $Bam) { $extArt.Add([pscustomobject]@{ Ruta = $b.Ruta; Dt = $b.Dt; Fuente = 'BAM'; Base = 3 }) }
foreach ($x in $fx) { $extArt.Add([pscustomobject]@{ Ruta = $x.Ruta; Dt = $x.Dt; Fuente = $x.Fuente; Base = 3 }) }
foreach ($x in $fuentes) { $extArt.Add([pscustomobject]@{ Ruta = $x.Ruta; Dt = $x.Dt; Fuente = $x.Fuente; Base = 3 }) }
# Archivos presentes en los USB conectados (hasta 4 niveles, 300 por unidad)
foreach ($l in $letrasUsb) {
    foreach ($a in @(Get-ChildItem -LiteralPath "$l\" -Recurse -Depth 4 -File | Where-Object { $_.Extension -in '.exe', '.dll', '.sys', '.lua', '.luau' } | Select-Object -First 300)) {
        $extArt.Add([pscustomobject]@{ Ruta = $a.FullName; Dt = $null; Fuente = 'archivo en USB'; Base = 0 })
    }
}
foreach ($g in @($extArt | Where-Object { $_.Ruta -and (Es-Externa $_.Ruta) } | Group-Object { $_.Ruta.ToLower() })) {
    $ruta = $g.Group[0].Ruta
    $dts = @($g.Group | Where-Object { $_.Dt } | ForEach-Object { $_.Dt } | Sort-Object)
    if (-not $IncluirHistorial -and $dts.Count) {
        $dts = @($dts | Where-Object { $_ -ge $Corte })
        if (-not $dts.Count) { continue }
    }
    $base = ($g.Group | Measure-Object Base -Maximum).Maximum
    $extra = ''
    if (Test-Path -LiteralPath $ruta) {
        $firma = (Get-Firmas @($ruta))[$ruta.ToLower()]; if (-not $firma) { $firma = '?' }
        $r = Get-PuntosArchivo $ruta $firma $true
        $base += $r.Pts
        if ($r.Motivos) { $extra = " -> $($r.Motivos)" }
    } else { $extra = ' -> ya no esta disponible (USB retirado o archivo borrado)' }
    if ($base -le 0) { continue }
    # la hora que cae mas cerca de una sesion de Roblox
    $dtU = $dts | Sort-Object { (Get-Rel $_).P } | Select-Object -Last 1
    $fu = (@($g.Group | ForEach-Object { $_.Fuente } | Select-Object -Unique)) -join ' + '
    $usb.Add((New-Hallazgo $dtU "[UNIDAD EXTERNA, revisar] [$fu] $ruta$extra" $base $ruta.ToLower()))
}
$usb = Set-Score $usb
Show-Items $usb
foreach ($h in $usb) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 5. EVENT VIEWER
Seccion 'EVENT VIEWER'
$bootLocal = $BootTime.ToLocalTime()
$ev = New-Object System.Collections.Generic.List[object]
function Corta-Msg([string]$m, [int]$n = 140) { $r = ($m -replace '\s+', ' ').Trim(); if ($r.Length -gt $n) { $r = $r.Substring(0, $n) }; $r }

# Reinicio previo: quien lo pidio (dato de contexto, no puntua)
try {
    $q = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1074 } -MaxEvents 1)
    if ($q.Count -and $q[0].Properties.Count -ge 7) {
        Nota ('Ultimo shutdown/restart pedido: {0} | proceso: {1} | usuario: {2}' -f (Fmt $q[0].TimeCreated.ToUniversalTime()), (Corta-Msg ([string]$q[0].Properties[0].Value) 90), $q[0].Properties[6].Value)
    }
} catch { }

# 1) Eventos directos desde el ultimo boot
$EVENTOS = @(
    @{ T = 'Security log borrado (1102)'; F = @{ LogName = 'Security'; Id = 1102 }; B = 6 },
    @{ T = 'System log borrado (104)'; F = @{ LogName = 'System'; Id = 104 }; B = 6 },
    @{ T = 'Cambio de hora del sistema'; F = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1 }; B = 2 },
    @{ T = 'Apagado sucio / reinicio inesperado'; F = @{ LogName = 'System'; Id = 41, 6008 }; B = 1 },
    @{ T = 'Defender: amenaza detectada / accion tomada'; F = @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117 }; B = 4 },
    @{ T = 'Defender: proteccion en tiempo real DESACTIVADA'; F = @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5001 }; B = 6 }
)
foreach ($e in $EVENTOS) {
    $f = $e.F.Clone(); $f.StartTime = $bootLocal
    foreach ($x in @(Get-WinEvent -FilterHashtable $f)) {
        $h = New-Hallazgo $x.TimeCreated.ToUniversalTime() ("$($e.T) (ID $($x.Id)): " + (Corta-Msg ([string]$x.Message))) $e.B $null
        if ($e.B -ge 4) { $h.Tag = 'ALERTA' }
        $ev.Add($h)
    }
}

# 2) Servicios/drivers instalados (7045): solo drivers .sys o servicios que corren desde carpetas de usuario
foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $bootLocal })) {
    if ($x.Properties.Count -lt 2) { continue }
    $svc = [string]$x.Properties[0].Value
    $ip = [Environment]::ExpandEnvironmentVariables(([string]$x.Properties[1].Value).Trim('"'))
    $ip = ($ip -replace '^\\\?\?\\', '') -replace '^\\SystemRoot', $env:WINDIR
    if ($ip -match '^(.+?\.(sys|exe|dll))') { $ip = $Matches[1] }
    $lowIp = $ip.ToLower()
    $esDrv = $lowIp.EndsWith('.sys')
    $enUsr = (En-Usuario $lowIp) -or ($lowIp -match '\\temp\\|\\appdata\\|\\users\\')
    if (-not ($esDrv -or $enUsr)) { continue }
    $abuso = $false
    foreach ($dn in $DriversAbuso) { if ($lowIp.Contains($dn)) { $abuso = $true; break } }
    $b = 0
    if ($esDrv) { $b += 4 }
    if ($enUsr) { $b += 3 }
    if ($abuso) { $b += 3 }
    $tipoSv = if ($esDrv) { 'driver kernel' } else { 'servicio' }
    $nota = ''
    if ($abuso) { $nota = '  [driver de la lista BYOVD]' }
    $h = New-Hallazgo $x.TimeCreated.ToUniversalTime() "Service install (7045): $tipoSv '$svc' -> $ip$nota" $b $lowIp
    if ($b -ge 5) { $h.Tag = 'ALERTA' }
    $ev.Add($h)
}

# 3) Defender: exclusiones cambiadas (con hora; Get-MpPreference no la da)
foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5007; StartTime = $bootLocal })) {
    $msg = ([string]$x.Message) -replace '\s+', ' '
    if ($msg -notmatch 'Exclusions') { continue }
    $ms = [regex]::Matches($msg, 'Exclusions\\(Paths|Processes|Extensions|IpAddresses)\\(.+?)\s*=\s*0x')
    if (-not $ms.Count) { continue }
    $m = $ms[$ms.Count - 1]
    $valEx = $m.Groups[2].Value
    $b = 4
    if ($m.Groups[1].Value -eq 'Paths' -and $valEx -match 'Downloads|Desktop|Temp|AppData') { $b = 6 }
    $h = New-Hallazgo $x.TimeCreated.ToUniversalTime() "Defender exclusion modificada (5007, $($m.Groups[1].Value)): $valEx" $b $null 'ALERTA'
    $ev.Add($h)
}

# 4) Code Integrity: drivers que Windows se nego a cargar (intento de cargar un driver sin firma / de la blocklist)
foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3023, 3033, 3063, 3064, 3077; StartTime = $bootLocal })) {
    $msg = ([string]$x.Message) -replace '\s+', ' '
    $fp = ''
    if ($msg -match '(\\Device\\HarddiskVolume\d+\\\S+?\.(sys|dll|exe))') { $fp = $Matches[1] }
    $b = 5
    if ($fp -match '\\Users\\|\\Temp\\|\\ProgramData\\') { $b += 2 }
    $h = New-Hallazgo $x.TimeCreated.ToUniversalTime() "CodeIntegrity bloqueo (ID $($x.Id)): $(if ($fp) { $fp } else { Corta-Msg $msg })" $b $null 'ALERTA'
    $ev.Add($h)
}

# 5) Crash de Roblox: el modulo que fallo dice si habia algo inyectado
foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = $bootLocal })) {
    $pr = $x.Properties
    if ($pr.Count -lt 12) { continue }
    if ([string]$pr[0].Value -notmatch 'roblox') { continue }
    $modN = [string]$pr[3].Value
    $modP = [string]$pr[11].Value
    $lowM = $modP.ToLower()
    $b = 0
    $nota = ''
    if ($lowM -and -not $lowM.StartsWith($env:WINDIR.ToLower()) -and -not (Es-Roblox $lowM)) { $b = 7; $nota = '  [modulo fuera de Windows/Roblox: posible DLL inyectada]' }
    $h = New-Hallazgo $x.TimeCreated.ToUniversalTime() "Roblox crash (1000): modulo $modN -> $modP$nota" $b $(if ($b -ge 7) { $lowM } else { $null })
    if ($b -ge 7) { $h.Tag = 'ALERTA' }
    $ev.Add($h)
}
# --- Comandos ejecutados y control remoto
$reCmd = "inject|executor|kdmapper|rundll32|regsvr32|wmic.+process|Win32_Process|\b(irm|iex)\b|Invoke-(Expression|WebRequest|RestMethod)|$reFirmas"
$reEjec = '\.(exe|dll|bat|cmd|ps1|vbs)\b'

# Historial de PowerShell (no guarda hora por linea). Solo se muestran lineas relevantes, no todo el historial
foreach ($u in @(Get-ChildItem "$env:SystemDrive\Users" -Directory)) {
    $hist = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (-not (Test-Path -LiteralPath $hist)) { continue }
    $mod = (Get-Item -LiteralPath $hist -Force).LastWriteTimeUtc
    # historial completo (ultimas 500 lineas) en el detalle; se ocultan lineas que parecen tener contrasenas o claves
    $todo = @(Get-Content -LiteralPath $hist -Tail 500)
    Nota "--- Historial PowerShell de $($u.Name): $($todo.Count) linea(s) ---"
    foreach ($l in $todo) {
        if ($l -match 'passw|contrase|token|secret|api[_-]?key|SecureString') { Nota '   [linea oculta: posible contrasena o clave]' } else { Nota "   $l" }
    }
    foreach ($l in @(Get-Content -LiteralPath $hist -Tail 500 | Where-Object { $_ -match $reCmd -or $_ -match $reEjec } | Select-Object -Last 25)) {
        $b = if ($l -match $reCmd) { 4 } else { 1 }
        $ev.Add((New-Hallazgo $null "[HISTORIAL PowerShell de $($u.Name), sin hora; archivo modificado $(Fmt $mod)] $(Corta-Msg $l 220)" $b $null))
    }
}
# Win+R
$mru = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
foreach ($pr in @($mru.PSObject.Properties | Where-Object { $_.Name -match '^[a-z]$' })) { Nota "Win+R (sin hora): $(Corta-Msg ([string]$pr.Value -replace '\\1$', '') 200)" }

# 4688: procesos creados (solo existe si la auditoria ya estaba activada)
$p4688 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $bootLocal } -MaxEvents 5000)
Nota ("Eventos 4688 leidos: {0} (0 = auditoria de procesos desactivada o registro borrado)" -f $p4688.Count)
$n4688 = 0
foreach ($x in $p4688) {
    if ($x.Properties.Count -lt 9 -or $n4688 -ge 40) { continue }
    $exe = [string]$x.Properties[5].Value; $linea = [string]$x.Properties[8].Value
    $padre = if ($x.Properties.Count -gt 13) { [string]$x.Properties[13].Value } else { '?' }
    $dt = $x.TimeCreated.ToUniversalTime()
    $raro = "$exe $linea" -match $reCmd
    $enJuego = (Get-Rel $dt).P -gt 0 -and ((En-Usuario $exe) -or (Es-Externa $exe)) -and -not (Es-Roblox $exe)
    if (-not ($raro -or $enJuego)) { continue }
    $n4688++
    $ev.Add((New-Hallazgo $dt "[PROCESO 4688] $exe | comando: $(Corta-Msg $linea 200) | padre: $padre" $(if ($raro) { 4 } else { 2 }) $null))
}
# 4104: bloques de PowerShell registrados (se excluye este escaneo)
foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $bootLocal } -MaxEvents 2000 |
        Where-Object { $_.ProcessId -ne $PID -and $_.Properties.Count -gt 2 -and [string]$_.Properties[2].Value -match $reCmd } | Select-Object -First 20)) {
    $ev.Add((New-Hallazgo $x.TimeCreated.ToUniversalTime() "[PowerShell 4104] $(Corta-Msg ([string]$x.Properties[2].Value) 220)" 3 $null))
}

# Control remoto (celular u otra PC): programas abiertos ahora y sesiones de Escritorio remoto
$reRemoto = '^(anydesk|teamviewer|rustdesk|parsecd|sshd|winvnc|vncserver|tvnserver|remoting_host|remoteserverwin|sunshine|splashtop.*|srserver)\.exe$'
foreach ($c in @($cim | Where-Object { $_.Name -match $reRemoto })) {
    $ev.Add((New-Hallazgo $c.CreationDate.ToUniversalTime() "[CONTROL REMOTO abierto] $($c.Name) (PID $($c.ProcessId))" 2 $null))
}
foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 25; StartTime = $bootLocal })) {
    $msg = [string]$x.Message
    if ($msg -match ':\s*(LOCAL|LOCALE)\b') { continue }
    $ev.Add((New-Hallazgo $x.TimeCreated.ToUniversalTime() "[ESCRITORIO REMOTO] $(Corta-Msg $msg 200)" 2 $null))
}
# --- SSH, historial de conexiones de AnyDesk / TeamViewer y Sysmon
$ssh = Get-Service sshd
Nota ("Servidor SSH: {0}" -f $(if ($ssh) { "instalado ($($ssh.Status))" } else { 'no encontrado' }))
foreach ($x in @(Get-WinEvent -FilterHashtable @{ LogName = 'OpenSSH/Operational'; StartTime = $bootLocal } | Where-Object { $_.Message -match 'Accepted' } | Select-Object -First 30)) {
    $dt = $x.TimeCreated.ToUniversalTime()
    $h = New-Hallazgo $dt "[SSH conexion aceptada] $(Corta-Msg ([string]$x.Message) 200)" 4 $null
    if ((Get-Rel $dt).P -gt 0) { $h.Tag = 'ALERTA' }
    $ev.Add($h)
}
# Estos archivos incluyen conexiones anteriores al ultimo boot: se muestran como contexto, con su texto original
$trazas = @("$env:ProgramData\AnyDesk\connection_trace.txt", "$env:ProgramFiles\TeamViewer\Connections_incoming.txt", "${env:ProgramFiles(x86)}\TeamViewer\Connections_incoming.txt")
$trazas += @(Get-ChildItem "$env:SystemDrive\Users" -Directory | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\AnyDesk\connection_trace.txt' })
foreach ($t in $trazas) {
    if (-not (Test-Path -LiteralPath $t)) { continue }
    Nota "--- Conexiones registradas (puede incluir fechas anteriores; revisar zona horaria): $t ---"
    foreach ($l in @(Get-Content -LiteralPath $t -Tail 30 | Where-Object { $_.Trim() })) { Nota "   $($l.Trim())" }
}
# Sysmon (solo si ya estaba instalado)
$sys = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $bootLocal } -MaxEvents 5000)
Nota ("Eventos Sysmon de procesos leidos: {0}" -f $sys.Count)
$nSys = 0
foreach ($x in $sys) {
    if ($x.Properties.Count -le 20 -or $nSys -ge 40) { continue }
    $exe = [string]$x.Properties[4].Value; $linea = [string]$x.Properties[10].Value; $padre = [string]$x.Properties[20].Value
    $dt = $x.TimeCreated.ToUniversalTime()
    $raro = "$exe $linea" -match $reCmd
    $enJuego = (Get-Rel $dt).P -gt 0 -and ((En-Usuario $exe) -or (Es-Externa $exe) -or $padre -match 'sshd|anydesk|teamviewer|rustdesk|wmiprvse') -and -not (Es-Roblox $exe)
    if (-not ($raro -or $enJuego)) { continue }
    $nSys++
    $ev.Add((New-Hallazgo $dt "[PROCESO Sysmon] $exe | comando: $(Corta-Msg $linea 200) | padre: $padre" $(if ($raro) { 4 } else { 2 }) $null))
}
$ev = Set-Score $ev
Show-Items $ev 30
foreach ($h in $ev) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 6. DEFENDER Y ANTI-FORENSE
Seccion 'DEFENDER Y ENTORNO'
$def = New-Object System.Collections.Generic.List[object]

try {
    $pref = Get-MpPreference
    $rutasRaras = 'Downloads', 'Desktop', 'AppData\Local\Temp', 'AppData\Roaming'
    foreach ($ex in @($pref.ExclusionPath)) {
        $esRara = $false
        foreach ($rr in $rutasRaras) { if ($ex -match [regex]::Escape($rr)) { $esRara = $true; break } }
        $def.Add((New-Hallazgo $null "Exclusion de Defender (carpeta): $ex" $(if ($esRara) { 5 } else { 1 }) $ex.ToLower()))
    }
    foreach ($ex in @($pref.ExclusionProcess)) { $def.Add((New-Hallazgo $null "Exclusion de Defender (proceso): $ex" 4 $ex.ToLower())) }
    foreach ($ex in @($pref.ExclusionExtension)) { $def.Add((New-Hallazgo $null "Exclusion de Defender (extension): $ex" 3 $null)) }
} catch { Nota 'No pude leer las exclusiones de Defender (Get-MpPreference).' }

try {
    foreach ($td in @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime.ToUniversalTime() -ge $Corte })) {
        $def.Add((New-Hallazgo $td.InitialDetectionTime.ToUniversalTime() "Defender detecto una amenaza: $($td.ThreatID) en PID $($td.ProcessID) (accion tomada segun Defender: revisar historial completo)" 6 $null))
    }
} catch { Nota 'No pude leer el historial de amenazas de Defender (Get-MpThreatDetection).' }

try {
    $bcd = (bcdedit /enum '{current}' 2>$null) -join "`n"
    if ($bcd -match 'testsigning\s+Yes') { $def.Add((New-Hallazgo $null 'Test Signing Mode ACTIVADO: permite cargar drivers sin firmar (tipico de cheats en modo kernel)' 7 $null)) }
} catch { }
try {
    if ((Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) -and -not (Confirm-SecureBootUEFI)) {
        $def.Add((New-Hallazgo $null 'Secure Boot DESACTIVADO: facilita cargar drivers no firmados' 4 $null))
    }
} catch { }
try {
    $hvci = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name Enabled -ErrorAction Stop
    if ($hvci.Enabled -eq 0) { $def.Add((New-Hallazgo $null 'Memory Integrity (HVCI) DESACTIVADO: menos proteccion contra drivers maliciosos' 3 $null)) }
} catch { }
try {
    $sm = Get-Service SysMain -ErrorAction Stop
    if ($sm.Status -eq 'Stopped' -and $sm.StartType -eq 'Disabled') {
        $def.Add((New-Hallazgo $null 'Servicio SysMain (Prefetch/Superfetch) DESACTIVADO: dificulta reconstruir que se ejecuto antes' 4 $null))
    }
} catch { }

$def = Set-Score $def
foreach ($x in $def) { if ($x.Base -ge 3 -or $x.Texto -match '^Exclusion de Defender') { $x.Tag = 'ALERTA' } }
Show-Items $def
foreach ($h in $def) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- resumen
Seccion 'RESUMEN: lo mas sospechoso (puntaje >= 6)' -Detalle
$top = @($Todos | Where-Object { $_.Score -ge 6 } | Sort-Object Score -Descending | Select-Object -First 12)
if ($top.Count) { $top | ForEach-Object { Write-Linea $_ } } else { Write-Host 'Ningun artefacto con score >= 6.' }

Seccion 'LINEA DE TIEMPO alrededor de Roblox (solo items con algo raro)' -Detalle
$tl = @($Todos | Where-Object { $_.Rel -and $_.Base -gt 0 -and $_.Dt } | Sort-Object Dt | Select-Object -First 50)
if ($tl.Count) {
    foreach ($i in $tl) {
        $t = $i.Texto; if ($t.Length -gt 110) { $t = $t.Substring(0, 110) }
        Write-Host ('{0}  [{1}] {2}' -f (Fmt $i.Dt), (Get-Nivel $i.Score), $t)
        Write-Host "                     -> $($i.Rel)"
    }
} else { Write-Host 'Nada raro alrededor de las sesiones de Roblox.' }

# ---------------------------------------------------------------- VEREDICTO
Seccion 'VEREDICTO' -Detalle
# Prueba fuerte: claves de ejecutor/aimbot/inyector en memoria, hash conocido o regla YARA de ejecutor/aimbot
$otrosNombres = ($cadOtros.Keys | ForEach-Object { [regex]::Escape($_) }) -join '|'
$fuerte = "^\[($otrosNombres|EJECUTOR|AIMBOT|INYECTOR|PATRON DE LOADER BORRADO)|COINCIDE HASH CONOCIDO|YARA.*(Executor_Lua|Aimbot_ESP)|nombre conocido:\s*($otrosNombres)"
$flags = @($Todos | Where-Object { $_.Score -ge 6 } | Sort-Object Score -Descending)
# Solo se excluyen del fuerte las entradas 'archivo reciente' SIN coincidencia de hash (serian solo nombre sospechoso);
# si el archivo esta solo en disco pero el hash coincide con un IOC conocido, igual cuenta como cheat encontrado.
$pruebas = @($flags | Where-Object { $_.Tag -ne 'HERR' -and $_.Tag -ne 'ALERTA' -and $_.Texto -match $fuerte -and ($_.Texto -notmatch '^\[archivo reciente\]' -or $_.Texto -match 'COINCIDE HASH CONOCIDO') })
$n = 0
foreach ($f in $flags) {
    $n++
    $tipo = if ($pruebas -contains $f) { 'CHEAT' } elseif ($f.Tag -eq 'HERR') { 'HERRAMIENTA' } elseif ($f.Tag -eq 'ALERTA') { 'ALERTA' } else { 'FLAG' }
    Write-Host ''
    Write-Host "$n. [$tipo] puntaje $($f.Score)  $(Fmt $f.Dt)"
    Write-Host "  Que:  $($f.Texto)"
    Write-Host "  Path: $(if ($f.Ruta) { $f.Ruta } else { '(sin ruta disponible)' })"
    if ($f.Rel) { Write-Host "  Roblox: $($f.Rel)" }
}
Write-Host ''
Write-Host 'Lectura: ALTO >= 9 | MEDIO 6-8. Score = rareza del artefacto + cercania temporal a Roblox.'
Write-Host 'Cada lead se corrobora a mano (hash, firma, ruta, hora) antes de actuar.'

# Solo cuenta como cheating si se ejecuto en este encendido de la PC y a la vez que Roblox
$boot = $BootTime
$vivos = @($Corriendo.Values | ForEach-Object { $_.Exe })
$filas = @(foreach ($g in ($pruebas | Group-Object { if ($_.Ruta) { $_.Ruta } else { $_.Texto } })) {
    $t = ($g.Group.Texto -join ' ')
    $tp = @()
    if ($t -match 'AIMBOT|Aimbot_ESP') { $tp += 'AIMBOT / ESP' }
    if ($t -match 'INYECTOR') { $tp += 'INYECTOR' }
    if ($t -match 'SIN IDENTIFICAR') { $tp += 'EJECUTOR SIN IDENTIFICAR' }
    elseif ($t -match 'EJECUTOR|Executor_Lua') { $tp += 'EJECUTOR' }
    foreach ($k in $cadOtros.Keys) {
        if ($t -match ('(\[| \+ )' + [regex]::Escape($k) + '( \+ |\])')) { $tp += $k; continue }
        # Hash confirmado, o nombre conocido detectado por BAM/MuiCache/UserAssist/etc.: cualquier fuente que mencione el nombre del ejecutor cuenta
        $kPlano = [regex]::Escape(($k -replace ' ', ''))
        if (($t -match 'COINCIDE HASH CONOCIDO.*' -or $t -match 'nombre conocido:') -and $t -match $kPlano) { $tp += $k }
    }
    if ($t -match 'PATRON DE LOADER') { $tp += 'LOADER BORRADO' }
    if (-not $tp) { $tp += 'LOADER (muestra conocida)' }
    $momentos = @($g.Group | Where-Object { $_.Dt } | ForEach-Object { $_.Dt } | Sort-Object)
    $abierto = ($vivos -contains $g.Name) -or $t -match '^\[(EJECUTOR|AIMBOT|INYECTOR)|\] PID \d+'
    $enRoblox = @($momentos | Where-Object { $d = $_; $d -ge $boot -and @($Ses | Where-Object { $d -ge $_.Ini -and $d -le $_.Fin }).Count })
    # un loader borrado cerca de una sesion de Roblox (dentro del margen) cuenta como usado con Roblox
    $cerca = @($g.Group | Where-Object { $_.Texto -match 'PATRON DE LOADER' -and $_.Rel }).Count -gt 0
    $ok = $enRoblox.Count -gt 0 -or $cerca -or ($abierto -and $RobloxProcs.Count -gt 0)
    $hora = if ($enRoblox.Count) { $enRoblox[-1] } elseif ($momentos.Count) { $momentos[-1] } else { $null }
    # Si TODAS las apariciones son solo "archivo en disco" (sin BAM/EN VIVO/USN que confirme que se ejecuto)
    $soloDescargado = @($g.Group | Where-Object { $_.Texto -notmatch '^\[archivo reciente\]' }).Count -eq 0
    [pscustomobject]@{ Ok = $ok; SoloDescargado = $soloDescargado; Tipo = ($tp -join ' + '); Path = $g.Name; Hora = $(if ($hora) { Fmt $hora } else { 'desconocida' }) }
})
$confirmadas = @($filas | Where-Object { $_.Ok })
$fuera = @($filas | Where-Object { -not $_.Ok })

# Herramientas (System Informer, Cheat Engine, inyectores...) agrupadas por nombre
$hf = @($Todos | Where-Object { $_.Tag -eq 'HERR' -and $_.Score -ge 3 })
$filasH = @(foreach ($g in ($hf | Group-Object Etq)) {
    $mejor = $g.Group | Sort-Object Score -Descending | Select-Object -First 1
    $abiertoH = @($g.Group | Where-Object { $_.Texto -match 'ABIERTO ahora' }).Count -gt 0
    $conRoblox = (@($g.Group | Where-Object { $_.Rel }).Count -gt 0) -or ($abiertoH -and $RobloxProcs.Count -gt 0)
    $ult = $g.Group | Where-Object { $_.Dt } | Sort-Object Dt | Select-Object -Last 1
    [pscustomobject]@{
        Ok = $conRoblox; Tipo = $g.Name; Score = $mejor.Score; N = $g.Count
        Hora = $(if ($ult) { Fmt $ult.Dt } else { 'sin fecha' })
        Detalle = ($mejor.Texto -replace '^\[HERRAMIENTA\] ', '')
        Rel = $mejor.Rel
    }
})
$filasH = @($filasH | Sort-Object @{ Expression = 'Ok'; Descending = $true }, @{ Expression = 'Score'; Descending = $true })
$herrOk = @($filasH | Where-Object { $_.Ok })
$alertas = @($Todos | Where-Object { $_.Tag -eq 'ALERTA' } | Sort-Object Score -Descending)
$sospechas = @($flags | Where-Object { $_.Tag -ne 'HERR' -and $_.Tag -ne 'ALERTA' -and ($pruebas -notcontains $_) })

if ($confirmadas.Count) { $titulo = 'Indicios fuertes de cheat: revisar'; $color = '#FF4D5E'; $sub = 'Ejecucion de cheat dentro de una sesion de Roblox (Instance)' }
elseif (@($fuera | Where-Object { -not $_.SoloDescargado }).Count) { $titulo = 'Cheats Outstance'; $color = '#FFC44D'; $sub = 'Rastros de cheat desde el ultimo boot, pero ninguno cae dentro de una sesion de Roblox' }
elseif ($fuera.Count) { $titulo = 'Cheats en disco'; $color = '#FFC44D'; $sub = 'Archivos de cheat presentes; sin BAM/Prefetch/proceso que pruebe ejecucion' }
elseif ($herrOk.Count) { $titulo = 'Herramientas sospechosas'; $color = '#FF9F4D'; $sub = 'Herramienta de memoria/inyeccion activa durante una sesion de Roblox' }
elseif ($filasH.Count) { $titulo = 'Herramientas encontradas'; $color = '#FFD84D'; $sub = 'Herramientas de memoria/inyeccion en la PC; sin prueba de uso contra Roblox' }
elseif ($alertas.Count) { $titulo = 'Alertas en el sistema'; $color = '#FFB84D'; $sub = "$($alertas.Count) alerta(s) de integridad: logs, Defender, drivers o entorno. Sin cheat identificado" }
else { $titulo = 'Todo limpio'; $color = '#4DE38A'; $sub = 'Sin rastros desde el ultimo boot' }
if ($Bloqueados.Count) { $sub = ("$sub  |  $($Bloqueados.Count) archivo(s) bloqueados por el antivirus: revisar").Trim(' |') }

Microsoft.PowerShell.Utility\Write-Host ('  [' + (([string][char]0x2588) * 20) + ']  100%  listo') -ForegroundColor DarkMagenta
$ccon = @{ '#FFB84D' = 'DarkYellow'; '#FF4D5E' = 'Red'; '#FFC44D' = 'Yellow'; '#FF9F4D' = 'DarkYellow'; '#FFD84D' = 'Yellow'; '#4DE38A' = 'Green' }
Show ''
Show ('  ' + ([string][char]0x2500 * 72)) 'DarkMagenta'
Show "  >>> $titulo" $ccon[$color]
Show "      $sub" 'DarkGray'
Show ''
foreach ($f in $filas) {
    $est = if ($f.Ok) { 'ROBLOX INSTANCE' } elseif ($f.SoloDescargado) { 'EN DISCO, sin evidencia de ejecucion' } else { 'ROBLOX OUTSTANCE' }
    $cuando = if ($f.SoloDescargado -and -not $f.Ok) { 'en disco' } else { 'ejecutado' }
    Show "  [$($f.Tipo)] [$est] $($cuando): $($f.Hora)  $($f.Path)" 'Yellow'
}
foreach ($f in $filasH) {
    $est = if ($f.Ok) { 'ROBLOX INSTANCE' } else { 'presente' }
    Show "  [HERRAMIENTA] $($f.Tipo) [$est] $($f.N) rastro(s), ultimo: $($f.Hora)" 'DarkYellow'
}
foreach ($a in ($alertas | Select-Object -First 15)) {
    $tx = $a.Texto; if ($tx.Length -gt 150) { $tx = $tx.Substring(0, 150) + '...' }
    Show "  [ALERTA] $tx" 'DarkYellow'
}
if ($alertas.Count -gt 15) { Show "  ... y $($alertas.Count - 15) alertas mas (en la ventana, en el detalle)" 'DarkGray' }
foreach ($x in $Bloqueados.Keys) { Show "  [!] Bloqueado por el antivirus, no se pudo analizar: $x" 'DarkYellow' }
Show ''
Show ("  Scan time: {0:N0}s  |  Full detail: results window" -f $sw.Elapsed.TotalSeconds) 'DarkGray'

# texto para "Copiar resumen"
$resumenTxt = "CHEAT FUCKER - $titulo`r`n$sub`r`nScan: $(Fmt (Get-Date)) | Boot time: $(Fmt $boot)`r`n$script:RobloxResumen`r`n"
foreach ($f in $filas) {
    $estT = if ($f.Ok) { 'ROBLOX INSTANCE' } elseif ($f.SoloDescargado) { 'EN DISCO, sin ejecutar' } else { 'ROBLOX OUTSTANCE' }
    $resumenTxt += "[$($f.Tipo)] $estT | $($f.Hora) | $($f.Path)`r`n"
}
foreach ($f in $filasH) { $resumenTxt += "[HERRAMIENTA] $($f.Tipo) | $($f.N) rastro(s) | ultimo: $($f.Hora)`r`n" }
foreach ($a in $alertas) { $resumenTxt += "[ALERTA] $($a.Texto)`r`n" }

# detalle completo (para "Copiar detalle completo"): todo lo que antes iba al .txt
$sbD = New-Object System.Text.StringBuilder
[void]$sbD.AppendLine($resumenTxt)
foreach ($sec in $script:SecOrden) {
    [void]$sbD.AppendLine("== $sec")
    foreach ($nt in @($script:Notas | Where-Object { $_.Sec -eq $sec })) { [void]$sbD.AppendLine("   ($($nt.Texto))") }
    foreach ($i in @($Todos | Where-Object { $_.Sec -eq $sec } | Sort-Object Score -Descending)) {
        [void]$sbD.AppendLine(('   [{0} {1}] {2} {3}' -f (Get-Nivel $i.Score), $i.Score, (Fmt $i.Dt), $i.Texto))
        if ($i.Rel -and $i.Base -gt 0) { [void]$sbD.AppendLine("       -> $($i.Rel)") }
    }
}
$detalleTxt = $sbD.ToString()

# ---------------- ventana de resultado
try {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase -ErrorAction Stop
    $bc = New-Object Windows.Media.BrushConverter
    function Br([string]$h) { $bc.ConvertFromString($h) }
    function Tx($t, $tam, $col, [bool]$neg = $false, [string]$fam = '') {
        $x = New-Object Windows.Controls.TextBlock
        $x.Text = [string]$t; $x.FontSize = $tam; $x.Foreground = (Br $col); $x.TextWrapping = 'Wrap'
        if ($neg) { $x.FontWeight = [Windows.FontWeights]::Bold }
        if ($fam) { $x.FontFamily = New-Object Windows.Media.FontFamily($fam) }
        $x
    }
    function Sombra($col, $blur, $op) {
        New-Object Windows.Media.Effects.DropShadowEffect -Property @{ Color = (Br $col).Color; BlurRadius = $blur; ShadowDepth = 2; Opacity = $op }
    }
    function Chip($t, $fg, $bg) {
        $b = New-Object Windows.Controls.Border
        $b.Background = (Br $bg); $b.CornerRadius = [Windows.CornerRadius]::new(6)
        $b.Padding = [Windows.Thickness]::new(9, 3, 9, 3); $b.Margin = [Windows.Thickness]::new(0, 0, 8, 6)
        $b.Child = (Tx $t 11 $fg $true)
        $b
    }
    function Tarjeta($acento, $chips, $titulo, $lineas) {
        $b = New-Object Windows.Controls.Border
        $b.Background = (Br '#161826'); $b.CornerRadius = [Windows.CornerRadius]::new(12)
        $b.Padding = [Windows.Thickness]::new(18, 14, 18, 12); $b.Margin = [Windows.Thickness]::new(0, 0, 0, 12)
        $b.BorderThickness = [Windows.Thickness]::new(4, 0, 0, 0); $b.BorderBrush = (Br $acento)
        $b.Effect = Sombra '#000000' 10 0.28
        $sp = New-Object Windows.Controls.StackPanel
        $wp = New-Object Windows.Controls.WrapPanel
        foreach ($c in $chips) { [void]$wp.Children.Add((Chip $c[0] $c[1] $c[2])) }
        [void]$sp.Children.Add($wp)
        if ($titulo) { [void]$sp.Children.Add((Tx $titulo 15 '#FFFFFF' $true)) }
        foreach ($l in $lineas) {
            $t = Tx $l[0] 12.5 $l[1] $false $l[2]
            $t.Margin = [Windows.Thickness]::new(0, 4, 0, 0); [void]$sp.Children.Add($t)
        }
        $b.Child = $sp
        $b
    }
    function Titulo-UI($t, $icono = '') {
        $sp = New-Object Windows.Controls.StackPanel; $sp.Orientation = 'Horizontal'; $sp.Margin = [Windows.Thickness]::new(2, 22, 0, 10)
        if ($icono) { $ic = Tx $icono 13 '#8B8FA8'; $ic.Margin = [Windows.Thickness]::new(0, 0, 7, 0); [void]$sp.Children.Add($ic) }
        [void]$sp.Children.Add((Tx $t 11.5 '#8B8FA8' $true))
        $sp
    }
    function Stat($num, $lbl, $col, $icono = '') {
        $b = New-Object Windows.Controls.Border
        $b.Background = (Br '#161826'); $b.CornerRadius = [Windows.CornerRadius]::new(12)
        $b.Padding = [Windows.Thickness]::new(8, 12, 8, 10); $b.Margin = [Windows.Thickness]::new(4, 0, 4, 0)
        $b.Effect = Sombra '#000000' 10 0.25
        $sp = New-Object Windows.Controls.StackPanel
        if ($icono) { $ic = Tx $icono 16 $col; $ic.TextAlignment = 'Center'; $ic.Margin = [Windows.Thickness]::new(0, 0, 0, 2); [void]$sp.Children.Add($ic) }
        $a = Tx $num 28 $col $true; $a.TextAlignment = 'Center'
        $z = Tx $lbl 11 '#8B8FA8'; $z.TextAlignment = 'Center'
        [void]$sp.Children.Add($a); [void]$sp.Children.Add($z); $b.Child = $sp
        $b
    }

    $win = [Windows.Markup.XamlReader]::Parse(@'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Cheat Fucker" Width="980" Height="780" MinWidth="720" MinHeight="520" WindowState="Maximized"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" Foreground="White">
  <Window.Background>
    <LinearGradientBrush StartPoint="0,0" EndPoint="0,1">
      <GradientStop Color="#120A1A" Offset="0"/>
      <GradientStop Color="#07070A" Offset="0.35"/>
      <GradientStop Color="#030304" Offset="1"/>
    </LinearGradientBrush>
  </Window.Background>
  <Window.Resources>
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="Background" Value="#7C4DFF"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Padding" Value="22,10"/>
      <Setter Property="Margin" Value="6,0"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="{TemplateBinding Background}" CornerRadius="10" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.82"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.65"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>
    <StackPanel Grid.Row="0" Margin="32,24,32,12">
      <TextBlock Text="CHEAT FUCKER" FontSize="26" FontWeight="Black" HorizontalAlignment="Center">
        <TextBlock.Foreground>
          <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
            <GradientStop Color="#B28CFF" Offset="0"/><GradientStop Color="#4DE3FF" Offset="1"/>
          </LinearGradientBrush>
        </TextBlock.Foreground>
      </TextBlock>
      <TextBlock x:Name="Info" FontSize="11.5" Foreground="#6E7391" HorizontalAlignment="Center" Margin="0,4,0,0"/>
    </StackPanel>
    <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto">
      <StackPanel x:Name="Panel" Margin="32,4,32,18">
        <Border x:Name="Banner" CornerRadius="18" Padding="22,24" Background="#14151F" BorderThickness="2">
          <StackPanel>
            <TextBlock x:Name="TitleTxt" FontSize="38" FontWeight="Black" TextAlignment="Center" TextWrapping="Wrap"/>
            <TextBlock x:Name="SubTxt" FontSize="13.5" Foreground="#9BA0BC" TextAlignment="Center" TextWrapping="Wrap" Margin="0,8,0,0"/>
          </StackPanel>
        </Border>
        <Grid x:Name="Stats" Margin="-4,16,-4,0"/>
      </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="2" Background="#0E0F18" BorderBrush="#222436" BorderThickness="0,1,0,0" Padding="16">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Center">
        <Button x:Name="BtnAll" Content="Copiar detalle completo" Style="{StaticResource Btn}"/>
        <Button x:Name="BtnCopy" Content="Copiar resumen" Style="{StaticResource Btn}" Background="#2A2D45"/>
        <Button x:Name="BtnCerrar" Content="Cerrar" Style="{StaticResource Btn}" Background="#2A2D45"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
'@)
    $panel = $win.FindName('Panel'); $ban = $win.FindName('Banner'); $stats = $win.FindName('Stats')
    $avisoBoot = if (([datetime]::UtcNow - $boot).TotalMinutes -le 20) { '  (!) recent' } else { '' }
    $win.FindName('Info').Text = "by fflagsmade   |   Scan: $(Fmt (Get-Date))   |   Boot time: $(Fmt $boot)$avisoBoot   |   $script:RobloxResumen   |   Scan time: $([int]$sw.Elapsed.TotalSeconds)s"
    $iconoVeredicto = if ($color -eq '#FF4D5E') { [Char]::ConvertFromUtf32(0x1F534) } elseif ($color -eq '#4DE38A') { [Char]::ConvertFromUtf32(0x1F7E2) } else { [Char]::ConvertFromUtf32(0x1F7E0) }
    $tt = $win.FindName('TitleTxt'); $tt.Text = "$iconoVeredicto  $titulo"; $tt.Foreground = (Br $color)
    $win.FindName('SubTxt').Text = $sub
    $ban.BorderBrush = (Br $color)
    $ban.Effect = New-Object Windows.Media.Effects.DropShadowEffect -Property @{
        Color = [Windows.Media.ColorConverter]::ConvertFromString($color); BlurRadius = 38; ShadowDepth = 0; Opacity = 0.45 }

    # contadores
    $cols = @(
        @($filas.Count, 'CHEATS', '#FF4D5E', [Char]::ConvertFromUtf32(0x1F480)),
        @($filasH.Count, 'HERRAMIENTAS', '#FF9F4D', [Char]::ConvertFromUtf32(0x1F6E0)),
        @($alertas.Count, 'ALERTAS', '#FFB84D', [string][char]0x26A0),
        @($sospechas.Count, 'FLAGS', '#FFD84D', [Char]::ConvertFromUtf32(0x1F6A9)),
        @($Ses.Count, 'SESIONES ROBLOX', '#4DE3FF', [Char]::ConvertFromUtf32(0x1F3AE))
    )
    for ($i = 0; $i -lt 5; $i++) {
        $stats.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition))
        $s = Stat $cols[$i][0] $cols[$i][1] $cols[$i][2] $cols[$i][3]
        [Windows.Controls.Grid]::SetColumn($s, $i); [void]$stats.Children.Add($s)
    }

    # ---- tarjeta de estado: Roblox (PID / uptime) y ultimo boot
    function Dato($lbl, $val, $col) {
        $b = New-Object Windows.Controls.Border
        $b.Background = (Br '#161826'); $b.CornerRadius = [Windows.CornerRadius]::new(12)
        $b.Padding = [Windows.Thickness]::new(14, 10, 14, 10); $b.Margin = [Windows.Thickness]::new(4, 0, 4, 0)
        $sp = New-Object Windows.Controls.StackPanel
        $z = Tx $lbl 10 '#8B8FA8' $true
        $a = Tx $val 14 $col $true
        $a.Margin = [Windows.Thickness]::new(0, 3, 0, 0)
        [void]$sp.Children.Add($z); [void]$sp.Children.Add($a); $b.Child = $sp
        $b
    }
    $ri = $script:RbInfo
    $horaBoot = (Fmt $boot).Substring(11, 5)
    $colBoot = if ($ri.MinBoot -le 20) { '#FFC44D' } else { '#4DE3FF' }
    if ($ri.Abierto) {
        $d0 = Dato 'ROBLOX' ("OPEN  |  PID {0}" -f $ri.Pid) '#4DE38A'
        $d1 = Dato 'UPTIME' ("{0}  (since {1})" -f (Fmt-Dur $ri.Min), (Fmt $ri.Ini).Substring(11, 5)) '#FFFFFF'
        $d2 = Dato 'LAUNCHED BY' $ri.Padre '#FFFFFF'
    } else {
        $d0 = Dato 'ROBLOX' 'CLOSED' '#FFB84D'
        $d1 = Dato 'LAST SESSION' $(if ($ri.UltFin) { 'ended ' + (Fmt-Dur ([int]($Ahora - $ri.UltFin).TotalMinutes)) + ' ago' } else { 'none since boot' }) '#FFFFFF'
        $d2 = Dato 'SESSIONS' ("{0} since boot" -f $Ses.Count) '#FFFFFF'
    }
    $d3 = Dato 'BOOT TIME' ("{0}  |  {1} ago" -f $horaBoot, (Fmt-Dur $ri.MinBoot)) $colBoot
    $gridE = New-Object Windows.Controls.Grid
    $gridE.Margin = [Windows.Thickness]::new(0, 14, 0, 0)
    $ixE = 0
    foreach ($dd in @($d0, $d1, $d2, $d3)) {
        $gridE.ColumnDefinitions.Add((New-Object Windows.Controls.ColumnDefinition))
        [Windows.Controls.Grid]::SetColumn($dd, $ixE); [void]$gridE.Children.Add($dd); $ixE++
    }
    [void]$panel.Children.Add($gridE)

    # evidencia
    if ($filas.Count) {
        [void]$panel.Children.Add((Titulo-UI 'CHEAT EXECUTION' ([Char]::ConvertFromUtf32(0x1F480))))
        foreach ($f in ($filas | Sort-Object @{ Expression = 'Ok'; Descending = $true })) {
            $chipEstado = if ($f.Ok) { @('ROBLOX INSTANCE', '#FFFFFF', '#E0364A') } elseif ($f.SoloDescargado) { @('SOLO EN DISCO', '#FFFFFF', '#8A6D1F') } else { @('ROBLOX OUTSTANCE', '#C9CCDD', '#2A2D45') }
            $chips = @(@($f.Tipo, '#FFFFFF', '#B02A3E'), $chipEstado)
            $lblHora = if ($f.SoloDescargado -and -not $f.Ok) { "Visto en disco: $($f.Hora)" } else { "Ultima ejecucion: $($f.Hora)" }
            $colAcento = if ($f.Ok) { '#FF4D5E' } elseif ($f.SoloDescargado) { '#D9A72C' } else { '#666A80' }
            [void]$panel.Children.Add((Tarjeta $colAcento $chips $null @(@($lblHora, '#B9A6FF', ''), @($f.Path, '#C9CCDD', 'Consolas'))))
        }
    }
    # herramientas
    if ($filasH.Count) {
        [void]$panel.Children.Add((Titulo-UI 'HERRAMIENTAS DE MEMORIA / INYECCION' ([Char]::ConvertFromUtf32(0x1F6E0))))
        foreach ($f in $filasH) {
            $chips = @(@('HERRAMIENTA', '#FFFFFF', '#7C4DFF'), $(if ($f.Ok) { @('ROBLOX INSTANCE', '#FFFFFF', '#D9722C') } else { @('PRESENTE', '#C9CCDD', '#2A2D45') }))
            $det = $f.Detalle; if ($det.Length -gt 200) { $det = $det.Substring(0, 200) + '...' }
            $lin = @(@("$($f.N) rastro(s)  |  ultimo: $($f.Hora)", '#B9A6FF', ''), @($det, '#C9CCDD', 'Consolas'))
            if ($f.Rel) { $lin += , @($f.Rel, '#FFC44D', '') }
            [void]$panel.Children.Add((Tarjeta $(if ($f.Ok) { '#FF9F4D' } else { '#666A80' }) $chips $f.Tipo $lin))
        }
    }
    # alertas del sistema
    if ($alertas.Count) {
        [void]$panel.Children.Add((Titulo-UI 'ALERTAS DEL SISTEMA' ([string][char]0x26A0)))
        foreach ($f in ($alertas | Select-Object -First 12)) {
            $chips = @(@('ALERTA', '#FFFFFF', '#B8651B'), @("puntaje $($f.Score)", '#C9CCDD', '#2A2D45'))
            $det = $f.Texto; if ($det.Length -gt 260) { $det = $det.Substring(0, 260) + '...' }
            $lin = @(, @($det, '#E2E4F0', ''))
            if ($f.Dt) { $lin += , @("Cuando: $(Fmt $f.Dt)", '#B9A6FF', '') }
            if ($f.Rel) { $lin += , @($f.Rel, '#FFC44D', '') }
            [void]$panel.Children.Add((Tarjeta '#FF9F4D' $chips $null $lin))
        }
        if ($alertas.Count -gt 12) { [void]$panel.Children.Add((Tx "... y $($alertas.Count - 12) alertas mas en el detalle de abajo" 12 '#6E7391')) }
    }
    # sospechas
    if ($sospechas.Count) {
        [void]$panel.Children.Add((Titulo-UI 'OTROS FLAGS (puntaje >= 6)' ([Char]::ConvertFromUtf32(0x1F6A9))))
        foreach ($f in ($sospechas | Select-Object -First 8)) {
            $nv = Get-Nivel $f.Score
            $chips = @(@($nv, '#FFFFFF', $(if ($nv -eq 'ALTO') { '#B02A3E' } else { '#9A7B1F' })), @("puntaje $($f.Score)", '#C9CCDD', '#2A2D45'))
            $det = $f.Texto; if ($det.Length -gt 260) { $det = $det.Substring(0, 260) + '...' }
            $lin = @(, @($det, '#C9CCDD', ''))
            if ($f.Rel) { $lin += , @($f.Rel, '#FFC44D', '') }
            [void]$panel.Children.Add((Tarjeta '#FFD84D' $chips $null $lin))
        }
        if ($sospechas.Count -gt 8) { [void]$panel.Children.Add((Tx "... y $($sospechas.Count - 8) mas en el reporte" 12 '#6E7391')) }
    }
    # detalle completo por seccion (reemplaza al reporte .txt): tocas una seccion y se abre
    [void]$panel.Children.Add((Titulo-UI 'DETALLE COMPLETO POR SECCION  (toca una seccion para abrirla)' ([Char]::ConvertFromUtf32(0x1F4CB))))
    $pt = [string][char]0xB7
    $sevMap = @{}
    foreach ($sec in $script:SecOrden) {
        $itemsSec = @($Todos | Where-Object { $_.Sec -eq $sec })
        $sevMap[$sec] = @{ Alto = @($itemsSec | Where-Object { $_.Score -ge 9 }).Count; Medio = @($itemsSec | Where-Object { $_.Score -ge 6 -and $_.Score -lt 9 }).Count }
    }
    # mas grave arriba: secciones con hallazgos ALTO primero, luego MEDIO, en vez del orden fijo de ejecucion
    $secOrdenadas = $script:SecOrden | Sort-Object -Property @{Expression = { $sevMap[$_].Alto } ; Descending = $true }, @{Expression = { $sevMap[$_].Medio } ; Descending = $true }
    foreach ($sec in $secOrdenadas) {
        $items = @($Todos | Where-Object { $_.Sec -eq $sec } | Sort-Object Score -Descending)
        $notas = @($script:Notas | Where-Object { $_.Sec -eq $sec })
        $nAlto = @($items | Where-Object { $_.Score -ge 9 }).Count
        $nMedio = @($items | Where-Object { $_.Score -ge 6 -and $_.Score -lt 9 }).Count
        $colS = if ($nAlto) { '#FF4D5E' } elseif ($nMedio) { '#FFC44D' } elseif ($items.Count) { '#8B8FA8' } else { '#4DE38A' }
        $resS = if ($items.Count) { "$($items.Count) hallazgo(s)  $pt  ALTO $nAlto  $pt  MEDIO $nMedio" } else { 'limpio' }

        $cuerpo = New-Object Windows.Controls.StackPanel
        $cuerpo.Visibility = 'Collapsed'; $cuerpo.Margin = [Windows.Thickness]::new(10, 0, 0, 12)
        foreach ($nt in $notas) {
            $tn = Tx $nt.Texto 12 '#8B8FA8'; $tn.Margin = [Windows.Thickness]::new(2, 0, 0, 5); [void]$cuerpo.Children.Add($tn)
        }
        foreach ($i in ($items | Select-Object -First 60)) {
            $nv = Get-Nivel $i.Score
            $cn = if ($nv -eq 'ALTO') { '#FF4D5E' } elseif ($nv -eq 'MEDIO') { '#FFC44D' } else { '#7A7F99' }
            $fila = New-Object Windows.Controls.Border
            $fila.Background = (Br '#12131D'); $fila.CornerRadius = [Windows.CornerRadius]::new(8)
            $fila.Padding = [Windows.Thickness]::new(12, 8, 12, 8); $fila.Margin = [Windows.Thickness]::new(0, 0, 0, 6)
            $fila.BorderThickness = [Windows.Thickness]::new(3, 0, 0, 0); $fila.BorderBrush = (Br $cn)
            $spf = New-Object Windows.Controls.StackPanel
            $cab = "$nv  $pt  puntaje $($i.Score)"; if ($i.Dt) { $cab += "  $pt  $(Fmt $i.Dt)" }
            [void]$spf.Children.Add((Tx $cab 11 $cn $true))
            $tt2 = Tx $i.Texto 12 '#D7DAEA'; $tt2.Margin = [Windows.Thickness]::new(0, 2, 0, 0); [void]$spf.Children.Add($tt2)
            if ($i.Rel -and $i.Base -gt 0) { $tr = Tx "-> $($i.Rel)" 11.5 '#FFC44D'; $tr.Margin = [Windows.Thickness]::new(0, 2, 0, 0); [void]$spf.Children.Add($tr) }
            $fila.Child = $spf; [void]$cuerpo.Children.Add($fila)
        }
        if ($items.Count -gt 60) { [void]$cuerpo.Children.Add((Tx "... y $($items.Count - 60) mas (usa 'Copiar detalle completo')" 11.5 '#6E7391')) }

        $cab = New-Object Windows.Controls.Border
        $cab.Background = (Br '#161826'); $cab.CornerRadius = [Windows.CornerRadius]::new(10)
        $cab.Padding = [Windows.Thickness]::new(14, 10, 14, 10); $cab.Margin = [Windows.Thickness]::new(0, 0, 0, 8)
        $cab.Cursor = [Windows.Input.Cursors]::Hand
        $fl = Tx ([string][char]0x25B8) 13 '#8B8FA8' $true; $fl.Margin = [Windows.Thickness]::new(0, 0, 10, 0)
        $hp = New-Object Windows.Controls.StackPanel; $hp.Orientation = 'Horizontal'
        $tS = Tx $sec 13 '#FFFFFF' $true; $tS.Margin = [Windows.Thickness]::new(0, 0, 14, 0)
        [void]$hp.Children.Add($fl); [void]$hp.Children.Add($tS); [void]$hp.Children.Add((Tx $resS 12 $colS))
        $cab.Child = $hp
        $cab.Tag = [pscustomobject]@{ Cuerpo = $cuerpo; Flecha = $fl }
        $cab.Add_MouseLeftButtonUp({
            param($s, $e)
            $t = $s.Tag
            if ($t.Cuerpo.Visibility -eq 'Visible') { $t.Cuerpo.Visibility = 'Collapsed'; $t.Flecha.Text = [string][char]0x25B8 }
            else { $t.Cuerpo.Visibility = 'Visible'; $t.Flecha.Text = [string][char]0x25BE }
        })
        [void]$panel.Children.Add($cab); [void]$panel.Children.Add($cuerpo)
    }

    if ($Bloqueados.Count) {
        $t = Tx ("Bloqueado por el antivirus (no se pudo analizar): " + (($Bloqueados.Keys | Select-Object -First 5) -join '  |  ')) 12 '#FFC44D'
        $t.Margin = [Windows.Thickness]::new(0, 10, 0, 0); [void]$panel.Children.Add($t)
    }
    if (-not $filas.Count -and -not $filasH.Count -and -not $sospechas.Count -and -not $alertas.Count) {
        $t = Tx 'Sin hallazgos desde el ultimo boot. Si Roblox estaba cerrado, la correlacion temporal solo usa logs y BAM.' 13 '#8B8FA8'
        $t.Margin = [Windows.Thickness]::new(0, 20, 0, 0); $t.TextAlignment = 'Center'; [void]$panel.Children.Add($t)
    }
    $t = Tx 'Es evidencia para revisar a mano, no una sentencia: puede haber falsos positivos.' 11 '#4F536E'
    $t.Margin = [Windows.Thickness]::new(0, 22, 0, 0); $t.TextAlignment = 'Center'; [void]$panel.Children.Add($t)

    $win.FindName('BtnAll').Add_Click({ try { [Windows.Clipboard]::SetText($detalleTxt) } catch { } }.GetNewClosure())
    $win.FindName('BtnCopy').Add_Click({ try { [Windows.Clipboard]::SetText($resumenTxt) } catch { } }.GetNewClosure())
    $win.FindName('BtnCerrar').Add_Click({ $win.Close() }.GetNewClosure())
    [void]$win.ShowDialog()
}
catch {
    Avisar "No se pudo mostrar la ventana de resultado:`n$($_.Exception.Message)"
}
