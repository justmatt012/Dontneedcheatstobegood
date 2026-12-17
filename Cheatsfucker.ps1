<#
.SYNOPSIS
  Escáner de ejecutores/inyectores (Matcha, Potassium, etc.) para Windows, en PowerShell puro.
  Detecta por comportamiento y evidencia forense, y lo CORRELACIONA con las sesiones de Roblox
  (lo que pasó antes / durante / después de abrir Roblox sube de puntaje).

.DESCRIPTION
  Revisa: overlays ESP, procesos sin firma / nombre aleatorio, DLLs ajenas en Roblox,
  ejecutados recientemente (BAM, incluso si ya borraron el archivo), USN Journal (exes borrados),
  USB conectados/desconectados, Event Viewer (logs borrados, exclusiones de Defender, drivers...).
  YARA es opcional (necesita yara64.exe).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Scan-Cheats.ps1
  powershell -ExecutionPolicy Bypass -File .\Scan-Cheats.ps1 -Horas 12 -Margen 20 -YaraExe C:\tools\yara64.exe

.NOTES
  Ejecutar como ADMINISTRADOR, idealmente con Roblox abierto o recién cerrado.
  Solo escanea TU PC. Si es para revisar a otra persona, que sea con su consentimiento.
#>
param(
    [int]$Horas = 24,
    [int]$Margen = 15,
    [switch]$SinUsn,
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
# Corte: desde que se encendio la PC (ignora -Horas para el filtro de tiempo; -Horas solo queda como limite de respaldo)
try { $BootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime() } catch { $BootTime = $Ahora.AddHours(-$Horas) }
$Corte = $BootTime
$Horas = [Math]::Max(1, [int][Math]::Ceiling(($Ahora - $BootTime).TotalHours))

# ---------------------------------------------------------------- helper C# (rápido)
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

    public class UsnRec { public long Ft; public uint Reason; public string Name; }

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
                            if (low.EndsWith(e)) { res.Add(new UsnRec { Ft = ts, Reason = reason, Name = name }); break; }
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
}
'@
if (-not ('Nativo' -as [type])) {
    try { Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Stop }
    catch {
        Write-Host "ERROR compilando el helper C#: $($_.Exception.Message)" -ForegroundColor Red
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

# ---------------------------------------------------------------- configuración
$FIRMAS = 'matcha', 'potassium', 'synapse', 'krnl', 'solara', 'xeno', 'jjsploit', 'fluxus', 'sirhurt', 'injector', 'executor', 'clumsy'
$reFirmas = ($FIRMAS | ForEach-Object { [regex]::Escape($_) }) -join '|'

# Hashes SHA256 de muestras analizadas (builds exactos; cambian en cada version, por eso hay heuristicas)
$IOC_Hashes = @{
    'f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1' = 'Potassium.exe (cliente/UI)'
    '624c3360ce78619b7ecd43fe9bf5dbe2345e9e0973414749c1245ca0cf4cb46d' = 'Potassium bin\Potassium.exe (inyector empaquetado)'
    '2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5' = 'Potassium.dll'
    'eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f' = 'Potassium Decompiler.exe'
    'fc35ece35f81b712ad18f2f7580b5d80c3800e39791e0daa82b55feef9950abf' = 'loader app.exe (familia sin confirmar)'
    '41e42d138a63848cb421892c770a3842cfca4e3e44a7bb4701e10aadfe1e3520' = 'loader usermode\app.exe (familia sin confirmar)'
    '3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b' = 'loader.exe (familia sin confirmar)'
    '87626a126256bdfd04f9fe5ae1e3dfdd25ef12d7cf752dbf3db5069022cb0a11' = 'map.exe (familia sin confirmar)'
}
$IOC_Sizes = @{}
foreach ($s in 28502528, 14516224, 10582016, 2788352, 54162432, 53396480, 14841344, 12617216) { $IOC_Sizes[[long]$s] = $true }
$Confiables = @($env:WINDIR, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | ForEach-Object { $_.ToLower() }
$RutasUsuario = @("$HOME\Downloads", "$HOME\Desktop", "$HOME\Documents", $env:APPDATA, $env:LOCALAPPDATA, $env:TEMP, $env:ProgramData) |
    Where-Object { $_ } | ForEach-Object { $_.ToLower() }

# Reglas YARA genéricas (heurísticas, NO son firmas exactas de ningún ejecutor)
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
    meta: description = "Strings tipicos del entorno de scripts de un ejecutor"
    strings:
        $s1 = "getgenv" ascii wide
        $s2 = "loadstring" ascii wide
        $s3 = "getrawmetatable" ascii wide
        $s4 = "hookfunction" ascii wide
        $s5 = "firetouchinterest" ascii wide
        $s6 = "getnilinstances" ascii wide
        $s7 = "checkcaller" ascii wide
        $s8 = "setreadonly" ascii wide
        $s9 = "getconnections" ascii wide
    condition:
        4 of them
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
rule Potassium_Client_Unpacked
{
    meta:
        description = "Potassium.exe (UI/cliente) sin empaquetar"
    strings:
        $a = "Injector not found. Turn off your antivirus and restart Potassium." ascii
        $b = "potassium_tauri_lib::" ascii
        $c = "Execute Luau source on one connected Potassium client" ascii
        $d = "Potassium.dll" ascii
        $e = "Decompiler.exe" ascii
        $f = "Potassium.pdb" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Potassium_Decompiler_Helper
{
    meta:
        description = "Decompiler.exe: servidor local en 127.0.0.1 con endpoint /decompile (Rust)"
    strings:
        $a = "/decompile" ascii
        $b = "failed to decompile: function too large to decompile" ascii
        $c = "127.0.0.1" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule Potassium_Folder_Shortcuts
{
    meta:
        description = "Accesos directos autoexec/scripts/workspace hacia %LOCALAPPDATA%\\Potassium"
    strings:
        $l1 = "\\Potassium\\autoexec" ascii wide nocase
        $l2 = "\\Potassium\\scripts" ascii wide nocase
        $l3 = "\\Potassium\\workspace" ascii wide nocase
    condition:
        uint32(0) == 0x0000004C and any of them
}

rule ImGui_Ini_Cheat_Overlay_Windows
{
    meta:
        description = "imgui.ini con ventanas watermark / Keybind List / main_gui (overlay de cheat)"
    strings:
        $w1 = "[Window][watermark]" ascii
        $w2 = "[Window][Keybind List]" ascii
        $w3 = "[Window][main_gui]" ascii
    condition:
        2 of them
}

rule Packed_Protected_Loader_Heuristic
{
    meta:
        description = "PE x64 con varias secciones atipicas, una virtual grande vacia (para desempaquetar) y otra cifrada. Heuristica: puede dar falsos positivos con protectores comerciales."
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
    if (($s -cmatch '[0-9]') -and ($s -cmatch '[A-Za-z]')) { return ($ent -gt 2.8) }
    return ((($s -cmatch '^[a-z]+$') -or ($s -cmatch '^[A-Z]+$')) -and ($ent -gt 3.3))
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
# Puntaje base por características del ejecutable (sin contar el tiempo)
function Get-PuntosArchivo([string]$ruta, [string]$firma, [bool]$existe) {
    $pts = 0; $mot = @()
    if (-not $existe) { $pts += 4; $mot += 'ARCHIVO YA NO EXISTE (borrado/movido tras ejecutarse)' }
    elseif ($firma -ne 'Valid') { $pts += 2; $mot += "sin firma ($firma)" }
    $stem = [IO.Path]::GetFileNameWithoutExtension($ruta)
    if ((Test-NombreAleatorio $stem) -and ((-not $existe) -or $firma -ne 'Valid')) { $pts += 2; $mot += 'nombre aleatorio' }
    if ($ruta -match $reFirmas) { $pts += 4; $mot += 'nombre conocido' }
    if ($existe -and $firma -ne 'Valid') {
        $ph = [Nativo]::PackedHint($ruta)
        if ($ph) { $pts += 3; $mot += $ph }
        try {
            $len = [long](Get-Item -LiteralPath $ruta -Force).Length
            if ($IOC_Sizes.ContainsKey($len)) {
                $hh = (Get-FileHash -LiteralPath $ruta -Algorithm SHA256).Hash.ToLower()
                if ($IOC_Hashes.ContainsKey($hh)) { $pts += 10; $mot += "COINCIDE HASH CONOCIDO: $($IOC_Hashes[$hh])" }
            }
        } catch { }
    }
    [pscustomobject]@{ Pts = $pts; Motivos = ($mot -join ', ') }
}

# ---------------------------------------------------------------- items, puntaje, correlación
function New-Hallazgo($dt, [string]$texto, [int]$base, [string]$ruta) {
    [pscustomobject]@{ Dt = $dt; Texto = $texto; Base = $base; Ruta = $ruta; Score = 0; Rel = '' }
}

function Get-Rel($dt) {
    $best = [pscustomobject]@{ P = 0; T = '' }
    if (-not $dt -or -not $Ses.Count) { return $best }
    $m = [timespan]::FromMinutes($Margen)
    foreach ($s in $Ses) {
        $c = $null
        if ($dt -ge ($s.Ini - $m) -and $dt -lt $s.Ini) {
            $mins = [int][math]::Floor(($s.Ini - $dt).TotalMinutes)
            $c = [pscustomobject]@{ P = $(if ($mins -le 5) { 5 } else { 4 }); T = "$mins min ANTES de abrir Roblox ($(Fmt $s.Ini))" }
        }
        elseif ($dt -ge $s.Ini -and $dt -le $s.Fin) {
            $mins = [int][math]::Floor(($dt - $s.Ini).TotalMinutes)
            $c = [pscustomobject]@{ P = $(if ($mins -le 3) { 5 } else { 4 }); T = "DURANTE Roblox (min $mins de la sesion)" }
        }
        elseif ($dt -gt $s.Fin -and $dt -le ($s.Fin + $m)) {
            $mins = [int][math]::Floor(($dt - $s.Fin).TotalMinutes)
            $c = [pscustomobject]@{ P = 3; T = "$mins min DESPUES de cerrar Roblox ($(Fmt $s.Fin))" }
        }
        if ($c -and $c.P -gt $best.P) { $best = $c }
    }
    $best
}

function Get-Nivel([int]$s) { if ($s -ge 9) { 'ALTO' } elseif ($s -ge 6) { 'MEDIO' } else { 'bajo' } }

# La cercanía a Roblox solo suma si el item ya tenía algo raro (Base > 0)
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

function Show-Items($items, [int]$tope = 40) {
    $items = @($items | ForEach-Object { $_ })
    if (-not $items.Count) { Write-Host 'Sin hallazgos' -ForegroundColor DarkGray; return }
    $items | Select-Object -First $tope | ForEach-Object { Write-Linea $_ }
    if ($items.Count -gt $tope) { Write-Host "... y $($items.Count - $tope) mas" -ForegroundColor DarkGray }
}

$script:TotalSecciones = 8   # Sesiones, EN VIVO, EJECUTADOS, ARTEFACTOS, MEMORIA, USN, USB, EVENT VIEWER
$script:SeccionActual = 0
function Seccion([string]$t) {
    $pct = [Math]::Min(100, [int](100 * $script:SeccionActual / $script:TotalSecciones))
    $script:SeccionActual++
    $llenas = [int]($pct / 5)
    $barra = ('█' * $llenas) + ('░' * (20 - $llenas))
    Microsoft.PowerShell.Utility\Write-Host ("`r  [{0}] {1,3}%   " -f $barra, $pct) -ForegroundColor Magenta -NoNewline
    Write-Host ''; Write-Host "======== $t ========"
}

# ---------------------------------------------------------------- recolección rápida
$cim = @(Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath, CreationDate)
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
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$reporte = Join-Path ([Environment]::GetFolderPath('Desktop')) ("reporte_scan_{0}.txt" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
# Pantalla limpia: todo el detalle va al reporte .txt; en pantalla solo el veredicto
$Log = New-Object System.Text.StringBuilder
function Write-Host {
    param([Parameter(Position = 0, ValueFromRemainingArguments = $true)]$Object, $ForegroundColor, $BackgroundColor)
    [void]$Log.AppendLine([string]($Object -join ' '))
}
function Show($t, $c = 'Gray') { [void]$Log.AppendLine($t); Microsoft.PowerShell.Utility\Write-Host $t -ForegroundColor $c }
$Host.UI.RawUI.WindowTitle = 'Cheatsfucker'
Clear-Host
Show ''
Show @'
  █████ █   █ █████  ███  █████ █████ █████ █   █ █████ █  █  █████ ████
  █     █   █ █     █   █   █   █     █     █   █ █     █ █   █     █   █
  █     █████ ████  █████   █   █████ ████  █   █ █     ██    ████  ████
  █     █   █ █     █   █   █       █ █     █   █ █     █ █   █     █  █
  █████ █   █ █████ █   █   █   █████ █     █████ █████ █  █  █████ █   █
'@ 'Magenta'
Show ''
Show '  by fflagsmade' 'DarkGray'
Show ('  ' + ('─' * 70)) 'DarkMagenta'
Show ''

$minsDesdeBoot = [int]($Ahora - $BootTime).TotalMinutes
Show "PC encendida desde: $(Fmt $BootTime)  ($minsDesdeBoot min atras)" 'Cyan'
if ($minsDesdeBoot -le 20) {
    Show "! La PC se encendio hace muy poco. Si alguien reinicio justo antes de este escaneo, BAM y USB anteriores a este encendido ya no se pueden leer: puede ser para ocultar algo, o solo que acaba de prender la PC." 'Yellow'
}
Show ''
if (-not $admin) { Write-Host '! No eres administrador: USN, BAM y logs pueden fallar.' -ForegroundColor Yellow }

$Bam = @(Get-Bam)
$Ses = @(Get-SesionesRoblox $Bam)
$Todos = New-Object System.Collections.Generic.List[object]

Seccion 'Sesiones de Roblox detectadas'
if ($Ses.Count) {
    foreach ($s in $Ses) { Write-Host ('{0} -> {1}  ({2} min, fuente: {3})' -f (Fmt $s.Ini), (Fmt $s.Fin), [int]($s.Fin - $s.Ini).TotalMinutes, $s.Src) }
    Write-Host "Margen de correlacion: +/-$Margen min"
} else {
    Write-Host 'No encontre sesiones de Roblox en el periodo: no se puede correlacionar en el tiempo;' -ForegroundColor Yellow
    Write-Host 'los puntajes dependen solo de las caracteristicas del archivo. Abre Roblox y vuelve a correr.' -ForegroundColor Yellow
    Write-Host '--- Diagnostico (para ver que esta detectando el script) ---' -ForegroundColor DarkYellow
    $rv = @($cim | Where-Object { $_.Name -match 'roblox' -or $_.ExecutablePath -match 'roblox' })
    Write-Host ("Procesos con 'roblox' en nombre/ruta: {0}" -f $rv.Count)
    $rv | Select-Object -First 8 | ForEach-Object { Write-Host "   $($_.Name) (PID $($_.ProcessId)) $($_.ExecutablePath)" }
    $wt = @(Get-Process | Where-Object { $_.MainWindowTitle -match 'roblox' })
    Write-Host ("Ventanas con 'Roblox' en el titulo: {0}" -f $wt.Count)
    $wt | Select-Object -First 5 | ForEach-Object { Write-Host "   $($_.ProcessName) (PID $($_.Id)) '$($_.MainWindowTitle)'" }
    Write-Host ("Archivos .log de Roblox encontrados: {0}" -f $LogFiles.Count)
    $LogDirs | Select-Object -First 6 | ForEach-Object { Write-Host ("   {0} -> {1}" -f $_, $(if (Test-Path $_) { 'existe' } else { 'no existe' })) }
}

# ---------------------------------------------------------------- 1. EN VIVO
Seccion 'EN VIVO: overlay, procesos sin firma, DLLs en Roblox'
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
$vivo = Set-Score $vivo
Show-Items $vivo
foreach ($h in $vivo) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 2. EJECUTADOS (BAM) + YARA
Seccion "EJECUTADOS en las ultimas ${Horas}h (BAM) + YARA"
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
else {
    foreach ($n in 'yara64.exe', 'yara.exe') { $c = Get-Command $n; if ($c) { $yara = $c.Source; break } }
    if (-not $yara -and (Test-Path (Join-Path $Base 'yara64.exe'))) { $yara = Join-Path $Base 'yara64.exe' }
}
if ($yara) {
    $rf = Join-Path $env:TEMP 'scan_rules.yar'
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
} else {
    Write-Host '(YARA omitido: descarga yara64.exe de https://github.com/VirusTotal/yara/releases y usa -YaraExe ruta)' -ForegroundColor DarkGray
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
            $e.Texto = $e.Texto -replace '\[cerrado\]', '[BORRADO - recuperado de la papelera]'
            $e.Texto += " | COINCIDE HASH CONOCIDO (papelera): $($IOC_Hashes[$kv.Key])"
        }
    }
}
# Lo borrado que no aparece en la papelera (Shift+Supr, o papelera vaciada): no se puede confirmar por hash
foreach ($e in $ejec) {
    if ($e.Texto -match 'ARCHIVO YA NO EXISTE' -and $e.Texto -notmatch 'papelera|COINCIDE HASH') {
        $e.Texto = $e.Texto -replace '\[cerrado\]', '[BORRADO PERMANENTE - Shift+Supr o papelera vaciada, sin hash]'
    }
}
$ejec = Set-Score $ejec
Show-Items $ejec
foreach ($h in $ejec) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 2b. ARTEFACTOS CONOCIDOS
Seccion 'ARTEFACTOS CONOCIDOS (carpetas, imgui.ini, servidores locales)'
$art = New-Object System.Collections.Generic.List[object]

# Potassium crea %LOCALAPPDATA%\Potassium\{autoexec,scripts,workspace}
$perfiles = @(Get-ChildItem "$env:SystemDrive\Users" -Directory)
foreach ($pf in $perfiles) {
    $d = Join-Path $pf.FullName 'AppData\Local\Potassium'
    if (Test-Path $d) {
        $subs = @('autoexec', 'scripts', 'workspace' | Where-Object { Test-Path (Join-Path $d $_) }) -join ', '
        $art.Add((New-Hallazgo (Get-Item $d).LastWriteTimeUtc "Carpeta de Potassium: $d (contiene: $subs)" 8 $d.ToLower()))
    }
}

# imgui.ini con ventanas tipicas de overlays de cheats
$raicesIni = @("$HOME\Downloads", "$HOME\Desktop", "$HOME\Documents", $env:TEMP) | Where-Object { $_ -and (Test-Path $_) }
foreach ($ini in @(Get-ChildItem -Path $raicesIni -Filter imgui.ini -Recurse -Depth 5 -File | Where-Object { $_.LastWriteTimeUtc -ge $Corte })) {
    $c = Get-Content -Raw -LiteralPath $ini.FullName
    if ($c -match 'Window\]\[(watermark|Keybind List|main_gui)\]') {
        $art.Add((New-Hallazgo $ini.LastWriteTimeUtc "imgui.ini con ventanas de overlay de cheat (watermark/Keybind List/main_gui): $($ini.FullName)" 5 $ini.FullName.ToLower()))
    }
}

# Procesos de usuario escuchando en localhost (ej: servidores auxiliares de ejecutores)
$escuchando = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -in '127.0.0.1', '::1' })
foreach ($cn in $escuchando) {
    $pr = $PorPid[[int]$cn.OwningProcess]
    if ($pr -and (En-Usuario $pr.Exe) -and -not (Es-Roblox $pr.Exe)) {
        $f = (Get-Firmas @($pr.Exe))[$pr.Exe.ToLower()]
        if ($f -ne 'Valid') { $art.Add((New-Hallazgo $pr.Ini "Servidor local 127.0.0.1:$($cn.LocalPort) abierto por programa sin firma: $($pr.Exe)" 3 $pr.Exe.ToLower())) }
    }
}
$art = Set-Score $art
Show-Items $art
foreach ($h in $art) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 2c. CADENAS EN MEMORIA
Seccion 'MEMORIA: cadenas de Matcha, Potassium y ejecutores en Roblox'
$mem = New-Object System.Collections.Generic.List[object]
$cadMatcha = [string[]]@('get_aimbot_target', 'get_silent_aim_target', 'aimbot_wallcheck', 'aimbot_hitpart',
    'aimkeymethod', 'auto_team_detection', 'backtrack_interval', 'Silent Aim Target', 'Sticky Aim', 'Script Hub for matcha')
$cadPota = [string[]]@('potassium_tauri_lib::', '<title>Potassium</title>', 'connected Potassium client')
# Otros ejecutores conocidos, por nombre propio en sus cadenas (cada uno cuenta como prueba si aparece)
$cadOtros = @{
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
    'REAL EXECUTOR' = [string[]]@('Real Executor', 'realexecutor', 'discord.gg/realexecutor')
    'DELTA'      = [string[]]@('Delta Executor', 'delta_executor', 'getdelta', 'deltaexploits')
    'CRYPTO'     = [string[]]@('CryptoExecutor', 'crypto_executor')
    'FLUXUS'     = [string[]]@('fluxus_executor', 'Fluxus | ', 'getfluxus')
    'EVON'       = [string[]]@('evon_executor', 'Evon | ', 'getevon')
    'CODEX'      = [string[]]@('codex_executor', 'Codex | Dashboard')
    'HYDROGEN'   = [string[]]@('hydrogen_executor', 'gethydrogen')
}
# Cadenas genericas del entorno de scripts de un ejecutor (no identifican cual, pero varias juntas son fuerte indicio)
$cadRoblox = [string[]]@('getgenv', 'hookfunction', 'getrawmetatable', 'checkcaller', 'getnilinstances', 'firetouchinterest',
    'loadstring', 'setreadonly', 'getconnections', 'iswindowactive', 'getexecutorname', 'getscriptbytecode', 'is_sirhurt_closure')
# en estos programas las palabras pueden aparecer solo como texto (chats, paginas, herramientas)
$ignorar = 'chrome', 'msedge', 'firefox', 'brave', 'opera', 'discord', 'SystemInformer', 'ProcessHacker', 'notepad', 'powershell', 'pwsh', 'Code'
$sinAcceso = @()
$candMem = @($Corriendo.Values | Where-Object { $_.Pid -ne $PID -and -not (En-Confiable $_.Exe) -and -not (Es-Roblox $_.Exe) -and $ignorar -notcontains [IO.Path]::GetFileNameWithoutExtension($_.Name) })
$iMem = 0
foreach ($c in $candMem) {
    $iMem++
    try { Write-Progress -Activity 'Buscando en memoria' -Status "$($c.Name) ($iMem/$($candMem.Count))" -PercentComplete (100 * $iMem / [Math]::Max($candMem.Count, 1)) } catch { }
    Microsoft.PowerShell.Utility\Write-Host "`r  memoria: $iMem/$($candMem.Count) procesos ($($c.Name))                " -NoNewline -ForegroundColor DarkGray
    $todasCad = [string[]]($cadMatcha + $cadPota + @($cadOtros.Values | ForEach-Object { $_ }))
    $r = [Memoria]::Buscar($c.Pid, $todasCad, 4000)
    if ($null -eq $r) { $sinAcceso += "$($c.Name) ($($c.Pid))"; continue }
    if (-not $r.Count) { continue }
    $hit = @($r | ForEach-Object { ($_ -split '\|')[0] })
    $nm = @($hit | Where-Object { $cadMatcha -contains $_ }).Count
    $esPota = @($hit | Where-Object { $cadPota -ccontains $_ -and $_ -ne '<title>Potassium</title>' }).Count -gt 0
    $que = @()
    if ($nm -ge 3 -or $hit -contains 'Script Hub for matcha') { $que += 'MATCHA (o hecho para Matcha)' }
    if ($esPota) { $que += 'POTASSIUM' }
    foreach ($kv in $cadOtros.GetEnumerator()) {
        if (@($hit | Where-Object { $kv.Value -ccontains $_ }).Count -gt 0) { $que += $kv.Key }
    }
    $pbase = if ($que) { 10 } else { 2 }
    $tit = if ($que) { $que -join ' + ' } else { 'revisar' }
    $mem.Add((New-Hallazgo $c.Ini "[$tit] PID $($c.Pid): $($c.Exe) -> $($hit -join ', ')" $pbase $c.Exe.ToLower()))
}
foreach ($rp in $RobloxProcs) {
    $r = [Memoria]::Buscar([int]$rp.ProcessId, $cadRoblox, 4000)
    if ($null -eq $r) { $sinAcceso += "Roblox ($($rp.ProcessId))"; continue }
    if ($r.Count -ge 3) {
        $hit = @($r | ForEach-Object { ($_ -split '\|')[0] })
        $tag = if ($r.Count -ge 5) { '[EJECUTOR SIN IDENTIFICAR] ' } else { '' }
        $mem.Add((New-Hallazgo $Ahora "$tag Memoria de Roblox PID $($rp.ProcessId) con funciones de ejecutor: $($hit -join ', ')" $(if ($r.Count -ge 5) { 10 } else { 6 }) $null))
    }
}
try { Write-Progress -Activity 'Buscando en memoria' -Completed } catch { }
Microsoft.PowerShell.Utility\Write-Host ("`r" + (' ' * 60) + "`r") -NoNewline
$mem = Set-Score $mem
Show-Items $mem
foreach ($h in $mem) { if ($h) { $Todos.Add($h) } }
if ($sinAcceso) { Write-Host "No se pudo leer: $($sinAcceso -join ', ')" -ForegroundColor DarkYellow }

# ---------------------------------------------------------------- 3. USN JOURNAL
if (-not $SinUsn) {
    Seccion "USN JOURNAL: ejecutables borrados/movidos (${Horas}h, solo nombre de archivo)"
    $usn = New-Object System.Collections.Generic.List[object]
    $err = $null
    $recs = [Nativo]::Usn('C:', $corteFt, [ref]$err)
    if ($err) { $usn.Add((New-Hallazgo $null $err $(if ($err -like '*borrado*') { 3 } else { 0 }) $null)) }
    $vistos = @{}; $pf = 0; $ultPf = $null
    $RenombradosNuevos = New-Object System.Collections.Generic.List[object]
    foreach ($r in $recs) {
        $dt = [datetime]::FromFileTimeUtc($r.Ft)
        $nombre = $r.Name; $low = $nombre.ToLower()
        $borrado = ($r.Reason -band 0x200) -ne 0
        if ($low.EndsWith('.pf')) { if ($borrado) { $pf++; if (-not $ultPf -or $dt -gt $ultPf) { $ultPf = $dt } }; continue }
        $clave = "$low|$($dt.ToString('yyyyMMddHHmm'))|$borrado"
        if ($vistos[$clave]) { continue }; $vistos[$clave] = $true
        $sosp = (Test-NombreAleatorio ([IO.Path]::GetFileNameWithoutExtension($nombre))) -or ($low -match $reFirmas)
        $esBorrado = ($r.Reason -band 0x200) -ne 0
        $esNombreNuevo = ($r.Reason -band 0x2000) -ne 0
        if ($esBorrado) { $usn.Add((New-Hallazgo $dt ("BORRADO: $nombre" + $(if ($sosp) { '  (nombre sospechoso)' } else { '' })) $(if ($sosp) { 4 } else { 0 }) $null)) }
        elseif ($esNombreNuevo) {
            # Nombre DESPUES de renombrar: el archivo sigue existiendo, lo buscamos y lo confirmamos por hash
            $RenombradosNuevos.Add([pscustomobject]@{ Dt = $dt; Nombre = $nombre; Sosp = $sosp })
        }
        elseif ($sosp) { $usn.Add((New-Hallazgo $dt "nombre ANTERIOR (antes de renombrar): $nombre  (nombre sospechoso)" 2 $null)) }
    }
    if ($pf -gt 5) { $usn.Add((New-Hallazgo $ultPf "$pf archivos Prefetch (.pf) borrados: posible limpieza de rastros" 4 $null)) }
    # Para cada nombre NUEVO (tras un renombrado), buscar el archivo actual en carpetas de usuario y confirmarlo por hash
    foreach ($rn in ($RenombradosNuevos | Sort-Object Nombre -Unique)) {
        $hallados = @(Get-ChildItem -Path $RutasUsuario -Filter $rn.Nombre -Recurse -Depth 5 -File -ErrorAction SilentlyContinue | Select-Object -First 3)
        if (-not $hallados.Count) {
            $usn.Add((New-Hallazgo $rn.Dt "RENOMBRADO A: $($rn.Nombre) -> no encontre ningun archivo con ese nombre ahora (puede estar fuera de las carpetas revisadas, o haberlo borrado despues)" $(if ($rn.Sosp) { 3 } else { 0 }) $null))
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
    Show-Items $usn 25
    foreach ($h in $usn) { if ($h) { $Todos.Add($h) } }
}

# ---------------------------------------------------------------- 4. USB
Seccion "USB conectados/desconectados (${Horas}h)"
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
$usb = Set-Score $usb
Show-Items $usb
foreach ($h in $usb) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- 5. EVENT VIEWER
Seccion "EVENT VIEWER (${Horas}h)"
$EVENTOS = @(
    @{ T = 'LOGS BORRADOS (Security)'; F = @{ LogName = 'Security'; Id = 1102 }; B = 5 },
    @{ T = 'LOGS BORRADOS (System)'; F = @{ LogName = 'System'; Id = 104 }; B = 5 },
    @{ T = 'Cambio de hora del sistema'; F = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 1 }; B = 2 },
    @{ T = 'Servicio/driver instalado'; F = @{ LogName = 'System'; Id = 7045 }; B = 3 },
    @{ T = 'Apagado/reinicio inesperado'; F = @{ LogName = 'System'; Id = 41, 6008, 1074 }; B = 1 },
    @{ T = 'Defender: deteccion/proteccion desactivada'; F = @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001 }; B = 3 },
    @{ T = 'Defender: EXCLUSION agregada'; F = @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5007 }; R = 'Exclusions'; B = 4 },
    @{ T = 'CodeIntegrity: driver bloqueado/no firmado'; F = @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3023, 3033, 3077 }; B = 3 },
    @{ T = 'Cierre/cuelgue de Roblox'; F = @{ LogName = 'Application'; Id = 1000, 1001, 1002 }; R = 'roblox'; B = 2 }
)
$ev = New-Object System.Collections.Generic.List[object]
foreach ($e in $EVENTOS) {
    $f = $e.F.Clone(); $f.StartTime = (Get-Date).AddHours(-$Horas)
    foreach ($x in @(Get-WinEvent -FilterHashtable $f)) {
        $msg = (([string]$x.Message) -replace '\s+', ' ')
        if ($e.R -and $msg -notmatch $e.R) { continue }
        if ($msg.Length -gt 140) { $msg = $msg.Substring(0, 140) }
        $ev.Add((New-Hallazgo $x.TimeCreated.ToUniversalTime() "$($e.T) (ID $($x.Id)): $msg" $e.B $null))
    }
}
$ev = Set-Score $ev
Show-Items $ev 30
foreach ($h in $ev) { if ($h) { $Todos.Add($h) } }

# ---------------------------------------------------------------- resumen
Seccion 'RESUMEN: lo mas sospechoso (puntaje >= 6)'
$top = @($Todos | Where-Object { $_.Score -ge 6 } | Sort-Object Score -Descending | Select-Object -First 12)
if ($top.Count) { $top | ForEach-Object { Write-Linea $_ } } else { Write-Host 'Nada con puntaje alto.' -ForegroundColor Green }

Seccion 'LINEA DE TIEMPO alrededor de Roblox (solo items con algo raro)'
$tl = @($Todos | Where-Object { $_.Rel -and $_.Base -gt 0 -and $_.Dt } | Sort-Object Dt | Select-Object -First 50)
if ($tl.Count) {
    foreach ($i in $tl) {
        $t = $i.Texto; if ($t.Length -gt 110) { $t = $t.Substring(0, 110) }
        Write-Host ('{0}  [{1}] {2}' -f (Fmt $i.Dt), (Get-Nivel $i.Score), $t)
        Write-Host "                     -> $($i.Rel)" -ForegroundColor DarkYellow
    }
} else { Write-Host 'Nada raro cerca de las sesiones de Roblox.' -ForegroundColor Green }

# ---------------------------------------------------------------- VEREDICTO
Seccion 'VEREDICTO'
Microsoft.PowerShell.Utility\Write-Host ''
# Prueba fuerte: cadenas de Matcha/Potassium en memoria, hash conocido o regla YARA de Potassium
$otrosNombres = ($cadOtros.Keys | ForEach-Object { [regex]::Escape($_) }) -join '|'
$fuerte = "^\[($otrosNombres|MATCHA|POTASSIUM|EJECUTOR SIN IDENTIFICAR)|COINCIDE HASH CONOCIDO|YARA.*Potassium_(Client|Decompiler)"
$flags = @($Todos | Where-Object { $_.Score -ge 6 } | Sort-Object Score -Descending)
$pruebas = @($flags | Where-Object { $_.Texto -match $fuerte -and $_.Texto -notmatch '^\[archivo reciente\]' })
$n = 0
foreach ($f in $flags) {
    $n++
    $esPrueba = $pruebas -contains $f
    $tipo = if ($esPrueba) { 'CHEAT' } else { 'FLAG' }
    $col = if ($esPrueba) { 'Red' } else { 'Yellow' }
    Write-Host ''
    Write-Host "$n. [$tipo] puntaje $($f.Score)  $(Fmt $f.Dt)" -ForegroundColor $col
    Write-Host "  Que:  $($f.Texto)"
    Write-Host "  Path: $(if ($f.Ruta) { $f.Ruta } else { '(sin ruta disponible)' })"
    if ($f.Rel) { Write-Host "  Roblox: $($f.Rel)" }
}

Write-Host ''
Write-Host 'Guia: ALTO >= 9, MEDIO 6-8. Puntaje = rareza del archivo/evento + cercania a Roblox.'
Write-Host 'Es evidencia para revisar a mano, no un veredicto (puede haber falsos positivos).'
# Solo cuenta como cheating si se ejecuto en este encendido de la PC y a la vez que Roblox
$boot = $BootTime
$vivos = @($Corriendo.Values | ForEach-Object { $_.Exe })
$filas = @(foreach ($g in ($pruebas | Group-Object { if ($_.Ruta) { $_.Ruta } else { $_.Texto } })) {
    $t = ($g.Group.Texto -join ' ')
    $tipo = if ($t -match 'POTASSIUM|Potassium') { 'POTASSIUM' } elseif ($t -match 'MATCHA') { 'MATCHA' } else { 'LOADER (muestra conocida)' }
    $momentos = @($g.Group | Where-Object { $_.Dt } | ForEach-Object { $_.Dt } | Sort-Object)
    $abierto = ($vivos -contains $g.Name) -or $t -match '^\[(MATCHA|POTASSIUM)|\] PID \d+'
    $enRoblox = @($momentos | Where-Object { $d = $_; $d -ge $boot -and @($Ses | Where-Object { $d -ge $_.Ini -and $d -le $_.Fin }).Count })
    $ok = $enRoblox.Count -gt 0 -or ($abierto -and $RobloxProcs.Count -gt 0)
    $hora = if ($enRoblox.Count) { $enRoblox[-1] } elseif ($momentos.Count) { $momentos[-1] } else { $null }
    [pscustomobject]@{ Ok = $ok; Tipo = $tipo; Path = $g.Name; Hora = $(if ($hora) { Fmt $hora } else { 'desconocida' }) }
})
$confirmadas = @($filas | Where-Object { $_.Ok })
$fuera = @($filas | Where-Object { -not $_.Ok })

if ($confirmadas.Count) { $titulo = 'THIS USER IS CHEATING LMAO'; $color = '#FF4D5E'; $sub = 'Cheat ejecutado junto con Roblox' }
elseif ($fuera.Count) { $titulo = 'Cheats out instance'; $color = '#FFC44D'; $sub = 'No alcanza para banear' }
else { $titulo = 'nada'; $color = '#4DE38A'; $sub = '' }

Show ''
Show $titulo 'Cyan'
foreach ($f in $filas) {
    $est = if ($f.Ok) { 'CON ROBLOX' } else { 'fuera de Roblox' }
    Show "  [$($f.Tipo)] [$est] ejecutado: $($f.Hora)  $($f.Path)" 'Yellow'
}
foreach ($x in $Bloqueados.Keys) { Show "  [!] Bloqueado por el antivirus, no se pudo analizar: $x" 'DarkYellow' }
if ($Bloqueados.Count) { $sub = ("$sub  |  $($Bloqueados.Count) archivo(s) bloqueados por el antivirus: revisar").Trim(' |') }
Show "Reporte completo: $reporte" 'DarkGray'
Set-Content -LiteralPath $reporte -Value $Log.ToString() -Encoding UTF8

# ---------------- ventana de resultado
function Texto($t, $tam, $col, $negrita) {
    $x = New-Object Windows.Controls.TextBlock
    $x.Text = $t; $x.FontSize = $tam; $x.Foreground = $col; $x.TextWrapping = 'Wrap'
    if ($negrita) { $x.FontWeight = 'Bold' }
    $x
}
try {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase -ErrorAction Stop
    $win = [Windows.Markup.XamlReader]::Parse(@'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Cheatsfucker"
        Width="900" Height="620" WindowStartupLocation="CenterScreen" FontFamily="Segoe UI">
  <Window.Background>
    <LinearGradientBrush StartPoint="0,0" EndPoint="1,1">
      <GradientStop Color="#1B1030" Offset="0"/><GradientStop Color="#0B0C12" Offset="0.6"/>
    </LinearGradientBrush>
  </Window.Background>
  <ScrollViewer VerticalScrollBarVisibility="Auto">
    <StackPanel Name="Panel" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Margin="32"/>
  </ScrollViewer>
</Window>
'@)
    $panel = $win.Content.Content
    $t = Texto 'C H E A T S F U C K E R' 14 '#B9A6FF' $true; $t.TextAlignment = 'Center'; $t.Margin = '0,0,0,16'; [void]$panel.Children.Add($t)
    $t = Texto $titulo 40 $color $true; $t.TextAlignment = 'Center'
    $marco = New-Object Windows.Controls.Border
    $marco.Child = $t; $marco.BorderBrush = $color; $marco.BorderThickness = '2'; $marco.CornerRadius = 14; $marco.Padding = '20,18'; $marco.Background = '#14151F'
    [void]$panel.Children.Add($marco)
    $avisoBoot = if (([datetime]::UtcNow - $boot).TotalMinutes -le 20) { "  (!) reciente" } else { "" }
    $t = Texto "$sub  |  escaneo: $(Fmt (Get-Date))  |  PC encendida: $(Fmt $boot)$avisoBoot" 13 '#8B8FA8' $false
    $t.TextAlignment = 'Center'; $t.Margin = '0,14,0,24'; [void]$panel.Children.Add($t)
    foreach ($f in ($confirmadas + $fuera)) {
        $borde = New-Object Windows.Controls.Border
        $borde.Background = '#191B27'; $borde.CornerRadius = 10; $borde.Padding = '16'; $borde.Margin = '0,0,0,12'
        $borde.BorderThickness = '4,0,0,0'; $borde.BorderBrush = $(if ($f.Ok) { '#FF4D5E' } else { '#666A80' })
        $caja = New-Object Windows.Controls.StackPanel
        $estado = if ($f.Ok) { 'CON ROBLOX' } else { 'FUERA DE ROBLOX' }
        [void]$caja.Children.Add((Texto "$($f.Tipo)  -  $estado" 17 'White' $true))
        [void]$caja.Children.Add((Texto "Hora de ejecucion: $($f.Hora)" 14 '#B9A6FF' $false))
        [void]$caja.Children.Add((Texto $f.Path 13 '#C9CCDD' $false))
        $borde.Child = $caja
        [void]$panel.Children.Add($borde)
    }
    $btn = New-Object Windows.Controls.Button
    $btn.Content = 'Abrir reporte completo'; $btn.Background = '#7C4DFF'; $btn.Foreground = 'White'; $btn.BorderThickness = '0'; $btn.Cursor = 'Hand'; $btn.Padding = '18,8'; $btn.HorizontalAlignment = 'Center'; $btn.Margin = '0,12,0,0'
    $btn.Add_Click({ Start-Process notepad.exe "`"$reporte`"" })
    [void]$panel.Children.Add($btn)
    [void]$win.ShowDialog()
}
catch {
    Show "No se pudo abrir la ventana: $($_.Exception.Message)" 'Red'
    Avisar "No se pudo mostrar la ventana de resultado:`n$($_.Exception.Message)"
}
