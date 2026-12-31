$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\User\ksword-delta-check'
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class DeltaProbe {
    [StructLayout(LayoutKind.Sequential)] public struct Input { public IntPtr p; public UIntPtr n; public int edit; }
    [StructLayout(LayoutKind.Sequential)] public struct Output { public IntPtr p; public UIntPtr n; }
    [DllImport(@"C:\Users\User\ksword-delta-check\UpdateCompression.dll", SetLastError=true)] public static extern bool ApplyDeltaB(ulong flags, Input src, Input delta, out Output output);
    [DllImport(@"C:\Users\User\ksword-delta-check\UpdateCompression.dll")] public static extern bool DeltaFree(IntPtr p);
}
'@
$base = [IO.File]::ReadAllBytes('C:\Users\User\ksword-delta-check\acpi.sys')
$all = [IO.File]::ReadAllBytes('C:\Users\User\ksword-delta-check\acpi-sample.delta')
$delta = [byte[]]::new($all.Length - 4)
[Array]::Copy($all, 4, $delta, 0, $delta.Length)
$src = [DeltaProbe+Input]::new(); $src.p = [Runtime.InteropServices.Marshal]::AllocHGlobal($base.Length); $src.n = [UIntPtr]::new([uint64]$base.Length)
$patch = [DeltaProbe+Input]::new(); $patch.p = [Runtime.InteropServices.Marshal]::AllocHGlobal($delta.Length); $patch.n = [UIntPtr]::new([uint64]$delta.Length)
[Runtime.InteropServices.Marshal]::Copy($base, 0, $src.p, $base.Length)
[Runtime.InteropServices.Marshal]::Copy($delta, 0, $patch.p, $delta.Length)
$out = [DeltaProbe+Output]::new()
try {
    $ok = [DeltaProbe]::ApplyDeltaB(0, $src, $patch, [ref]$out)
    $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if (-not $ok) { Write-Output "ApplyDeltaB failed: $err"; exit 1 }
    $bytes = [byte[]]::new([int]$out.n.ToUInt64())
    [Runtime.InteropServices.Marshal]::Copy($out.p, $bytes, 0, $bytes.Length)
    [IO.File]::WriteAllBytes('C:\Users\User\ksword-delta-check\acpi-result.sys', $bytes)
    Get-FileHash -Algorithm SHA256 -LiteralPath 'acpi-result.sys' | Select-Object Algorithm,Hash
} finally {
    if ($out.p -ne [IntPtr]::Zero) { [DeltaProbe]::DeltaFree($out.p) | Out-Null }
    [Runtime.InteropServices.Marshal]::FreeHGlobal($src.p)
    [Runtime.InteropServices.Marshal]::FreeHGlobal($patch.p)
}
