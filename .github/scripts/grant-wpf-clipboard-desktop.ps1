[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][ValidateSet('Grant','Restore')][string]$Action,
  [string]$Sid,
  [Parameter(Mandatory=$true)][string]$ReceiptPath
)

$ErrorActionPreference = 'Stop'
$ReceiptPath = [IO.Path]::GetFullPath($ReceiptPath)

if (-not ('WpfClipboardDesktopAcl' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

public static class WpfClipboardDesktopAcl
{
    private const uint READ_CONTROL = 0x00020000;
    private const uint WRITE_DAC = 0x00040000;
    private const int DACL_SECURITY_INFORMATION = 0x00000004;

    private const int WINSTA_ENUMDESKTOPS = 0x0001;
    private const int WINSTA_READATTRIBUTES = 0x0002;
    private const int WINSTA_ACCESSCLIPBOARD = 0x0004;
    private const int WINSTA_WRITEATTRIBUTES = 0x0010;
    private const int WINSTA_ACCESSGLOBALATOMS = 0x0020;
    private const int WINSTA_ENUMERATE = 0x0100;

    private const int DESKTOP_READOBJECTS = 0x0001;
    private const int DESKTOP_CREATEWINDOW = 0x0002;
    private const int DESKTOP_CREATEMENU = 0x0004;
    private const int DESKTOP_ENUMERATE = 0x0040;
    private const int DESKTOP_WRITEOBJECTS = 0x0080;

    private const uint WINSTA_MASK = WINSTA_ENUMDESKTOPS | WINSTA_READATTRIBUTES |
        WINSTA_ACCESSCLIPBOARD | WINSTA_WRITEATTRIBUTES |
        WINSTA_ACCESSGLOBALATOMS | WINSTA_ENUMERATE;
    private const uint DESKTOP_MASK = DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW |
        DESKTOP_CREATEMENU | DESKTOP_ENUMERATE | DESKTOP_WRITEOBJECTS;

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenWindowStation(string lpszWinSta, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenDesktop(string lpszDesktop, uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseWindowStation(IntPtr hWinSta);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool GetUserObjectSecurity(
        IntPtr hObj,
        ref int pSIRequested,
        byte[] pSID,
        uint nLength,
        out uint lpnLengthNeeded);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetUserObjectSecurity(
        IntPtr hObj,
        ref int pSIRequested,
        byte[] pSID);

    public sealed class Receipt
    {
        public string Sid { get; set; } = string.Empty;
        public string WindowStationOriginal { get; set; } = string.Empty;
        public string DesktopOriginal { get; set; } = string.Empty;
        public uint WindowStationMask { get; set; }
        public uint DesktopMask { get; set; }
    }

    public static Receipt Grant(string sidText)
    {
        var sid = new SecurityIdentifier(sidText);
        IntPtr winsta = OpenWindowStation("winsta0", false, READ_CONTROL | WRITE_DAC);
        if (winsta == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenWindowStation");
        IntPtr desktop = IntPtr.Zero;
        try
        {
            desktop = OpenDesktop("default", 0, false, READ_CONTROL | WRITE_DAC);
            if (desktop == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenDesktop");

            byte[] winstaOriginal = ReadDescriptor(winsta);
            byte[] desktopOriginal = ReadDescriptor(desktop);
            WriteDescriptor(winsta, AddAllowAce(winstaOriginal, sid, WINSTA_MASK));
            WriteDescriptor(desktop, AddAllowAce(desktopOriginal, sid, DESKTOP_MASK));
            return new Receipt
            {
                Sid = sidText,
                WindowStationOriginal = Convert.ToBase64String(winstaOriginal),
                DesktopOriginal = Convert.ToBase64String(desktopOriginal),
                WindowStationMask = WINSTA_MASK,
                DesktopMask = DESKTOP_MASK
            };
        }
        catch
        {
            throw;
        }
        finally
        {
            if (desktop != IntPtr.Zero) CloseDesktop(desktop);
            CloseWindowStation(winsta);
        }
    }

    public static void Restore(Receipt receipt)
    {
        IntPtr winsta = OpenWindowStation("winsta0", false, READ_CONTROL | WRITE_DAC);
        if (winsta == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenWindowStation restore");
        IntPtr desktop = IntPtr.Zero;
        try
        {
            desktop = OpenDesktop("default", 0, false, READ_CONTROL | WRITE_DAC);
            if (desktop == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenDesktop restore");
            WriteDescriptor(winsta, Convert.FromBase64String(receipt.WindowStationOriginal));
            WriteDescriptor(desktop, Convert.FromBase64String(receipt.DesktopOriginal));
        }
        finally
        {
            if (desktop != IntPtr.Zero) CloseDesktop(desktop);
            CloseWindowStation(winsta);
        }
    }

    private static byte[] ReadDescriptor(IntPtr handle)
    {
        int info = DACL_SECURITY_INFORMATION;
        GetUserObjectSecurity(handle, ref info, Array.Empty<byte>(), 0, out uint needed);
        int error = Marshal.GetLastWin32Error();
        if (needed == 0) throw new Win32Exception(error, "GetUserObjectSecurity size");
        byte[] descriptor = new byte[needed];
        if (!GetUserObjectSecurity(handle, ref info, descriptor, needed, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "GetUserObjectSecurity");
        return descriptor;
    }

    private static void WriteDescriptor(IntPtr handle, byte[] descriptor)
    {
        int info = DACL_SECURITY_INFORMATION;
        if (!SetUserObjectSecurity(handle, ref info, descriptor))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "SetUserObjectSecurity");
    }

    private static byte[] AddAllowAce(byte[] descriptor, SecurityIdentifier sid, uint mask)
    {
        var raw = new RawSecurityDescriptor(descriptor, 0);
        RawAcl dacl = raw.DiscretionaryAcl ?? new RawAcl(GenericAcl.AclRevision, 1);
        for (int index = 0; index < dacl.Count; index++)
        {
            if (dacl[index] is CommonAce existing &&
                existing.AceQualifier == AceQualifier.AccessAllowed &&
                existing.SecurityIdentifier == sid &&
                ((uint)existing.AccessMask & mask) == mask)
            {
                return descriptor;
            }
        }
        dacl.InsertAce(dacl.Count, new CommonAce(
            AceFlags.None,
            AceQualifier.AccessAllowed,
            unchecked((int)mask),
            sid,
            false,
            null));
        raw.DiscretionaryAcl = dacl;
        byte[] updated = new byte[raw.BinaryLength];
        raw.GetBinaryForm(updated, 0);
        return updated;
    }
}
'@
}

if ($Action -eq 'Grant') {
  if ([string]::IsNullOrWhiteSpace($Sid)) { throw 'Sid is required for Grant' }
  $receipt = [WpfClipboardDesktopAcl]::Grant($Sid)
  $parent = Split-Path -Parent $ReceiptPath
  if ($parent) { New-Item -ItemType Directory -Force $parent | Out-Null }
  $receipt | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ReceiptPath -Encoding utf8NoBOM
  [ordered]@{
    action = 'Grant'
    sid = $receipt.Sid
    windowStationMask = ('0x{0:X8}' -f $receipt.WindowStationMask)
    desktopMask = ('0x{0:X8}' -f $receipt.DesktopMask)
    hookControlGranted = $false
    journalPlaybackGranted = $false
    journalRecordGranted = $false
    switchDesktopGranted = $false
    readScreenGranted = $false
    receipt = $ReceiptPath
  } | ConvertTo-Json -Depth 4
  exit 0
}

if (-not (Test-Path -LiteralPath $ReceiptPath)) { throw "Receipt not found: $ReceiptPath" }
$stored = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json
$receiptObject = [WpfClipboardDesktopAcl+Receipt]::new()
$receiptObject.Sid = [string]$stored.Sid
$receiptObject.WindowStationOriginal = [string]$stored.WindowStationOriginal
$receiptObject.DesktopOriginal = [string]$stored.DesktopOriginal
$receiptObject.WindowStationMask = [uint32]$stored.WindowStationMask
$receiptObject.DesktopMask = [uint32]$stored.DesktopMask
[WpfClipboardDesktopAcl]::Restore($receiptObject)
[ordered]@{
  action = 'Restore'
  sid = $receiptObject.Sid
  restored = $true
  receipt = $ReceiptPath
} | ConvertTo-Json -Depth 4
