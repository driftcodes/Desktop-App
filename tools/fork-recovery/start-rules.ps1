# Windscribe's rules for the first seconds of Windows (boot-time filters, see src/helper/windows/start_rules.h).
# An ordinary listing of the filters leaves them out, and a version from before them cannot remove them. This
# finds them by explicit boot-time enumeration, in every layer, with or without Windscribe installed.
#   start-rules.ps1           looks only
#   start-rules.ps1 -Remove   removes them, all or none; a running Windows is not affected by them either way,
#                             except that closed ports answer again. The firewall itself is not touched
# Exit code 0: none is there (any more). 1: some are. 2: not known. Run as administrator.
param([switch]$Remove)
$ErrorActionPreference='Stop'
try{
 Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class WsStartRules {
  const string D = "fwpuclnt.dll"; static readonly Guid Sub = new Guid("2C0E7D51-8E0B-4B0C-9A55-6F1D3A0B7E24");
  const uint NoFilter = 0x80320003, NoSubLayer = 0x80320007, BootTime = 2;
  [DllImport(D)] static extern uint FwpmEngineOpen0([MarshalAs(UnmanagedType.LPWStr)] string server, uint auth, IntPtr id, IntPtr session, out IntPtr engine);
  [DllImport(D)] static extern uint FwpmEngineClose0(IntPtr engine);
  [DllImport(D)] static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
  [DllImport(D)] static extern uint FwpmTransactionCommit0(IntPtr engine);
  [DllImport(D)] static extern uint FwpmTransactionAbort0(IntPtr engine);
  [DllImport(D)] static extern uint FwpmLayerCreateEnumHandle0(IntPtr engine, IntPtr template, out IntPtr handle);
  [DllImport(D)] static extern uint FwpmLayerEnum0(IntPtr engine, IntPtr handle, uint max, out IntPtr entries, out uint count);
  [DllImport(D)] static extern uint FwpmLayerDestroyEnumHandle0(IntPtr engine, IntPtr handle);
  [DllImport(D)] static extern uint FwpmFilterCreateEnumHandle0(IntPtr engine, IntPtr template, out IntPtr handle);
  [DllImport(D)] static extern uint FwpmFilterEnum0(IntPtr engine, IntPtr handle, uint max, out IntPtr entries, out uint count);
  [DllImport(D)] static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engine, IntPtr handle);
  [DllImport(D)] static extern uint FwpmFilterDeleteById0(IntPtr engine, ulong id);
  [DllImport(D)] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
  [DllImport(D)] static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr subLayer);
  [DllImport(D)] static extern void FwpmFreeMemory0(ref IntPtr p);
  public static int Boot, Other; public static bool HasSubLayer;
  static void Ok(uint r, string what) { if (r != 0) throw new Exception(what + " failed: 0x" + r.ToString("x8")); }
  static Guid ReadGuid(IntPtr p, int at) { return (Guid)Marshal.PtrToStructure(IntPtr.Add(p, at), typeof(Guid)); }
  // 64-bit offsets in FWPM_FILTER0: flags 32, subLayerKey 80, filterId 176. In FWPM_FILTER_ENUM_TEMPLATE0 (72 bytes): layerKey 8, flags 28, actionMask 56.
  static List<ulong> Look(IntPtr e) {
    var ids = new List<ulong>(); Boot = Other = 0; IntPtr h, list; uint n; var layers = new List<Guid>();
    Ok(FwpmLayerCreateEnumHandle0(e, IntPtr.Zero, out h), "listing the layers"); Ok(FwpmLayerEnum0(e, h, 100000, out list, out n), "listing the layers");
    for (int i = 0; i < n; i++) layers.Add(ReadGuid(Marshal.ReadIntPtr(list, i * IntPtr.Size), 0));
    FwpmFreeMemory0(ref list); FwpmLayerDestroyEnumHandle0(e, h); if (layers.Count < 20) throw new Exception("the list of layers is not complete");
    IntPtr t = Marshal.AllocHGlobal(72);
    try {
      foreach (Guid layer in layers) {
        for (int i = 0; i < 72; i += 8) Marshal.WriteInt64(t, i, 0);
        Marshal.StructureToPtr(layer, IntPtr.Add(t, 8), false); Marshal.WriteInt32(t, 28, 0x18); Marshal.WriteInt32(t, 56, -1);   // boot-time and disabled ones included
        Ok(FwpmFilterCreateEnumHandle0(e, t, out h), "listing the filters");
        do {
          Ok(FwpmFilterEnum0(e, h, 1000, out list, out n), "listing the filters");
          for (int i = 0; i < n; i++) {
            IntPtr f = Marshal.ReadIntPtr(list, i * IntPtr.Size); if (ReadGuid(f, 80) != Sub) continue;
            ids.Add((ulong)Marshal.ReadInt64(f, 176)); if ((Marshal.ReadInt32(f, 32) & BootTime) != 0) Boot++; else Other++;
          }
          FwpmFreeMemory0(ref list);
        } while (n > 0);
        FwpmFilterDestroyEnumHandle0(e, h);
      }
    } finally { Marshal.FreeHGlobal(t); }
    Guid key = Sub; IntPtr s; uint r = FwpmSubLayerGetByKey0(e, ref key, out s); if (r == 0) FwpmFreeMemory0(ref s); else if (r != NoSubLayer) Ok(r, "looking for the sublayer");
    HasSubLayer = r == 0; return ids;
  }
  public static void Run(bool remove) {
    if (IntPtr.Size != 8) throw new Exception("needs the 64-bit PowerShell");
    IntPtr e; Ok(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out e), "opening the filter engine");
    try {
      if (remove) {
        Ok(FwpmTransactionBegin0(e, 0), "starting the change"); bool done = false;
        try {
          foreach (ulong id in Look(e)) { uint r = FwpmFilterDeleteById0(e, id); if (r != NoFilter) Ok(r, "removing a filter"); }
          Guid key = Sub; uint q = FwpmSubLayerDeleteByKey0(e, ref key); if (q != NoSubLayer) Ok(q, "removing the sublayer");
          Ok(FwpmTransactionCommit0(e), "completing the change"); done = true;
        } finally { if (!done) FwpmTransactionAbort0(e); }
      }
      Look(e);
    } finally { FwpmEngineClose0(e); }
  }
}
'@
 [WsStartRules]::Run([bool]$Remove)
}catch{ $x=$_.Exception; while($x.InnerException){ $x=$x.InnerException }; "start rules: NOT KNOWN, $($x.Message)"; exit 2 }
$n=[WsStartRules]::Boot+[WsStartRules]::Other
"start rules: $n ($([WsStartRules]::Boot) boot-time, $([WsStartRules]::Other) other), their sublayer $(if([WsStartRules]::HasSubLayer){'is there'}else{'is not there'})"
if($n -or [WsStartRules]::HasSubLayer){ exit 1 }; exit 0
