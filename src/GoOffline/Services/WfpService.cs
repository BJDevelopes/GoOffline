using System.Runtime.InteropServices;

namespace GoOffline.Services;

/// <summary>
/// Blocks network traffic at the kernel level using WFP (Windows Filtering Platform).
/// WFP is what Windows Firewall is built on — going directly to it ensures ALL traffic
/// (TCP, UDP, DNS, ICMP, everything) is blocked before it leaves the machine.
///
/// Filters are session-scoped (FWPM_SESSION_FLAG_DYNAMIC): they auto-delete if GoOffline
/// exits or crashes, so there's no risk of orphaned rules.
/// </summary>
public static class WfpService
{
    private static IntPtr _engine;
    private static readonly object _lock = new();
    private static bool _sublayerAdded;
    private static readonly Dictionary<string, List<ulong>> _filterIds = new(StringComparer.OrdinalIgnoreCase);

    private static readonly Guid OurSubLayerKey = new("7f5a2e31-9c4b-4d8e-af12-b87c3f4a9e01");

    // ALE (Application Layer Enforcement) layers — these catch every connection attempt
    // and every inbound accept, for both IPv4 and IPv6, keyed by application.
    static readonly Guid LAYER_ALE_AUTH_CONNECT_V4     = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static readonly Guid LAYER_ALE_AUTH_CONNECT_V6     = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    static readonly Guid LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    static readonly Guid LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");

    static readonly Guid CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");

    static readonly Guid CONDITION_FLAGS = new("632ce23b-5167-435c-86d7-e903684aa80c");

    const uint FWP_UINT32                = 3;
    const uint FWP_MATCH_FLAGS_NONE_SET  = 8;
    const int  FWP_CONDITION_FLAG_IS_LOOPBACK = 1;
    const uint RPC_C_AUTHN_DEFAULT       = 0xFFFFFFFF;
    const uint FWPM_SESSION_FLAG_DYNAMIC = 1;
    const uint FWP_ACTION_BLOCK          = 0x00001001;
    const uint FWP_MATCH_EQUAL           = 0;
    const uint FWP_BYTE_BLOB_TYPE        = 12;
    const uint FWP_EMPTY                 = 0;
    const uint FWP_E_ALREADY_EXISTS      = 0x80320009;

    static readonly Guid[] AllLayers =
    {
        LAYER_ALE_AUTH_CONNECT_V4, LAYER_ALE_AUTH_CONNECT_V6,
        LAYER_ALE_AUTH_RECV_ACCEPT_V4, LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    };

    #region P/Invoke

    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmEngineOpen0(
        IntPtr serverName, uint authnService, IntPtr authIdentity,
        ref NativeSession session, out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref NativeSubLayer subLayer, IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref NativeFilter filter, IntPtr sd, out ulong id);

    [DllImport("fwpuclnt.dll")]
    static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    static extern void FwpmFreeMemory0(ref IntPtr p);

    #endregion

    #region Native structs (layouts match the Microsoft x64 ABI)

    [StructLayout(LayoutKind.Sequential)]
    struct NativeDisplayData { public IntPtr name, description; }

    [StructLayout(LayoutKind.Sequential)]
    struct NativeByteBlob { public uint size; public IntPtr data; }

    [StructLayout(LayoutKind.Sequential)]
    struct NativeValue { public uint type; public ulong value; }

    [StructLayout(LayoutKind.Sequential)]
    struct NativeAction { public uint type; public Guid filterType; }

    [StructLayout(LayoutKind.Sequential)]
    struct NativeCondValue { public uint type; public IntPtr value; }

    [StructLayout(LayoutKind.Sequential)]
    struct NativeCondition
    {
        public Guid fieldKey;
        public uint matchType;
        public NativeCondValue condValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct NativeSession
    {
        public Guid sessionKey;
        public NativeDisplayData displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        public int kernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct NativeSubLayer
    {
        public Guid subLayerKey;
        public NativeDisplayData displayData;
        public uint flags;
        public IntPtr providerKey;
        public NativeByteBlob providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct NativeFilter
    {
        public Guid filterKey;
        public NativeDisplayData displayData;
        public uint flags;
        public IntPtr providerKey;
        public NativeByteBlob providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public NativeValue weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public NativeAction action;
        public ulong contextLow, contextHigh;
        public IntPtr reserved;
        public ulong filterId;
        public NativeValue effectiveWeight;
    }

    #endregion

    // ---- public API ----------------------------------------------------------------

    public static void Block(string exePath)
    {
        lock (_lock)
        {
            UnblockInternal(exePath);
            EnsureEngine();
            EnsureSubLayer();

            uint err = FwpmGetAppIdFromFileName0(exePath, out IntPtr appIdPtr);
            if (err != 0)
                throw new InvalidOperationException(
                    $"WFP cannot identify \"{exePath}\" (0x{err:X8}). " +
                    "Make sure the file exists and the path is fully qualified.");
            try
            {
                var ids = new List<ulong>(4);
                foreach (var layer in AllLayers)
                    ids.Add(AddBlockFilter(layer, appIdPtr));
                _filterIds[exePath] = ids;
            }
            catch
            {
                if (_filterIds.TryGetValue(exePath, out var partial))
                {
                    foreach (var id in partial) FwpmFilterDeleteById0(_engine, id);
                    _filterIds.Remove(exePath);
                }
                throw;
            }
            finally
            {
                FwpmFreeMemory0(ref appIdPtr);
            }
        }
    }

    public static void Unblock(string exePath)
    {
        lock (_lock) { UnblockInternal(exePath); }
    }

    public static void UnblockAll()
    {
        lock (_lock)
        {
            if (_engine == IntPtr.Zero) return;
            foreach (var ids in _filterIds.Values)
                foreach (var id in ids)
                    FwpmFilterDeleteById0(_engine, id);
            _filterIds.Clear();
        }
    }

    public static HashSet<string> GetBlockedPaths()
    {
        lock (_lock) { return new HashSet<string>(_filterIds.Keys, StringComparer.OrdinalIgnoreCase); }
    }

    public static bool IsBlocked(string exePath)
    {
        lock (_lock) { return _filterIds.ContainsKey(exePath); }
    }

    public static void Shutdown()
    {
        lock (_lock)
        {
            _filterIds.Clear();
            _sublayerAdded = false;
            if (_engine != IntPtr.Zero) { FwpmEngineClose0(_engine); _engine = IntPtr.Zero; }
        }
    }

    // ---- internals -----------------------------------------------------------------

    static void UnblockInternal(string exePath)
    {
        if (_engine == IntPtr.Zero) return;
        if (!_filterIds.TryGetValue(exePath, out var ids)) return;
        foreach (var id in ids) FwpmFilterDeleteById0(_engine, id);
        _filterIds.Remove(exePath);
    }

    static void EnsureEngine()
    {
        if (_engine != IntPtr.Zero) return;

        var session = new NativeSession
        {
            flags = FWPM_SESSION_FLAG_DYNAMIC,
            displayData = new NativeDisplayData
            {
                name = Marshal.StringToHGlobalUni("GoOffline"),
                description = Marshal.StringToHGlobalUni("GoOffline – per-app network blocker"),
            },
        };

        uint err = FwpmEngineOpen0(IntPtr.Zero, RPC_C_AUTHN_DEFAULT, IntPtr.Zero,
            ref session, out _engine);
        if (err != 0)
            throw new InvalidOperationException(
                $"Cannot open WFP engine (0x{err:X8}). " +
                "Make sure GoOffline is running as administrator.");
    }

    static void EnsureSubLayer()
    {
        if (_sublayerAdded) return;

        var namePtr = Marshal.StringToHGlobalUni("GoOffline Blocks");
        var descPtr = Marshal.StringToHGlobalUni("Per-app block filters created by GoOffline");
        try
        {
            var sub = new NativeSubLayer
            {
                subLayerKey = OurSubLayerKey,
                displayData = new NativeDisplayData { name = namePtr, description = descPtr },
                weight = 0xFFFF,
            };
            uint err = FwpmSubLayerAdd0(_engine, ref sub, IntPtr.Zero);
            if (err != 0 && err != FWP_E_ALREADY_EXISTS)
                throw new InvalidOperationException($"FwpmSubLayerAdd0 failed (0x{err:X8}).");
            _sublayerAdded = true;
        }
        finally
        {
            Marshal.FreeHGlobal(namePtr);
            Marshal.FreeHGlobal(descPtr);
        }
    }

    static ulong AddBlockFilter(Guid layerKey, IntPtr appIdBlobPtr)
    {
        var namePtr = Marshal.StringToHGlobalUni("GoOffline Block");
        var descPtr = Marshal.StringToHGlobalUni("Blocks all network traffic for this application.");
        var condPtr = IntPtr.Zero;
        try
        {
            var app = new NativeCondition
            {
                fieldKey = CONDITION_ALE_APP_ID,
                matchType = FWP_MATCH_EQUAL,
                condValue = new NativeCondValue { type = FWP_BYTE_BLOB_TYPE, value = appIdBlobPtr },
            };
            // Airplane mode leaves localhost working, so loopback traffic is not blocked.
            var notLoopback = new NativeCondition
            {
                fieldKey = CONDITION_FLAGS,
                matchType = FWP_MATCH_FLAGS_NONE_SET,
                condValue = new NativeCondValue { type = FWP_UINT32, value = FWP_CONDITION_FLAG_IS_LOOPBACK },
            };
            int size = Marshal.SizeOf<NativeCondition>();
            condPtr = Marshal.AllocHGlobal(size * 2);
            Marshal.StructureToPtr(app, condPtr, false);
            Marshal.StructureToPtr(notLoopback, condPtr + size, false);

            var filter = new NativeFilter
            {
                displayData = new NativeDisplayData { name = namePtr, description = descPtr },
                layerKey = layerKey,
                subLayerKey = OurSubLayerKey,
                weight = new NativeValue { type = FWP_EMPTY },
                numFilterConditions = 2,
                filterCondition = condPtr,
                action = new NativeAction { type = FWP_ACTION_BLOCK },
            };

            uint err = FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out ulong filterId);
            if (err != 0)
                throw new InvalidOperationException($"FwpmFilterAdd0 failed on layer {layerKey} (0x{err:X8}).");
            return filterId;
        }
        finally
        {
            if (condPtr != IntPtr.Zero) Marshal.FreeHGlobal(condPtr);
            Marshal.FreeHGlobal(namePtr);
            Marshal.FreeHGlobal(descPtr);
        }
    }
}
