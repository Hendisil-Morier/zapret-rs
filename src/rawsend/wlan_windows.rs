//! Windows Wi-Fi SSID (`wlanapi.dll`) and default-gateway MAC (`iphlpapi.dll`) dynamic probes.

/// Hash map merging default-route interfaces, neighbor ARP/NDP MACs, and Wi-Fi SSIDs.
use std::collections::{BTreeMap, HashMap};
/// Dynamic DLL symbol resolution and `FreeLibrary` / `WlanCloseHandle` FFI primitives.
use std::ffi::{CStr, c_char, c_void};
/// Standard IPv4/IPv6 gateway endpoint keys for correlating `MIB_IPFORWARD_ROW2` and `MIB_IPNET_ROW2`.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Shared network snapshot types returned to `NetworkIdentityCache`.
use crate::rawsend::net_identity::{InterfaceNetworkInfo, NetworkSnapshot};
/// NUL-terminated UTF-16 encoder reused for `LoadLibraryExW` System32-safe loading.
use crate::runtime::to_utf16_nul;

/// Win32 `LOAD_LIBRARY_SEARCH_SYSTEM32` flag preventing CWD/DLL-hijack loading of system DLLs.
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
/// `wlanapi` status constant indicating success (`ERROR_SUCCESS`).
const ERROR_SUCCESS: u32 = 0;
/// `wlan_interface_state_connected` value from `wlanapi.h`.
const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;
/// `wlan_intf_opcode_current_connection` opcode from `wlanapi.h`.
const WLAN_INTF_OPCODE_CURRENT_CONNECTION: u32 = 7;
/// WinSock `AF_INET` address family (`2`).
const AF_INET: u16 = 2;
/// WinSock `AF_INET6` address family (`23`).
const AF_INET6: u16 = 23;
/// WinSock `AF_UNSPEC` wildcard family (`0`).
const AF_UNSPEC: u16 = 0;

/// Verified x64 byte offsets for `WLAN_INTERFACE_INFO_LIST` & `WLAN_INTERFACE_INFO` (`wlanapi.h`).
const WLAN_INFO_STRIDE: usize = 532;
const WLAN_INFO_STATE_OFF: usize = 528;
const WLAN_LIST_HEADER_OFF: usize = 8;
/// Verified x64 byte offsets for `WLAN_CONNECTION_ATTRIBUTES` (`wlanapi.h`).
const WLAN_CONN_SSID_LEN_OFF: usize = 520;
const WLAN_CONN_SSID_BUF_OFF: usize = 524;
const WLAN_CONN_MIN_LEN: usize = 556;
/// Verified x64 byte offsets for `MIB_IPFORWARD_TABLE2` / `MIB_IPFORWARD_ROW2` (`netioapi.h`).
const FWD_TABLE_HDR_OFF: usize = 8;
const FWD_ROW_STRIDE: usize = 104;
const FWD_IFIDX_OFF: usize = 8;
const FWD_PREFIX_LEN_OFF: usize = 40;
const FWD_NEXTHOP_OFF: usize = 44;
const FWD_METRIC_OFF: usize = 84;
/// Verified x64 byte offsets for `MIB_IPNET_TABLE2` / `MIB_IPNET_ROW2` (`netioapi.h`).
const NET_TABLE_HDR_OFF: usize = 8;
const NET_ROW_STRIDE: usize = 88;
const NET_ADDR_OFF: usize = 0;
const NET_IFIDX_OFF: usize = 28;
const NET_PHYS_OFF: usize = 40;
const NET_PHYS_LEN_OFF: usize = 72;
const NET_STATE_OFF: usize = 76;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const c_char) -> *const c_void;
    fn FreeLibrary(module: isize) -> i32;
}

/// RAII wrapper releasing dynamically loaded Win32 DLL handles cleanly.
struct SystemDll(isize);

impl SystemDll
{
    /// Loads `<dll_name>` exclusively from `%SystemRoot%\System32`.
    fn load_system32(dll_name: &str) -> Option<Self>
    {
        let wide = to_utf16_nul(dll_name).ok()?;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `LOAD_LIBRARY_SEARCH_SYSTEM32` avoids search-path hijacking.
        let handle = unsafe { LoadLibraryExW(wide.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        (handle != 0).then_some(Self(handle))
    }

    /// Resolves an ASCII C-string export symbol address (`*const c_void`).
    fn symbol(&self, name: &CStr) -> Option<*const c_void>
    {
        // SAFETY: `self.0` is an active module handle and `name` is NUL-terminated ASCII.
        let ptr = unsafe { GetProcAddress(self.0, name.as_ptr()) };
        (!ptr.is_null()).then_some(ptr)
    }
}

impl Drop for SystemDll
{
    /// Unloads the dynamically loaded module handle.
    fn drop(&mut self)
    {
        // SAFETY: `self.0` was obtained from `LoadLibraryExW`.
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

type FnWlanOpenHandle = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut isize) -> u32;
type FnWlanCloseHandle = unsafe extern "system" fn(isize, *mut c_void) -> u32;
type FnWlanEnumInterfaces = unsafe extern "system" fn(isize, *mut c_void, *mut *const u8) -> u32;
type FnWlanQueryInterface =
    unsafe extern "system" fn(isize, *const u8, u32, *mut c_void, *mut u32, *mut *const u8, *mut u32) -> u32;
type FnWlanFreeMemory = unsafe extern "system" fn(*const c_void);

type FnConvertGuidToLuid = unsafe extern "system" fn(*const u8, *mut u64) -> u32;
type FnConvertLuidToIndex = unsafe extern "system" fn(*const u64, *mut u32) -> u32;
type FnConvertIdxToLuid = unsafe extern "system" fn(u32, *mut u64) -> u32;
type FnConvertLuidToAlias = unsafe extern "system" fn(*const u64, *mut u16, usize) -> u32;
type FnGetIpForwardTable2 = unsafe extern "system" fn(u16, *mut *const u8) -> u32;
type FnGetIpNetTable2 = unsafe extern "system" fn(u16, *mut *const u8) -> u32;
type FnFreeMibTable = unsafe extern "system" fn(*const c_void);

/// Reads a little-endian `u32` from an unaligned byte offset.
fn read_u32(slice: &[u8], off: usize) -> u32
{
    u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
}

/// Reads a little-endian `u16` from an unaligned byte offset.
fn read_u16(slice: &[u8], off: usize) -> u16
{
    u16::from_le_bytes([slice[off], slice[off + 1]])
}

/// Decodes a Windows `SOCKADDR_INET` (28 bytes) into `Some(IpAddr)` when IPv4 or non-unspecified IPv6.
fn decode_sockaddr_inet(bytes: &[u8]) -> Option<IpAddr>
{
    if bytes.len() < 28
    {
        return None;
    }
    match read_u16(bytes, 0)
    {
        AF_INET =>
        {
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            (!ip.is_unspecified()).then_some(IpAddr::V4(ip))
        }
        AF_INET6 =>
        {
            let octets: [u8; 16] = bytes[8..24]
                .try_into()
                .ok()?;
            let ip = Ipv6Addr::from(octets);
            (!ip.is_unspecified()).then_some(IpAddr::V6(ip))
        }
        _ => None,
    }
}

/// Resolves connected Windows Wi-Fi interface SSIDs keyed by NDIS `ifindex` when `wlanapi.dll` is present.
fn probe_windows_ssids(iphlp: &SystemDll) -> HashMap<u32, String>
{
    let mut out = HashMap::new();
    let Some(wlan_dll) = SystemDll::load_system32("wlanapi.dll")
    else
    {
        return out;
    };
    let (Some(p_open), Some(p_close), Some(p_enum), Some(p_query), Some(p_free), Some(p_g2l), Some(p_l2i)) = (
        wlan_dll.symbol(c"WlanOpenHandle"),
        wlan_dll.symbol(c"WlanCloseHandle"),
        wlan_dll.symbol(c"WlanEnumInterfaces"),
        wlan_dll.symbol(c"WlanQueryInterface"),
        wlan_dll.symbol(c"WlanFreeMemory"),
        iphlp.symbol(c"ConvertInterfaceGuidToLuid"),
        iphlp.symbol(c"ConvertInterfaceLuidToIndex"),
    )
    else
    {
        return out;
    };
    // SAFETY: Each pointer comes directly from `GetProcAddress` with matching Win32 signature.
    let (wlan_open, wlan_close, wlan_enum, wlan_query, wlan_free, guid_to_luid, luid_to_idx) = unsafe {
        (
            core::mem::transmute::<*const c_void, FnWlanOpenHandle>(p_open),
            core::mem::transmute::<*const c_void, FnWlanCloseHandle>(p_close),
            core::mem::transmute::<*const c_void, FnWlanEnumInterfaces>(p_enum),
            core::mem::transmute::<*const c_void, FnWlanQueryInterface>(p_query),
            core::mem::transmute::<*const c_void, FnWlanFreeMemory>(p_free),
            core::mem::transmute::<*const c_void, FnConvertGuidToLuid>(p_g2l),
            core::mem::transmute::<*const c_void, FnConvertLuidToIndex>(p_l2i),
        )
    };

    let mut neg_ver = 0u32;
    let mut client: isize = 0;
    // SAFETY: Opening and immediately closing a client handle inside this scope.
    if unsafe { wlan_open(2, core::ptr::null_mut(), &raw mut neg_ver, &raw mut client) } != ERROR_SUCCESS
    {
        return out;
    }
    struct ClientGuard(isize, FnWlanCloseHandle);
    impl Drop for ClientGuard
    {
        fn drop(&mut self)
        {
            // SAFETY: Valid WLAN client handle opened by `WlanOpenHandle`.
            unsafe {
                let _ = (self.1)(self.0, core::ptr::null_mut());
            }
        }
    }
    let _guard = ClientGuard(client, wlan_close);

    let mut list_ptr: *const u8 = core::ptr::null();
    // SAFETY: `WlanEnumInterfaces` allocates a `WLAN_INTERFACE_INFO_LIST` freed via `WlanFreeMemory`.
    if unsafe { wlan_enum(client, core::ptr::null_mut(), &raw mut list_ptr) } != ERROR_SUCCESS
        || list_ptr.is_null()
    {
        return out;
    }
    // SAFETY: Valid list header pointer of at least 8 bytes containing `dwNumberOfItems`.
    let count =
        usize::try_from(unsafe { read_u32(core::slice::from_raw_parts(list_ptr, 8), 0) }).unwrap_or(0);
    for idx in 0..count
    {
        // SAFETY: `WlanEnumInterfaces` returned `count` contiguous `532`-byte entries at offset `8`.
        let item = unsafe {
            core::slice::from_raw_parts(
                list_ptr.add(WLAN_LIST_HEADER_OFF + idx * WLAN_INFO_STRIDE),
                WLAN_INFO_STRIDE,
            )
        };
        if read_u32(item, WLAN_INFO_STATE_OFF) != WLAN_INTERFACE_STATE_CONNECTED
        {
            continue;
        }
        let mut luid = 0u64;
        let mut ifindex = 0u32;
        // SAFETY: First 16 bytes of `WLAN_INTERFACE_INFO` hold `InterfaceGuid`.
        let rc_g2l = unsafe { guid_to_luid(item.as_ptr(), &raw mut luid) };
        if rc_g2l != ERROR_SUCCESS
        {
            continue;
        }
        // SAFETY: `luid` was initialized by `ConvertInterfaceGuidToLuid` and `ifindex` points to stack `u32`.
        let rc_l2i = unsafe { luid_to_idx(&raw const luid, &raw mut ifindex) };
        if rc_l2i != ERROR_SUCCESS || ifindex == 0
        {
            continue;
        }
        let mut data_size = 0u32;
        let mut conn_ptr: *const u8 = core::ptr::null();
        let mut val_type = 0u32;
        // SAFETY: Queries current connection attributes freed immediately below via `WlanFreeMemory`.
        let q_rc = unsafe {
            wlan_query(
                client,
                item.as_ptr(),
                WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                core::ptr::null_mut(),
                &raw mut data_size,
                &raw mut conn_ptr,
                &raw mut val_type,
            )
        };
        if q_rc == ERROR_SUCCESS && !conn_ptr.is_null()
        {
            if (data_size as usize) >= WLAN_CONN_MIN_LEN
            {
                // SAFETY: `WlanQueryInterface` initialized at least `WLAN_CONN_MIN_LEN` bytes.
                let conn = unsafe { core::slice::from_raw_parts(conn_ptr, data_size as usize) };
                let ssid_len = (read_u32(conn, WLAN_CONN_SSID_LEN_OFF) as usize).min(32);
                let ssid_bytes = &conn[WLAN_CONN_SSID_BUF_OFF..WLAN_CONN_SSID_BUF_OFF + ssid_len];
                if !ssid_bytes.is_empty()
                {
                    let ssid = String::from_utf8_lossy(ssid_bytes)
                        .trim_end_matches('\0')
                        .to_owned();
                    if !ssid.is_empty()
                    {
                        out.insert(ifindex, ssid);
                    }
                }
            }
            // SAFETY: Allocated by `WlanQueryInterface`.
            unsafe { wlan_free(conn_ptr.cast()) };
        }
    }
    // SAFETY: Allocated by `WlanEnumInterfaces`.
    unsafe { wlan_free(list_ptr.cast()) };
    out
}

/// Resolves Windows adapter alias (e.g., `"Wi-Fi"`, `"Ethernet"`) falling back to `ifindex` string.
fn resolve_windows_alias(iphlp: &SystemDll, ifindex: u32) -> String
{
    if let (Some(p_i2l), Some(p_l2a)) =
        (iphlp.symbol(c"ConvertInterfaceIndexToLuid"), iphlp.symbol(c"ConvertInterfaceLuidToAlias"))
    {
        // SAFETY: Matching `iphlpapi.dll` symbol signatures.
        let (idx_to_luid, luid_to_alias) = unsafe {
            (
                core::mem::transmute::<*const c_void, FnConvertIdxToLuid>(p_i2l),
                core::mem::transmute::<*const c_void, FnConvertLuidToAlias>(p_l2a),
            )
        };
        let mut luid = 0u64;
        let mut buf = [0u16; 260];
        // SAFETY: `luid` receives valid stack storage for `ConvertInterfaceIndexToLuid`.
        let rc_i2l = unsafe { idx_to_luid(ifindex, &raw mut luid) };
        if rc_i2l == ERROR_SUCCESS
        {
            // SAFETY: `buf` is a stack UTF-16 buffer of `260` `WCHAR` elements.
            let rc_l2a = unsafe { luid_to_alias(&raw const luid, buf.as_mut_ptr(), buf.len()) };
            if rc_l2a == ERROR_SUCCESS
            {
                let nul = buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(buf.len());
                let alias = String::from_utf16_lossy(&buf[..nul])
                    .trim()
                    .to_owned();
                if !alias.is_empty()
                {
                    return alias;
                }
            }
        }
    }
    ifindex.to_string()
}

/// Collects default routes (`PrefixLength == 0`) and neighbor ARP/NDP gateway MACs via `iphlpapi.dll`.
pub fn probe_windows_network() -> NetworkSnapshot
{
    let Some(iphlp) = SystemDll::load_system32("iphlpapi.dll")
    else
    {
        return NetworkSnapshot::default();
    };
    let ssids = probe_windows_ssids(&iphlp);
    let mut by_idx: BTreeMap<u32, InterfaceNetworkInfo> = BTreeMap::new();
    for (ifindex, ssid) in ssids
    {
        let ifname = resolve_windows_alias(&iphlp, ifindex);
        by_idx.insert(
            ifindex,
            InterfaceNetworkInfo {
                ifindex,
                ifname,
                ssid: Some(ssid),
                gateway_mac: None,
                is_default_route: false,
            },
        );
    }

    if let (Some(p_fwd), Some(p_net), Some(p_free)) =
        (iphlp.symbol(c"GetIpForwardTable2"), iphlp.symbol(c"GetIpNetTable2"), iphlp.symbol(c"FreeMibTable"))
    {
        // SAFETY: Exact signatures verified against `netioapi.h`.
        let (get_fwd, get_net, free_mib) = unsafe {
            (
                core::mem::transmute::<*const c_void, FnGetIpForwardTable2>(p_fwd),
                core::mem::transmute::<*const c_void, FnGetIpNetTable2>(p_net),
                core::mem::transmute::<*const c_void, FnFreeMibTable>(p_free),
            )
        };
        let mut net_map: HashMap<(u32, IpAddr), [u8; 6]> = HashMap::new();
        let mut net_ptr: *const u8 = core::ptr::null();
        // SAFETY: Enumerates neighbor cache freed cleanly via `FreeMibTable`.
        if unsafe { get_net(AF_UNSPEC, &raw mut net_ptr) } == ERROR_SUCCESS && !net_ptr.is_null()
        {
            // SAFETY: First 4 bytes hold `NumEntries`.
            let n =
                usize::try_from(unsafe { read_u32(core::slice::from_raw_parts(net_ptr, 8), 0) }).unwrap_or(0);
            for i in 0..n
            {
                // SAFETY: Row stride `NET_ROW_STRIDE` bytes after 8-byte header.
                let row = unsafe {
                    core::slice::from_raw_parts(
                        net_ptr.add(NET_TABLE_HDR_OFF + i * NET_ROW_STRIDE),
                        NET_ROW_STRIDE,
                    )
                };
                let state = read_u32(row, NET_STATE_OFF);
                let phys_len = read_u32(row, NET_PHYS_LEN_OFF) as usize;
                let ifidx = read_u32(row, NET_IFIDX_OFF);
                if state >= 3
                    && phys_len == 6
                    && ifidx != 0
                    && let Some(ip) = decode_sockaddr_inet(&row[NET_ADDR_OFF..NET_ADDR_OFF + 28])
                {
                    let mac = [
                        row[NET_PHYS_OFF],
                        row[NET_PHYS_OFF + 1],
                        row[NET_PHYS_OFF + 2],
                        row[NET_PHYS_OFF + 3],
                        row[NET_PHYS_OFF + 4],
                        row[NET_PHYS_OFF + 5],
                    ];
                    if mac != [0u8; 6]
                    {
                        net_map.insert((ifidx, ip), mac);
                    }
                }
            }
            // SAFETY: Allocated by `GetIpNetTable2`.
            unsafe { free_mib(net_ptr.cast()) };
        }

        let mut fwd_ptr: *const u8 = core::ptr::null();
        // SAFETY: Enumerates routing table freed cleanly via `FreeMibTable`.
        if unsafe { get_fwd(AF_UNSPEC, &raw mut fwd_ptr) } == ERROR_SUCCESS && !fwd_ptr.is_null()
        {
            // SAFETY: First 4 bytes hold `NumEntries`.
            let n =
                usize::try_from(unsafe { read_u32(core::slice::from_raw_parts(fwd_ptr, 8), 0) }).unwrap_or(0);
            let mut routes: Vec<(u32, u32, Option<[u8; 6]>)> = Vec::new();
            for i in 0..n
            {
                // SAFETY: Row stride `FWD_ROW_STRIDE` bytes after 8-byte header.
                let row = unsafe {
                    core::slice::from_raw_parts(
                        fwd_ptr.add(FWD_TABLE_HDR_OFF + i * FWD_ROW_STRIDE),
                        FWD_ROW_STRIDE,
                    )
                };
                let prefix_len = row[FWD_PREFIX_LEN_OFF];
                let ifidx = read_u32(row, FWD_IFIDX_OFF);
                if prefix_len == 0 && ifidx != 0
                {
                    let metric = read_u32(row, FWD_METRIC_OFF);
                    let gw_mac =
                        decode_sockaddr_inet(&row[FWD_NEXTHOP_OFF..FWD_NEXTHOP_OFF + 28]).and_then(|ip| {
                            net_map
                                .get(&(ifidx, ip))
                                .copied()
                        });
                    routes.push((metric, ifidx, gw_mac));
                }
            }
            routes.sort_by_key(|(metric, _, _)| *metric);
            for (_metric, ifidx, gw_mac) in routes
            {
                let entry = by_idx
                    .entry(ifidx)
                    .or_insert_with(|| InterfaceNetworkInfo {
                        ifindex: ifidx,
                        ifname: resolve_windows_alias(&iphlp, ifidx),
                        ssid: None,
                        gateway_mac: None,
                        is_default_route: true,
                    });
                entry.is_default_route = true;
                if entry
                    .gateway_mac
                    .is_none()
                {
                    entry.gateway_mac = gw_mac;
                }
            }
            // SAFETY: Allocated by `GetIpForwardTable2`.
            unsafe { free_mib(fwd_ptr.cast()) };
        }
    }

    NetworkSnapshot {
        interfaces: by_idx
            .into_values()
            .collect(),
        ..NetworkSnapshot::default()
    }
    .finalize()
}
