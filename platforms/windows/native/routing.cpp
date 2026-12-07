#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <objbase.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")

namespace {
DWORD checkInterface(const GUID& expected, UINT64 value) {
    NET_LUID luid{};
    auto error = ConvertInterfaceGuidToLuid(&expected, &luid);
    if (error) return error;
    return luid.Value == value ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

MIB_IPFORWARD_ROW2 routeRow(UINT64 luid, UINT32 network, UINT8 length, UINT32 metric) {
    MIB_IPFORWARD_ROW2 row{};
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid.Value = luid;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(network);
    row.DestinationPrefix.PrefixLength = length;
    row.NextHop.Ipv4.sin_family = AF_INET;
    row.NextHop.Ipv4.sin_addr.s_addr = INADDR_ANY;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Metric = metric;
    return row;
}

bool matches(const MIB_IPFORWARD_ROW2& actual, const MIB_IPFORWARD_ROW2& wanted) {
    return actual.Metric == wanted.Metric && actual.Protocol == wanted.Protocol &&
        actual.Origin == NlroManual && actual.SitePrefixLength == wanted.SitePrefixLength &&
        actual.ValidLifetime == wanted.ValidLifetime && actual.PreferredLifetime == wanted.PreferredLifetime &&
        actual.Loopback == wanted.Loopback && actual.AutoconfigureAddress == wanted.AutoconfigureAddress &&
        actual.Publish == wanted.Publish && actual.Immortal == wanted.Immortal;
}

DWORD wintunDevices(const GUID& instance, DWORD& bits, bool removeOwn) {
    constexpr wchar_t prefix[] = L"SWD\\WINTUN\\";
    constexpr auto prefixLength = ARRAYSIZE(prefix) - 1;
    wchar_t instanceText[40]{};
    if (!StringFromGUID2(instance, instanceText, ARRAYSIZE(instanceText))) return ERROR_INVALID_DATA;
    const auto devices = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, 0);
    if (devices == INVALID_HANDLE_VALUE) return GetLastError();
    bits = 0;
    DWORD result = ERROR_SUCCESS;
    for (DWORD index = 0;; ++index) {
        SP_DEVINFO_DATA device{};
        device.cbSize = sizeof(device);
        if (!SetupDiEnumDeviceInfo(devices, index, &device)) {
            const auto error = GetLastError();
            if (error != ERROR_NO_MORE_ITEMS) result = error;
            break;
        }
        wchar_t id[MAX_DEVICE_ID_LEN]{};
        if (!SetupDiGetDeviceInstanceIdW(devices, &device, id, ARRAYSIZE(id), nullptr)) {
            result = GetLastError();
            break;
        }
        if (_wcsnicmp(id, prefix, prefixLength) != 0) continue;
        if (_wcsicmp(id + prefixLength, instanceText) != 0) {
            bits |= 1;
            continue;
        }
        bits |= 2;
        if (!removeOwn) continue;
        SP_REMOVEDEVICE_PARAMS params{};
        params.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        params.ClassInstallHeader.InstallFunction = DIF_REMOVE;
        params.Scope = DI_REMOVEDEVICE_GLOBAL;
        if (!SetupDiSetClassInstallParamsW(devices, &device, &params.ClassInstallHeader, sizeof(params)) ||
            !SetupDiCallClassInstaller(DIF_REMOVE, devices, &device))
            result = GetLastError();
        break;
    }
    SetupDiDestroyDeviceInfoList(devices);
    return result;
}
}

#define EXPORT extern "C" __declspec(dllexport) DWORD WINAPI

EXPORT wv_wintun_inventory(const GUID* instance, DWORD* bits) {
    return wintunDevices(*instance, *bits, false);
}

EXPORT wv_wintun_remove(const GUID* instance) {
    DWORD bits{};
    return wintunDevices(*instance, bits, true);
}

EXPORT wv_route_inspect(const GUID* adapter, UINT64 luid, UINT32 network, UINT8 length, UINT32 metric, DWORD* match) {
    auto error = checkInterface(*adapter, luid);
    if (error) return error;
    const auto expected = routeRow(luid, network, length, metric);
    auto actual = expected;
    error = GetIpForwardEntry2(&actual);
    if (error == ERROR_NOT_FOUND || error == ERROR_FILE_NOT_FOUND) {
        *match = 0;
        return ERROR_SUCCESS;
    }
    if (error) return error;
    *match = matches(actual, expected) ? 1 : 2;
    return ERROR_SUCCESS;
}

EXPORT wv_route_add(const GUID* adapter, UINT64 luid, UINT32 network, UINT8 length, UINT32 metric) {
    auto error = checkInterface(*adapter, luid);
    if (error) return error;
    auto row = routeRow(luid, network, length, metric);
    return CreateIpForwardEntry2(&row);
}

EXPORT wv_route_remove(const GUID* adapter, UINT64 luid, UINT32 network, UINT8 length, UINT32 metric) {
    DWORD match{};
    auto error = wv_route_inspect(adapter, luid, network, length, metric, &match);
    if (error || match == 0) return error;
    if (match != 1) return ERROR_INVALID_DATA;
    auto row = routeRow(luid, network, length, metric);
    error = DeleteIpForwardEntry2(&row);
    return error == ERROR_NOT_FOUND || error == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : error;
}

EXPORT wv_adapter_routes_clear(const GUID* adapter, UINT64 luid, DWORD* clear) {
    auto error = checkInterface(*adapter, luid);
    if (error) return error;
    MIB_IPFORWARD_TABLE2* table{};
    error = GetIpForwardTable2(AF_UNSPEC, &table);
    if (error) return error;
    *clear = 1;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        if (row.InterfaceLuid.Value == luid && row.Protocol != MIB_IPPROTO_LOCAL &&
            (row.Protocol == MIB_IPPROTO_NETMGMT || row.Origin == NlroManual)) {
            *clear = 0;
            break;
        }
    }
    FreeMibTable(table);
    return ERROR_SUCCESS;
}

EXPORT wv_retired_adapter_clear(const GUID* adapter, UINT64 luid, DWORD* clear) {
    *clear = 0;
    if (!luid) return ERROR_INVALID_PARAMETER;

    // IP Helper can retain the interface GUID and LUID after SetupAPI removes the device.
    // The address and route tables must independently confirm that the old LUID is unused.
    NET_LUID mapped{};
    auto error = ConvertInterfaceGuidToLuid(adapter, &mapped);
    if (!error && mapped.Value != luid) return ERROR_SUCCESS;
    if (error && error != ERROR_NOT_FOUND && error != ERROR_FILE_NOT_FOUND) return error;

    MIB_IF_ROW2 interfaceRow{};
    interfaceRow.InterfaceLuid.Value = luid;
    error = GetIfEntry2(&interfaceRow);
    if (!error && (!IsEqualGUID(interfaceRow.InterfaceGuid, *adapter) ||
        (interfaceRow.OperStatus != IfOperStatusDown && interfaceRow.OperStatus != IfOperStatusNotPresent)))
        return ERROR_SUCCESS;
    if (error && error != ERROR_NOT_FOUND && error != ERROR_FILE_NOT_FOUND) return error;

    MIB_UNICASTIPADDRESS_TABLE* addresses{};
    error = GetUnicastIpAddressTable(AF_UNSPEC, &addresses);
    if (error) return error;
    bool hasAddress = false;
    for (ULONG i = 0; i < addresses->NumEntries; ++i) {
        if (addresses->Table[i].InterfaceLuid.Value == luid) {
            hasAddress = true;
            break;
        }
    }
    FreeMibTable(addresses);
    if (hasAddress) return ERROR_SUCCESS;

    MIB_IPFORWARD_TABLE2* routes{};
    error = GetIpForwardTable2(AF_UNSPEC, &routes);
    if (error) return error;
    *clear = 1;
    for (ULONG i = 0; i < routes->NumEntries; ++i) {
        if (routes->Table[i].InterfaceLuid.Value == luid) {
            *clear = 0;
            break;
        }
    }
    FreeMibTable(routes);
    return ERROR_SUCCESS;
}

EXPORT wv_adapter_configure(const GUID* adapter, UINT64 luid, UINT32 address, UINT32 mtu, wchar_t* nameservers) {
    auto error = checkInterface(*adapter, luid);
    if (error) return error;

    MIB_UNICASTIPADDRESS_ROW unicast{};
    InitializeUnicastIpAddressEntry(&unicast);
    unicast.InterfaceLuid.Value = luid;
    unicast.Address.Ipv4.sin_family = AF_INET;
    unicast.Address.Ipv4.sin_addr.s_addr = htonl(address);
    unicast.OnLinkPrefixLength = 32;
    unicast.PrefixOrigin = IpPrefixOriginManual;
    unicast.SuffixOrigin = IpSuffixOriginManual;
    error = CreateUnicastIpAddressEntry(&unicast);
    if (error) return error;

    MIB_IPINTERFACE_ROW ipInterface{};
    InitializeIpInterfaceEntry(&ipInterface);
    ipInterface.Family = AF_INET;
    ipInterface.InterfaceLuid.Value = luid;
    error = GetIpInterfaceEntry(&ipInterface);
    if (error) return error;
    ipInterface.SitePrefixLength = 0;
    ipInterface.UseAutomaticMetric = FALSE;
    ipInterface.Metric = 1;
    if (mtu) ipInterface.NlMtu = mtu;
    error = SetIpInterfaceEntry(&ipInterface);
    if (error || !*nameservers) return error;

    DNS_INTERFACE_SETTINGS dns{};
    dns.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    dns.Flags = DNS_SETTING_NAMESERVER;
    dns.NameServer = nameservers;
    return SetInterfaceDnsSettings(*adapter, &dns);
}
