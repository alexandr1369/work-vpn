using System.Runtime.Versioning;

namespace WorkVpn;

[SupportedOSPlatform("windows")]
internal sealed class WindowsTunnelRoutes : ITunnelRoutes
{
    private const uint AlreadyExists = 5010;

    public RouteMatch Inspect(OwnedRoute route)
    {
        var (adapter, luid, prefix) = route.Key;
        Native.Check(Native.InspectRoute(in adapter, luid, prefix.Network, prefix.Length, route.Metric, out var match));
        return match;
    }

    public bool TryAdd(OwnedRoute route)
    {
        var (adapter, luid, prefix) = route.Key;
        uint result = Native.AddRoute(in adapter, luid, prefix.Network, prefix.Length, route.Metric);
        if (result is AlreadyExists or 183) return false;
        Native.Check(result);
        return true;
    }

    public bool TryRemove(OwnedRoute route)
    {
        var (adapter, luid, prefix) = route.Key;
        uint result = Native.RemoveRoute(in adapter, luid, prefix.Network, prefix.Length, route.Metric);
        return result == 0 && Inspect(route) == RouteMatch.Missing;
    }
}
