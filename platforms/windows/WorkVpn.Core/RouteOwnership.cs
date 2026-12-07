namespace WorkVpn;

public readonly record struct Ipv4Prefix(uint Network, byte Length)
{
    // Cover IPv4 with disjoint prefixes while leaving an exact address to its existing route.
    public static IEnumerable<Ipv4Prefix> ExceptHost(uint address)
    {
        Ipv4Prefix[] unicast = [new(0, 1), new(0x80000000, 2), new(0xc0000000, 3)];
        foreach (var prefix in unicast)
        {
            if ((address & (uint.MaxValue << (32 - prefix.Length))) != prefix.Network)
            {
                yield return prefix;
                continue;
            }

            for (byte length = (byte)(prefix.Length + 1); length <= 32; length++)
            {
                int shift = 32 - length;
                uint sibling = (address ^ (1u << shift)) & (uint.MaxValue << shift);
                yield return new(sibling, length);
            }
        }
    }
}

public readonly record struct RouteKey(Guid Adapter, ulong Luid, Ipv4Prefix Destination);
public readonly record struct OwnedRoute(RouteKey Key, uint Metric);
public readonly record struct RouteClaim(OwnedRoute Route, bool Committed);
public enum RouteMatch { Missing, Exact, Different }

public interface ITunnelRoutes
{
    RouteMatch Inspect(OwnedRoute route);
    bool TryAdd(OwnedRoute route);
    bool TryRemove(OwnedRoute route);
}

public sealed class RouteOwnership(ITunnelRoutes table, Action<RouteClaim[]> writeJournal)
{
    public void Add(List<RouteClaim> journal, IEnumerable<OwnedRoute> requested)
    {
        foreach (var route in requested)
        {
            if (table.Inspect(route) != RouteMatch.Missing)
                throw new InvalidOperationException("The route already exists.");

            // An unconfirmed add may have raced another writer. Recovery must never claim it.
            journal.Add(new(route, false));
            writeJournal(journal.ToArray());
            if (!table.TryAdd(route))
            {
                journal.RemoveAt(journal.Count - 1);
                writeJournal(journal.ToArray());
                throw new InvalidOperationException("The route was created by another writer.");
            }

            journal[^1] = new(route, true);
            writeJournal(journal.ToArray());
        }
    }

    public bool Clear(List<RouteClaim> journal)
    {
        for (int index = journal.Count - 1; index >= 0; index--)
        {
            var claim = journal[index];
            var current = table.Inspect(claim.Route);
            if (current != RouteMatch.Missing &&
                (!claim.Committed || current == RouteMatch.Different || !table.TryRemove(claim.Route)))
                continue;

            journal.RemoveAt(index);
            writeJournal(journal.ToArray());
        }
        return journal.Count == 0;
    }
}
