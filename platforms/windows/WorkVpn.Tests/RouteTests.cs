using WorkVpn;

internal static class RouteTests
{
    internal static int Run()
    {
        var adapter = Guid.Parse("a5dd024d-d509-4dfd-92a7-cbb5d90586af");
        var otherAdapter = Guid.Parse("4ce747b4-daeb-4c76-9f10-3c2d2d610458");
        var owned = new OwnedRoute(new(adapter, 12, new(0xcb007100, 24)), 43);
        var second = new OwnedRoute(new(adapter, 12, new(0xc6336400, 24)), 43);
        var foreign = owned with { Key = owned.Key with { Adapter = otherAdapter, Luid = 23 } };
        var cases = new (string Label, Action<FakeRoutes, RouteOwnership, List<RouteClaim>, Func<RouteClaim[]>> Test)[]
        {
            ("same prefix on another adapter survives ON and OFF", (table, ownership, claims, _) =>
            {
                table.Put(foreign);
                ownership.Add(claims, [owned]);
                Check(table.Inspect(foreign) == RouteMatch.Exact && table.Inspect(owned) == RouteMatch.Exact);
                Check(ownership.Clear(claims));
                Check(table.Inspect(owned) == RouteMatch.Missing && table.Inspect(foreign) == RouteMatch.Exact);
            }),
            ("identical pre-existing entry is never claimed", (table, ownership, claims, _) =>
            {
                table.Put(owned);
                Reject(() => ownership.Add(claims, [owned]));
                Check(ownership.Clear(claims) && table.Inspect(owned) == RouteMatch.Exact);
                Check(table.Removes == 0);
            }),
            ("native creation collision is not treated as ownership", (table, ownership, claims, _) =>
            {
                table.Collide = owned.Key;
                Reject(() => ownership.Add(claims, [owned]));
                Check(ownership.Clear(claims) && table.Inspect(owned) == RouteMatch.Exact);
                Check(table.Removes == 0);
            }),
            ("partial installation removes only the successful prefix", (table, ownership, claims, durable) =>
            {
                table.Put(foreign);
                table.Collide = second.Key;
                Reject(() => ownership.Add(claims, [owned, second]));
                Check(durable().Length == 1 && durable()[0] == new RouteClaim(owned, true));
                Check(ownership.Clear(claims) && table.Inspect(owned) == RouteMatch.Missing);
                Check(table.Inspect(second) == RouteMatch.Exact && table.Inspect(foreign) == RouteMatch.Exact);
            }),
            ("changed route remains and blocks clean OFF", (table, ownership, claims, _) =>
            {
                ownership.Add(claims, [owned]);
                var replacement = owned with { Metric = owned.Metric + 1 };
                table.Put(replacement);
                Check(!ownership.Clear(claims) && !ownership.Clear(claims));
                Check(table.Removes == 0 && table.Inspect(replacement) == RouteMatch.Exact);
            }),
            ("repeated OFF is idempotent after successful cleanup", (table, ownership, claims, _) =>
            {
                table.Put(foreign);
                ownership.Add(claims, [owned]);
                Check(ownership.Clear(claims) && ownership.Clear(claims));
                Check(table.Removes == 1 && table.Inspect(foreign) == RouteMatch.Exact);
            }),
            ("crash between create and journal commit preserves ambiguous row", (table, ownership, claims, durable) =>
            {
                table.FailAfterAdd = true;
                Reject(() => ownership.Add(claims, [owned]));
                Check(durable().Length == 1 && !durable()[0].Committed);
                var recovered = durable().ToList();
                Check(!ownership.Clear(recovered) && table.Inspect(owned) == RouteMatch.Exact && table.Removes == 0);
            }),
            ("crash after commit then network change retries on new identity", (table, ownership, claims, durable) =>
            {
                table.Put(foreign);
                ownership.Add(claims, [owned]);
                var recovered = durable().ToList();
                Check(ownership.Clear(recovered));
                var newGeneration = owned with { Key = owned.Key with { Luid = 34 } };
                ownership.Add(recovered, [newGeneration]);
                Check(ownership.Clear(recovered) && table.Inspect(foreign) == RouteMatch.Exact && table.Removes == 2);
            }),
            ("missing row after crash or disconnect is safe to forget", (table, ownership, claims, _) =>
            {
                table.Put(foreign);
                ownership.Add(claims, [owned]);
                table.Forget(owned.Key);
                Check(ownership.Clear(claims) && table.Removes == 0 && table.Inspect(foreign) == RouteMatch.Exact);
            }),
            ("the gateway has no covering route on the tunnel", (_, _, _, _) =>
            {
                foreach (uint gateway in new uint[] {0x01000001, 0x7e000001, 0x80000001, 0xc0000001, 0xdffffffe})
                {
                    var prefixes = Ipv4Prefix.ExceptHost(gateway).ToArray();
                    Check(prefixes.All(prefix => !Contains(prefix, gateway) && !Contains(prefix, 0xe0000000)));
                    Check(prefixes.Sum(prefix => 1L << (32 - prefix.Length)) == ((224L << 24) - 1));
                    Check(prefixes.All(prefix => prefixes.Count(other => Contains(other, prefix.Network)) == 1));
                }
            }),
        };
        foreach (var (label, test) in cases)
        {
            var table = new FakeRoutes();
            RouteClaim[] durable = [];
            var ownership = new RouteOwnership(table, value => durable = value);
            test(table, ownership, [], () => durable);
            Console.WriteLine("PASS route ownership: " + label);
        }
        return cases.Length;
    }

    private static bool Contains(Ipv4Prefix prefix, uint address) => (address & uint.MaxValue << (32 - prefix.Length)) == prefix.Network;
    private static void Check(bool condition) { if (!condition) throw new Exception("Route ownership assertion failed."); }
    private static void Reject(Action action)
    {
        try { action(); }
        catch (InvalidOperationException) { return; }
        throw new Exception("The route operation should have failed.");
    }

    private sealed class FakeRoutes : ITunnelRoutes
    {
        private readonly Dictionary<RouteKey, OwnedRoute> rows = [];
        public RouteKey? Collide { get; set; }
        public bool FailAfterAdd { get; set; }
        public int Removes { get; private set; }

        public void Put(OwnedRoute route) => rows[route.Key] = route;
        public void Forget(RouteKey key) => rows.Remove(key);
        public RouteMatch Inspect(OwnedRoute route) => !rows.TryGetValue(route.Key, out var actual) ? RouteMatch.Missing :
            actual == route ? RouteMatch.Exact : RouteMatch.Different;
        public bool TryAdd(OwnedRoute route)
        {
            if (route.Key == Collide) { Put(route); return false; }
            Put(route);
            if (FailAfterAdd) throw new InvalidOperationException("Injected crash.");
            return true;
        }
        public bool TryRemove(OwnedRoute route)
        {
            if (Inspect(route) != RouteMatch.Exact) return false;
            Removes++;
            return rows.Remove(route.Key);
        }
    }
}
