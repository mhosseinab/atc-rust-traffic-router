package org.apache.traffic_control.traffic_router.core.router;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.traffic_control.traffic_router.core.config.ConfigHandler;
import org.apache.traffic_control.traffic_router.core.dns.ZoneManager;
import org.apache.traffic_control.traffic_router.core.ds.DeliveryService;
import org.apache.traffic_control.traffic_router.core.edge.Cache;
import org.apache.traffic_control.traffic_router.core.edge.CacheLocation;
import org.apache.traffic_control.traffic_router.core.edge.CacheRegister;
import org.apache.traffic_control.traffic_router.core.edge.Location;
import org.apache.traffic_control.traffic_router.core.edge.Node.IPVersions;
import org.apache.traffic_control.traffic_router.core.loc.GeolocationDatabaseUpdater;
import org.apache.traffic_control.traffic_router.core.loc.MaxmindGeolocationService;
import org.apache.traffic_control.traffic_router.core.loc.NetworkNode;
import org.apache.traffic_control.traffic_router.core.request.HTTPRequest;
import org.apache.traffic_control.traffic_router.core.router.StatTracker.Track;
import org.apache.traffic_control.traffic_router.geolocation.Geolocation;
import org.apache.traffic_control.traffic_router.geolocation.GeolocationService;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.zip.GZIPInputStream;

public final class LocationEvidence {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String COMMIT = "8fcb7f61523653d7c7c58b39b158bbd7e631ebe4";
    private static final String GEO_IP = "203.0.113.1";

    public static void main(String[] args) {
        try {
            generate(args);
        } catch (Exception failure) {
            failure.printStackTrace();
            System.exit(1);
        }
        // The pinned ZoneManager leaves its zone priming executor alive after destroy().
        System.exit(0);
    }

    private static void generate(String[] args) throws Exception {
        Path fixtures = Path.of(args[0]);
        Path scratch = Path.of(args[1]);
        Path output = Path.of(args[2]);
        Path testDatabase = Path.of(args[3]);

        ObjectNode result = JSON.createObjectNode();
        result.put("java_commit", COMMIT);
        result.put("java_runtime", Runtime.version().toString());
        JsonNode inputs = JSON.readTree(fixtures.resolve("coverage.json").toFile());
        result.set("inputs", inputs);
        NetworkNode regular = NetworkNode.generateTree(inputs.get("regular"), false, false);
        NetworkNode deep = NetworkNode.generateTree(inputs.get("deep"), false, true);
        if (regular == null || deep == null) {
            throw new IllegalStateException("Pinned Java rejected a coverage fixture");
        }
        recordPrefixes(result, regular, deep);

        JsonNode config = JSON.readTree(fixtures.resolve("config.json").toFile());
        CacheRegister cache = compile(config);
        ZoneManager.setZoneDirectory(scratch.resolve("zones").toFile());
        FixtureProvider provider = new FixtureProvider();
        TrafficRouter router = new TrafficRouter(cache, provider, provider, null, new StatTracker(),
                null, null, null);
        try {
            ObjectNode health = (ObjectNode) JSON.readTree(fixtures.resolve("health.json").toFile());
            router.setState(health);
            recordSelections(result, router, cache, provider, config.get("contentServers"), health);
            recordRefresh(result, regular, scratch, testDatabase);
        } finally {
            ZoneManager.destroy();
        }
        JSON.writerWithDefaultPrettyPrinter().writeValue(output.toFile(), result);
        Files.writeString(output, "\n", StandardOpenOption.APPEND);
    }

    private static CacheRegister compile(JsonNode config) throws Exception {
        ConfigHandler handler = new ConfigHandler();
        handler.setStatTracker(new StatTracker());
        CacheRegister cache = new CacheRegister();
        cache.setConfig(config.get("config"));
        cache.setStats(config.get("stats"));
        cache.setTrafficRouters(config.get("contentRouters"));
        JsonNode services = config.get("deliveryServices");
        Object compiled = invoke(handler, "parseDeliveryServiceConfig",
                new Class<?>[] {JsonNode.class, CacheRegister.class}, services, cache);
        invoke(handler, "parseDeliveryServiceMatchSets",
                new Class<?>[] {JsonNode.class, Map.class, CacheRegister.class}, services, compiled, cache);
        invoke(handler, "parseLocationConfig", new Class<?>[] {JsonNode.class, CacheRegister.class},
                config.get("edgeLocations"), cache);
        invoke(handler, "parseCacheConfig", new Class<?>[] {JsonNode.class, CacheRegister.class},
                config.get("contentServers"), cache);
        invoke(handler, "parseTopologyConfig",
                new Class<?>[] {JsonNode.class, Map.class, CacheRegister.class},
                config.get("topologies"), compiled, cache);
        return cache;
    }

    private static Object invoke(ConfigHandler handler, String name, Class<?>[] types, Object... args)
            throws Exception {
        Method method = ConfigHandler.class.getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method.invoke(handler, args);
    }

    private static void recordPrefixes(ObjectNode result, NetworkNode regular, NetworkNode deep)
            throws Exception {
        ArrayNode rows = result.putArray("prefixes");
        prefix(rows, regular, "regular", "ipv4-before-inner", "192.0.2.63");
        prefix(rows, regular, "regular", "ipv4-first-inner", "192.0.2.64");
        prefix(rows, regular, "regular", "ipv4-last-inner", "192.0.2.127");
        prefix(rows, regular, "regular", "ipv4-after-inner", "192.0.2.128");
        prefix(rows, regular, "regular", "ipv4-miss", GEO_IP);
        prefix(rows, regular, "regular", "ipv6-before-inner", "2001:db8:1:abcc:ffff:ffff:ffff:ffff");
        prefix(rows, regular, "regular", "ipv6-first-inner", "2001:db8:1:abcd::");
        prefix(rows, regular, "regular", "ipv6-last-inner", "2001:db8:1:abcd:ffff:ffff:ffff:ffff");
        prefix(rows, regular, "regular", "ipv6-after-inner", "2001:db8:1:abce::");
        prefix(rows, regular, "regular", "ipv6-miss", "2001:db8:2::1");
        prefix(rows, deep, "deep", "deep-empty-prefix", "192.0.2.64");
        prefix(rows, deep, "deep", "deep-present-prefix", "192.0.2.96");
        prefix(rows, deep, "deep", "deep-prefix-without-cache-field", "192.0.2.128");
        prefix(rows, deep, "deep", "deep-miss", GEO_IP);
        JsonNode defaults = JSON.readTree("{\"coverageZones\":{\"default4\":{\"network\":[\"0.0.0.0/0\"]},"
                + "\"default6\":{\"network6\":[\"::/0\"]}}}");
        result.set("defaultInput", defaults);
        NetworkNode withDefaults = NetworkNode.generateTree(defaults, true, false);
        prefix(rows, withDefaults, "defaultInput", "ipv4-explicit-default", GEO_IP);
        prefix(rows, withDefaults, "defaultInput", "ipv6-explicit-default", "2001:db8:2::1");
    }

    private static void prefix(ArrayNode rows, NetworkNode root, String table, String label, String ip)
            throws Exception {
        NetworkNode winner = root.getNetwork(ip);
        ObjectNode row = rows.addObject();
        row.put("case", label);
        row.put("input", ip);
        row.put("table", table);
        row.put("location", winner.getLoc());
        String display = winner.toString();
        row.put("prefix", winner.getLoc() == null ? null : display.substring(1, display.indexOf(']')));
        row.set("coordinates", coordinates(winner.getGeolocation()));
    }

    private static void recordSelections(ObjectNode result, TrafficRouter router, CacheRegister cache,
                                         FixtureProvider provider, JsonNode servers, ObjectNode health) throws Exception {
        ArrayNode selections = result.putArray("selections");
        select(selections, router, cache, provider, servers, "regular-v4", "192.0.2.64", "general", false);
        select(selections, router, cache, provider, servers, "regular-v6", "2001:db8:1:abcd::1", "general", false);
        select(selections, router, cache, provider, servers, "deep-empty-regular", "192.0.2.64", "deep", true);
        select(selections, router, cache, provider, servers, "deep-present", "192.0.2.96", "deep", true);
        select(selections, router, cache, provider, servers, "deep-absent-list-regular", "192.0.2.128", "deep", true);
        select(selections, router, cache, provider, servers, "backup-available", "198.51.100.1", "general", false);
        select(selections, router, cache, provider, servers, "geo-suppressed", "198.51.100.65", "general", false);
        select(selections, router, cache, provider, servers, "topology-capability", "198.51.100.129", "caps", false);
        select(selections, router, cache, provider, servers, "geo-tie", GEO_IP, "general", false);

        ArrayNode eligibility = result.putArray("eligibility");
        List<Cache> inner = cache.getCacheLocation("inner").getCaches();
        for (IPVersions family : List.of(IPVersions.IPV4ONLY, IPVersions.IPV6ONLY)) {
            ObjectNode row = eligibility.addObject();
            row.put("family", family.name());
            row.put("service", "general");
            row.put("location", "inner");
            row.set("considered", JSON.valueToTree(cacheIds(inner)));
            row.set("supporting", JSON.valueToTree(cacheIds(router.getSupportingCaches(
                    inner, cache.getDeliveryService("general"), family))));
        }
        ArrayNode capability = result.putArray("topologyCapability");
        DeliveryService caps = cache.getDeliveryService("caps");
        for (String id : List.of("cap-match", "cap-miss")) {
            Cache candidate = cache.getCacheMap().get(id);
            capability.addObject().put("cache", id)
                    .put("hasRequiredCapabilities", caps.hasRequiredCapabilities(candidate.getCapabilities()))
                    .put("assigned", candidate.hasDeliveryService("caps"));
        }
        DeliveryService explicitService = cache.getDeliveryService("explicit-caps");
        Cache explicitCache = cache.getCacheMap().get("inner-no-cap");
        ObjectNode explicit = result.putObject("explicitCapability");
        explicit.put("cache", explicitCache.getId())
                .put("hasRequiredCapabilities", explicitService.hasRequiredCapabilities(explicitCache.getCapabilities()))
                .put("assigned", explicitCache.hasDeliveryService(explicitService.getId()));
        ArrayNode explicitRows = JSON.createArrayNode();
        select(explicitRows, router, cache, provider, servers, "explicit-capability",
                "192.0.2.64", explicitService.getId(), false);
        explicit.set("selection", explicitRows.get(0));

        List<CacheLocation> geoLocations = cache.filterAvailableCacheLocations("general").stream()
                .filter(location -> location.isEnabledFor(CacheLocation.LocalizationMethod.GEO))
                .collect(Collectors.toList());
        ObjectNode geo = result.putObject("geoOrder");
        geo.put("providerInput", GEO_IP);
        geo.set("providerCoordinates", coordinates(provider.point));
        geo.set("cacheRegisterOrder", JSON.valueToTree(locationIds(geoLocations)));
        geo.set("orderedLocations", JSON.valueToTree(locationIds(router.orderLocations(geoLocations, provider.point))));
        geo.put("tieComparison", new LocationComparator(provider.point)
                .compare(cache.getCacheLocation("geo-a"), cache.getCacheLocation("geo-z")));

        ObjectNode changedHealth = health.deepCopy();
        ((ObjectNode) changedHealth.path("caches").path("geo-z-cache")).put("isAvailable", false);
        geo.putObject("fallbackHealthOverride").put("cache", "geo-z-cache").put("isAvailable", false);
        router.setState(changedHealth);
        select(selections, router, cache, provider, servers, "geo-tie-first-cache-down", GEO_IP, "general", false);
        router.setState(health);
    }

    private static void select(ArrayNode rows, TrafficRouter router, CacheRegister cache,
                               FixtureProvider provider, JsonNode servers, String label, String ip, String service,
                               boolean deep) throws Exception {
        HTTPRequest request = new HTTPRequest();
        request.setClientIP(ip);
        Track track = new Track();
        int callsBefore = provider.calls;
        List<Cache> candidates = router.selectCaches(request, cache.getDeliveryService(service), track, deep);
        String location = candidates == null || candidates.isEmpty() ? null
                : servers.get(candidates.get(0).getId()).get("locationId").asText();
        if (track.getResult() == Track.ResultType.DEEP_CZ) {
            location = "deep." + NetworkNode.getDeepInstance().getNetwork(ip).getLoc();
        }
        ObjectNode row = rows.addObject();
        row.put("case", label);
        row.put("client", ip);
        row.put("service", service);
        row.put("deep", deep);
        row.put("continueGeo", track.continueGeo);
        row.put("providerCalls", provider.calls - callsBefore);
        row.put("location", location);
        row.put("source", candidates == null ? null : track.getResult().name());
        row.put("backup", track.isFromBackupCzGroup());
        row.set("coordinates", coordinates(track.getResultLocation()));
        row.set("candidates", candidates == null ? JSON.nullNode() : JSON.valueToTree(cacheIds(candidates)));
        if (candidates != null) {
            ObjectNode addresses = row.putObject("candidateAddresses");
            for (Cache candidate : candidates) {
                InetAddress address = family(ip) == IPVersions.IPV6ONLY
                        ? candidate.getIp6() : candidate.getIp4();
                addresses.put(candidate.getId(), address == null ? null : address.getHostAddress());
            }
        }
        if (deep) {
            NetworkNode matched = NetworkNode.getDeepInstance().getNetwork(ip);
            CacheLocation direct = router.getDeepCoverageZoneCacheLocation(
                    ip, cache.getDeliveryService(service), family(ip));
            row.put("deepMatched", matched.getLoc());
            row.put("deepEligibleLocation", direct == null ? null : direct.getId());
        } else {
            NetworkNode matched = NetworkNode.getInstance().getNetwork(ip);
            CacheLocation primary = matched.getLoc() == null ? null : cache.getCacheLocation(matched.getLoc());
            if (primary != null && primary.getBackupCacheGroups() != null) {
                ArrayNode probes = row.putArray("backupChecks");
                for (String id : primary.getBackupCacheGroups()) {
                    CacheLocation backup = cache.getCacheLocation(id);
                    ObjectNode check = probes.addObject().put("location", id);
                    check.set("supporting", backup == null ? JSON.nullNode()
                            : JSON.valueToTree(cacheIds(router.getSupportingCaches(
                                    backup.getCaches(), cache.getDeliveryService(service), family(ip)))));
                }
            }
        }
    }


    private static IPVersions family(String ip) {
        return ip.contains(":") ? IPVersions.IPV6ONLY : IPVersions.IPV4ONLY;
    }

    private static void recordRefresh(ObjectNode result, NetworkNode regular, Path scratch,
                                      Path testDatabase) throws Exception {
        ObjectNode refresh = result.putObject("refresh");
        JsonNode malformed = JSON.readTree("{\"coverageZones\":{\"bad\":{\"network\":[\"192.0.2.0/255\"]}}}");
        refresh.set("invalidCoverage", malformed);
        refresh.put("invalidCoverageAccepted", NetworkNode.generateTree(malformed, false, false) != null);
        refresh.put("retainedCoverageInstance", NetworkNode.getInstance() == regular);
        refresh.put("retainedCoverageLocation", NetworkNode.getInstance().getNetwork("192.0.2.64").getLoc());

        Path good = scratch.resolve("good.mmdb");
        try (InputStream stream = new GZIPInputStream(Files.newInputStream(testDatabase))) {
            Files.copy(stream, good);
        }
        Path bad = Files.writeString(scratch.resolve("bad.mmdb"), "invalid test database");
        MaxmindGeolocationService provider = new MaxmindGeolocationService();
        FixtureDatabaseUpdater updater = new FixtureDatabaseUpdater(bad.toFile());
        try {
            updater.setDatabasesDirectory(scratch);
            updater.setDatabaseName(good.getFileName().toString());
            updater.setTrafficRouterManager(new TrafficRouterManager());
            updater.setMaxmindGeolocationService(provider);
            updater.loadDatabase();
            String probe = "81.2.69.160";
            Geolocation before = provider.location(probe);
            byte[] beforeBytes = Files.readAllBytes(good);
            refresh.put("maxmindInitialized", updater.isLoaded());
            refresh.put("invalidMaxmindAccepted", updater.updateDatabase());
            Geolocation after = provider.location(probe);
            refresh.put("maxmindInvalidCandidateVerified", updater.verified);
            refresh.put("maxmindProbeAddress", probe);
            refresh.set("maxmindProbeCoordinates", coordinates(before));
            refresh.put("maxmindProbeRetained", before != null && before.equals(after));
            refresh.put("maxmindFileRetained", Arrays.equals(beforeBytes, Files.readAllBytes(good)));
            refresh.put("maxmindRejectedCandidateRemoved", !Files.exists(bad));
        } finally {
            provider.destroy();
        }
    }

    private static final class FixtureDatabaseUpdater extends GeolocationDatabaseUpdater {
        private final File candidate;
        private boolean verified;

        FixtureDatabaseUpdater(File candidate) {
            this.candidate = candidate;
        }

        @Override public String getDataBaseURL() { return "fixture:invalid-maxmind"; }
        @Override protected boolean needsUpdating(File existing) { return true; }
        @Override protected File downloadDatabase(String url, File existing) { return candidate; }
        @Override public boolean verifyDatabase(File file) throws IOException {
            verified = true;
            return super.verifyDatabase(file);
        }
    }


    private static JsonNode coordinates(Geolocation point) {
        if (point == null) {
            return JSON.nullNode();
        }
        return JSON.createObjectNode().put("latitude", point.getLatitude()).put("longitude", point.getLongitude());
    }

    private static List<String> cacheIds(List<Cache> values) {
        return values.stream().map(Cache::getId).collect(Collectors.toList());
    }

    private static List<String> locationIds(List<? extends Location> values) {
        return values.stream().map(Location::getId).collect(Collectors.toList());
    }

    private static final class FixtureProvider implements GeolocationService {
        private final Geolocation point = new Geolocation(10, 10);
        private int calls;

        @Override public Geolocation location(String ip) {
            calls++;
            return ip.equals(GEO_IP) ? point : null;
        }
        @Override public void reloadDatabase() { }
        @Override public boolean verifyDatabase(File file) { return false; }
        @Override public boolean isInitialized() { return true; }
        @Override public void setDatabaseFile(File file) { }
    }
}
