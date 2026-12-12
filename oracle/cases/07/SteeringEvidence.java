import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.maxmind.geoip2.model.AnonymousIpResponse;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.MalformedURLException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.apache.traffic_control.traffic_router.core.dns.ZoneManager;
import org.apache.traffic_control.traffic_router.core.ds.DeliveryService;
import org.apache.traffic_control.traffic_router.core.ds.Steering;
import org.apache.traffic_control.traffic_router.core.ds.SteeringRegistry;
import org.apache.traffic_control.traffic_router.core.ds.SteeringWatcher;
import org.apache.traffic_control.traffic_router.core.edge.Cache;
import org.apache.traffic_control.traffic_router.core.edge.CacheRegister;
import org.apache.traffic_control.traffic_router.core.edge.InetRecord;
import org.apache.traffic_control.traffic_router.core.http.RouterFilter;
import org.apache.traffic_control.traffic_router.core.loc.AnonymousIp;
import org.apache.traffic_control.traffic_router.core.loc.AnonymousIpDatabaseService;
import org.apache.traffic_control.traffic_router.core.loc.FederationRegistry;
import org.apache.traffic_control.traffic_router.core.loc.FederationsWatcher;
import org.apache.traffic_control.traffic_router.core.loc.NetworkNode;
import org.apache.traffic_control.traffic_router.core.loc.RegionalGeo;
import org.apache.traffic_control.traffic_router.core.loc.RegionalGeoResult;
import org.apache.traffic_control.traffic_router.core.request.HTTPRequest;
import org.apache.traffic_control.traffic_router.core.router.HTTPRouteResult;
import org.apache.traffic_control.traffic_router.core.router.StatTracker;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouter;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouterManager;
import org.apache.traffic_control.traffic_router.core.util.CidrAddress;
import org.apache.traffic_control.traffic_router.geolocation.Geolocation;
import org.apache.traffic_control.traffic_router.geolocation.GeolocationException;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

public final class SteeringEvidence {
    private static final String COMMIT = "8fcb7f61523653d7c7c58b39b158bbd7e631ebe4";
    private static final String ENTRY = "client-steering-diversity-test";
    private static final String HOST = "cdn." + ENTRY + ".thecdn.example.com";
    private static final String CLIENT = "192.168.42.10";
    private static final String BASE = "crconfig.json";
    private static final String STEERING = "steering.json";
    private static final String QUERY = "entry=q&item1=a&item2=b&item3=c&item4=d&item5=e";
    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
    private final Path directory;
    private final ObjectNode health;
    private final List<Map<String, Object>> cases = new ArrayList<>();
    private final List<Map<String, Object>> updates = new ArrayList<>();
    private final List<Map<String, Object>> federation = new ArrayList<>();

    private SteeringEvidence(Path directory) throws IOException {
        this.directory = directory;
        health = (ObjectNode) read("health.json");
    }

    public static void main(String[] args) throws Exception {
        SteeringEvidence evidence = new SteeringEvidence(Path.of(args[0]));
        evidence.capture();
        JSON.writerWithDefaultPrettyPrinter().writeValue(evidence.directory.resolve("expected.json").toFile(),
                Map.of("java_commit", COMMIT, "java_runtime", Runtime.version().toString(), "cases", evidence.cases,
                       "updates", evidence.updates, "federation", evidence.federation));
        System.exit(0);
    }

    private JsonNode read(String name) throws IOException {
        return JSON.readTree(directory.resolve(name).toFile());
    }

    private String text(String name) throws IOException {
        return Files.readString(directory.resolve(name));
    }

    private void capture() throws Exception {
        ZoneManager.setZoneDirectory(directory.resolve("zones").toFile());
        JsonNode coverage = read("coverage.json");
        check(NetworkNode.generateTree(coverage, false) != null, "regular coverage rejected");
        check(NetworkNode.generateTree(coverage, false, true) != null, "deep coverage rejected");
        try {
            Probe base = new Probe(BASE);
            check(base.update(STEERING), "initial steering rejected");
            base.route("07-1-diversity", HOST, "/foo", null, CLIENT, health);
            Probe geo = new Probe(BASE);
            check(geo.update("steering-geo.json"), "geographic steering rejected");
            geo.route("07-1-geographic-order", HOST, "/foo", null, CLIENT, health);
            base.route("07-1-query-affinity", HOST, "/foo/watch", QUERY, CLIENT, health);
            ObjectNode unavailable = health.deepCopy();
            disable(unavailable, "deliveryServices", "csd-target-1");
            base.route("07-2-unavailable-target", HOST, "/foo", QUERY, CLIENT, unavailable);
            Probe tls = new Probe("crconfig-tls.json");
            check(tls.update(STEERING), "TLS case steering rejected");
            tls.route("07-2-target-tls-precedes-health", HOST, "/foo", QUERY, CLIENT, unavailable);
            ObjectNode allUnavailable = health.deepCopy();
            for (int i = 1; i <= 5; i++) {
                disable(allUnavailable, "deliveryServices", "csd-target-" + i);
            }
            base.route("07-2-all-targets-unavailable", HOST, "/foo", QUERY, CLIENT, allUnavailable);
            ObjectNode cachesDown = health.deepCopy();
            health.path("caches").fieldNames().forEachRemaining(id -> disable(cachesDown, "caches", id));
            base.route("07-2-no-caches-entry-bypass", HOST, "/foo", QUERY, CLIENT, cachesDown);
            capturePolicies(base);
            captureUpdates();
            captureFederation();
        } finally {
            ZoneManager.destroy();
        }
    }

    private void capturePolicies(Probe base) throws Exception {
        final String anonymousHost = "cdn.policy-anonymous.thecdn.example.com";
        base.anonymous.ready = true;
        base.route("07-2-anonymous-disabled", anonymousHost, "/foo", null, "192.0.2.9", health);
        base.anonymousRules = "anonymous_ip.json";
        base.route("07-2-anonymous-whitelist-v4", anonymousHost, "/foo", null, "192.168.30.5", health);
        base.route("07-2-anonymous-whitelist-v6", anonymousHost, "/foo", null, "2001:550:90a::42", health);
        base.route("07-2-anonymous-block", anonymousHost, "/foo", null, "192.0.2.9", health);
        base.anonymous.ready = false;
        base.route("07-2-anonymous-provider-unavailable", anonymousHost, "/foo", null, "192.0.2.9", health);
        base.anonymous.ready = true;
        base.anonymousRules = "anonymous_ip_no_whitelist.json";
        base.route("07-2-anonymous-whitelist-removed", anonymousHost, "/foo", null, "192.168.30.5", health);
        base.anonymousRules = "anonymous-no-redirect.json";
        base.route("07-2-anonymous-forbidden", anonymousHost, "/foo", null, "192.0.2.9", health);

        base.postal = "N6G5B1";
        base.regional = true;
        base.route("07-2-regional-relative", "cdn.ds-geoblock-include.thecdn.example.com", "/live2", null, CLIENT, health);
        base.postal = "V5G4X2";
        base.route("07-2-regional-allowed", "cdn.ds-geoblock-include.thecdn.example.com", "/live2", null, CLIENT, health);
        base.route("07-2-regional-external", "cdn.ds-geoblock-redirect-https.thecdn.example.com", "/httpsredirect", null, CLIENT, health);
        base.postal = "";
        base.route("07-2-regional-coordinate-hit", "cdn.ds-geoblock-exclude.thecdn.example.com", "/live1", null, CLIENT, health);
        base.latitude = 15.0;
        base.route("07-2-regional-coordinate-miss", "cdn.ds-geoblock-exclude.thecdn.example.com", "/live1", null, CLIENT, health);
        base.latitude = 10.0;
        base.route("07-2-regional-no-rule", "cdn.ds-geoblock-include.thecdn.example.com", "/missing", null, CLIENT, health);
        base.route("07-2-multi-target-policy-skipped", HOST, "/foo", null, CLIENT, health);

        Probe multi = new Probe("crconfig-regional.json");
        check(multi.update(STEERING), "regional steering rejected");
        multi.anonymousRules = "anonymous_ip.json";
        multi.anonymous.ready = true;
        multi.regional = true;
        multi.postal = "N6G5B1";
        multi.route("07-2-multi-regional-relative", HOST, "/foo/relative", null, CLIENT, health);
        multi.route("07-2-multi-regional-external", HOST, "/foo/external", null, CLIENT, health);
        multi.postal = "V5G4X2";
        multi.route("07-2-multi-regional-allowed", HOST, "/foo/relative", null, CLIENT, health);
    }

    private void captureUpdates() throws Exception {
        Probe probe = new Probe(BASE);
        String host = "cdn.steering-test-1.thecdn.example.com";
        check(probe.update(STEERING), "first steering feed rejected");
        String routePath = "/update-4";
        updateRow("accepted", probe, true, true);
        probe.route("07-3-steering-before", host, routePath, null, CLIENT, health);
        probe.route("07-3-steering-path-filter", host, "/a/force-to-target-1/b", null, CLIENT, health);
        boolean verified = probe.watcher.verifyDatabase(directory.resolve("steering-interrupted.json").toFile());
        boolean used = probe.update("steering-interrupted.json");
        updateRow("interrupted", probe, verified, used);
        probe.route("07-3-steering-after-interruption", host, routePath, null, CLIENT, health);
        boolean replaced = probe.update("steering2.json");
        updateRow("complete", probe, true, replaced);
        probe.route("07-3-steering-after-replacement", host, routePath, null, CLIENT, health);
    }

    private void updateRow(String stage, Probe probe, boolean verified, boolean used) {
        Steering entry = probe.registry.get("steering-test-1");
        updates.add(Map.of("stage", stage, "verified", verified, "use_data", used,
            "weights", entry.getTargets().stream().map(t -> t.getWeight()).toArray(),
            "has_diversity_entry", probe.registry.has(ENTRY), "accepted_generation", probe.steeringGeneration,
            "accepted_feed", probe.activeSteering));
    }

    private void captureFederation() throws Exception {
        FederationRegistry registry = new FederationRegistry();
        FederationsWatcher watcher = new FederationsWatcher();
        watcher.setFederationRegistry(registry);
        check(watcher.useData(text("federation.json")), "federation rejected");
        for (String client : List.of("12.34.10.1", "12.34.10.2", "2001:dead:beef:164::2", "2001:dead:beef:164::3")) {
            federationLookup(registry, "accepted", "federation-test", client);
        }
        federationLookup(registry, "accepted", "other-ds", "12.34.10.1");
        check(!watcher.useData("{\"response\": ["), "interrupted federation accepted");
        federationLookup(registry, "interrupted", "federation-test", "12.34.10.1");
    }

    private void federationLookup(FederationRegistry registry, String stage, String service, String client) throws Exception {
        List<InetRecord> records = registry.findInetRecords(service, CidrAddress.fromString(client));
        InetRecord record = records == null || records.isEmpty() ? null : records.get(0);
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("stage", stage);
        row.put("service", service);
        row.put("client", client);
        row.put("alias", record == null ? null : record.getAlias());
        row.put("ttl", record == null ? null : record.getTTL());
        federation.add(row);
    }

    private final class Probe {
        private final String config;
        private final long generation;
        private final RouterFilter filter = new RouterFilter();
        private final TrafficRouterManager manager = new TrafficRouterManager();
        private final SteeringRegistry registry = new SteeringRegistry();
        private final SteeringWatcher watcher = new SteeringWatcher();
        private final SyntheticAnonymous anonymous = new SyntheticAnonymous();
        private final ObservedRouter router;
        private String activeSteering;
        private int steeringGeneration;
        private String anonymousRules;
        private boolean regional;
        private String postal;
        private double latitude = 10.0;

        Probe(String config) throws Exception {
            this.config = config;
            JsonNode configJson = read(config);
            generation = configJson.path("stats").path("date").asLong();
            Method compile = ModelEvidence.class.getDeclaredMethod("compile", JsonNode.class);
            compile.setAccessible(true);
            CacheRegister register = (CacheRegister) compile.invoke(null, configJson);
            StatTracker stat = new StatTracker();
            router = new ObservedRouter(register, stat, manager, anonymous, registry);
            assign(TrafficRouterManager.class, manager, "trafficRouter", router);
            assign(RouterFilter.class, filter, "trafficRouterManager", manager);
            assign(RouterFilter.class, filter, "statTracker", stat);
            filter.setStaticContentWhiteList(List.of());
            watcher.setSteeringRegistry(registry);
        }

        boolean update(String name) throws IOException {
            boolean verified = watcher.verifyDatabase(directory.resolve(name).toFile());
            boolean used = watcher.useData(text(name));
            if (verified && used) {
                activeSteering = name;
                steeringGeneration++;
            }
            return used;
        }

        void route(String id, String host, String path, String query, String client, JsonNode state) throws Exception {
            manager.setState(state);
            if (anonymousRules == null) {
                AnonymousIp.getCurrentConfig().enabled = false;
            } else {
                check(AnonymousIp.parseConfigFile(directory.resolve(anonymousRules).toFile(), false), "anonymous config rejected");
                AnonymousIp.getCurrentConfig().enabled = true;
            }
            if (regional) {
                check(RegionalGeo.parseConfigFile(directory.resolve("regional.json").toFile(), false), "regional config rejected");
            }
            anonymous.lookups = 0;
            router.postal = postal;
            router.latitude = latitude;
            MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
            request.setPathInfo(path);
            request.setScheme("http");
            request.setServerName(host);
            request.setServerPort(80);
            request.setLocalPort(8080);
            request.setRemoteAddr(client);
            request.setQueryString(query);
            if (query != null) {
                for (String item : query.split("&")) {
                    String[] parts = item.split("=", 2);
                    request.addParameter(URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
                            parts.length == 2 ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "");
                }
            }
            MockHttpServletResponse response = new MockHttpServletResponse();
            filter.doFilterInternal(request, response, (req, res) -> { throw new AssertionError("Unexpected pass-through"); });

            Map<String, Object> input = new LinkedHashMap<>();
            input.put("host", host);
            input.put("path", path);
            input.put("raw_uri", path);
            input.put("query", query);
            input.put("secure", false);
            input.put("client_ip", client);
            if (postal != null) {
                input.put("geolocation", Map.of("latitude", latitude, "longitude", 55.5, "postal_code", postal, "country_code", "CA"));
            }
            Map<String, Object> policy = new LinkedHashMap<>();
            policy.put("anonymous_enabled", anonymousRules != null);
            policy.put("anonymous_rules", anonymousRules);
            policy.put("anonymous_provider_ready", anonymous.ready);
            policy.put("anonymous_classification", anonymous.ready ? Map.of("anonymous_vpn", true) : null);
            policy.put("regional_rules", regional ? "regional.json" : null);
            Map<String, Object> expected = router.trace;
            expected.put("status", response.getStatus());
            expected.put("location", response.getHeader("Location"));
            expected.put("content_type", response.getContentType());
            expected.put("body", response.getContentAsString());
            expected.put("config_generation", generation);
            expected.put("anonymous_lookups", anonymous.lookups);
            Map<String, List<String>> headers = new LinkedHashMap<>();
            for (String name : response.getHeaderNames()) {
                headers.put(name, List.copyOf(response.getHeaders(name)));
            }
            expected.put("headers", headers);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            row.put("config", config);
            row.put("steering", activeSteering);
            row.put("steering_generation", steeringGeneration);
            row.put("request", input);
            row.put("health", state);
            row.put("policy", policy);
            row.put("expected", expected);
            cases.add(row);
        }
    }

    private static final class SyntheticAnonymous extends AnonymousIpDatabaseService {
        private boolean ready;
        private int lookups;
        @Override public boolean isInitialized() { return ready; }
        @Override public AnonymousIpResponse lookupIp(InetAddress address) {
            lookups++;
            return new AnonymousIpResponse() { @Override public boolean isAnonymousVpn() { return true; } };
        }
    }

    private static final class ObservedRouter extends TrafficRouter {
        private final SteeringRegistry registry;
        private List<Map<String, Object>> attempts;
        private Map<String, Object> trace;
        private String postal;
        private double latitude;

        ObservedRouter(CacheRegister register, StatTracker stat, TrafficRouterManager manager,
                SyntheticAnonymous anonymous, SteeringRegistry registry) throws IOException {
            super(register, null, null, anonymous, stat, null, null, manager);
            this.registry = registry;
            setSteeringRegistry(registry);
        }

        @Override public Geolocation getClientGeolocation(String client, StatTracker.Track track, DeliveryService ds) {
            if (postal == null) { return null; }
            Geolocation value = new Geolocation(latitude, 55.5);
            value.setPostalCode(postal);
            value.setCountryCode("CA");
            return value;
        }

        @Override protected List<Cache> selectCaches(HTTPRequest request, DeliveryService ds, StatTracker.Track track,
                boolean deep) throws GeolocationException {
            List<Cache> selected = super.selectCaches(request, ds, track, deep);
            DeliveryService entry = getCacheRegister().getDeliveryService(request);
            Steering steering = entry == null ? null : registry.get(entry.getId());
            String key = steering != null && steering.isClientSteering()
                ? buildPatternBasedHashString(entry.getConsistentHashRegex(), request.getPath()) + ds.extractSignificantQueryParams(request)
                : buildPatternBasedHashString(ds, request);
            Map<String, Object> attempt = new LinkedHashMap<>();
            attempt.put("service", ds.getId());
            attempt.put("deep", deep);
            attempt.put("reason", Objects.toString(track.getResult(), null));
            attempt.put("candidates", selected == null ? null : selected.stream().map(Cache::getId).toArray());
            attempt.put("cache_key", key);
            attempts.add(attempt);
            return selected;
        }

        @Override public HTTPRouteResult route(HTTPRequest request, StatTracker.Track track)
                throws MalformedURLException, GeolocationException {
            attempts = new ArrayList<>();
            HTTPRouteResult result = super.route(request, track);
            DeliveryService entry = getCacheRegister().getDeliveryService(request);
            List<String> chain = result == null ? List.of() :
                result.getDeliveryServices().stream().map(DeliveryService::getId).collect(java.util.stream.Collectors.toList());
            List<String> targets = !chain.isEmpty() && entry != null && entry.getId().equals(chain.get(0))
                ? chain.subList(1, chain.size()) : chain;
            trace = new LinkedHashMap<>();
            trace.put("route_status", result == null ? null : result.getResponseCode());
            trace.put("entry", entry == null ? null : entry.getId());
            trace.put("targets", targets);
            trace.put("delivery_service_chain", chain);
            trace.put("urls", result == null ? List.of() : result.getUrls().stream().map(url -> Objects.toString(url, null)).toArray());
            trace.put("reason", Objects.toString(track.getResult(), null));
            trace.put("detail", Objects.toString(track.getResultDetails(), null));
            trace.put("attempts", attempts);
            RegionalGeoResult regional = track.getRegionalGeoResult();
            trace.put("regional", regional == null ? null : regional.getType().name());
            return result;
        }
    }

    private static void disable(ObjectNode state, String group, String id) {
        ((ObjectNode) state.path(group).path(id)).put("isAvailable", false);
    }

    private static void assign(Class<?> owner, Object instance, String name, Object value) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        field.set(instance, value);
    }

    private static void check(boolean condition, String message) {
        if (!condition) { throw new IllegalStateException(message); }
    }
}
