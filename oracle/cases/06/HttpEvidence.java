import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.traffic_control.traffic_router.core.dns.ZoneManager;
import org.apache.traffic_control.traffic_router.core.ds.DeliveryService;
import org.apache.traffic_control.traffic_router.core.ds.SteeringRegistry;
import org.apache.traffic_control.traffic_router.core.edge.Cache;
import org.apache.traffic_control.traffic_router.core.edge.CacheRegister;
import org.apache.traffic_control.traffic_router.core.hash.ConsistentHasher;
import org.apache.traffic_control.traffic_router.core.hash.MD5HashFunction;
import org.apache.traffic_control.traffic_router.core.http.RouterFilter;
import org.apache.traffic_control.traffic_router.geolocation.Geolocation;
import org.apache.traffic_control.traffic_router.geolocation.GeolocationException;
import org.apache.traffic_control.traffic_router.core.edge.Node.IPVersions;
import org.apache.traffic_control.traffic_router.core.loc.NetworkNode;
import org.apache.traffic_control.traffic_router.core.request.HTTPRequest;
import org.apache.traffic_control.traffic_router.core.router.HTTPRouteResult;
import org.apache.traffic_control.traffic_router.core.router.StatTracker;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouter;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouterManager;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.MalformedURLException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

public final class HttpEvidence {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
    private static final String COMMIT = "8fcb7f61523653d7c7c58b39b158bbd7e631ebe4";
    private static final String HOST = "tr.http-only-test.bar";
    private static final String CLIENT = "12.34.56.78";
    private static final String DS = "http-only-test";
    private static final String GEO_CONFIG = "crconfig-geo.json";
    private static final String GEO_CLIENT = "192.0.2.9";
    private static final List<String> GEO_SERVICES = List.of(
            "geo-external", "geo-invalid", "geo-relative", "geo-same");
    private final Path directory;
    private final List<Object> cases = new ArrayList<>();
    private final ObjectNode baseline;

    private HttpEvidence(Path directory) throws IOException {
        this.directory = directory;
        baseline = (ObjectNode) load("crstates.json");
    }

    private JsonNode load(String name) throws IOException {
        return JSON.readTree(directory.resolve(name).toFile());
    }

    public static void main(String[] args) throws Exception {
        Locale.setDefault(Locale.US);
        HttpEvidence evidence = new HttpEvidence(Path.of(args[0]));
        evidence.capture();
        JSON.writerWithDefaultPrettyPrinter().writeValue(evidence.directory.resolve("expected.json").toFile(),
                Map.of("java_commit", COMMIT, "java_runtime", Runtime.version().toString(), "cases", evidence.cases));
        // Reproduces OracleProbe's bounded runner lifetime after stopping the current zone manager.
        System.exit(0);
    }

    private void capture() throws Exception {
        ZoneManager.setZoneDirectory(directory.resolve("zones").toFile());
        if (NetworkNode.generateTree(load("czf.json"), false) == null) {
            throw new IllegalStateException("Pinned Java rejected CZF");
        }
        try {
            Probe normal = new Probe("crconfig.json");
            String winner = normal.route("06-1-normal", HOST, "/stuff", "/stuff", null, false, CLIENT, baseline);
            ObjectNode cacheDown = baseline.deepCopy();
            ((ObjectNode) cacheDown.path("caches").path(winner)).put("isAvailable", false);
            String nextWinner = normal.route("06-1-cache-down", HOST, "/stuff", "/stuff", null, false, CLIENT, cacheDown);
            if (winner == null || nextWinner == null || winner.equals(nextWinner)) {
                throw new IllegalStateException("Expected cache-down reselection");
            }
            normal.route("06-2-no-ds", "tr.unknown.example.test", "/stuff", "/stuff", null, false, CLIENT, baseline);
            ObjectNode unavailable = baseline.deepCopy();
            ((ObjectNode) unavailable.path("deliveryServices").path(DS)).put("isAvailable", false);
            normal.route("06-2-unavailable", HOST, "/stuff", "/stuff", null, false, CLIENT, unavailable);
            normal.route("06-2-coverage-only-miss", HOST, "/stuff", "/stuff", null, false, "192.0.2.9", baseline);
            normal.route("06-3-tls-mismatch", HOST, "/stuff", "/stuff", null, true, CLIENT, baseline);
            normal.route("06-3-raw-path", HOST, "/a/b", "/a%2fb", "q=%2f", false, CLIENT, baseline);

            Probe bypass = new Probe("crconfig-bypass.json");
            bypass.route("06-2-failure-url", HOST, "/stuff", "/stuff", "token=abc", false, "192.0.2.9", baseline);
            bypass.route("06-2-unavailable-failure-url", HOST, "/stuff", "/stuff", null, false, CLIENT, unavailable);

            Probe strip = new Probe("crconfig-strip.json");
            strip.route("06-3-strip-special", HOST, "/a/b", "/a%2fb",
                    "x=1&fakeClientIpAddress=12.34.56.78&b=2&x=3&trred=true", false, "127.0.0.1", baseline);
            strip.route("06-3-multi-format", HOST, "/a/b", "/a%2fb", "format=json&trred=FaLsE&x=1", false, CLIENT, baseline);
            strip.route("06-3-single-format", HOST, "/a/b", "/a%2fb", "format=json&x=1", false, CLIENT, baseline);

            ObjectNode geoState = baseline.deepCopy();
            ObjectNode serviceStates = (ObjectNode) geoState.path("deliveryServices");
            serviceStates.removeAll();
            for (String service : GEO_SERVICES) {
                serviceStates.putObject(service).put("isAvailable", true);
            }

            Probe geo = new Probe(GEO_CONFIG);
            geo.routeGeo("06-2-geo-external", "geo-external", geoState, null);
            geo.routeGeo("06-2-geo-invalid", "geo-invalid", geoState, null);
            geo.routeGeo("06-2-geo-relative", "geo-relative", geoState, null);
            Geolocation providerLocation = new Geolocation(39, -105);
            geo.routeGeo("06-2-geo-same-ds", "geo-same", geoState, providerLocation);

            ObjectNode noEligibleLocation = geoState.deepCopy();
            ((ObjectNode) noEligibleLocation.path("deliveryServices").path("geo-same"))
                    .putArray("disabledLocations").add("location-0");
            geo.routeGeo("06-2-geo-retry-no-cache", "geo-same", noEligibleLocation, providerLocation);
        } finally {
            ZoneManager.destroy();
        }
    }

    private final class Probe {
        private final String config;
        private final long generation;
        private final RouterFilter filter = new RouterFilter();
        private final TrafficRouterManager manager = new TrafficRouterManager();
        private final ObservedRouter router;

        Probe(String config) throws Exception {
            this.config = config;
            JsonNode configJson = load(config);
            generation = configJson.path("stats").path("date").asLong();
            Method compile = ModelEvidence.class.getDeclaredMethod("compile", JsonNode.class);
            compile.setAccessible(true);
            CacheRegister register = (CacheRegister) compile.invoke(null, configJson);
            StatTracker stat = new StatTracker();
            router = new ObservedRouter(register, stat, manager);
            assign(TrafficRouterManager.class, manager, "trafficRouter", router);
            assign(RouterFilter.class, filter, "trafficRouterManager", manager);
            assign(RouterFilter.class, filter, "statTracker", stat);
            filter.setStaticContentWhiteList(List.of());
        }

        void routeGeo(String id, String service, ObjectNode state, Geolocation providerLocation) throws Exception {
            router.providerLocation = providerLocation;
            route(id, "tr." + service + ".bar", "/stuff", "/stuff", "token=abc", false, GEO_CLIENT, state);
        }

        String route(String id, String host, String path, String uri, String query, boolean secure,
                String client, ObjectNode state) throws Exception {
            manager.setState(state);
            MockHttpServletRequest request = new MockHttpServletRequest("GET", uri);
            request.setPathInfo(path);
            request.setScheme(secure ? "https" : "http");
            request.setSecure(secure);
            request.setServerName(host);
            request.setServerPort(secure ? 443 : 80);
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
            filter.doFilterInternal(request, response, (req, res) -> {
                throw new AssertionError("Unexpected filter pass-through");
            });

            Map<String, Object> input = new LinkedHashMap<>();
            input.put("host", host);
            input.put("path", path);
            input.put("raw_uri", uri);
            input.put("query", query);
            input.put("secure", secure);
            input.put("client_ip", router.trace.get("effective_client_ip"));
            if (router.providerLocation != null) {
                input.put("geolocation", coordinates(router.providerLocation));
            }
            if (!client.equals(input.get("client_ip"))) {
                input.put("servlet_peer", client);
            }

            Map<String, Object> expected = router.trace;
            expected.put("status", response.getStatus());
            expected.put("location", response.getHeader("Location"));
            expected.put("content_type", response.getContentType());
            expected.put("body", response.getContentAsString());
            expected.put("config_generation", generation);
            Map<String, List<String>> headers = new LinkedHashMap<>();
            for (String name : response.getHeaderNames()) {
                headers.put(name, List.copyOf(response.getHeaders(name)));
            }
            expected.put("headers", headers);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            row.put("config", config);
            row.put("request", input);
            row.put("state", state);
            row.put("expected", expected);
            if (id.equals("06-1-cache-down")) {
                row.put("health_sequence", List.of(
                        Map.of("timestamp_ms", 1000, "state", baseline),
                        Map.of("timestamp_ms", 2000, "state", state)));
            }
            cases.add(row);
            return (String) expected.get("winner");
        }
    }

    private static void assign(Class<?> owner, Object instance, String name, Object value) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        field.set(instance, value);
    }

    private static List<String> ids(List<Cache> caches) {
        return caches.stream().map(Cache::getId).collect(Collectors.toList());
    }

    private static Map<String, Double> coordinates(Geolocation location) {
        return Map.of("latitude", location.getLatitude(), "longitude", location.getLongitude());
    }

    private static final class ObservedRouter extends TrafficRouter {
        private Geolocation providerLocation;
        private Geolocation geoRetryLocation;
        private int providerLookups;
        private List<Cache> eligible;
        private String key;
        private Map<String, Object> trace;

        ObservedRouter(CacheRegister register, StatTracker stat, TrafficRouterManager manager) throws IOException {
            super(register, null, null, null, stat, null, null, manager);
            setSteeringRegistry(new SteeringRegistry());
        }

        @Override
        public Geolocation getLocation(String clientIp) {
            if (!GEO_CLIENT.equals(clientIp)) {
                throw new IllegalArgumentException("Unexpected lab geolocation query for " + clientIp);
            }
            providerLookups++;
            return providerLocation;
        }

        @Override
        public List<Cache> getCachesByGeo(DeliveryService service, Geolocation clientLocation,
                StatTracker.Track track, IPVersions requestVersion) throws GeolocationException {
            geoRetryLocation = clientLocation;
            return super.getCachesByGeo(service, clientLocation, track, requestVersion);
        }

        @Override
        protected List<Cache> selectCaches(HTTPRequest request, DeliveryService service, StatTracker.Track track)
                throws GeolocationException {
            List<Cache> selected = super.selectCaches(request, service, track);
            eligible = selected == null ? List.of() : selected;
            return selected;
        }

        @Override
        public String buildPatternBasedHashString(DeliveryService service, HTTPRequest request) {
            key = super.buildPatternBasedHashString(service, request);
            return key;
        }

        @Override
        public HTTPRouteResult route(HTTPRequest request, StatTracker.Track track)
                throws MalformedURLException, GeolocationException {
            eligible = List.of();
            key = null;
            geoRetryLocation = null;
            providerLookups = 0;
            HTTPRouteResult result = super.route(request, track);
            DeliveryService matched = getCacheRegister().getDeliveryService(request);
            DeliveryService routed = result == null ? null : result.getDeliveryService();
            trace = new LinkedHashMap<>();
            trace.put("delivery_service", matched == null ? null : matched.getId());
            trace.put("routed_delivery_service", routed == null ? null : routed.getId());
            if (matched != null && matched.getGeoRedirectUrl() != null) {
                trace.put("geo_redirect_url_type", matched.getGeoRedirectUrlType());
                trace.put("geo_retry_location", geoRetryLocation == null ? null : coordinates(geoRetryLocation));
                trace.put("geo_provider_lookups", providerLookups);
            }
            trace.put("reason", track.getResult().name());
            trace.put("detail", track.getResultDetails() == null ? null : track.getResultDetails().name());
            trace.put("key", key);
            trace.put("hash_bits", key == null ? null : String.format("%016x",
                    Double.doubleToRawLongBits(new MD5HashFunction().hash(key))));
            trace.put("eligible", ids(eligible));
            List<Cache> ranked = key == null ? List.of() : new ConsistentHasher().selectHashables(
                    eligible, routed.getDispersion(), key);
            trace.put("ranked", ids(ranked));
            trace.put("winner", ranked.isEmpty() ? null : ranked.get(0).getId());
            trace.put("effective_client_ip", request.getClientIP());
            trace.put("result_url", result == null || result.getUrl() == null ? null : result.getUrl().toString());
            return result;
        }
    }
}
