import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.traffic_control.traffic_router.core.config.ConfigHandler;
import org.apache.traffic_control.traffic_router.core.ds.DeliveryService;
import org.apache.traffic_control.traffic_router.core.ds.DeliveryServiceMatcher;
import org.apache.traffic_control.traffic_router.core.edge.Cache;
import org.apache.traffic_control.traffic_router.core.edge.CacheRegister;
import org.apache.traffic_control.traffic_router.core.request.HTTPRequest;
import org.apache.traffic_control.traffic_router.core.request.RequestMatcher;
import org.apache.traffic_control.traffic_router.core.router.StatTracker;
import org.apache.traffic_control.traffic_router.core.util.JsonUtils;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class ModelEvidence {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
    private static final String COMMIT = "8fcb7f61523653d7c7c58b39b158bbd7e631ebe4";

    public static void main(String[] args) throws Exception {
        Path input = Path.of(args[0]);
        Path output = Path.of(args[1]);
        Locale.setDefault(Locale.US);

        List<Object> fixtures = new ArrayList<>();
        for (String file : List.of("CrConfig.json", "CrConfig2.json", "CrConfig3.json",
                "CrConfig4.json", "CrConfig5.json")) {
            byte[] bytes = Files.readAllBytes(input.resolve(file));
            List<Probe> probes = new ArrayList<>();
            for (String host : List.of("tr.http-only-test.thecdn.example.com", "tr.http-only-test.bar",
                    "http-only-test.bar", "tr.unknown.bar", "TR.HTTP-ONLY-TEST.THECDN.EXAMPLE.COM",
                    "tr.http-only-test.thecdn.example.com.", "tr.http-only-test.thecdn.example.com:80")) {
                probes.add(new Probe(host, "/", null, Map.of()));
            }
            Map<String, Object> result = collect(JSON.readTree(bytes), probes);
            result.put("fixture", file);
            result.put("sha256", hex(MessageDigest.getInstance("SHA-256").digest(bytes)));
            fixtures.add(result);
        }

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("java_commit", COMMIT);
        evidence.put("java_runtime", Runtime.version().toString());
        evidence.put("locale", Locale.getDefault().toLanguageTag());
        evidence.put("fixtures", fixtures);
        evidence.put("synthetic", synthetic());
        evidence.put("pattern_probes", patternProbes());
        JSON.writerWithDefaultPrettyPrinter().writeValue(output.toFile(), evidence);
        Files.writeString(output, "\n", java.nio.file.StandardOpenOption.APPEND);
    }

    private static Map<String, Object> collect(JsonNode config, List<Probe> probes) throws Exception {
        CacheRegister cache = compile(config);
        List<DeliveryServiceMatcher> matchers = matchers(cache);
        List<Object> matcherRows = new ArrayList<>();
        for (int i = 0; i < matchers.size(); i++) {
            DeliveryServiceMatcher matcher = matchers.get(i);
            List<Object> clauses = new ArrayList<>();
            for (RequestMatcher clause : matcher.getRequestMatchers()) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("kind", clause.getType().name());
                row.put("regex", clause.getPattern().pattern());
                if (clause.getType() == DeliveryServiceMatcher.Type.HEADER) {
                    Field header = RequestMatcher.class.getDeclaredField("requestHeader");
                    header.setAccessible(true);
                    row.put("header", header.get(clause));
                }
                clauses.add(row);
            }
            matcherRows.add(Map.of("index", i, "service", matcher.getDeliveryService().getId(),
                    "clauses", clauses));
        }
        List<Object> decisions = new ArrayList<>();
        for (Probe probe : probes) {
            decisions.add(decide(cache, matchers, probe));
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("counts", Map.of(
                "caches", cache.getCacheMap().size(), "locations", cache.getCacheLocations().size(),
                "delivery_services", cache.getDeliveryServices().size(),
                "fqdns", cache.getFQDNToDeliveryServiceMap().size(), "matchers", matchers.size()));
        result.put("matchers", matcherRows);
        result.put("decisions", decisions);
        return result;
    }

    private static CacheRegister compile(JsonNode config) throws Exception {
        ConfigHandler handler = new ConfigHandler();
        handler.setStatTracker(new StatTracker());
        CacheRegister cache = new CacheRegister();
        cache.setConfig(config.get("config"));
        cache.setStats(config.get("stats"));
        cache.setTrafficRouters(config.get("contentRouters"));
        JsonNode ds = config.get("deliveryServices");
        Object deliveryServices = call(handler, "parseDeliveryServiceConfig",
                new Class<?>[] {JsonNode.class, CacheRegister.class}, ds, cache);
        call(handler, "parseDeliveryServiceMatchSets",
                new Class<?>[] {JsonNode.class, Map.class, CacheRegister.class},
                ds, deliveryServices, cache);
        call(handler, "parseLocationConfig", new Class<?>[] {JsonNode.class, CacheRegister.class},
                config.get("edgeLocations"), cache);
        call(handler, "parseCacheConfig", new Class<?>[] {JsonNode.class, CacheRegister.class},
                config.get("contentServers"), cache);
        if (config.has("topologies")) {
            call(handler, "parseTopologyConfig",
                    new Class<?>[] {JsonNode.class, Map.class, CacheRegister.class},
                    config.get("topologies"), deliveryServices, cache);
        }
        return cache;
    }

    private static Object call(ConfigHandler handler, String name, Class<?>[] types, Object... args)
            throws Exception {
        Method method = ConfigHandler.class.getDeclaredMethod(name, types);
        method.setAccessible(true);
        return method.invoke(handler, args);
    }

    @SuppressWarnings("unchecked")
    private static List<DeliveryServiceMatcher> matchers(CacheRegister cache) throws Exception {
        Field matchers = CacheRegister.class.getDeclaredField("deliveryServiceMatchers");
        matchers.setAccessible(true);
        return new ArrayList<>((Set<DeliveryServiceMatcher>) matchers.get(cache));
    }

    private static Map<String, Object> decide(CacheRegister cache, List<DeliveryServiceMatcher> matchers,
                                               Probe probe) {
        HTTPRequest request = new HTTPRequest();
        request.setHostname(probe.host);
        request.setPath(probe.path);
        request.setQueryString(probe.query);
        request.setHeaders(probe.headers);
        DeliveryService winner = cache.getDeliveryService(request);
        boolean exact = cache.getFQDNToDeliveryServiceMap().containsKey(request.getHostname());
        Integer index = null;
        if (!exact && winner != null) {
            for (int i = 0; i < matchers.size(); i++) {
                if (matchers.get(i).matches(request)) {
                    if (matchers.get(i).getDeliveryService() != winner) {
                        throw new IllegalStateException("Decision differs from matcher traversal");
                    }
                    index = i;
                    break;
                }
            }
            if (index == null) {
                throw new IllegalStateException("Winner did not appear in matcher traversal");
            }
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("request", Map.of("host", probe.host, "http", probe.target()));
        result.put("service", winner == null ? null : winner.getId());
        result.put("matcher_index", index);
        result.put("reason", exact ? "fqdn" : winner == null ? "no-match" : "matcher");
        return result;
    }

    private static Map<String, Object> synthetic() throws Exception {
        ObjectNode config = (ObjectNode) JSON.readTree("{\"config\":{},\"stats\":{\"date\":1},"
                + "\"contentRouters\":{},\"monitors\":{},\"trafficRouterLocations\":{},"
                + "\"edgeLocations\":{\"edge\":{\"latitude\":0,\"longitude\":0}},"
                + "\"contentServers\":{\"cache\":{\"locationId\":\"edge\",\"fqdn\":\"cache.invalid\","
                + "\"port\":80,\"ip\":\"127.0.0.1\",\"capabilities\":[\"unknown-feature\"]}},"
                + "\"deliveryServices\":{}}");
        ObjectNode services = (ObjectNode) config.get("deliveryServices");
        service(services, "broad", "broad.invalid",
                clause("HOST", ".*\\.video\\.invalid", ""));
        service(services, "exact", "video.invalid",
                clause("HOST", "exact-miss\\.invalid", ""));
        service(services, "overlap-first", "first.invalid",
                clause("HOST", "overlap\\.invalid", ""));
        service(services, "overlap-second", "second.invalid",
                clause("HOST", "overlap\\.invalid", ""));
        service(services, "header-and-path", "combo.invalid",
                clause("HOST", "header\\.invalid", ""),
                clause("HEADER", "yes", "x-test"),
                clause("PATH", "/movie", ""));
        ObjectNode required = service(services, "required", "required.invalid",
                clause("HOST", "required.invalid", ""));
        required.putArray("requiredCapabilities").add("unknown-feature");
        required.put("topology", "local");
        config.putObject("topologies").putObject("local").putArray("nodes").add("edge");
        service(services, "empty", "empty.invalid");
        service(services, "after-empty", "after.invalid",
                clause("HOST", "after\\.invalid", ""));
        List<Probe> probes = List.of(
                new Probe("tr.video.invalid", "/", null, Map.of()),
                new Probe("x.video.invalid", "/", null, Map.of()),
                new Probe("overlap.invalid", "/", null, Map.of()),
                new Probe("empty.invalid", "/", null, Map.of()),
                new Probe("after.invalid", "/", null, Map.of()),
                new Probe("header.invalid", "/movie", null, Map.of("x-test", "yes")),
                new Probe("header.invalid", "/movie", null, Map.of()),
                new Probe("header.invalid", "/prefix/movie", null, Map.of("x-test", "yes")),
                new Probe("header.invalid", "/movie", "", Map.of("x-test", "yes")),
                new Probe("header.invalid", "/movie", "a=1", Map.of("x-test", "yes")));
        Map<String, Object> result = collect(config, probes);
        result.put("config", config);
        CacheRegister compiled = compile(config);
        Cache javaCache = compiled.getCacheMap().get("cache");
        DeliveryService javaRequired = compiled.getDeliveryService("required");
        result.put("topology_assignment", Map.of(
                "service", javaRequired.getId(), "topology", javaRequired.getTopology(),
                "cache", javaCache.getId(),
                "assigned", javaCache.hasDeliveryService(javaRequired.getId())));
        ObjectNode values = JSON.createObjectNode();
        values.putNull("null_value");
        values.put("zero", 0);
        result.put("coercion", Map.of(
                "missing_opt_int", JsonUtils.optInt(values, "absent", 9),
                "null_opt_int", JsonUtils.optInt(values, "null_value", 9),
                "zero_opt_int", JsonUtils.optInt(values, "zero", 9),
                "missing_opt_boolean", JsonUtils.optBoolean(values, "absent", true),
                "null_opt_boolean", JsonUtils.optBoolean(values, "null_value", true),
                "zero_opt_boolean", JsonUtils.optBoolean(values, "zero", true),
                "unknown_capabilities", javaCache.getCapabilities(),
                "unknown_capability_matches", javaRequired.hasRequiredCapabilities(javaCache.getCapabilities()),
                "missing_capability_matches", javaRequired.hasRequiredCapabilities(Set.of())));
        return result;
    }

    private static List<Object> patternProbes() {
        List<Object> result = new ArrayList<>();
        for (String[] example : new String[][] {
                {"k", "K"}, {"k", "K"}, {"é", "é"}, {"é", "É"},
                {"a.b", "a b"}, {"a.b", "a😀b"},
                {"movie(?=x)x", "moviex"}, {"(ab)\\1", "abab"}
        }) {
            HTTPRequest request = new HTTPRequest();
            request.setPath(example[1]);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("expression", example[0]);
            row.put("input", example[1]);
            try {
                var matcher = new RequestMatcher(DeliveryServiceMatcher.Type.PATH, example[0]);
                row.put("accepted", true);
                row.put("matches", matcher.matches(request));
            } catch (IllegalArgumentException | IllegalStateException rejected) {
                row.put("accepted", false);
                row.put("java_error", rejected.getMessage());
            }
            result.add(row);
        }
        return result;
    }

    @SafeVarargs
    private static ObjectNode service(ObjectNode services, String id, String domain,
                                      Map<String, String>... clauses) {
        ObjectNode service = services.putObject(id);
        service.put("routingName", "tr");
        service.putArray("domains").add(domain);
        service.put("coverageZoneOnly", false);
        var matchlist = service.putArray("matchsets").addObject().put("protocol", "HTTP").putArray("matchlist");
        for (var clause : clauses) {
            matchlist.add(JSON.valueToTree(clause));
        }
        return service;
    }

    private static Map<String, String> clause(String kind, String regex, String target) {
        return Map.of("match-type", kind, "regex", regex, "target", target);
    }

    private static String hex(byte[] value) {
        var result = new StringBuilder();
        for (byte item : value) {
            result.append(String.format("%02x", item));
        }
        return result.toString();
    }

    private static final class Probe {
        private final String host;
        private final String path;
        private final String query;
        private final Map<String, String> headers;

        private Probe(String host, String path, String query, Map<String, String> headers) {
            this.host = host;
            this.path = path;
            this.query = query;
            this.headers = headers;
        }

        private Map<String, Object> target() {
            Map<String, Object> target = new LinkedHashMap<>();
            target.put("path", path);
            target.put("query", query);
            target.put("headers", headers);
            return target;
        }
    }
}
