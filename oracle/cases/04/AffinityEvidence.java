import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.apache.traffic_control.traffic_router.core.ds.DeliveryService;
import org.apache.traffic_control.traffic_router.core.ds.Dispersion;
import org.apache.traffic_control.traffic_router.core.hash.ConsistentHasher;
import org.apache.traffic_control.traffic_router.core.hash.DefaultHashable;
import org.apache.traffic_control.traffic_router.core.hash.MD5HashFunction;
import org.apache.traffic_control.traffic_router.core.hash.NumberSearcher;
import org.apache.traffic_control.traffic_router.core.request.HTTPRequest;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouter;
import org.mockito.Mockito;

public final class AffinityEvidence {
    private static final ObjectMapper JSON =
        new ObjectMapper().enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
    private static final MD5HashFunction HASH = new MD5HashFunction();

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte value : bytes) {
            out.append(String.format("%02x", value & 0xff));
        }
        return out.toString();
    }

    private static String bits(double value) {
        return String.format("%016x", Double.doubleToRawLongBits(value));
    }

    private static Map<String, Object> input(String label, String key) throws Exception {
        byte[] bytes = (key == null ? "" : key).getBytes(StandardCharsets.UTF_8);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("label", label);
        result.put("input", key);
        result.put("utf8_hex", hex(bytes));
        result.put("md5_hex", hex(MessageDigest.getInstance("MD5").digest(bytes)));
        result.put("hash_bits", bits(HASH.hash(key)));
        return result;
    }

    private static ObjectNode serviceConfig() {
        ObjectNode config = JSON.createObjectNode();
        config.put("coverageZoneOnly", false);
        config.put("routingName", "tr");
        config.putArray("domains").add("example.invalid");
        config.putObject("ttls");
        config.putArray("consistentHashQueryParams").add("a").add("b").add("𐀀").add("\uE000");
        return config;
    }

    private static Map<String, Object> key(TrafficRouter router, String label, String path,
        String query, String regex, boolean explicitNull) throws Exception {
        ObjectNode config = serviceConfig();
        if (regex != null) {
            config.put("consistentHashRegex", regex);
        }
        DeliveryService service = new DeliveryService("affinity", config);
        if (explicitNull) {
            service.setConsistentHashRegex(null);
        }
        HTTPRequest request = new HTTPRequest();
        request.setPath(path);
        request.setQueryString(query);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("label", label);
        result.put("path", path);
        result.put("query", query);
        result.put("regex", service.getConsistentHashRegex());
        result.put("configured_regex", regex);
        result.put("explicit_null_regex", explicitNull);
        try {
            String actual = router.buildPatternBasedHashString(service, request);
            result.put("key", actual);
            result.put("key_hex", hex(actual.getBytes(StandardCharsets.UTF_8)));
            result.put("hash_bits", bits(HASH.hash(actual)));
        } catch (IllegalArgumentException | ArrayIndexOutOfBoundsException error) {
            result.put("error", error.getClass().getSimpleName());
        }
        return result;
    }

    private static final class Node extends DefaultHashable {
        final String id;
        final String hashId;
        final int count;
        final Double[] explicit;

        Node(String id, String hashId, int count, int order) {
            this.id = id;
            this.hashId = hashId;
            this.count = count;
            this.explicit = null;
            generateHashes(hashId, count);
            setOrder(order);
        }

        Node(String id, int order, Double... points) {
            this.id = id;
            this.hashId = null;
            this.count = points.length;
            this.explicit = points;
            setOrder(order);
        }

        @Override public boolean hasHashes() {
            return explicit == null ? super.hasHashes() : explicit.length != 0;
        }

        @Override public List<Double> getHashValues() {
            return explicit == null ? super.getHashValues() : Arrays.asList(explicit);
        }

        @Override public double getClosestHash(double target) {
            return explicit == null ? super.getClosestHash(target)
                : explicit[NumberSearcher.findClosest(explicit, target)];
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> ranking(String label, String key, List<Node> input,
        int limit, boolean shuffle) throws Exception {
        ConsistentHasher hasher = new ConsistentHasher();
        var method = ConsistentHasher.class.getDeclaredMethod("sortHashables", List.class, String.class);
        method.setAccessible(true);
        var sorted = (SortedMap<Double, Node>) method.invoke(hasher, input, key);
        List<Map<String, Object>> rank = new ArrayList<>();
        for (var entry : sorted.entrySet()) {
            Node node = entry.getValue();
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", node.id);
            item.put("delta_bits", bits(entry.getKey()));
            item.put("nearest_bits", node.hasHashes() ? bits(node.getClosestHash(HASH.hash(key))) : null);
            rank.add(item);
        }

        ObjectNode config = serviceConfig();
        config.putObject("dispersion").put("limit", limit).put("shuffled", false);
        List<String> limited = ids(hasher.selectHashables(input, new Dispersion(config), key));
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("label", label);
        result.put("key", key);
        result.put("limit", new Dispersion(config).getLimit());
        result.put("shuffle", shuffle);
        result.put("unlimited", ids(hasher.selectHashables(input, key)));
        result.put("limited", limited);
        result.put("rank", rank);
        List<Map<String, Object>> nodes = new ArrayList<>();
        for (Node node : input) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", node.id);
            row.put("order", node.getOrder());
            row.put("count", node.count);
            row.put("hash_id", node.hashId);
            row.put("generated", node.explicit == null);
            row.put("point_bits", node.getHashValues().stream().map(AffinityEvidence::bits)
                .collect(Collectors.toList()));
            nodes.add(row);
        }
        result.put("nodes", nodes);

        if (shuffle) {
            config.putObject("dispersion").put("limit", limit).put("shuffled", true);
            TreeSet<String> support = new TreeSet<>(limited);
            for (int i = 0; i < 32; i++) {
                List<String> selected = ids(hasher.selectHashables(input, new Dispersion(config), key));
                if (selected.size() != limited.size() || !new TreeSet<>(selected).equals(support)) {
                    throw new AssertionError(selected);
                }
            }
            result.put("sample_count", 32);
            result.put("shuffle_support", support);
        }
        return result;
    }

    private static List<String> ids(List<Node> nodes) {
        return nodes.stream().map(node -> node.id).collect(Collectors.toList());
    }

    public static void main(String[] args) throws Exception {
        if (!Charset.defaultCharset().equals(StandardCharsets.UTF_8)) {
            throw new IllegalStateException("Pinned capture requires UTF-8 default charset");
        }
        if (args.length == 1 && args[0].equals("--nan-timeout-probe")) {
            ranking("nan-timeout", "/stuff", List.of(
                new Node("first", "unused", 0, -1),
                new Node("second", "unused", 0, -2),
                new Node("third", "unused", 0, -3)), 3, false);
            return;
        }
        TrafficRouter router = Mockito.mock(TrafficRouter.class, Mockito.CALLS_REAL_METHODS);
        ArrayList<Map<String, Object>> hashes = new ArrayList<>();
        hashes.add(input("null", null));
        for (String line : Files.readAllLines(Paths.get(args[0]), StandardCharsets.UTF_8).stream().skip(1).filter(line -> !line.isEmpty()).collect(Collectors.toList())) {
            String[] fields = line.split(",");
            byte[] bytes = new byte[fields[1].length() / 2];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) Integer.parseInt(fields[1].substring(2 * i, 2 * i + 2), 16);
            }
            Map<String, Object> captured = input(fields[0], new String(bytes, StandardCharsets.UTF_8));
            if (!captured.get("md5_hex").equals(fields[2]) || !captured.get("hash_bits").equals(fields[3])) {
                throw new AssertionError(fields[0]);
            }
            hashes.add(captured);
        }
        var keys = List.of(
            key(router, "missing-regex", "/a%2Fb//c", null, null, false),
            key(router, "empty-regex", "/a%2Fb//c", "a=one", "", false),
            key(router, "null-regex-omits-path", "/a%2Fb//c", "a=one", null, true),
            key(router, "empty-path", "", "a=one", "(/video)", false),
            key(router, "raw-non-ascii", "/فیلم/café", "", null, false),
            key(router, "first-find-optional-capture", "/prefix/video/12", "b=2&a=1&a=1&c=3", "(video)(/missing)?(/12)", false),
            key(router, "no-capture", "/prefix/video/12", "", "video", false),
            key(router, "capture-mismatch", "/prefix/video/12", "a=&b=2=", "(/other)", false),
            key(router, "case-sensitive", "/Video/Clip", "", "(video)", false),
            key(router, "java-dot", "/video/\u2028", null, "(video).(.)", false),
            key(router, "deployed-pattern", "/vod/segment/title.m3u8", null, "/.*?(/.*?/).*?(.m3u8)", false),
            key(router, "encoded-delimiters-and-plus", "/video", "a=%2F+%2B&a=+&b=%3D&b=a=b", "", false),
            key(router, "bare-allowed-name", "/video", "a&&b=&=discarded&a==", "", false),
            key(router, "bare-equals-rejected", "/video", "a=x&=", "", false),
            key(router, "malformed-percent-rejected-even-if-unselected", "/video", "a=ok&discarded=%GG", "", false),
            key(router, "incomplete-percent-rejected", "/video", "a=%", "", false),
            key(router, "arabic-indic-hex", "/video", "a=%١٢&b=%١F", "", false),
            key(router, "devanagari-hex", "/video", "a=%०५", "", false),
            key(router, "fullwidth-hex", "/video", "a=%０Ｆ", "", false),
            key(router, "signed-percent-zero", "/video", "a=%-0&b=%-٠", "", false),
            key(router, "negative-percent-rejected", "/video", "a=%-1", "", false),
            key(router, "supplementary-digit-rejected", "/video", "a=%𝟙0", "", false),
            key(router, "invalid-utf8-escaped", "/video", "a=%ED%A0%80&b=%FF", "", false),
            key(router, "utf16-sort-order", "/video", "%EE%80%80=z&%F0%90%80%80=a", "", false)
        );

        String target = "/stuff";
        double hash = HASH.hash(target);
        var ranks = List.of(
            ranking("fixture-caches", target, List.of(
                new Node("edge-cache-000", "edge-cache-000", 4, 0),
                new Node("edge-cache-001", "edge-cache-001", 4, 0),
                new Node("edge-cache-002", "edge-cache-002", 4, 0)), 2, true),
            ranking("collision", target, List.of(
                new Node("zero-first", "unused", 0, 0),
                new Node("first", "same", 2, 0),
                new Node("second", "same", 2, 0),
                new Node("zero-negative", "unused", 0, -1),
                new Node("zero-negative-2", "unused", 0, -2),
                new Node("zero-negative-3", "unused", 0, -3)), 6, false),
            ranking("all-zero-signed", target, List.of(
                new Node("positive", "unused", 0, 5),
                new Node("middle", "unused", 0, 0),
                new Node("negative-1", "unused", 0, -1),
                new Node("middle-tie", "unused", 0, 0)), 4, true),
            ranking("exact-zero-delta", target, List.of(
                new Node("exact", 0, hash),
                new Node("negative-1", "unused", 0, -1),
                new Node("positive", "unused", 0, 1),
                new Node("exact-duplicate", 0, hash)), 5, false),
            ranking("midpoint-and-boundaries", target, List.of(
                new Node("midpoint", 0, Math.nextDown(hash), Math.nextUp(hash)),
                new Node("below-both", 0, Math.nextUp(hash), Math.nextUp(Math.nextUp(hash))),
                new Node("above-both", 0, Math.nextDown(Math.nextDown(hash)), Math.nextDown(hash))),
                0, false),
            ranking("negative-limit", target, List.of(new Node("single", 0, hash)), -1, false),
            ranking("no-candidates", target, List.of(), 1, false)
        );
        var decimalDigitStarts = new ArrayList<Integer>();
        for (int unit = 0; unit <= Character.MAX_VALUE; unit++) {
            int digit = Character.digit((char) unit, 10);
            if (digit == 0) {
                decimalDigitStarts.add(unit);
            }
            if (digit >= 0 && !decimalDigitStarts.contains(unit - digit)) {
                throw new AssertionError("Unexpected BMP digit range at " + unit);
            }
        }
        Files.write(Paths.get(args[1]), JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(Map.of(
            "java_commit", "8fcb7f61523653d7c7c58b39b158bbd7e631ebe4",
            "charset", Charset.defaultCharset().name(), "hashes", hashes, "keys", keys, "ranks", ranks,
            "decimal_digit_starts", decimalDigitStarts
        )));
    }
}
