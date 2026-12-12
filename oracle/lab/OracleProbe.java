package org.apache.traffic_control.traffic_router.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.ConnectException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.apache.catalina.Context;
import org.apache.catalina.Service;

public final class OracleProbe {
    private static final String CORE = "org.apache.traffic_control.traffic_router.core.";

    private static void require(boolean condition, String reason) {
        if (!condition) {
            throw new IllegalStateException(reason);
        }
    }

    private static Object invoke(Object target, String method) throws Exception {
        return target.getClass().getMethod(method).invoke(target);
    }

    private static Object field(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static Object bean(Object spring, String name) throws Exception {
        return spring.getClass().getMethod("getBean", String.class).invoke(spring, name);
    }

    private static List<String> ids(List<?> caches) throws Exception {
        List<String> ids = new ArrayList<>();
        for (Object cache : caches) {
            ids.add((String) invoke(cache, "getId"));
        }
        return ids;
    }

    private static Map<String, Object> trace(Object router) throws Exception {
        ClassLoader loader = router.getClass().getClassLoader();
        Class<?> requestType = loader.loadClass(CORE + "request.HTTPRequest");
        Class<?> trackType = loader.loadClass(CORE + "router.StatTracker$Track");
        Method getTrack = loader.loadClass(CORE + "router.StatTracker").getMethod("getTrack");
        Object request = requestType.getConstructor().newInstance();
        for (Map.Entry<String, String> value : Map.of(
                "Path", "/stuff", "QueryString", "fakeClientIpAddress=12.34.56.78",
                "Hostname", "tr.http-only-test.bar", "ClientIP", "12.34.56.78",
                "RequestedUrl", "http://tr.http-only-test.bar/stuff", "Uri", "/stuff").entrySet()) {
            requestType.getMethod("set" + value.getKey(), String.class).invoke(request, value.getValue());
        }
        requestType.getMethod("setHeaders", Map.class).invoke(request, Map.of("host", "tr.http-only-test.bar"));

        Object register = invoke(router, "getCacheRegister");
        Object ds = register.getClass().getMethod("getDeliveryService", String.class).invoke(register, "http-only-test");
        Class<?> dsType = loader.loadClass(CORE + "ds.DeliveryService");
        Method select = router.getClass().getDeclaredMethod("selectCaches", requestType, dsType, trackType);
        select.setAccessible(true);
        List<?> eligible = (List<?>) select.invoke(router, request, ds, getTrack.invoke(null));
        require(eligible != null && ids(eligible).equals(List.of("edge-cache-001")),
                "expected exactly edge-cache-001, got " + (eligible == null ? "null" : ids(eligible)));

        String key = (String) router.getClass().getMethod("buildPatternBasedHashString", dsType, requestType)
                .invoke(router, ds, request);
        Object hasher = field(router, "consistentHasher");
        // This overload returns Java's ordering before dispersion and shuffling.
        List<?> ranked = (List<?>) hasher.getClass().getMethod("selectHashables", List.class, String.class)
                .invoke(hasher, eligible, key);
        Object hash = field(hasher, "hashFunction");
        double number = (double) hash.getClass().getMethod("hash", String.class).invoke(hash, key);
        Object track = getTrack.invoke(null);
        Object result = router.getClass().getMethod("route", requestType, trackType).invoke(router, request, track);
        Object stats = invoke(register, "getStats");

        return Map.of(
                "config_date", new ObjectMapper().readTree(stats.toString()).get("date").longValue(),
                "eligible", ids(eligible), "ranked", ids(ranked), "key", key,
                "hash_bits", String.format("%016x", Double.doubleToRawLongBits(number)),
                "location", invoke(result, "getUrl").toString(),
                "reason", invoke(track, "getResult").toString());
    }

    private static String trafficOpsProbe(Object trafficOps) throws Exception {
        URL authUrl = new URL((String) invoke(trafficOps, "getAuthUrl"));
        require(authUrl.getHost().equals("127.0.0.1"), "Traffic Ops address must be loopback");
        HttpURLConnection connection = (HttpURLConnection) authUrl.openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(2000);
        connection.setReadTimeout(2000);
        try {
            return Integer.toString(connection.getResponseCode());
        } catch (ConnectException refused) {
            return "connection refused";
        } finally {
            connection.disconnect();
        }
    }

    public static void main(String[] args) throws Exception {
        Path core = Path.of(args[0]);
        Path run = Path.of(args[1]);
        System.setProperty("catalina.base", run.toString());
        System.setProperty("deploy.dir", run.resolve("deploy").toString());
        System.setProperty("routerHttpPort", args[2]);
        System.setProperty("dns.tcp.host", "127.0.0.1");
        System.setProperty("dns.udp.host", "127.0.0.1");
        System.setProperty("dns.zones.dir", run.resolve("zones").toString());
        System.setProperty("cache.health.json.refresh.period", "1000");
        System.setProperty("cache.config.json.refresh.period", "1000");
        System.setProperty("traffic_monitor.properties", run.resolve("absent-monitor.properties").toString());
        Files.createDirectories(run.resolve("deploy/conf"));
        Files.createDirectories(run.resolve("deploy/db"));

        CatalinaTrafficRouter server = new CatalinaTrafficRouter(
                run.resolve("server.xml").toString(), core.resolve("target/ROOT").toString());
        // The upstream helper installs 1053 during construction. Override it before Spring starts.
        System.setProperty("dns.tcp.port", args[3]);
        System.setProperty("dns.udp.port", args[4]);
        try {
            server.start();
            Service service = server.catalina.getServer().findService("traffic_router_core");
            Context context = (Context) service.getContainer().findChild("localhost").findChild("");
            Object spring = context.getServletContext()
                    .getAttribute("org.springframework.web.context.WebApplicationContext.ROOT");
            Object manager = bean(spring, "trafficRouterManager");
            Object router = invoke(manager, "getTrafficRouter");
            Object state = field(manager, "state");
            ObjectMapper mapper = new ObjectMapper();
            require(state != null && mapper.readTree(state.toString())
                    .equals(mapper.readTree(run.resolve("CrStates").toFile())), "accepted state differs from fixture");
            Map<String, Object> trace = new java.util.HashMap<>(trace(router));
            Object trafficOps = bean(spring, "trafficOpsUtils");
            trace.put("to_host", invoke(trafficOps, "getHostname"));
            trace.put("to_probe", trafficOpsProbe(trafficOps));
            trace.put("encoding", Charset.defaultCharset().name());
            trace.put("java", System.getProperty("java.runtime.version"));
            trace.put("ready_at", Instant.now().toString());
            mapper.writeValue(run.resolve("trace.incomplete").toFile(), trace);
            Files.move(run.resolve("trace.incomplete"), run.resolve("trace.json"));
            System.in.read();
        } finally {
            server.stop();
        }
        // The upstream test container leaves Netty event-loop threads behind after stop.
        System.exit(0);
    }
}
