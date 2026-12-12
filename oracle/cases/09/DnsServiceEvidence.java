package org.apache.traffic_control.traffic_router.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.apache.catalina.Context;
import org.apache.catalina.Service;

/** Boot the full pinned Catalina service and report accepted feed barriers. */
public final class DnsServiceEvidence {
    private static final String CORE = "org.apache.traffic_control.traffic_router.core.";
    private static final ObjectMapper JSON = new ObjectMapper();

    private static Object invoke(Object target, String method) throws Exception {
        return target.getClass().getMethod(method).invoke(target);
    }

    private static Object field(Object target, String name) throws Exception {
        Field member = target.getClass().getDeclaredField(name);
        member.setAccessible(true);
        return member.get(target);
    }

    private static Object bean(Object spring, String name) throws Exception {
        return spring.getClass().getMethod("getBean", String.class).invoke(spring, name);
    }

    private static boolean providersReady(Object router, Object spring) throws Exception {
        if (router == null) {
            return false;
        }
        Method getNetwork = router.getClass().getDeclaredMethod("getNetworkNode", String.class);
        getNetwork.setAccessible(true);
        Object network = getNetwork.invoke(router, "192.0.2.10");
        if (network == null || !"location-0".equals(invoke(network, "getLoc"))) {
            return false;
        }
        Object federation = bean(spring, "federationsRegistry");
        Class<?> cidr = router.getClass().getClassLoader().loadClass(CORE + "util.CidrAddress");
        Object client = cidr.getMethod("fromString", String.class).invoke(null, "198.51.100.10");
        Object records = federation.getClass().getMethod("findInetRecords", String.class, cidr)
                .invoke(federation, "federation-test", client);
        return records != null && !((List<?>) records).isEmpty();
    }

    private static long awaitAccepted(Object manager, Object spring, Path stateFile) throws Exception {
        JsonNode expected = JSON.readTree(stateFile.toFile());
        long limit = System.nanoTime() + 15_000_000_000L;
        do {
            Object state;
            Object router;
            synchronized (manager) {
                state = field(manager, "state");
                router = invoke(manager, "getTrafficRouter");
            }
            if (state != null && expected.equals(JSON.readTree(state.toString())) && providersReady(router, spring)) {
                Object register = invoke(router, "getCacheRegister");
                return JSON.readTree(invoke(register, "getStats").toString()).path("date").asLong();
            }
            Thread.sleep(25);
        } while (System.nanoTime() < limit);
        throw new IllegalStateException("Timed out waiting for an accepted CrStates/CZF/federation view for " + stateFile.getFileName());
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
        System.setProperty("cache.health.json.refresh.period", "250");
        System.setProperty("cache.config.json.refresh.period", "1000");
        System.setProperty("cache.federations.database.refresh.period", "1000");
        System.setProperty("traffic_monitor.properties", run.resolve("absent-monitor.properties").toString());
        Files.createDirectories(run.resolve("deploy/conf"));
        Files.createDirectories(run.resolve("deploy/db"));
        CatalinaTrafficRouter server = new CatalinaTrafficRouter(run.resolve("server.xml").toString(), core.resolve("target/ROOT").toString());
        System.setProperty("dns.tcp.port", args[3]);
        System.setProperty("dns.udp.port", args[4]);
        try {
            server.start();
            Service service = server.catalina.getServer().findService("traffic_router_core");
            Context context = (Context) service.getContainer().findChild("localhost").findChild("");
            Object spring = context.getServletContext().getAttribute("org.springframework.web.context.WebApplicationContext.ROOT");
            Object manager = bean(spring, "trafficRouterManager");
            try (BufferedReader controls = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
                for (String stage; (stage = controls.readLine()) != null;) {
                    Path stateFile = run.resolve(stage);
                    long generation = awaitAccepted(manager, spring, stateFile);
                    JSON.writeValue(run.resolve(stage + ".accepted").toFile(), Map.of("config", generation, "state", stage));
                }
            }
        } finally {
            server.stop();
        }
        // Match S1's test container lifecycle for the pinned asynchronous workers.
        System.exit(0);
    }
}
