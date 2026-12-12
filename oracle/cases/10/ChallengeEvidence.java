package org.apache.traffic_control.traffic_router.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import org.apache.catalina.Context;
import org.apache.catalina.Service;

/** Walk the real challenge watcher and publish through the pinned Catalina configuration handler. */
public final class ChallengeEvidence {
    private static final String DS = "dns-test";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String BASE = "s10-challenge-base.json";

    private static Object invoke(Object target, String method) throws Exception {
        return target.getClass().getMethod(method).invoke(target);
    }

    private static Object bean(Object spring, String name) throws Exception {
        return spring.getClass().getMethod("getBean", String.class).invoke(spring, name);
    }

    private static Object register(Object manager) throws Exception {
        return invoke(invoke(manager, "getTrafficRouter"), "getCacheRegister");
    }

    private static long acceptedGeneration(Object manager) throws Exception {
        return JSON.readTree(invoke(register(manager), "getStats").toString()).path("date").asLong();
    }

    private static void waitForService(Object manager) throws Exception {
        Field state = manager.getClass().getDeclaredField("state");
        state.setAccessible(true);
        final long limit = System.nanoTime() + 20_000_000_000L;
        do {
            synchronized (manager) {
                if (state.get(manager) != null && invoke(manager, "getTrafficRouter") != null && acceptedGeneration(manager) > 0) {
                    return;
                }
            }
            Thread.sleep(25);
        } while (System.nanoTime() < limit);
        throw new IllegalStateException("Timed out waiting for accepted config and health");
    }

    private static void control(Path run, Object manager, Object watcher, String stage) throws Exception {
        final long before = acceptedGeneration(manager);
        final boolean used;
        switch (stage) {
            case "baseline":
                used = true;
                break;
            case "add":
            case "remove":
                final long limit = System.nanoTime() + 5_000_000_000L;
                while (Instant.now().getEpochSecond() <= before) {
                    if (System.nanoTime() > limit) throw new IllegalStateException("wall timestamp never advanced");
                    Thread.sleep(20);
                }
                final String token = stage.equals("add") ? "s10-public-lab-challenge" : "";
                final String payload = JSON.writeValueAsString(Map.of("response", new Object[] {Map.of(
                        "fqdn", "_acme-challenge.dns-test.thecdn.example.com.", "record", token, "xmlId", DS)}));
                used = (boolean) watcher.getClass().getMethod("useData", String.class).invoke(watcher, payload);
                break;
            case "invalid":
                used = (boolean) watcher.getClass().getMethod("useData", String.class).invoke(watcher, "{");
                break;
            default:
                throw new IllegalArgumentException(stage);
        }
        final Object registry = register(manager);
        final Object service = registry.getClass().getMethod("getDeliveryService", String.class).invoke(registry, DS);
        final JsonNode entries = JSON.readTree(invoke(service, "getStaticDnsEntries").toString());
        final long after = acceptedGeneration(manager);
        final Path pending = run.resolve(stage + ".pending");
        JSON.writeValue(pending.toFile(), Map.of("used", used, "generation", after, "advanced", after > before,
                                               "static_entries", entries));
        Files.move(pending, run.resolve(stage + ".accepted"));
    }

    public static void main(String[] args) throws Exception {
        final Path core = Path.of(args[0]);
        final Path run = Path.of(args[1]);
        System.setProperty("catalina.base", run.toString());
        System.setProperty("deploy.dir", run.resolve("deploy").toString());
        System.setProperty("routerHttpPort", args[2]);
        System.setProperty("dns.tcp.host", "127.0.0.1");
        System.setProperty("dns.udp.host", "127.0.0.1");
        System.setProperty("dns.zones.dir", run.resolve("zones").toString());
        System.setProperty("cache.health.json.refresh.period", "250");
        System.setProperty("cache.config.json.refresh.period", "1000");
        System.setProperty("traffic_monitor.properties", run.resolve("absent-monitor.properties").toString());
        Files.createDirectories(run.resolve("deploy/conf"));
        final CatalinaTrafficRouter server = new CatalinaTrafficRouter(run.resolve("server.xml").toString(), core.resolve("target/ROOT").toString());
        System.setProperty("dns.tcp.port", args[3]);
        System.setProperty("dns.udp.port", args[4]);
        try {
            server.start();
            final Service service = server.catalina.getServer().findService("traffic_router_core");
            final Context context = (Context) service.getContainer().findChild("localhost").findChild("");
            final Object spring = context.getServletContext().getAttribute("org.springframework.web.context.WebApplicationContext.ROOT");
            final Object manager = bean(spring, "trafficRouterManager");
            final Object watcher = bean(spring, "letsEncryptDnsChallengeWatcher");
            waitForService(manager);
            watcher.getClass().getMethod("setConfigFile", String.class).invoke(watcher, BASE);
            try (BufferedReader controls = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
                for (String stage; (stage = controls.readLine()) != null;) {
                    control(run, manager, watcher, stage);
                }
            }
        } finally {
            server.stop();
        }
        System.exit(0);
    }
}
