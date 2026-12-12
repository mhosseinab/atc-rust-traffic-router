package org.apache.traffic_control.traffic_router.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeSet;
import org.apache.catalina.Context;
import org.apache.catalina.Service;
import org.apache.catalina.connector.Connector;

public final class OpsProbe {
    private static void require(boolean condition, String reason) {
        if (!condition) {
            throw new IllegalStateException(reason);
        }
    }

    private static Object invoke(Object target, String method) throws Exception {
        return target.getClass().getMethod(method).invoke(target);
    }

    private static Object field(Object target, String name) throws Exception {
        Field member = target.getClass().getDeclaredField(name);
        member.setAccessible(true);
        return member.get(target);
    }

    public static void main(String[] args) throws Exception {
        Path core = Path.of(args[0]);
        Path run = Path.of(args[1]);
        int http = Integer.parseInt(args[2]);
        int management = Integer.parseInt(args[3]);
        System.setProperty("catalina.base", run.toString());
        System.setProperty("deploy.dir", run.resolve("deploy").toString());
        System.setProperty("routerHttpPort", Integer.toString(http));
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
        System.setProperty("dns.tcp.port", args[4]);
        System.setProperty("dns.udp.port", args[5]);
        Service service = server.catalina.getServer().findService("traffic_router_core");
        Context context = (Context) service.getContainer().findChild("localhost").findChild("");
        try {
            server.start();
            Object spring = context.getServletContext()
                    .getAttribute("org.springframework.web.context.WebApplicationContext.ROOT");
            Object manager = spring.getClass().getMethod("getBean", String.class).invoke(spring, "trafficRouterManager");
            Object router = invoke(manager, "getTrafficRouter");
            Object state = field(manager, "state");
            ObjectMapper mapper = new ObjectMapper();
            require(state != null && mapper.readTree(state.toString())
                    .equals(mapper.readTree(run.resolve("CrStates").toFile())), "accepted state differs from fixture");
            manager.getClass().getMethod("setApiPort", int.class).invoke(manager, management);
            TreeSet<Integer> ports = new TreeSet<>();
            for (Connector connector : service.findConnectors()) {
                ports.add(connector.getLocalPort());
            }
            require(ports.equals(new TreeSet<>(java.util.List.of(http, management))), "wrong bound connector ports " + ports);
            Object stats = invoke(invoke(router, "getCacheRegister"), "getStats");
            Object steering = field(router, "steeringRegistry");
            String entry = "client-steering-diversity-test";
            if (Boolean.parseBoolean(args[6])) {
                long deadline = System.nanoTime() + 15_000_000_000L;
                while (!(boolean) steering.getClass().getMethod("has", String.class).invoke(steering, entry)) {
                    require(System.nanoTime() < deadline, "steering registry never loaded " + entry);
                    Thread.sleep(50);
                }
            }
            mapper.writeValue(run.resolve("trace.incomplete").toFile(), Map.of(
                    "java_runtime", System.getProperty("java.runtime.version"), "http_port", http,
                    "management_port", management, "manager_api_port", invoke(manager, "getApiPort"),
                    "config_generation", mapper.readTree(stats.toString()).get("date").longValue()));
            Files.move(run.resolve("trace.incomplete"), run.resolve("trace.json"));
            try (BufferedReader controls = new BufferedReader(new InputStreamReader(System.in))) {
                for (String stage; (stage = controls.readLine()) != null;) {
                    var fixture = mapper.readTree(run.resolve(stage).toFile());
                    long deadline = System.nanoTime() + 15_000_000_000L;
                    for (;;) {
                        Object accepted = field(manager, "state");
                        if (accepted != null && fixture.equals(mapper.readTree(accepted.toString()))) {
                            Files.writeString(run.resolve(stage + ".accepted"), stage);
                            break;
                        }
                        require(System.nanoTime() < deadline, "expired acceptance barrier for " + stage);
                        Thread.sleep(25);
                    }
                }
            }
        } finally {
            server.stop();
        }
        System.exit(0);
    }
}
