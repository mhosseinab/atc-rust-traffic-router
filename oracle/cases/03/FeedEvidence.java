package org.apache.traffic_control.traffic_router.core.monitor;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import org.apache.traffic_control.traffic_router.core.config.ConfigHandler;
import org.apache.traffic_control.traffic_router.core.ds.DeliveryService;
import org.apache.traffic_control.traffic_router.core.edge.Cache;
import org.apache.traffic_control.traffic_router.core.edge.CacheLocation;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouterManager;

public final class FeedEvidence {
    private static Field field(Class<?> owner, String name) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    public static void main(String[] args) throws Exception {
        Path fixtures = Path.of(args[0]);
        ObjectMapper mapper = new ObjectMapper();
        JsonNode config = mapper.readTree(fixtures.resolve("CrConfig.json").toFile());
        JsonNode health = mapper.readTree(fixtures.resolve("CrStates").toFile());
        TrafficRouterManager manager = new TrafficRouterManager();
        boolean acceptedBeforeConfig = manager.setState(health)
            && manager.getTrafficRouter() == null
            && field(TrafficRouterManager.class, "state").get(manager).equals(health);

        Cache cache = new Cache("edge-cache-001", "edge-cache-001", 0);
        cache.setState(null);
        boolean missingCache = cache.isAvailable();
        cache.setState(mapper.readTree("{\"isAvailable\":false}"));
        boolean downCache = cache.isAvailable();
        cache.setState(health.path("caches").path("edge-cache-001"));
        boolean healthyCache = cache.isAvailable();

        DeliveryService service = new DeliveryService(
            "http-only-test", config.path("deliveryServices").path("http-only-test"));
        service.setState(null);
        boolean missingService = service.isAvailable();
        service.setState(mapper.readTree("{\"isAvailable\":false,\"disabledLocations\":[\"location-0\"]}"));
        boolean downService = service.isAvailable();
        service.setState(null);
        boolean omittedAfterExplicit = service.isAvailable();
        boolean locationAfterOmission = service.isLocationAvailable(new CacheLocation("location-0", null));

        long generation = config.path("stats").path("date").longValue();
        field(ConfigHandler.class, "lastSnapshotTimestamp").setLong(null, generation);
        ConfigHandler handler = new ConfigHandler();
        handler.setPublishStatusQueue(new LinkedBlockingQueue<>());
        boolean equalAccepted = handler.processConfig(config.toString());
        var olderWire = mapper.createObjectNode();
        olderWire.putObject("config");
        olderWire.putObject("stats").put("date", generation - 1);
        boolean olderAccepted = handler.processConfig(olderWire.toString());

        TrafficMonitorWatcher watcher = new TrafficMonitorWatcher() {
            @Override
            public String[] getHosts() {
                return new String[] {"first.invalid:80", "second.invalid:88"};
            }
        };
        var cfg = new TrafficMonitorResourceUrl(watcher, "http://[host]/publish/CrConfig?json");
        var state = new TrafficMonitorResourceUrl(watcher, "http://[host]/publish/CrStates");
        List<String> configUrls = new ArrayList<>();
        List<String> stateUrls = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            configUrls.add(cfg.nextUrl());
            stateUrls.add(state.nextUrl());
        }

        mapper.writerWithDefaultPrettyPrinter().writeValue(Path.of(args[1]).toFile(), Map.of(
            "timestampSeconds", generation, "acceptedStateBeforeConfig", acceptedBeforeConfig,
            "cache", Map.of("missing", missingCache, "explicitDown", downCache, "healthy", healthyCache),
            "service", Map.of("missing", missingService, "explicitDown", downService,
                "omittedAfterExplicit", omittedAfterExplicit, "locationAvailableAfterOmission", locationAfterOmission),
            "equalAccepted", equalAccepted, "olderAccepted", olderAccepted,
            "configUrls", configUrls, "stateUrls", stateUrls));
    }
}
