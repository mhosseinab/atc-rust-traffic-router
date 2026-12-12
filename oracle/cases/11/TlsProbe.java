import com.sun.net.httpserver.HttpServer;
import java.io.BufferedInputStream;
import java.lang.management.ManagementFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.management.NotificationListener;
import javax.management.ObjectName;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.startup.Tomcat;
import org.apache.traffic_control.traffic_router.core.config.CertificateChecker;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouterManager;
import org.apache.traffic_control.traffic_router.core.secure.CertificatesClient;
import org.apache.traffic_control.traffic_router.core.secure.CertificatesPoller;
import org.apache.traffic_control.traffic_router.core.secure.CertificatesPublisher;
import org.apache.traffic_control.traffic_router.core.util.TrafficOpsUtils;
import org.apache.traffic_control.traffic_router.protocol.LanguidNioProtocol;
import org.apache.traffic_control.traffic_router.protocol.RouterSslImplementation;
import org.apache.traffic_control.traffic_router.secure.CertificateDataListener;
import org.apache.traffic_control.traffic_router.secure.CertificateRegistry;
import org.apache.traffic_control.traffic_router.secure.HandshakeData;
import org.apache.traffic_control.traffic_router.shared.CertificateData;
import org.apache.traffic_control.traffic_router.shared.DeliveryServiceCertificates;
import org.apache.traffic_control.traffic_router.shared.DeliveryServiceCertificatesMBean;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

public final class TlsProbe {
    private static final String DEFAULT = "default.invalid";
    private static final String EXACT = "secure.fixture.test";
    private static final String WILDCARD = "*.branch.fixture.test";
    private static final int TIMEOUT = 8000;
    private static final ObjectMapper JSON = new ObjectMapper();
    private final Path directory;
    private final CertificateRegistry registry = CertificateRegistry.getInstance();
    private final List<Map<String, Object>> rows = new ArrayList<>();
    private final SSLContext trust;

    private TlsProbe(Path directory) throws Exception {
        this.directory = directory;
        KeyStore anchors = KeyStore.getInstance(KeyStore.getDefaultType());
        anchors.load(null, null);
        try (InputStream input = Files.newInputStream(directory.resolve("root.pem"))) {
            anchors.setCertificateEntry("lab-root", CertificateFactory.getInstance("X.509").generateCertificate(input));
        }
        TrustManagerFactory verifier = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        verifier.init(anchors);
        trust = SSLContext.getInstance("TLS");
        trust.init(null, verifier.getTrustManagers(), null);
    }

    private CertificateData material(String hostname, String leaf, String key, boolean reversed) throws IOException {
        String leafPem = Files.readString(directory.resolve(leaf + ".pem"));
        String issuer = Files.readString(directory.resolve("issuing.pem"));
        String chain = reversed ? issuer + leafPem : leafPem + issuer;
        org.apache.traffic_control.traffic_router.shared.Certificate cert = new org.apache.traffic_control.traffic_router.shared.Certificate();
        cert.setCrt(Base64.getEncoder().encodeToString(chain.getBytes(StandardCharsets.US_ASCII)));
        cert.setKey(Base64.getEncoder().encodeToString(Files.readAllBytes(directory.resolve(key + ".key"))));
        CertificateData item = new CertificateData();
        item.setDeliveryservice(EXACT.equals(hostname) ? "secure-service" : leaf);
        item.setHostname(hostname);
        item.setCertificate(cert);
        return item;
    }

    private static List<String> chain(java.security.cert.Certificate[] chain) throws Exception {
        List<String> names = new ArrayList<>();
        for (java.security.cert.Certificate certificate : chain) {
            X509Certificate item = (X509Certificate) certificate;
            byte[] fingerprint = MessageDigest.getInstance("SHA-256").digest(item.getEncoded());
            StringBuilder hex = new StringBuilder();
            for (byte value : fingerprint) {
                hex.append(String.format("%02x", value & 0xFF));
            }
            names.add(item.getSerialNumber() + ":" + hex);
        }
        return names;
    }

    private void inspect(String id, CertificateData candidate) throws Exception {
        HandshakeData parsed = registry.getCertificateDataConverter().toHandshakeData(candidate);
        rows.add(Map.of("case", id, "accepted", parsed != null,
                "chain", parsed == null ? List.of() : chain(parsed.getCertificateChain())));
    }

    private SSLSocket connect(int port, String host, boolean sendSni, boolean verifyName) throws IOException {
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), TIMEOUT);
        SSLSocket socket = (SSLSocket) trust.getSocketFactory().createSocket(raw, host, port, true);
        try {
            socket.setSoTimeout(TIMEOUT);
            SSLParameters params = socket.getSSLParameters();
            params.setServerNames(sendSni ? List.of(new SNIHostName(host)) : List.of());
            if (verifyName) {
                params.setEndpointIdentificationAlgorithm("HTTPS");
            }
            socket.setSSLParameters(params);
            socket.startHandshake();
            return socket;
        } catch (IOException error) {
            socket.close();
            throw error;
        }
    }

    private void measure(int port, String id, String host, boolean sni, boolean verifyName) throws Exception {
        try (SSLSocket socket = connect(port, host, sni, verifyName)) {
            observe(id, socket, host);
        } catch (SSLException error) {
            rows.add(Map.of("case", id, "handshake", "rejected", "error_type", error.getClass().getSimpleName()));
        }
    }

    private void observe(String id, SSLSocket socket, String host) throws Exception {
        socket.getOutputStream().write(("GET /tls-probe HTTP/1.1\r\nHost: " + host + "\r\nConnection: keep-alive\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
        BufferedInputStream stream = new BufferedInputStream(socket.getInputStream());
        String status = line(stream);
        int contentLength = -1;
        for (String header = line(stream); !header.isEmpty(); header = line(stream)) {
            if (header.toLowerCase(java.util.Locale.ROOT).startsWith("content-length:")) {
                contentLength = Integer.parseInt(header.split(":", 2)[1].trim());
            }
        }
        if (contentLength != 6 || !new String(stream.readNBytes(contentLength), StandardCharsets.US_ASCII).equals("probe\n")) {
            throw new IOException("unexpected lab HTTP response");
        }
        rows.add(Map.of("case", id, "handshake", "accepted", "tls", socket.getSession().getProtocol(),
                "chain", chain(socket.getSession().getPeerCertificates()), "http_status", status));
    }

    private static String line(InputStream input) throws IOException {
        StringBuilder builder = new StringBuilder();
        for (int value = input.read(); value >= 0; value = input.read()) {
            if (value == '\n') {
                return builder.toString();
            }
            if (value != '\r') {
                builder.append((char) value);
            }
        }
        throw new IOException("EOF in lab HTTP headers");
    }

    private void run() throws Exception {
        // The lab supplies its default explicitly, so the registry never tries the host's API keystore.
        registry.defaultAlias = DEFAULT;
        // Force the deployed Languid connector to install its Bouncy Castle provider before decoding.
        Connector connector = new Connector(LanguidNioProtocol.class.getName());
        CertificateData fallback = material(DEFAULT, "fallback", "fallback", false);
        CertificateData exactA = material(EXACT, "exact-a", "exact-a", false);
        CertificateData exactB = material(EXACT, "exact-b", "exact-b", false);
        CertificateData wildcard = material(WILDCARD, "wildcard", "wildcard", false);
        CertificateData wrong = material(EXACT, "exact-a", "exact-b", false);
        CertificateData reversed = material(EXACT, "exact-a", "exact-a", true);
        CertificateData traditional = material(EXACT, "exact-a", "exact-a-pkcs1", false);
        inspect("import-correct", exactA);
        inspect("import-pkcs1", traditional);
        inspect("import-expired", material(EXACT, "expired", "exact-a", false));
        inspect("import-mismatched-key", wrong);
        inspect("import-reversed-chain", reversed);
        CertificateChecker checker = new CertificateChecker();
        var config = JSON.readTree("{\"secure-service\":{\"matchsets\":[{\"protocol\":\"HTTP\"}],"
                + "\"protocol\":{\"acceptHttps\":true},\"domains\":[\"secure.fixture.test\"]}}");
        rows.add(Map.of("case", "config-missing-required-certificate", "accepted", checker.certificatesAreValid(List.of(fallback), config)));
        rows.add(Map.of("case", "config-matched-delivery-service-certificate", "accepted", checker.certificatesAreValid(List.of(exactA), config)));
        rows.add(Map.of("case", "config-malformed-matching-material", "accepted", checker.certificatesAreValid(List.of(wrong), config)));
        registry.importCertificateDataList(List.of(fallback, exactA, wildcard));
        if (!registry.getAliases().containsAll(List.of(DEFAULT, EXACT, "branch.fixture.test"))) {
            throw new IllegalStateException("synthetic fixture identities did not populate");
        }
        Tomcat tomcat = new Tomcat();
        tomcat.setBaseDir(directory.resolve("tomcat").toString());
        tomcat.getServer().addLifecycleListener(new AprLifecycleListener());
        connector.setPort(0);
        connector.setSecure(true);
        connector.setScheme("https");
        connector.setProperty("address", "127.0.0.1");
        connector.setProperty("SSLEnabled", "true");
        LanguidNioProtocol protocol = (LanguidNioProtocol) connector.getProtocolHandler();
        protocol.setSslImplementationName(RouterSslImplementation.class.getName());
        protocol.setReady(true);
        tomcat.setConnector(connector);
        Path web = Files.createDirectory(directory.resolve("web"));
        Context context = tomcat.addContext("", web.toString());
        Tomcat.addServlet(context, "tls-probe", new HttpServlet() {
            @Override protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
                response.setContentType("text/plain");
                response.setContentLength(6);
                response.getOutputStream().print("probe\n");
            }
        });
        context.addServletMappingDecoded("/tls-probe", "tls-probe");
        try {
            tomcat.start();
            int port = connector.getLocalPort();
            if (port <= 0) {
                throw new IllegalStateException("TLS connector is not listening");
            }
            measure(port, "exact-a", EXACT, true, true);
            measure(port, "wildcard", "edge.branch.fixture.test", true, true);
            measure(port, "no-sni", DEFAULT, false, true);
            measure(port, "unknown-sni", "unknown.fixture.test", true, false);
            measure(port, "wrong-name", "unknown.fixture.test", true, true);
            try (SSLSocket held = connect(port, EXACT, true, true);
                    HandshakeBarrier paused = new HandshakeBarrier(port)) {
                observe("held-before-rotation", held, EXACT);
                Future<SSLSocket> inFlight = paused.start(this);
                paused.awaitServerHello();
                try (PollFixture poll = new PollFixture(config, checker)) {
                    poll.start();
                    poll.await("lastHttpsCertificatesFetchFail");
                    measure(port, "fresh-during-failed-poll", EXACT, true, true);
                    poll.reply(200, "{\"response\":[");
                    poll.await("lastInvalidHttpsCertificates");
                    measure(port, "fresh-after-malformed-poll", EXACT, true, true);
                    poll.reply(200, JSON.writeValueAsString(Map.of("response", List.of(fallback, exactB, wildcard))));
                    poll.restart();
                    poll.await("lastHttpsCertificatesUpdate");
                }
                observe("held-after-rotation", held, EXACT);
                paused.resume();
                try (SSLSocket accepted = inFlight.get(TIMEOUT, TimeUnit.MILLISECONDS)) {
                    observe("paused-handshake-after-rotation", accepted, EXACT);
                }
                measure(port, "fresh-after-rotation", EXACT, true, true);
                registry.importCertificateDataList(List.of(fallback, wrong, wildcard));
                measure(port, "fresh-after-invalid-import-trust-only", EXACT, true, false);
                measure(port, "fresh-after-invalid-import-verify-name", EXACT, true, true);
                registry.importCertificateDataList(List.of(fallback, exactB, wildcard));
                measure(port, "fresh-after-recovery", EXACT, true, true);
                registry.importCertificateDataList(List.of(fallback, reversed, wildcard));
                measure(port, "fresh-after-reversed-import-trust-only", EXACT, true, false);
                measure(port, "fresh-after-reversed-import-verify-name", EXACT, true, true);
            }
        } finally {
            tomcat.stop();
            tomcat.destroy();
        }
        JSON.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("observations.json").toFile(),
                Map.of("java_runtime", System.getProperty("java.runtime.version"), "cases", rows));
    }

    private static final class HandshakeBarrier implements AutoCloseable {
        private final ServerSocket listener;
        private final int downstreamPort;
        private final CountDownLatch serverHello = new CountDownLatch(1);
        private final CountDownLatch released = new CountDownLatch(1);
        private final ExecutorService executor = Executors.newFixedThreadPool(3);
        private volatile Socket client;
        private volatile Socket server;

        HandshakeBarrier(int downstreamPort) throws IOException {
            this.downstreamPort = downstreamPort;
            listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
            listener.setSoTimeout(TIMEOUT);
        }

        Future<SSLSocket> start(TlsProbe probe) {
            executor.submit(() -> {
                client = listener.accept();
                server = new Socket(InetAddress.getLoopbackAddress(), downstreamPort);
                executor.submit(() -> client.getInputStream().transferTo(server.getOutputStream()));
                InputStream incoming = server.getInputStream();
                byte[] header = incoming.readNBytes(5);
                if (header.length != 5 || header[0] != 22) {
                    throw new IOException("expected the first TLS server handshake record");
                }
                int recordLength = (Byte.toUnsignedInt(header[3]) << 8) | Byte.toUnsignedInt(header[4]);
                byte[] record = incoming.readNBytes(recordLength);
                if (record.length != recordLength || recordLength == 0 || record[0] != 2) {
                    throw new IOException("expected TLS ServerHello before rotation");
                }
                serverHello.countDown();
                if (!released.await(TIMEOUT, TimeUnit.MILLISECONDS)) {
                    throw new IOException("TLS ServerHello was never released");
                }
                client.getOutputStream().write(header);
                client.getOutputStream().write(record);
                incoming.transferTo(client.getOutputStream());
                return null;
            });
            return executor.submit(() -> probe.connect(listener.getLocalPort(), EXACT, true, true));
        }

        void awaitServerHello() throws Exception {
            if (!serverHello.await(TIMEOUT, TimeUnit.MILLISECONDS)) {
                throw new IOException("pinned Java did not reach the TLS ServerHello barrier");
            }
        }

        void resume() { released.countDown(); }

        @Override public void close() throws IOException {
            released.countDown();
            listener.close();
            if (client != null) { client.close(); }
            if (server != null) { server.close(); }
            executor.shutdownNow();
        }
    }

    private static final class TrackEvents extends TrafficRouterManager {
        final LinkedBlockingQueue<String> events = new LinkedBlockingQueue<>();

        @Override public void trackEvent(String event) {
            super.trackEvent(event);
            events.add(event);
        }
    }

    private static final class PollFixture implements AutoCloseable {
        private final TrackEvents tracker = new TrackEvents();
        private final HttpServer server;
        private final CertificatesPoller poller;
        private final CertificatesPublisher publisher;
        private final ObjectName bridgeName;
        private final DeliveryServiceCertificates bridge = new DeliveryServiceCertificates();
        private final NotificationListener listener = new CertificateDataListener();
        private final AtomicReference<FeedReply> current = new AtomicReference<>(new FeedReply(503, new byte[0]));

        private static final class FeedReply {
            final int status;
            final byte[] body;

            FeedReply(int status, byte[] body) {
                this.status = status;
                this.body = body;
            }
        }

        PollFixture(JsonNode requiredServices, CertificateChecker checker) throws Exception {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/login", exchange -> {
                try {
                    exchange.getRequestBody().readAllBytes();
                    exchange.getResponseHeaders().set("Set-Cookie", "mojolicious=disposable-loopback");
                    exchange.sendResponseHeaders(200, -1);
                } finally {
                    exchange.close();
                }
            });
            server.createContext("/sslkeys", exchange -> {
                try {
                    FeedReply reply = current.get();
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(reply.status, reply.body.length == 0 ? -1 : reply.body.length);
                    if (reply.body.length != 0) {
                        exchange.getResponseBody().write(reply.body);
                    }
                } finally {
                    exchange.close();
                }
            });
            server.start();
            String host = "127.0.0.1:" + server.getAddress().getPort();
            TrafficOpsUtils endpoints = new TrafficOpsUtils();
            endpoints.setHostname(host);
            endpoints.setCdnName("lab");
            endpoints.setConfig(JSON.valueToTree(Map.of("api.auth.url", "http://" + host + "/login",
                    "certificate.api.url", "http://" + host + "/sslkeys", "certificates.retry.interval", 50)));
            CertificatesClient client = new CertificatesClient();
            client.setTrafficOpsUtils(endpoints);
            client.setTrafficRouterManager(tracker);
            LinkedBlockingQueue<List<CertificateData>> queue = new LinkedBlockingQueue<>();
            publisher = new CertificatesPublisher(queue, new LinkedBlockingQueue<>(), checker, tracker);
            publisher.setDeliveryServicesJson(requiredServices);
            poller = new CertificatesPoller();
            poller.setCertificatesQueue(queue);
            poller.setCertificatesClient(client);
            poller.setTrafficRouterManager(tracker);
            bridgeName = new ObjectName(DeliveryServiceCertificatesMBean.OBJECT_NAME);
            ManagementFactory.getPlatformMBeanServer().registerMBean(bridge, bridgeName);
            bridge.addNotificationListener(listener, null, null);
        }

        void start() { poller.start(); }

        void restart() { poller.restart(); }

        void reply(int status, String body) {
            current.set(new FeedReply(status, body.getBytes(StandardCharsets.UTF_8)));
        }

        void await(String name) throws Exception {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(6);
            long remaining;
            while ((remaining = deadline - System.nanoTime()) > 0) {
                if (name.equals(tracker.events.poll(remaining, TimeUnit.NANOSECONDS))) {
                    return;
                }
            }
            throw new IllegalStateException("Timed out waiting for pinned Java event " + name);
        }

        @Override public void close() throws Exception {
            poller.destroy();
            publisher.destroy();
            bridge.removeNotificationListener(listener);
            ManagementFactory.getPlatformMBeanServer().unregisterMBean(bridgeName);
            server.stop(0);
        }
    }

    public static void main(String[] args) throws Exception {
        new TlsProbe(Path.of(args[0])).run();
    }
}
