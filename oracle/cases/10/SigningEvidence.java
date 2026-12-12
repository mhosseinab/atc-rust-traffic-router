import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.apache.traffic_control.traffic_router.core.dns.DNSAccessRecord;
import org.apache.traffic_control.traffic_router.core.dns.DnsSecKeyPair;
import org.apache.traffic_control.traffic_router.core.dns.NameServer;
import org.apache.traffic_control.traffic_router.core.dns.RRSIGCacheKey;
import org.apache.traffic_control.traffic_router.core.dns.RRsetKey;
import org.apache.traffic_control.traffic_router.core.dns.ZoneSignerImpl;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouter;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouterManager;
import org.xbill.DNS.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

public final class SigningEvidence {
    private static final Name ORIGIN = Name.fromConstantString("s9.example.test.");
    private static final int RSASHA256 = 8;
    private static final Date INCEPTION = Date.from(Instant.parse("2026-01-15T00:00:00Z"));
    private static final Date EXPIRATION = Date.from(Instant.parse("2026-01-17T00:00:00Z"));

    private static DnsSecKeyPair pair(KeyPair material, int flags) throws Exception {
        final DNSKEYRecord dnskey = new DNSKEYRecord(ORIGIN, DClass.IN, 60, flags, 3, RSASHA256, material.getPublic());
        final DnsSecKeyPair pair = mock(DnsSecKeyPair.class);
        when(pair.getDNSKEYRecord()).thenReturn(dnskey);
        when(pair.getPrivate()).thenReturn(material.getPrivate());
        return pair;
    }

    private static Record record(String owner, int type, String value) throws Exception {
        return Record.fromString(Name.fromString(owner, ORIGIN), type, DClass.IN, 90, value, ORIGIN);
    }

    private static DnsSecKeyPair uniquePair(KeyPairGenerator generator, int flags, Set<Integer> used) throws Exception {
        for (int attempt = 0; attempt < 8; attempt++) {
            DnsSecKeyPair candidate = pair(generator.generateKeyPair(), flags);
            if (used.add(candidate.getDNSKEYRecord().getFootprint())) return candidate;
        }
        throw new IllegalStateException("could not generate a unique DNSKEY tag");
    }

    private static void observe(Path out, NameServer server, String id, String qname, int type, boolean secure) throws Exception {
        Message request = Message.newQuery(Record.newRecord(Name.fromString(qname, ORIGIN), type, DClass.IN));
        if (secure) request.addRecord(new OPTRecord(1232, 0, 0, ExtendedFlags.DO), Section.ADDITIONAL);
        Message answer = server.query(request, InetAddress.getLoopbackAddress(), new DNSAccessRecord.Builder(System.nanoTime(), InetAddress.getLoopbackAddress()));
        Files.write(out.resolve(id + ".wire"), answer.toWire());
        Files.writeString(out.resolve(id + ".txt"), answer.toString());
        System.out.printf("%s %s answer=%d authority=%d%n", id,
            Rcode.string(answer.getHeader().getRcode()), answer.getHeader().getCount(Section.ANSWER),
            answer.getHeader().getCount(Section.AUTHORITY));
    }

    private static NameServer answerWith(List<Record> signed) throws Exception {
        final Zone zone = new Zone(ORIGIN, signed.toArray(new Record[0]));
        final TrafficRouterManager manager = mock(TrafficRouterManager.class);
        final TrafficRouter router = mock(TrafficRouter.class);
        when(manager.getTrafficRouter()).thenReturn(router);
        when(router.getZone(any(Name.class), anyInt(), any(InetAddress.class), anyBoolean(), any())).thenReturn(zone);
        final NameServer server = new NameServer();
        server.setTrafficRouterManager(manager);
        return server;
    }

    private static List<Record> records(List<DnsSecKeyPair> ksk, List<DnsSecKeyPair> zsk) throws Exception {
        final List<Record> records = new ArrayList<>(List.of(
            record("@", Type.SOA, "ns hostmaster 1 60 60 3600 30"), record("@", Type.NS, "ns"),
            record("ns", Type.A, "192.0.2.53"), record("alpha", Type.A, "192.0.2.1"),
            record("omega", Type.A, "192.0.2.2"), record("*.wild", Type.A, "192.0.2.99"),
            record("leaf.ent", Type.A, "192.0.2.17")));
        ksk.forEach(pair -> records.add(pair.getDNSKEYRecord()));
        zsk.forEach(pair -> records.add(pair.getDNSKEYRecord()));
        return records;
    }

    private static void anchor(Path path, DnsSecKeyPair ksk) throws Exception {
        Files.writeString(path, Base64.getEncoder().encodeToString(ksk.getDNSKEYRecord().rdataToWireCanonical()) + "\n");
    }

    public static void main(String[] args) throws Exception {
        final Path out = Path.of(args[0]);
        final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        final Set<Integer> tags = new HashSet<>();
        final DnsSecKeyPair ksk = uniquePair(generator, 257, tags);
        final DnsSecKeyPair zsk = uniquePair(generator, 256, tags);
        final DnsSecKeyPair ksk2 = uniquePair(generator, 257, tags);
        final DnsSecKeyPair zsk2 = uniquePair(generator, 256, tags);
        final ZoneSignerImpl signer = new ZoneSignerImpl();
        final List<DnsSecKeyPair> firstKsk = List.of(ksk);
        final List<DnsSecKeyPair> firstZsk = List.of(zsk);
        final List<Record> signed = signer.signZone(records(firstKsk, firstZsk), firstKsk, firstZsk, INCEPTION, EXPIRATION, null);
        Files.write(out.resolve("signed.zone"), signed.stream().map(Record::toString).collect(java.util.stream.Collectors.toList()));
        anchor(out.resolve("trust-anchor.rdata"), ksk);
        anchor(out.resolve("trust-anchor-rotated.rdata"), ksk2);
        final NameServer server = answerWith(signed);
        observe(out, server, "key", "@", Type.DNSKEY, true);
        observe(out, server, "positive", "alpha", Type.A, true);
        observe(out, server, "positive-no-do", "alpha", Type.A, false);
        observe(out, server, "wildcard", "expand.wild", Type.A, true);
        observe(out, server, "nodata", "alpha", Type.AAAA, true);
        observe(out, server, "nxdomain", "between", Type.A, true);
        observe(out, server, "empty-nonterminal", "ent", Type.A, true);
        observe(out, server, "sigonly", "alpha", Type.RRSIG, false);

        captureRollover(out, signer, firstKsk, firstZsk, ksk2, zsk2);
    }

    private static void captureRollover(Path out, ZoneSignerImpl signer, List<DnsSecKeyPair> firstKsk,
                                        List<DnsSecKeyPair> firstZsk, DnsSecKeyPair ksk2, DnsSecKeyPair zsk2) throws Exception {
        final Date inception = Date.from(Instant.parse("2026-01-16T00:00:00Z"));
        final Date expiration = Date.from(Instant.parse("2026-01-18T00:00:00Z"));
        final ConcurrentMap<RRSIGCacheKey, ConcurrentMap<RRsetKey, RRSIGRecord>> cache = new ConcurrentHashMap<>();
        final List<DnsSecKeyPair> overlapKsk = List.of(firstKsk.get(0), ksk2);
        final List<DnsSecKeyPair> overlapZsk = List.of(firstZsk.get(0), zsk2);
        final List<DnsSecKeyPair> rotatedKsk = List.of(ksk2);
        final List<DnsSecKeyPair> rotatedZsk = List.of(zsk2);
        final NameServer cached = answerWith(signer.signZone(records(firstKsk, firstZsk), firstKsk, firstZsk, INCEPTION, EXPIRATION, cache));
        final NameServer overlapping = answerWith(signer.signZone(records(overlapKsk, overlapZsk), overlapKsk, overlapZsk, inception, expiration, cache));
        final NameServer rotated = answerWith(signer.signZone(records(rotatedKsk, rotatedZsk), rotatedKsk, rotatedZsk, inception, expiration, cache));
        observe(out, overlapping, "overlap-key", "@", Type.DNSKEY, true);
        observe(out, overlapping, "overlap-positive", "alpha", Type.A, true);
        observe(out, rotated, "rotated-key", "@", Type.DNSKEY, true);
        observe(out, rotated, "rotated-positive", "alpha", Type.A, true);
        observe(out, cached, "pinned-positive-after-rotation", "alpha", Type.A, true);
    }
}
