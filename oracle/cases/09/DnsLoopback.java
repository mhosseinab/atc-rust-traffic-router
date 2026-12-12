import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.apache.traffic_control.traffic_router.core.dns.NameServer;
import org.apache.traffic_control.traffic_router.core.dns.protocol.AbstractProtocol;
import org.apache.traffic_control.traffic_router.core.dns.protocol.TCP;
import org.apache.traffic_control.traffic_router.core.dns.protocol.UDP;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouter;
import org.apache.traffic_control.traffic_router.core.router.TrafficRouterManager;
import org.xbill.DNS.Name;
import org.xbill.DNS.Zone;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public final class DnsLoopback {
    private static void configure(AbstractProtocol protocol, NameServer nameServer) {
        protocol.setNameServer(nameServer);
        protocol.setExecutorService(new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>()));
        protocol.setCancelService(Executors.newSingleThreadExecutor());
    }

    public static void main(String[] args) throws Exception {
        Name origin = Name.fromString("s9.example.test.");
        Zone zone = new Zone(origin, args[0]);
        TrafficRouterManager manager = mock(TrafficRouterManager.class);
        TrafficRouter router = mock(TrafficRouter.class);
        when(manager.getTrafficRouter()).thenReturn(router);
        when(router.getZone(any(Name.class), anyInt(), any(InetAddress.class), anyBoolean(), any()))
            .thenAnswer(call -> ((Name) call.getArgument(0)).subdomain(origin) ? zone : null);
        NameServer nameServer = new NameServer();
        nameServer.setEcsEnable(args.length == 1);
        nameServer.setTrafficRouterManager(manager);
        InetAddress loopback = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        try (DatagramSocket datagram = new DatagramSocket(new InetSocketAddress(loopback, 0));
             ServerSocket listener = new ServerSocket(0, 8, loopback)) {
            UDP udp = new UDP();
            TCP tcp = new TCP();
            configure(udp, nameServer);
            configure(tcp, nameServer);
            udp.setDatagramSocket(datagram);
            tcp.setServerSocket(listener);
            Thread udpThread = new Thread(udp, "pinned-udp");
            Thread tcpThread = new Thread(tcp, "pinned-tcp");
            udpThread.start();
            tcpThread.start();
            try {
                System.out.printf("READY %d %d%n", datagram.getLocalPort(), listener.getLocalPort());
                System.in.read();
            } finally {
                udp.shutdown();
                tcp.shutdown();
                udpThread.join();
                tcpThread.join();
            }
        }
    }
}
