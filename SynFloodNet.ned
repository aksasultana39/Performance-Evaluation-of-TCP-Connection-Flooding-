package synfloodsim;

import inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator;
import inet.node.ethernet.Eth100M;
import inet.node.ethernet.Eth10M;
import inet.node.ethernet.Eth1G;
import inet.node.ethernet.EthernetSwitch;
import inet.node.inet.Router;
import inet.node.inet.StandardHost;
import inet.visualizer.canvas.integrated.IntegratedCanvasVisualizer;

//
// Traffic monitor + rate limiter (token bucket) hooked into the server's IPv4 layer.
// - Always counts incoming TCP SYN packets (monitor, per time window).
// - If enabled=true, drops SYNs that exceed ratePerSec (limiter).
//
simple SynRateLimiter
{
    parameters:
        bool enabled = default(false);          // false => monitor only
        bool perSource = default(true);         // true: bucket per source IP, false: one global bucket
        double ratePerSec = default(10);        // allowed SYN/s (token refill rate)
        double burst = default(5);              // bucket size
        double windowSize @unit(s) = default(1s);   // monitoring window
        string networkProtocolModule = default("^.ipv4.ip");
        @display("i=block/filter");

        @signal[synReceived](type=long);
        @signal[synAccepted](type=long);
        @signal[synDropped](type=long);
        @signal[synRate](type=double);
        @statistic[synReceived](title="SYN received"; record=count);
        @statistic[synAccepted](title="SYN accepted"; record=count);
        @statistic[synDropped](title="SYN dropped"; record=count);
        @statistic[synRate](title="SYN rate (per window)"; record=vector,mean,max);

        string tcpModule = default("^.tcp");
        @signal[serverConnections](type=long);
        @statistic[serverConnections](title="active TCP connections at server"; record=mean,max);
}

//
// Target server: a normal host + the monitor/limiter
//
module ServerHost extends StandardHost
{
    submodules:
        guard: SynRateLimiter {
            @display("p=150,100");
        }
}

network SynFloodNet
{
    parameters:
        int numClients = default(3);
        int numAttackers = default(5);
        @display("bgb=331,298");
    submodules:
        configurator: Ipv4NetworkConfigurator;
        visualizer: IntegratedCanvasVisualizer;
        client[numClients]: StandardHost;
        attacker[numAttackers]: StandardHost;
        accessSwitch: EthernetSwitch;
        router: Router;
        serverSwitch: EthernetSwitch;
        server: ServerHost;
    connections:
        // legitimate clients reach the server through the router
        for i=0..numClients-1 {
            client[i].ethg++ <--> Eth100M <--> accessSwitch.ethg++;
        }
        accessSwitch.ethg++ <--> Eth1G <--> router.ethg++;
        router.ethg++ <--> Eth1G <--> serverSwitch.ethg++;

        // attackers are on the server's LAN: NO router in their path
        for i=0..numAttackers-1 {
            attacker[i].ethg++ <--> Eth100M <--> serverSwitch.ethg++;
        }

        serverSwitch.ethg++ <--> Eth10M <--> server.ethg++;   // bottleneck link
}
