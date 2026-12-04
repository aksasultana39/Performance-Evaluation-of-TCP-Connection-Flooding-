//
// SynRateLimiter: TCP SYN monitor + token-bucket rate limiter (INET 4.x netfilter hook).
//  - counts incoming SYNs (monitor) and drops those above the limit (limiter)
//  - splits counters into legitimate clients / attackers (by host name of the source)
//  - counts SYN-ACKs sent by the server (= connections the server accepted)
//  - samples the number of active TCP connections at the server every window
//
#include <algorithm>
#include <cstring>
#include <map>
#include <string>

#include <omnetpp.h>

#include "inet/common/INETDefs.h"
#include "inet/common/InitStages.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/networklayer/common/IpProtocolId_m.h"
#include "inet/networklayer/common/L3AddressResolver.h"
#include "inet/networklayer/contract/INetfilter.h"
#include "inet/networklayer/ipv4/Ipv4.h"
#include "inet/networklayer/ipv4/Ipv4Header_m.h"
#include "inet/transportlayer/tcp_common/TcpHeader.h"

using namespace omnetpp;
using namespace inet;

class SynRateLimiter : public cSimpleModule, public NetfilterBase::HookBase
{
  protected:
    struct Bucket {
        double tokens = 0;
        simtime_t last = 0;
    };

    // parameters
    bool enabled = false;
    bool perSource = true;
    double ratePerSec = 10;
    double burst = 5;
    simtime_t windowSize = 1;

    // state
    std::map<uint32_t, Bucket> buckets;
    Bucket globalBucket;
    bool globalInit = false;
    long windowSyn = 0;
    cMessage *windowTimer = nullptr;
    cModule *tcpModule = nullptr;

    // class 0 = legitimate client, 1 = attacker, 2 = other
    // cnt[class][0] = SYN received, [1] = SYN dropped, [2] = SYN-ACK sent
    long cnt[3][3] = {{0, 0, 0}, {0, 0, 0}, {0, 0, 0}};
    std::map<uint32_t, int> classCache;

    simsignal_t synReceivedSignal, synAcceptedSignal, synDroppedSignal, synRateSignal, connSignal;

  protected:
    virtual int numInitStages() const override { return NUM_INIT_STAGES; }
    virtual void initialize(int stage) override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;

    bool allow(Bucket& b);
    int classify(const Ipv4Address& a);
    Result processIncoming(Packet *datagram);
    Result processOutgoing(Packet *datagram);

  public:
    virtual ~SynRateLimiter() { cancelAndDelete(windowTimer); }

    virtual Result datagramPreRoutingHook(Packet *datagram) override { Enter_Method("preRouting"); return processIncoming(datagram); }
    virtual Result datagramPostRoutingHook(Packet *datagram) override { Enter_Method("postRouting"); return processOutgoing(datagram); }

    // hooks we do not use (INET 4.5.4 requires all of them to be implemented)
    virtual Result datagramForwardHook(Packet *datagram) override { return ACCEPT; }
    virtual Result datagramLocalInHook(Packet *datagram) override { return ACCEPT; }
    virtual Result datagramLocalOutHook(Packet *datagram) override { return ACCEPT; }
};

Define_Module(SynRateLimiter);

void SynRateLimiter::initialize(int stage)
{
    cSimpleModule::initialize(stage);
    if (stage == INITSTAGE_LOCAL) {
        enabled = par("enabled");
        perSource = par("perSource");
        ratePerSec = par("ratePerSec");
        burst = par("burst");
        windowSize = par("windowSize");

        synReceivedSignal = registerSignal("synReceived");
        synAcceptedSignal = registerSignal("synAccepted");
        synDroppedSignal = registerSignal("synDropped");
        synRateSignal = registerSignal("synRate");
        connSignal = registerSignal("serverConnections");

        tcpModule = getModuleByPath(par("tcpModule").stringValue());

        windowTimer = new cMessage("windowTimer");
        scheduleAt(simTime() + windowSize, windowTimer);
    }
    else if (stage == INITSTAGE_NETWORK_LAYER) {
        auto netfilter = getModuleFromPar<INetfilter>(par("networkProtocolModule"), this);
        netfilter->registerHook(0, this);
    }
}

void SynRateLimiter::handleMessage(cMessage *msg)
{
    if (msg == windowTimer) {
        emit(synRateSignal, windowSyn / windowSize.dbl());
        windowSyn = 0;

        // server connection load: TCP creates one "conn-N" submodule per connection
        long n = 0;
        if (tcpModule)
            for (cModule::SubmoduleIterator it(tcpModule); !it.end(); ++it)
                if (strncmp((*it)->getName(), "conn-", 5) == 0)
                    n++;
        emit(connSignal, n);

        scheduleAt(simTime() + windowSize, windowTimer);
    }
}

void SynRateLimiter::finish()
{
    const char *names[3] = {"Legit", "Attacker", "Other"};
    for (int i = 0; i < 3; i++) {
        recordScalar((std::string("synRx") + names[i]).c_str(), cnt[i][0]);
        recordScalar((std::string("synDrop") + names[i]).c_str(), cnt[i][1]);
        recordScalar((std::string("synAck") + names[i]).c_str(), cnt[i][2]);
    }
    recordScalar("simDuration", simTime().dbl());
}

int SynRateLimiter::classify(const Ipv4Address& a)
{
    auto it = classCache.find(a.getInt());
    if (it != classCache.end())
        return it->second;
    int c = 2;
    L3AddressResolver resolver;
    cModule *host = resolver.findHostWithAddress(L3Address(a));
    if (host) {
        std::string n = host->getFullName();
        if (n.rfind("attacker", 0) == 0) c = 1;
        else if (n.rfind("client", 0) == 0) c = 0;
    }
    classCache[a.getInt()] = c;
    return c;
}

bool SynRateLimiter::allow(Bucket& b)
{
    simtime_t now = simTime();
    b.tokens = std::min(burst, b.tokens + (now - b.last).dbl() * ratePerSec);
    b.last = now;
    if (b.tokens >= 1.0) {
        b.tokens -= 1.0;
        return true;
    }
    return false;
}

INetfilter::IHook::Result SynRateLimiter::processIncoming(Packet *datagram)
{
    const auto& ipHeader = datagram->peekAtFront<Ipv4Header>();
    if (ipHeader->getProtocolId() != IP_PROT_TCP)
        return ACCEPT;

    const auto& tcpHdr = datagram->peekDataAt<tcp::TcpHeader>(ipHeader->getChunkLength());
    if (!(tcpHdr->getSynBit() && !tcpHdr->getAckBit()))   // only SYN without ACK
        return ACCEPT;

    int cls = classify(ipHeader->getSrcAddress());
    cnt[cls][0]++;
    windowSyn++;
    emit(synReceivedSignal, 1L);

    if (!enabled) {
        emit(synAcceptedSignal, 1L);
        return ACCEPT;
    }

    Bucket *b;
    if (perSource) {
        uint32_t src = ipHeader->getSrcAddress().getInt();
        auto it = buckets.find(src);
        if (it == buckets.end()) {
            Bucket nb;
            nb.tokens = burst;
            nb.last = simTime();
            it = buckets.insert({src, nb}).first;
        }
        b = &it->second;
    }
    else {
        if (!globalInit) {
            globalBucket.tokens = burst;
            globalBucket.last = simTime();
            globalInit = true;
        }
        b = &globalBucket;
    }

    if (allow(*b)) {
        emit(synAcceptedSignal, 1L);
        return ACCEPT;
    }
    cnt[cls][1]++;
    emit(synDroppedSignal, 1L);
    return DROP;
}

// count SYN-ACKs leaving the server = connection requests the server answered
INetfilter::IHook::Result SynRateLimiter::processOutgoing(Packet *datagram)
{
    const auto& ipHeader = datagram->peekAtFront<Ipv4Header>();
    if (ipHeader->getProtocolId() != IP_PROT_TCP)
        return ACCEPT;
    const auto& tcpHdr = datagram->peekDataAt<tcp::TcpHeader>(ipHeader->getChunkLength());
    if (tcpHdr->getSynBit() && tcpHdr->getAckBit())
        cnt[classify(ipHeader->getDestAddress())][2]++;
    return ACCEPT;
}
