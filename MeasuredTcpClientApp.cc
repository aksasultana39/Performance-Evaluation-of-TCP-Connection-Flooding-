#include <omnetpp.h>

#include "inet/applications/tcpapp/TcpBasicClientApp.h"
#include "inet/common/InitStages.h"

using namespace omnetpp;
using namespace inet;

class MeasuredTcpClientApp : public TcpBasicClientApp
{
  protected:
    simsignal_t responseSignal;
    simtime_t connStart;
    bool waiting = false;

    virtual void initialize(int stage) override
    {
        TcpBasicClientApp::initialize(stage);
        if (stage == INITSTAGE_LOCAL)
            responseSignal = registerSignal("connectToFirstByte");
    }

    // start the clock when the app opens a connection
    virtual void connect() override
    {
        connStart = simTime();
        waiting = true;
        TcpBasicClientApp::connect();
    }

    // stop it when the first reply data arrives
    virtual void socketDataArrived(TcpSocket *socket, Packet *msg, bool urgent) override
    {
        if (waiting) {
            emit(responseSignal, simTime() - connStart);
            waiting = false;
        }
        TcpBasicClientApp::socketDataArrived(socket, msg, urgent);
    }
};

Define_Module(MeasuredTcpClientApp);
