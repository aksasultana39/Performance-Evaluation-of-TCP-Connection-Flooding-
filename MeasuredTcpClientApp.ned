package synfloodsim;

import inet.applications.tcpapp.TcpBasicClientApp;

//
// TcpBasicClientApp + a statistic: time from connect() to the first byte of the reply.
// Includes connection setup, so SYN drops (retransmissions after 1s, 3s ...) show up here.
// Only successful requests produce a sample (see connectToFirstByte:count).
//
simple MeasuredTcpClientApp extends TcpBasicClientApp
{
    parameters:
        @class(MeasuredTcpClientApp);
        @signal[connectToFirstByte](type=simtime_t);
        @statistic[connectToFirstByte](title="connect() to first reply byte"; unit=s; record=count,mean,max,histogram);
}
