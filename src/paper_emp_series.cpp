// Timing adapter. No protocol code is reimplemented here.
#include <emp-ot/base_ot/csw.h>
#include <emp-ot/ot_extension/iknp.h>
#include <emp-ot/ot_extension/softspoken/softspoken.h>
#include <emp-ot/ot_extension/ferret/silent_ferret.h>
#include <emp-tool/runtime/io/net_io_channel.h>
#include <pthread.h>
#include <unistd.h>
#include <chrono>
#include <memory>
#include <vector>
#include <cstring>

namespace {
using namespace emp;
using Clock = std::chrono::steady_clock;
struct Endpoint {
    int mode, party, fd, n, calls;
    block *m0, *m1, *out;
    bool *choices;
    uint64_t *stats;
    Clock::time_point start;
    pthread_barrier_t *barrier;
};
void *party(void *arg) {
    auto &e=*static_cast<Endpoint*>(arg);
    NetIO io(dup(e.fd), true);
    std::unique_ptr<OT> ot;
    switch(e.mode) {
        case 0: ot=std::make_unique<CSW>(&io); break;
        case 1: ot=std::make_unique<IKNP>(e.party,&io,true); break;
        case 2: ot=std::make_unique<SoftSpoken<4>>(e.party,&io,true); break;
        case 3: ot=std::make_unique<SoftSpoken<8>>(e.party,&io,true); break;
        case 4: ot=std::make_unique<Ferret>(e.party,&io,true); break;
        case 5: ot=std::make_unique<SilentFerret>(e.party,&io,true); break;
        default: std::abort();
    }
    for(int i=0;i<e.calls;i++){
        int j=i*e.n;
        if(e.party==ALICE) ot->send(e.m0+j,e.m1+j,e.n);
        else ot->recv(e.out+j,e.choices+j,e.n);
        io.flush();
        uint64_t *s=e.stats+3*i;
        s[0]=io.send_counter;
        s[1]=io.recv_counter;
        s[2]=std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-e.start).count();
        if(i+1<e.calls) pthread_barrier_wait(e.barrier);
    }
    return nullptr;
}
}
extern "C" int run_series(int mode,int sender,int receiver,int n,int calls,
                     const unsigned char *bits,const unsigned char *pairs,
                     unsigned char *out,uint64_t *stats){
    using namespace emp;
    if(n<128 || n>65536 || calls<1 || calls>256 || mode<0 || mode>5) return 1;
    int len=n*calls;
    std::vector<block> m0(len),m1(len),result(len);
    auto choices=std::make_unique<bool[]>(len);
    for(int i=0;i<len;++i){
        choices[i]=bits[i]!=0;
        std::memcpy(&m0[i],pairs+32*i,16);
        std::memcpy(&m1[i],pairs+32*i+16,16);
    }
    std::vector<uint64_t> other(3*calls);
    pthread_barrier_t gate;
    if(pthread_barrier_init(&gate,nullptr,2)) return 2;
    auto start=Clock::now();
    Endpoint a{mode,ALICE,sender,n,calls,m0.data(),m1.data(),nullptr,nullptr,stats,start,&gate};
    Endpoint b{mode,BOB,receiver,n,calls,nullptr,nullptr,result.data(),choices.get(),other.data(),start,&gate};
    pthread_t worker;
    pthread_attr_t attr;
    if(pthread_attr_init(&attr)) return 3;
    if(pthread_attr_setstacksize(&attr,16*1024*1024)) return 4;
    if(pthread_create(&worker,&attr,party,&b)) return 5;
    pthread_attr_destroy(&attr);
    party(&a);
    if(pthread_join(worker,nullptr)) return 6;
    pthread_barrier_destroy(&gate);
    for(int i=0;i<3*calls;i+=3){
        if(stats[i]!=other[i+1] || stats[i+1]!=other[i]) return 7;
        stats[i+2]=std::max(stats[i+2],other[i+2]);
    }
    std::memcpy(out,result.data(),16*len);
    return 0;
}
