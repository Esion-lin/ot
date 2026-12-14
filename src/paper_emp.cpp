// Bridge only. OT, extension, checks, serialization and socket I/O are EMP's.
#include <emp-ot/base_ot/co.h>
#include <emp-ot/base_ot/csw.h>
#include <emp-ot/ot_extension/iknp.h>
#include <emp-ot/ot_extension/softspoken/softspoken.h>
#include <emp-tool/runtime/io/net_io_channel.h>
#include <memory>
#include <pthread.h>
#include <unistd.h>
#include <cstring>
#include <cstdlib>

namespace {
using namespace emp;
struct Endpoint {
    int mode, party, fd, n;
    block *m0, *m1, *out;
    bool *choices;
    uint64_t sent{}, received{}, runs{};
};

void *party(void *arg) {
    auto &e = *static_cast<Endpoint*>(arg);
    // NetIO owns the duplicate. The Python driver owns the original socket.
    NetIO io(dup(e.fd), true);
    std::unique_ptr<OT> ot;
    switch (e.mode) {
        case 0: ot = std::make_unique<CO>(&io); break;
        case 1: ot = std::make_unique<CSW>(&io); break;
        case 2: ot = std::make_unique<IKNP>(e.party, &io, true); break;
        case 3: ot = std::make_unique<SoftSpoken<4>>(e.party, &io, true); break;
        case 4: ot = std::make_unique<SoftSpoken<8>>(e.party, &io, true); break;
        default: std::abort();
    }
    if (e.party == ALICE) ot->send(e.m0, e.m1, e.n);
    else ot->recv(e.out, e.choices, e.n);
    io.flush();
    e.sent = io.send_counter;
    e.received = io.recv_counter;
    e.runs = io.rounds;
    return nullptr;
}
}

extern "C" int run_emp(int mode, int sender, int receiver, int n,
                       const unsigned char *bits, const unsigned char *pairs,
                       unsigned char *out, uint64_t *stats) {
    using namespace emp;
    if (n < 128 || n > 4096 || mode < 0 || mode > 4) return 1;
    std::vector<block> m0(n), m1(n), result(n);
    auto choices = std::make_unique<bool[]>(n);
    for (int i = 0; i < n; ++i) {
        choices[i] = bits[i] != 0;
        std::memcpy(&m0[i], pairs + 32*i, 16);
        std::memcpy(&m1[i], pairs + 32*i + 16, 16);
    }
    Endpoint a{mode, ALICE, sender, n, m0.data(), m1.data(), nullptr, nullptr};
    Endpoint b{mode, BOB, receiver, n, nullptr, nullptr, result.data(), choices.get()};
    pthread_t worker;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr)) return 2;
    if (pthread_attr_setstacksize(&attr, 8*1024*1024)) return 3;
    if (pthread_create(&worker, &attr, party, &b)) return 4;
    pthread_attr_destroy(&attr);
    party(&a);
    if (pthread_join(worker, nullptr)) return 5;
    if (a.received != b.sent || b.received != a.sent || a.runs != b.runs) return 6;
    stats[0] = a.sent;
    stats[1] = b.sent;
    stats[2] = a.runs;
    std::memcpy(out, result.data(), 16*n);
    return 0;
}
