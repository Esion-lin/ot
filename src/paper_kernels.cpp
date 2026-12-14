// Offline P-256 timing kernels, for public research fixtures only.
// Uses variable-time operations, including an OpenSSL 3 legacy MSM primitive.
// One caller per pool. All calls are synchronous. No network input.
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace {
using P = EC_POINT;
using B = unsigned char;
using Points = const P **;
struct Worker {
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    BN_CTX *ctx = BN_CTX_new();
    P *x = g ? EC_POINT_new(g) : nullptr;
    BIGNUM *a = BN_new();
    bool ok() const { return g && ctx && x && a; }
    ~Worker() {
        BN_free(a); EC_POINT_free(x);
        BN_CTX_free(ctx); EC_GROUP_free(g);
    }
    bool mul(P *out, const B *s, const P *base) {
        return BN_bin2bn(s,32,a) &&
            EC_POINT_mul(g,out,base ? nullptr:a,base,base ? a:nullptr,ctx)==1;
    }
    bool add(P *out, const P *p, const P *q) {
        return EC_POINT_add(g,out,p,q,ctx)==1;
    }
    bool enc(B *out, const P *pt) {
        const auto size = EC_POINT_point2oct(g,pt,POINT_CONVERSION_COMPRESSED,out,33,ctx);
        if(size==1 && out[0]==0) { std::memset(out,0,33); return true; }
        return size==33;
    }
    bool decode(P *out, const B *raw, int identity) {
        B check[33]={};
        if(identity && !std::memcmp(raw,check,33)) return EC_POINT_set_to_infinity(g,out)==1;
        return (raw[0]==2 || raw[0]==3) && EC_POINT_oct2point(g,out,raw,33,ctx)==1
            && enc(check,out) && !std::memcmp(raw,check,33);
    }
};
struct Pool {
    std::vector<std::unique_ptr<Worker>> w;
    std::vector<std::thread> threads;
    std::mutex lock;
    std::condition_variable changed,done;
    unsigned long generation=0;
    int pending=0,size=0;
    bool exiting=false;
    std::atomic<int> next{0};
    std::atomic<bool> valid{true};
    std::function<bool(Worker&,int)> job;
    void consume(int id) {
        while(true) {
            int k=next.fetch_add(1,std::memory_order_relaxed);
            if(k>=size) break;
            if(!job(*w[id],k)) valid=false;
        }
    }
    void background(int id) {
        unsigned long seen=0;
        std::unique_lock<std::mutex> guard(lock);
        for(;;) {
            changed.wait(guard,[&]{return exiting || generation!=seen;});
            if(exiting) return;
            seen=generation;
            guard.unlock();
            consume(id);
            guard.lock();
            if(--pending==0) done.notify_one();
        }
    }
    void start(int n){
        for(int i=0;i<n;i++){
            w.emplace_back(new Worker);
            if(!w.back()->ok()) throw std::bad_alloc();
        }
        for(int i=1;i<n;i++) threads.emplace_back([this,i]{background(i);});
    }
    ~Pool(){
        { std::lock_guard<std::mutex> guard(lock); exiting=true; }
        changed.notify_all();
        for(auto &t:threads) t.join();
    }
    template<class F> int run(int n,F f) {
        if(n<0) return 0;
        if(n<=1 || threads.empty()){
            for(int k=0;k<n;k++) if(!f(*w[0],k)) return 0;
            return 1;
        }
        std::unique_lock<std::mutex> guard(lock);
        job=f; size=n; next=0; valid=true; pending=int(threads.size());
        ++generation;
        guard.unlock();
        changed.notify_all();
        consume(0);
        guard.lock();
        done.wait(guard,[&]{return pending==0;});
        job=nullptr;
        return valid ? 1:0;
    }
};
bool mask(Worker &w,const SHA256_CTX &prefix,int index,int b,const B *raw,B *out) {
    B tail[38]={B(index>>24),B(index>>16),B(index>>8),B(index),B(b)}, hash[32];
    auto h=prefix;
    if(!w.enc(tail+5,w.x) || !SHA256_Update(&h,tail,sizeof(tail)) || !SHA256_Final(hash,&h))
        return false;
    for(int i=0;i<16;i++) out[i]=raw[i]^hash[i];
    return true;
}
} // namespace

// Catch allocation errors at the C ABI boundary. Tasks use only fixed scratch
// buffers or OpenSSL-managed scratch, and return failure on arithmetic errors.
extern "C" {
Pool *ot_start(int n) try {
    if(n<1 || n>64) return nullptr;
    auto a=std::make_unique<Pool>(); a->start(n); return a.release();
} catch(...) { return nullptr; }
void ot_stop(Pool *p){delete p;}
void *ot_crypto_marker(){return reinterpret_cast<void*>(&EC_POINT_new);}
int ot_decode(Pool *p,int count,const B *raw,int allow,P **points) try {
    return p->run(count,[&](Worker&w,int i){return w.decode(points[i],raw+33*i,allow);});
} catch(...) {return 0;}

// A missing base selects the standard generator. Optional outputs may be
// points for local use, canonical encodings, or both.
int ot_mul(Pool *p,int count,const B *scalars,Points bases,Points addends,P **dest,B *raw) try {
    return p->run(count,[&](Worker &w,int i){
        P *z=dest?dest[i]:w.x;
        return w.mul(z,scalars+32*i,bases?bases[i]:nullptr)
            && (!addends || !addends[i] || w.add(z,z,addends[i])) && (!raw || w.enc(raw+33*i,z));
    });
} catch(...) {return 0;}

// All the sender's fixed-generator products are independent. Keep the
// statement and shifts in memory, and serialize only the statement and A's.
int ot_sender_batch(Pool *p,int n,int layers,const B *scalars,P **dest,B *raw) try {
    if(n<1 || n>4096 || layers<1 || layers>255) return 0;
    return p->run(2*n+1+n*layers,[&](Worker &w,int i){
        P *z=i<2*n+1 ? dest[i] : w.x;
        if(!w.mul(z,scalars+32*i,nullptr)) return false;
        if(i>n && i<=2*n) return true;
        return w.enc(raw+33*(i<=n ? i : i-n),z);
    });
} catch(...) {return 0;}

// One MSM per row. With fixed=1 the first coefficient multiplies G.
// In mode 2, the remaining coefficients are short magnitudes to subtract.
int ot_msm(Pool *p,int count,int n,Points bases,const B *coeff,int fixed,B *raw) try {
    const bool subtract=(fixed==2);
    if(subtract) fixed=1;
    if(n<1 || n>4096 || (fixed!=0 && fixed!=1)) return 0;
    return p->run(count,[&](Worker &w,int k){
        const BIGNUM *arr[4097];
        BN_CTX_start(w.ctx);
        const B *row=coeff+32*k*(n+fixed);
        bool ok=true;
        for(int i=0;i<n+fixed;i++){
            auto a=BN_CTX_get(w.ctx);
            if(!a || !BN_bin2bn(row+32*i,32,a)){ok=false; break;}
            if(subtract && i>0) BN_set_negative(a,1);
            arr[i]=a;
        }
        if(ok) ok=EC_POINTs_mul(w.g,w.x,fixed?arr[0]:nullptr,n,bases,arr+fixed,w.ctx)==1;
        BN_CTX_end(w.ctx);
        return ok && w.enc(raw+33*k,w.x);
    });
} catch(...) {return 0;}

int ot_cross(Pool *p,int count,Points left,Points right,const B *inverse,P **dest) try {
    return p->run(count,[&](Worker&w,int k){
        if(!EC_POINT_copy(w.x,right[k]) || !EC_POINT_invert(w.g,w.x,w.ctx)
           || !w.add(w.x,left[k],w.x)) return false;
        return w.mul(dest[k],inverse+32*k,w.x);
    });
} catch(...) {return 0;}

int ot_columns(Pool *p,int n,int m,const P *base,Points rows,const B *x,const B *v,
               P **cols,B *raw) try {
    return p->run(m,[&](Worker&w,int j){
        P *d=cols[j];
        if(!w.mul(d,v+32*j,base)) return false;
        for(int k=0;k<n;k++) if(x[j*n+k] && !w.add(d,d,rows[k])) return false;
        return w.enc(raw+33*j,d);
    });
} catch(...) {return 0;}

// Sender sees only its own row data, ciphertext inputs, and public columns.
int ot_seal(Pool *p,int N,int n,const B *prefix,int len,const B *coef,Points columns,
            Points shift,const B *plain,B *cipher) try {
    SHA256_CTX h;
    if(!SHA256_Init(&h) || !SHA256_Update(&h,prefix,len)) return 0;
    return p->run(N,[&](Worker&w,int pos){
        const int i=pos%n;
        return w.mul(w.x,coef+32*i,columns[pos/n])
            && mask(w,h,pos,0,plain+32*pos,cipher+32*pos)
            && w.add(w.x,w.x,shift[i])
            && mask(w,h,pos,1,plain+32*pos+16,cipher+32*pos+16);
    });
} catch(...) {return 0;}

// Release the selected labels only after validating the final message.
int ot_finish(Pool *,int count,const B *bits,const B *pads,const B *payload,B *out){
    if(count<1) return 0;
    for(int i=0;i<count;i++) {
        if(bits[i]>1) return 0;
        const auto *selected=payload+32*i+16*bits[i];
        for(int j=0;j<16;j++) out[16*i+j]=pads[16*i+j]^selected[j];
    }
    return 1;
}

// Receiver uses its own coins and the public row points. A null table entry
// denotes an omitted diagonal. Power includes the diagonal instead.
int ot_open(Pool *p,int N,int n,const B *prefix,int len,const B *v,Points factor,Points table,
            const B *x,const B *cipher,B *result) try {
    SHA256_CTX h;
    if(!SHA256_Init(&h) || !SHA256_Update(&h,prefix,len)) return 0;
    return p->run(N,[&](Worker&w,int pos){
        const int i=pos%n,j=pos/n;
        if(!w.mul(w.x,v+32*j,factor[i])) return false;
        for(int k=0;k<n;k++) {
            const P *u=table[i*n+k];
            if(x[j*n+k] && u && !w.add(w.x,w.x,u)) return false;
        }
        return mask(w,h,pos,x[pos],cipher+32*pos+16*x[pos],result+16*pos);
    });
} catch(...) {return 0;}
}

#include "paper_csw.hpp"
