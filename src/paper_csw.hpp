// Additional kernels for the local CSW-KOS timing control in paper_baselines.py.
// Included in the same translation unit to share the executor and P-256 codec.
// Synthetic inputs only. Little-endian words on the measured host.
#include <openssl/evp.h>
#include <cstdint>
namespace {
using U = unsigned __int128;
U load128(const B *p) { U x; std::memcpy(&x,p,16); return x; }
void store128(B *p,U x){std::memcpy(p,&x,16);}
U ffmul(U x,U y) {
    U z=0;
    for(int i=0;i<128;i++) {
        z^=x*(y&1);
        x=(x<<1)^(U(0x87)*(x>>127));
        y>>=1;
    }
    return z;
}
bool csw_hash(B tag,const B *sid,const B *src,int length,B *out) {
    B h[32]; SHA256_CTX a;
    if(!SHA256_Init(&a) || !SHA256_Update(&a,&tag,1) || !SHA256_Update(&a,sid,16)
       || !SHA256_Update(&a,src,length) || !SHA256_Final(h,&a)) return false;
    std::memcpy(out,h,16);
    return true;
}
bool expand(Worker &w,int i,const B *sid,B *f,B *column,int length) {
    B raw[34]={B(i)}, k[16], g[17]={'G'};
    if(!w.enc(raw+1,w.x) || !csw_hash('K',sid,raw,34,k)
       || !csw_hash('F',sid,k,16,f) || !csw_hash('X',sid,k,16,g+1)) return false;
    EVP_MD_CTX *h=EVP_MD_CTX_new();
    const bool ok=h && EVP_DigestInit_ex(h,EVP_shake256(),nullptr)
         && EVP_DigestUpdate(h,g,17) && EVP_DigestFinalXOF(h,column,length);
    EVP_MD_CTX_free(h);
    return ok;
}
}
extern "C" {
// Each M column uses both seed keys. Each Q column uses one.
int ot_csw_m(Pool *pool,int len,const B *sid,const B *r,Points bases,const P *shift,
             const B *choice,B *ans,B *challenge,B *cols,B *delta) try {
    return pool->run(128,[&](Worker &w,int i){
        B *a=ans+16*i,*c=challenge+16*i,*m=cols+len*i,*d=delta+len*i;
        if(!w.mul(w.x,r,bases[i]) || !expand(w,i,sid,a,m,len)
           || !w.add(w.x,w.x,shift) || !expand(w,i,sid,c,d,len)) return false;
        for(int j=0;j<16;j++) c[j]^=a[j];
        for(int j=0;j<len;j++) d[j]^=m[j]^choice[j];
        return true;
    });
} catch(...) {return 0;}
int ot_csw_q(Pool *pool,int len,const B *sid,const B *alpha,const P *base,
             const B *s,const B *challenge,const B *delta,B *ans,B *cols) try {
    return pool->run(128,[&](Worker &w,int i){
        B *a=ans+16*i,*q=cols+len*i;
        if(!w.mul(w.x,alpha+32*i,base) || !expand(w,i,sid,a,q,len)) return false;
        if((s[i/8]>>(i%8))&1) {
            for(int j=0;j<16;j++) a[j]^=challenge[i*16+j];
            for(int j=0;j<len;j++) q[j]^=delta[i*len+j];
        }
        return true;
    });
} catch(...) {return 0;}
// Transpose and accumulate the field checks in tiles of eight rows.
int ot_csw_rows(Pool *pool,int len,const B *cols,const B *chi,const B *choice,
                B *rows,B *checks) try {
    std::vector<U> u(len),v(len);
    if(!pool->run(len,[&](Worker&,int t){
        B *tile=rows+128*t;
        for(int col=0;col<128;col+=8) {
            uint64_t x=0;
            for(int k=0;k<8;k++) x|=uint64_t(cols[(col+k)*len+t])<<(8*k);
            for(int j=0;j<8;j++) {
                const auto lane=(x>>j)&0x0101010101010101ULL;
                tile[16*j+col/8]=B((lane*0x0102040810204080ULL)>>56);
            }
        }
        U a=0,b=0;
        for(int j=0;j<8;j++) {
            U c=load128(chi+128*t+16*j);
            a^=ffmul(c,load128(tile+16*j));
            if(choice && ((choice[t]>>j)&1)) b^=c;
        }
        u[t]=a; v[t]=b;
        return true;
    })) return 0;
    U a=0,b=0;
    for(int i=0;i<len;i++){a^=u[i]; b^=v[i];}
    store128(checks,a); store128(checks+16,b);
    return 1;
} catch(...) {return 0;}
int ot_csw_payload(Pool *pool,int N,const B *sid,const B *rows,const B *s,
                   const B *choice,const B *raw,B *out) try {
    return pool->run(N,[&](Worker&,int i){
        B msg[20],h[16];
        std::memcpy(msg,&i,4);
        for(int b=0;b<(s?2:1);b++) {
            store128(msg+4,load128(rows+16*i)^(b?load128(s):U(0)));
            if(!csw_hash('P',sid,msg,20,h)) return false;
            int off=s?b:choice[i];
            store128(out+(s?32*i+16*b:16*i),load128(h)^load128(raw+32*i+16*off));
        }
        return true;
    });
} catch(...) {return 0;}
}
