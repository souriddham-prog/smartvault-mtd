#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string_view>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace {
constexpr std::size_t SECRET_BYTES=32,TRIALS=1000,STRIDE=64;
constexpr std::string_view PREFIX="SV331_SECRET_";
std::atomic<std::uint64_t> sink{0};

void barrier_wipe(void*p,std::size_t n)noexcept{
#ifdef _WIN32
    ::SecureZeroMemory(p,n);
#else
    auto*v=static_cast<volatile std::uint8_t*>(p);for(std::size_t i=0;i<n;++i)v[i]=0;std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}
bool lock_pages(void*p,std::size_t n)noexcept{
#ifdef _WIN32
    return ::VirtualLock(p,n)!=0;
#else
    return ::mlock(p,n)==0;
#endif
}
void unlock_pages(void*p,std::size_t n)noexcept{
#ifdef _WIN32
    (void)::VirtualUnlock(p,n);
#else
    (void)::munlock(p,n);
#endif
}

class LockedArena{
public:
    explicit LockedArena(std::size_t requested):size_(requested){
#ifdef _WIN32
        data_=static_cast<std::uint8_t*>(::VirtualAlloc(nullptr,size_,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));if(!data_)throw std::runtime_error("VirtualAlloc failed");
#else
        const long raw=::sysconf(_SC_PAGESIZE);const std::size_t page=raw>0?static_cast<std::size_t>(raw):4096;size_=(requested+page-1)/page*page;void*p=::mmap(nullptr,size_,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(p==MAP_FAILED)throw std::runtime_error("mmap failed");data_=static_cast<std::uint8_t*>(p);
#endif
    }
    ~LockedArena(){if(data_){barrier_wipe(data_,size_);
#ifdef _WIN32
        ::VirtualFree(data_,0,MEM_RELEASE);
#else
        ::munmap(data_,size_);
#endif
    }}
    LockedArena(const LockedArena&)=delete;LockedArena&operator=(const LockedArena&)=delete;
    std::uint8_t*slot(std::size_t i){return data_+i*STRIDE;}
    void clear(){barrier_wipe(data_,size_);}
    std::size_t scan()const{std::size_t matches=0;for(std::size_t i=0;i+PREFIX.size()<=size_;++i)if(std::memcmp(data_+i,PREFIX.data(),PREFIX.size())==0){++matches;i+=PREFIX.size()-1;}return matches;}
private:std::uint8_t*data_{};std::size_t size_{};
};

template<std::size_t N>class SecureBuffer{
public:
    explicit SecureBuffer(std::uint8_t*inPlace):data_(inPlace),locked_(lock_pages(inPlace,N)){}
    ~SecureBuffer(){barrier_wipe(data_,N);if(locked_)unlock_pages(data_,N);}
    SecureBuffer(const SecureBuffer&)=delete;SecureBuffer&operator=(const SecureBuffer&)=delete;
    std::uint8_t*data()noexcept{return data_;}bool locked()const noexcept{return locked_;}
private:std::uint8_t*data_;bool locked_;
};

void fill_secret_inplace(std::uint8_t*dst,std::size_t len,std::uint64_t idx){
    if(len<SECRET_BYTES)throw std::invalid_argument("secret slot too small");
    // Direct formatting into the arena slot: there is no by-value secret object.
    char prefix[14]{};std::snprintf(prefix,sizeof(prefix),"SV331_SECRET_");
    std::memcpy(dst,prefix,PREFIX.size());
    std::uint64_t x=idx;for(std::size_t i=0;i<18;++i){dst[PREFIX.size()+17-i]=static_cast<std::uint8_t>('0'+x%10);x/=10;}
    for(std::size_t i=PREFIX.size()+18;i<SECRET_BYTES;++i)dst[i]=static_cast<std::uint8_t>('A'+((idx+i)%26));
    std::uint64_t checksum=0;for(std::size_t i=0;i<SECRET_BYTES;++i)checksum=(checksum*131u)^dst[i];sink.fetch_xor(checksum,std::memory_order_relaxed);
    barrier_wipe(prefix,sizeof(prefix));
}
}

int main(){
    try{
        LockedArena arena(TRIALS*STRIDE+8192);
        const auto b0=std::chrono::steady_clock::now();
        for(std::size_t i=0;i<TRIALS;++i){fill_secret_inplace(arena.slot(i),SECRET_BYTES,i);std::atomic_signal_fence(std::memory_order_seq_cst);}
        const auto b1=std::chrono::steady_clock::now();const std::size_t baseline=arena.scan();arena.clear();
        std::size_t locked=0;const auto h0=std::chrono::steady_clock::now();
        for(std::size_t i=0;i<TRIALS;++i){SecureBuffer<SECRET_BYTES>secure(arena.slot(i));fill_secret_inplace(secure.data(),SECRET_BYTES,i);if(secure.locked())++locked;}
        const auto h1=std::chrono::steady_clock::now();const std::size_t residual=arena.scan();
        const double baseNs=std::chrono::duration<double,std::nano>(b1-b0).count()/TRIALS,hardNs=std::chrono::duration<double,std::nano>(h1-h0).count()/TRIALS;
        if(residual!=0){std::cerr<<"FAIL: locked arena retained "<<residual<<" marker matches\n";return 2;}
        if(locked!=TRIALS){std::cerr<<"FAIL: page locking only succeeded for "<<locked<<"/"<<TRIALS<<" buffers\n";return 3;}
        std::cout<<"## Locked-RAM scrubber and scoped forensic check\n\nThis scan checks only the dedicated locked test arena; it is not a process-wide memory-erasure guarantee. Secrets are constructed in-place, then barrier-wiped before unlocking.\n\n| Buffer method | Trials | Locked buffers | Residual matches in locked test arena | Latency (ns/op) |\n|---|---:|---:|---:|---:|\n| Baseline arena (no wiping) | "<<TRIALS<<" | 0/"<<TRIALS<<" | "<<baseline<<" | "<<std::fixed<<std::setprecision(1)<<baseNs<<" |\n| SecureBuffer<32> | "<<TRIALS<<" | "<<locked<<"/"<<TRIALS<<" | "<<residual<<" (PASS) | "<<hardNs<<" |\n\nChecksum sink: "<<sink.load()<<".\n";return 0;
    }catch(const std::exception&e){std::cerr<<"FAIL: "<<e.what()<<'\n';return 1;}
}