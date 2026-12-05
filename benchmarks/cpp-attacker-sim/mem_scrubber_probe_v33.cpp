#include <array>
#include <atomic>
#include <chrono>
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
constexpr std::size_t SECRET_BYTES=32, TRIALS=1000, STRIDE=64;
constexpr std::string_view PREFIX="SV33_SECRET_";
std::atomic<std::uint64_t> sink{0};
void wipe(void*p,std::size_t n)noexcept{
#ifdef _WIN32
    ::SecureZeroMemory(p,n);
#else
    auto*v=static_cast<volatile std::uint8_t*>(p);for(std::size_t i=0;i<n;i++)v[i]=0;std::atomic_signal_fence(std::memory_order_seq_cst);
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
class Arena{
public:
    explicit Arena(std::size_t n):size_(n){
#ifdef _WIN32
        data_=static_cast<std::uint8_t*>(::VirtualAlloc(nullptr,n,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));if(!data_)throw std::runtime_error("VirtualAlloc failed");
#else
        long ps=::sysconf(_SC_PAGESIZE);page_=ps>0?static_cast<std::size_t>(ps):4096;size_=(n+page_-1)/page_*page_;void*p=::mmap(nullptr,size_,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(p==MAP_FAILED)throw std::runtime_error("mmap failed");data_=static_cast<std::uint8_t*>(p);
#endif
    }
    ~Arena(){if(data_){wipe(data_,size_);
#ifdef _WIN32
        ::VirtualFree(data_,0,MEM_RELEASE);
#else
        ::munmap(data_,size_);
#endif
    }}
    std::uint8_t* slot(std::size_t i){return data_+i*STRIDE;}
    void reset(){wipe(data_,size_);}
    std::size_t scan()const{std::size_t count=0;for(std::size_t i=0;i+PREFIX.size()<=size_;++i)if(std::memcmp(data_+i,PREFIX.data(),PREFIX.size())==0){++count;i+=PREFIX.size()-1;}return count;}
private:std::uint8_t*data_{};std::size_t size_{},page_{};
};
template<std::size_t N>class SecureBuffer{
public:
    explicit SecureBuffer(std::uint8_t*p):p_(p),locked_(lock_pages(p,N)){}
    ~SecureBuffer(){wipe(p_,N);if(locked_)unlock_pages(p_,N);}
    SecureBuffer(const SecureBuffer&)=delete;SecureBuffer&operator=(const SecureBuffer&)=delete;
    std::uint8_t*data(){return p_;}bool locked()const{return locked_;}
private:std::uint8_t*p_;bool locked_;
};
void make_secret(std::uint8_t*p,std::size_t i){char b[33]{};std::snprintf(b,sizeof(b),"SV33_SECRET_%020zu",i);std::memcpy(p,b,SECRET_BYTES);std::uint64_t h=0;for(std::size_t j=0;j<SECRET_BYTES;j++)h=(h*131)^p[j];sink.fetch_xor(h,std::memory_order_relaxed);}
}
int main(){try{Arena arena(TRIALS*STRIDE+8192);auto t0=std::chrono::steady_clock::now();for(std::size_t i=0;i<TRIALS;i++){auto*p=arena.slot(i);make_secret(p,i);std::atomic_signal_fence(std::memory_order_seq_cst);}auto t1=std::chrono::steady_clock::now();std::size_t baseline=arena.scan();arena.reset();std::size_t locked=0;auto t2=std::chrono::steady_clock::now();for(std::size_t i=0;i<TRIALS;i++){SecureBuffer<SECRET_BYTES>b(arena.slot(i));make_secret(b.data(),i);if(b.locked())++locked;}auto t3=std::chrono::steady_clock::now();std::size_t residual=arena.scan();double baseNs=std::chrono::duration<double,std::nano>(t1-t0).count()/TRIALS,hardNs=std::chrono::duration<double,std::nano>(t3-t2).count()/TRIALS;
 if(residual!=0){std::cerr<<"FAIL: SecureBuffer residual patterns="<<residual<<"\n";return 2;}if(locked!=TRIALS){std::cerr<<"FAIL: OS page lock succeeded for "<<locked<<"/"<<TRIALS<<" buffers\n";return 3;}
 std::cout<<"## 4. Locked-RAM memory scrubber probe\n\n| Buffer | Trials | Page-locked | Residual matches | Latency (ns/op) |\n|---|---:|---:|---:|---:|\n| Baseline fill | "<<TRIALS<<" | 0/"<<TRIALS<<" | "<<baseline<<" | "<<std::fixed<<std::setprecision(1)<<baseNs<<" |\n| SecureBuffer<32> | "<<TRIALS<<" | "<<locked<<"/"<<TRIALS<<" | "<<residual<<" (PASS) | "<<hardNs<<" |\n\n";return 0;
 }catch(const std::exception&e){std::cerr<<"FAIL: "<<e.what()<<"\n";return 1;}}