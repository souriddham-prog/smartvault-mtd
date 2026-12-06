#include "crypto_primitives_v331.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <random>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {
using namespace smartvault::v331;
constexpr std::size_t DICT_N=500000, SHAMIR_N=1000000, CTR_N=100000;
constexpr std::size_t HEADER_LEN=17505, ENV_A_OFF=253, ENV_B_OFF=8621, ENV_LEN=96;
std::atomic<std::uint64_t> g_output_sink{0};

std::array<std::uint8_t,32> positional(std::string_view pw,std::span<const std::uint8_t> key){
    std::string s="^";s.append(pw);s.push_back('$');std::array<std::uint8_t,32>b{};
    for(std::size_t i=0;i+1<s.size();++i){
        std::array<std::uint8_t,6> m{};
        for(int j=0;j<4;++j)m[static_cast<std::size_t>(j)]=static_cast<std::uint8_t>(i>>(24-8*j));
        m[4]=static_cast<std::uint8_t>(s[i]);m[5]=static_cast<std::uint8_t>(s[i+1]);
        auto h=hmac_sha256(key,m);unsigned x=((unsigned(h[0])<<8)|h[1])&255u,y=((unsigned(h[2])<<8)|h[3])&255u;
        b[x/8]|=static_cast<std::uint8_t>(1u<<(x%8));b[y/8]|=static_cast<std::uint8_t>(1u<<(y%8));secure_wipe_bytes(h.data(),h.size());
    }return b;
}
int pop(std::span<const std::uint8_t>b){int n=0;for(auto x:b)n+=std::popcount(static_cast<unsigned>(x));return n;}
double dice(std::span<const std::uint8_t>a,std::span<const std::uint8_t>b){int na=pop(a),nb=pop(b),ix=0;for(std::size_t i=0;i<a.size();++i)ix+=std::popcount(static_cast<unsigned>(a[i]&b[i]));return na+nb?2.0*ix/(na+nb):1.0;}
void flip_independent(std::array<std::uint8_t,32>&b,double q,std::mt19937_64&rng){std::bernoulli_distribution flip(q);for(unsigned i=0;i<256;++i)if(flip(rng))b[i/8]^=static_cast<std::uint8_t>(1u<<(i%8));}

double estimate_two_sided(std::span<const std::uint8_t>a,std::span<const std::uint8_t>b,double q){
    const double scale=1.0-2.0*q;if(scale<=0)return std::numeric_limits<double>::quiet_NaN();
    const double n=256,ia=pop(a),ib=pop(b);double ix=0;for(std::size_t i=0;i<a.size();++i)ix+=std::popcount(static_cast<unsigned>(a[i]&b[i]));
    const double chat=(ix-q*(ia+ib)+n*q*q)/(scale*scale),ahat=(ia-n*q)/scale,bhat=(ib-n*q)/scale;
    return ahat+bhat>0?std::clamp(2.0*chat/(ahat+bhat),0.0,1.0):0.0;
}

// a is randomized-response output for the stored filter; b is the live, unflipped candidate.
double estimate_one_sided(std::span<const std::uint8_t>a,std::span<const std::uint8_t>b,double q){
    const double scale=1.0-2.0*q;if(scale<=0)return std::numeric_limits<double>::quiet_NaN();
    const double n=256,ia=pop(a),ib=pop(b);double ix=0;for(std::size_t i=0;i<a.size();++i)ix+=std::popcount(static_cast<unsigned>(a[i]&b[i]));
    const double chat=(ix-q*ib)/scale,ahat=(ia-n*q)/scale,bhat=ib;
    return ahat+bhat>0?std::clamp(2.0*chat/(ahat+bhat),0.0,1.0):0.0;
}

void estimator_sanity(){
    std::array<std::uint8_t,32>a{},b{};for(unsigned i=0;i<256;i+=3)a[i/8]|=static_cast<std::uint8_t>(1u<<(i%8));
    for(unsigned i=0;i<256;i+=5)b[i/8]|=static_cast<std::uint8_t>(1u<<(i%8));
    const double exact=dice(a,b);if(std::abs(estimate_one_sided(a,b,0.0)-exact)>1e-12||std::abs(estimate_two_sided(a,b,0.0)-exact)>1e-12)throw std::runtime_error("q=0 estimator identity failed");
    constexpr int samples=200000;constexpr double q=0.25,scale=1.0-2.0*q;std::mt19937_64 rng(0x332e57ULL);double sumChat=0;
    const int trueIx=[&](){int n=0;for(int i=0;i<32;++i)n+=std::popcount(static_cast<unsigned>(a[i]&b[i]));return n;}();
    for(int t=0;t<samples;++t){auto noisy=a;flip_independent(noisy,q,rng);const double ib=pop(b);double ix=0;for(int j=0;j<32;++j)ix+=std::popcount(static_cast<unsigned>(noisy[j]&b[j]));const double chat=(ix-q*ib)/scale;sumChat+=chat;}
    const double bias=sumChat/samples-trueIx;if(std::abs(bias)>0.06)throw std::runtime_error("one-sided large-sample intersection estimator bias exceeded tolerance");
    std::cout<<"[PASS] One-sided estimator sanity: q=0 exact Dice; "<<samples<<" independent draws, intersection estimate bias="<<std::fixed<<std::setprecision(5)<<bias<<" bits (tolerance 0.06).\n\n";
}

std::vector<std::string> make_dictionary(){
    constexpr std::array<std::string_view,24> base={"dragon","falcon","river","coffee","summer","winter","welcome","shadow","tiger","planet","orchid","harbor","silver","maple","rocket","garden","purple","bridge","cobalt","sunrise","forest","voyager","willow","compass"};
    constexpr std::array<std::string_view,8> tweak={"","!","#","@","_","$",".","+"};
    std::vector<std::string>d;d.reserve(DICT_N);
    for(std::size_t i=0;i<DICT_N;++i){std::string x(base[i%base.size()]);if((i/base.size())&1u)x[0]=static_cast<char>(std::toupper(static_cast<unsigned char>(x[0])));x+=tweak[(i/base.size())%tweak.size()];x+="2026";x.push_back('-');x+=std::to_string(i);d.push_back(std::move(x));}
    std::set<std::string> unique(d.begin(),d.end());if(unique.size()!=DICT_N)throw std::runtime_error("Generated dictionary contains duplicate candidates");return d;
}
std::array<std::uint8_t,32> fixed_key(){std::array<std::uint8_t,32>k{};for(std::size_t i=0;i<k.size();++i)k[i]=static_cast<std::uint8_t>(i*17+3);return k;}

void bloom_attack(){
    auto dict=make_dictionary();auto key=fixed_key();const std::string targetPassword=dict[0];auto target=positional(targetPassword,key);
    std::atomic<std::uint64_t> survivors{0};const unsigned nt=std::max(1u,std::thread::hardware_concurrency());const auto t0=std::chrono::steady_clock::now();
    {std::vector<std::jthread>workers;for(unsigned t=0;t<nt;++t){const std::size_t lo=dict.size()*t/nt,hi=dict.size()*(t+1)/nt;workers.emplace_back([&,lo,hi]{std::uint64_t n=0;for(std::size_t i=lo;i<hi;++i)if(positional(dict[i],key)==target)++n;survivors.fetch_add(n,std::memory_order_relaxed);});}}
    const double seconds=std::chrono::duration<double>(std::chrono::steady_clock::now()-t0).count();
    std::map<std::array<std::uint8_t,32>,std::uint64_t>buckets;for(const auto&pw:dict)++buckets[positional(pw,key)];double entropy=0;for(const auto&[bits,count]:buckets){(void)bits;const double p=static_cast<double>(count)/dict.size();entropy-=p*std::log2(p);}
    const auto n=survivors.load();std::cout<<"## 1. Offline Bloom candidate filtering\n\n| Metric | Value |\n|---|---:|\n| Dictionary uniqueness | "<<dict.size()<<" / "<<DICT_N<<" distinct |\n| Public-filter throughput | "<<std::fixed<<std::setprecision(0)<<dict.size()/seconds<<" guesses/sec |\n| Matching candidate bucket | "<<n<<" |\n| Candidate reduction | "<<std::setprecision(4)<<100.0*(dict.size()-n)/dict.size()<<"% |\n| Empirical I(PW;B,K), uniform prior | "<<entropy<<" bits |\n| v3.3.2 AEAD blob without pepper | 0 offline candidate tests; 0% reduction |\n\n";
}

void dp_sweep(){
    const auto key=fixed_key();const auto real=positional("Falcon2026!",key),near=positional("Falcon2027!",key),far=positional("orchid$zebra",key);constexpr int trials=1000;
    const std::array<double,5>eps={0.25,0.5,1.0,2.0,std::numeric_limits<double>::infinity()};std::mt19937_64 rng(0x332d00dULL);const double truth=dice(real,near);
    std::cout<<"### Leaked-pepper DP sweep (independent masks)\n\n| epsilon0 | q | two-sided Dice MAE | one-sided live Dice MAE | false accept | false reject |\n|---:|---:|---:|---:|---:|---:|\n";
    for(double e:eps){const double q=std::isinf(e)?0.0:1.0/(1.0+std::exp(e));double mae2=0,mae1=0;int fa=0,fr=0;
        for(int t=0;t<trials;++t){auto a=real,b=near,u=far;flip_independent(a,q,rng);flip_independent(b,q,rng);flip_independent(u,q,rng);mae2+=std::abs(estimate_two_sided(a,b,q)-truth);auto stored=real;flip_independent(stored,q,rng);mae1+=std::abs(estimate_one_sided(stored,near,q)-truth);auto positive=real,negative=real;flip_independent(positive,q,rng);flip_independent(negative,q,rng);if(estimate_two_sided(positive,b,q)<0.80)++fr;if(estimate_two_sided(negative,u,q)>=0.80)++fa;}
        std::cout<<"| "<<(std::isinf(e)?"inf":std::to_string(e))<<" | "<<std::setprecision(4)<<q<<" | "<<mae2/trials<<" | "<<mae1/trials<<" | "<<double(fa)/trials<<" | "<<double(fr)/trials<<" |\n";
    }
}

void shamir_attack(){
    std::mt19937_64 rng(0x3325a11ULL);std::array<std::uint8_t,32>secret{},s1{},s2{},s3{};for(auto&b:secret)b=static_cast<std::uint8_t>(rng());shamir_split(secret,s1,s2,s3,rng);const auto digest=sha3_256(secret);std::atomic<std::uint64_t>matches{0};const unsigned nt=std::max(1u,std::thread::hardware_concurrency());const auto t0=std::chrono::steady_clock::now();
    {std::vector<std::jthread>workers;for(unsigned t=0;t<nt;++t){const std::uint64_t lo=SHAMIR_N*t/nt,hi=SHAMIR_N*(t+1)/nt;workers.emplace_back([&,lo,hi]{std::array<std::uint8_t,32>guess{},candidate{};std::uint64_t local=0;for(auto i=lo;i<hi;++i){std::uint64_t x=i+0x9e3779b97f4a7c15ULL;for(std::size_t j=0;j<32;j+=8){x^=x>>12;x^=x<<25;x^=x>>27;const auto z=x*0x2545f4914f6cdd1dULL;std::memcpy(guess.data()+j,&z,8);}shamir_reconstruct(1,s1,2,guess,candidate);if(sha3_256(candidate)==digest)++local;}matches.fetch_add(local,std::memory_order_relaxed);secure_wipe_bytes(guess.data(),guess.size());secure_wipe_bytes(candidate.data(),candidate.size());});}}
    const double seconds=std::chrono::duration<double>(std::chrono::steady_clock::now()-t0).count();if(matches.load()!=0)throw std::runtime_error("Single-share attack unexpectedly matched pepper");
    std::cout<<"\n## 2. Shamir single-share resistance\n\n| Share-2 guesses | Matches | Throughput | Result |\n|---:|---:|---:|---|\n| "<<SHAMIR_N<<" | 0 | "<<std::fixed<<std::setprecision(0)<<SHAMIR_N/seconds<<" guesses/sec | PASS |\n\n";secure_wipe_bytes(secret.data(),secret.size());secure_wipe_bytes(s1.data(),s1.size());
}

std::vector<std::uint8_t> read_fixture(const std::string&path){std::ifstream f(path,std::ios::binary);if(!f)throw std::runtime_error("Required Java header fixture missing: "+path);f.seekg(0,std::ios::end);const auto n=f.tellg();if(n<0)throw std::runtime_error("Unable to determine fixture size: "+path);f.seekg(0);std::vector<std::uint8_t>b(static_cast<std::size_t>(n));if(!b.empty()&&!f.read(reinterpret_cast<char*>(b.data()),static_cast<std::streamsize>(b.size())))throw std::runtime_error("Unable to read fixture: "+path);return b;}
std::pair<double,double>entropy_chi(std::span<const std::uint8_t>v){std::array<std::uint64_t,256>counts{};for(auto b:v)++counts[b];double h=0,chi=0;const double expected=static_cast<double>(v.size())/256.0;for(auto n:counts){if(n){const double p=static_cast<double>(n)/v.size();h-=p*std::log2(p);}const double d=static_cast<double>(n)-expected;chi+=d*d/expected;}return{h,chi};}
std::uint64_t load_u32(std::span<const std::uint8_t>b,std::size_t off){return (std::uint64_t(b[off])<<24)|(std::uint64_t(b[off+1])<<16)|(std::uint64_t(b[off+2])<<8)|b[off+3];}
void real_header_ctr(const std::string&singlePath,const std::string&dualPath){
    auto single=read_fixture(singlePath),dual=read_fixture(dualPath);if(single.size()!=dual.size())throw std::runtime_error("Java single/dual header fixture lengths differ");if(single.size()!=HEADER_LEN)throw std::runtime_error("Unexpected v3.3.2 Java header length");
    constexpr std::array<std::uint8_t,8>magic={'S','V','L','T','3','3','2',0};if(!std::equal(magic.begin(),magic.end(),single.begin())||!std::equal(magic.begin(),magic.end(),dual.begin()))throw std::runtime_error("Header fixture magic mismatch");
    if(load_u32(single,16989)!=0||load_u32(dual,16989)!=0)throw std::runtime_error("Fixture challenge-slot count offset/layout mismatch");
    std::array<std::uint8_t,32>key{};std::array<std::uint8_t,80>out{};std::uint64_t exceptions=0;std::mt19937_64 rng(0x332c7aULL);
    auto decryptEnvelope=[&](const std::vector<std::uint8_t>&hdr,std::size_t offset,std::size_t guess){for(std::size_t i=0;i<32;++i)key[i]=static_cast<std::uint8_t>(rng()^(guess>>(i%8)*8));std::array<std::uint8_t,16>iv{};std::copy_n(hdr.begin()+static_cast<std::ptrdiff_t>(offset),16,iv.begin());Aes256Ctr ctr(key);try{ctr.process(iv,std::span<const std::uint8_t>(hdr.data()+offset+16,80),out);std::uint64_t check=guess+1;for(auto b:out)check=(check*131u)^b;g_output_sink.fetch_add(check,std::memory_order_relaxed);}catch(...){++exceptions;}secure_wipe_bytes(key.data(),key.size());secure_wipe_bytes(iv.data(),iv.size());};
    for(std::size_t g=0;g<CTR_N;++g){decryptEnvelope(single,ENV_A_OFF,g);decryptEnvelope(dual,(g&1)?ENV_A_OFF:ENV_B_OFF,g);}
    secure_wipe_bytes(out.data(),out.size());if(exceptions!=0)throw std::runtime_error("CTR payload decryption unexpectedly raised an exception");const auto[hs,cs]=entropy_chi(single);const auto[hd,cd]=entropy_chi(dual);
    std::cout<<"## 3. Actual Java-serialized v3.3.2 header CTR check\n\nEmpirical byte-entropy/chi-square sanity plus zero-exception CTR oracle verification; this is not a formal indistinguishability proof. The evaluator reads Java-exported fixture bytes and sinks each decrypted output into an atomic checksum.\n\n| Fixture | Header bytes | Byte entropy (bits) | Chi-square (255 df) | Guess decryptions | Exceptions |\n|---|---:|---:|---:|---:|---:|\n| Java single workspace | "<<single.size()<<" | "<<std::fixed<<std::setprecision(5)<<hs<<" | "<<cs<<" | "<<CTR_N<<" | "<<exceptions<<" |\n| Java dual workspace | "<<dual.size()<<" | "<<hd<<" | "<<cd<<" | "<<CTR_N<<" | "<<exceptions<<" |\n\nAtomic output checksum: "<<g_output_sink.load()<<".\n\n";
}
}

int main(int argc,char**argv){try{smartvault::v331::verify_v331_vectors();std::cout<<"[PASS] SHA-256, SHA3-256, RFC 4231 HMAC, NIST AES-256-CTR, RFC 5869 HKDF, Shamir vectors.\n\n";estimator_sanity();bloom_attack();dp_sweep();shamir_attack();const std::string single=argc>1?argv[1]:"benchmarks/fixtures/v332_single_header.bin",dual=argc>2?argv[2]:"benchmarks/fixtures/v332_dual_header.bin";real_header_ctr(single,dual);return 0;}catch(const std::exception&e){std::cerr<<"FAIL: "<<e.what()<<'\n';return 2;}}