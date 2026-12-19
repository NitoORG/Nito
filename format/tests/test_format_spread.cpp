#include "file_format5.h"
#include <QByteArray>
#include <QCoreApplication>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <random>
#include <string>
#include <vector>
using namespace FileFormat5;
View view(const QByteArray &bytes) { return {reinterpret_cast<const Byte *>(bytes.constData()),std::size_t(bytes.size())}; }
int main(int argc,char **argv) {
    QCoreApplication app(argc,argv); QByteArray archive;
    const QByteArray password("Nito-spread-test-password"); const Credential credential{Mode::Password,view(password)};
    std::vector<RecordSource> records;
    for (std::uint64_t index=0;index<40;++index) {
        const std::uint64_t size=419430+(index<16 ? 1 : 0);
        records.push_back({RecordType::Profiles,"record-"+std::to_string(index),{},Source{size,[index,size](std::uint64_t offset,Mutable bytes) {
            if (offset>size || bytes.size()>size-offset) return false;
            for (auto &byte:bytes) { byte=Byte((offset*73+index*29+(offset>>9))&255);++offset; }return true;
        },[] { return true; }}});
    }
    Target target;
    target.resize=[&](std::uint64_t size) { if(size>SmallFile)return false;archive.resize(qsizetype(size));return true; };
    target.write=[&](std::uint64_t offset,View bytes) {
        if(offset>std::uint64_t(archive.size()) || bytes.size()>std::uint64_t(archive.size())-offset)return false;
        std::copy(bytes.begin(),bytes.end(),reinterpret_cast<Byte *>(archive.data())+offset);return true;
    };
    target.read=[&](std::uint64_t offset,Mutable bytes) {
        if(offset>std::uint64_t(archive.size()) || bytes.size()>std::uint64_t(archive.size())-offset)return false;
        std::copy_n(reinterpret_cast<const Byte *>(archive.constData())+offset,bytes.size(),bytes.data());return true;
    };
    target.flush=[] { return true; };
    Metadata metadata;metadata.purpose=Purpose::Backup;metadata.creator="spread-test";metadata.revision.fill(3);Report created;
    if (!create(records,metadata,credential,target,created)) return 2;
    std::array<std::array<unsigned,3>,5> outcomes{};std::uint64_t authenticated=0;
    unsigned patternIndex=0;
    for (const unsigned percent:{2,3,4,5,1000}) {
      for (unsigned trial=0;trial<20;++trial) {
        const auto seed=291000+trial; std::mt19937 random(seed);auto damaged=archive;
        if (percent==1000) { for(int i=0;i<1000;++i)damaged[qsizetype(random()%unsigned(damaged.size()))]^=char(1U<<(random()%8)); }
        else {
            std::vector<std::size_t> sectors(std::size_t(damaged.size())/4096);
            for(std::size_t i=0;i<sectors.size();++i)sectors[i]=i;
            std::shuffle(sectors.begin(),sectors.end(),random);
            for(std::size_t i=0;i<sectors.size()*percent/100;++i)std::fill_n(damaged.data()+sectors[i]*4096,4096,'\0');
        }
        std::uint64_t reads=0,bytes=0;
        Source source{std::uint64_t(damaged.size()),[&](std::uint64_t offset,Mutable out){
            if(offset>std::uint64_t(damaged.size()) || out.size()>std::uint64_t(damaged.size())-offset)return false;
            ++reads;bytes+=out.size();std::copy_n(reinterpret_cast<const Byte *>(damaged.constData())+offset,out.size(),out.data());return true;
        },[]{return true;}};
        const auto start=std::chrono::steady_clock::now(); Reader reader(source);const bool opened=reader.open(credential);
        bool exact=true;std::size_t checked=0;std::array<bool,40> seen{};
        if(opened) for(std::size_t i=0;i<reader.report().records.size();++i){
            const auto &record=reader.report().records[i];if(record.health!=RecordHealth::Authenticated)continue;
            if(!record.id.starts_with("record-")){exact=false;break;}
            const auto index=std::stoul(record.id.substr(7));if(index>=40 || seen[index] || record.id!=records[index].id || record.type!=records[index].type){exact=false;break;}
            seen[index]=true;
            const std::uint64_t size=419430+(index<16 ? 1 : 0);std::uint64_t offset=0;
            const bool read=reader.readRecord(i,[&](View payload){
                for(const auto byte:payload){
                    if(offset>=size || byte!=Byte((offset*73+index*29+(offset>>9))&255))return false;
                    ++offset;
                }
                return true;
            });
            if(!read || offset!=size){exact=false;break;}++checked;
        }
        const auto seconds=std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
        const auto &report=reader.report();
        std::printf("{\"pattern\":%u,\"seed\":%u,\"opened\":%s,\"health\":%d,\"readable\":%llu,\"total\":%llu,\"error\":%d,\"exact\":%s,\"checked\":%zu,\"reads\":%llu,\"read_bytes\":%llu,\"seconds\":%.6f}\n",percent,seed,opened?"true":"false",int(report.health),static_cast<unsigned long long>(report.readable),static_cast<unsigned long long>(report.total),int(report.error),exact?"true":"false",checked,static_cast<unsigned long long>(reads),static_cast<unsigned long long>(bytes),seconds);
        std::fflush(stdout);if(!exact)return 1;
        const bool complete=opened && report.health==Health::Repaired && !report.inventoryIncomplete
            && report.total==40 && report.readable==40 && report.records.size()==40 && checked==40;
        const auto outcome=complete ? 0U : opened && report.readable ? 1U : 2U;
        ++outcomes[patternIndex][outcome];authenticated+=checked;
      }
      ++patternIndex;
    }
    patternIndex=0;
    for (const unsigned pattern:{2,3,4,5,1000}) {
        const auto &count=outcomes[patternIndex++];
        std::printf("Pattern %u: complete=%u partial=%u unreadable=%u\n",pattern,count[0],count[1],count[2]);
    }
    std::printf("NITOENC5 spread: 100 fixed cases, %llu authenticated records compared exactly\n",static_cast<unsigned long long>(authenticated));
    for (const auto &result:outcomes) if (result[0]!=20) return 1;
    return authenticated==4000 ? 0 : 1;
}
