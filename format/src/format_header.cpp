#include "format_private.h"
#include "format_bootstrap.h"
#include <set>

namespace FileFormat5::Detail {
namespace {
std::uint64_t bootstrapSize(std::uint32_t bytes) {
    if (!bytes) return 0;
    const std::uint32_t count = (bytes + 1023) / 1024, stripes = (count + 19) / 20;
    std::uint64_t size = bytes + std::uint64_t(count) * 32;
    for (std::uint32_t g = 0; g < stripes; ++g) {
        const auto data = (count - 1 - g) / stripes + 1, parity = (2 * data + 4) / 5;
        const auto width = std::min<std::uint32_t>(1024, bytes - g * 1024);
        size += std::uint64_t(parity) * (width + 32);
    }
    return size;
}
Bytes material(View descriptor) {
    Bytes bytes; bytes.reserve(992); append(bytes, descriptor.first(960)); append(bytes, descriptor.subspan(992,32)); return bytes;
}
Bytes descriptorAad(View descriptor) {
    auto bytes = domain("Nito/v5/descriptor"); append(bytes, descriptor.first(416)); append(bytes, descriptor.subspan(992,32)); return bytes;
}
Bytes rootShard(std::uint32_t index, View data) {
    auto bytes = domain("Nito/v5/root-shard"); appendNumber(bytes,index,2); append(bytes,data); return bytes;
}
bool decodeFrame(View frame, Bytes &descriptor) {
    if (frame.size() != RootSize) return false;
    std::array<std::array<Byte,128>,12> data{};
    std::array<std::span<Byte>,12> views;
    std::array<Byte,12> available{};
    for (std::uint32_t i=0;i<12;++i) {
        const auto raw = frame.subspan(32 + i*160,128); std::copy(raw.begin(),raw.end(),data[i].begin()); views[i]=data[i];
        Digest hash{}; const auto checked = rootShard(i,raw);
        available[i] = FormatCrypto::sha3(checked,hash) && FormatCrypto::equal(hash,frame.subspan(32+i*160+128,32));
    }
    const FormatRs::Code code(8,4);
    if (!code.recover(views,available)) return false;
    descriptor.clear(); descriptor.reserve(DescriptorSize);
    for (std::size_t i=0;i<8;++i) append(descriptor,data[i]);
    return true;
}
bool tryRoot(RecoveryReader &reader, std::uint64_t offset, RootCandidate &candidate, const Control &control) {
    Bytes raw(RootSize), decoded;
    if (reader.read(offset,raw,control) == ReadResult::Missing || !decodeFrame(raw,decoded) || !publicRoot(decoded,candidate.root)) return false;
    const auto &positions = candidate.root.layout.roots;
    if (std::find(positions.begin(),positions.end(),offset) == positions.end()) return false;
    const auto canonical = rootFrame(decoded); candidate.repaired = reader.partial || !FormatCrypto::equal(canonical,raw);
    return true;
}
struct BootSlot {
    std::uint32_t stripe = 0, symbol = 0, length = 0;
    std::uint64_t offset = 0;
};
struct BootLayout {
    std::uint32_t count = 0, groups = 0;
    std::vector<BootSlot> data;
    std::vector<Stripe> stripes;
    std::uint64_t size = 0;
};
BootLayout bootLayout(std::uint32_t bytes) {
    BootLayout result; if (!bytes) return result;
    result.count=(bytes+1023)/1024;result.groups=(result.count+19)/20;
    result.data.resize(result.count);result.stripes.resize(result.groups);
    for (std::uint32_t g=0;g<result.groups;++g) {
        auto &stripe=result.stripes[g];stripe.data=(result.count-1-g)/result.groups+1;
        stripe.parity=(2*stripe.data+4)/5;stripe.width=std::min<std::uint32_t>(1024,bytes-g*1024);
    }
    for (std::uint32_t i=0;i<result.count;++i) {
        const auto g=i%result.groups,j=i/result.groups;auto &stripe=result.stripes[g];
        result.data[i]={g,j,std::min<std::uint32_t>(1024,bytes-i*1024),result.size};result.size+=result.data[i].length+32;
        const auto before=j*stripe.parity/stripe.data,after=(j+1)*stripe.parity/stripe.data;
        if(after>before) {stripe.positions[after-1]=result.size;result.size+=stripe.width+32;}
    }
    return result;
}
Bytes bootContext(const Root &root, std::uint32_t group, std::uint32_t symbol, View bytes) {
    auto value=domain("Nito/v5/bootstrap");append(value,View(root.descriptor).subspan(132,32));
    appendNumber(value,group,4);appendNumber(value,symbol,4);appendNumber(value,bytes.size(),4);append(value,bytes);return value;
}
bool bootSlot(RecoveryReader &reader, const Root &root, std::uint64_t copy, std::uint64_t offset,
              std::uint32_t group, std::uint32_t symbol, std::uint32_t length, Bytes &result, const Control &control) {
    Bytes raw(length+32);if(reader.read(copy+RootSize+offset,raw,control) == ReadResult::Missing) return false;
    const auto data=View(raw).first(length);Digest digest{};const auto input=bootContext(root,group,symbol,data);
    if(!FormatCrypto::sha3(input,digest) || !FormatCrypto::equal(digest,View(raw).subspan(length,32))) return false;
    result.assign(data.begin(),data.end());return true;
}
}

Layout layout(std::uint64_t decoded, std::uint32_t bootstrap, Purpose purpose) {
    require(known(purpose) && decoded && decoded <= maxDecoded(purpose) && bootstrap <= MaximumBootstrap,Error::Limit);
    Layout result;result.decoded=decoded;result.bootstrapBytes=bootstrap;result.bootstrapEncoded=bootstrapSize(bootstrap);
    const auto count=std::uint32_t((decoded+BlockSize-1)/BlockSize),groups=(count+19)/20;
    require(count && count <= (large(purpose)?10000U:1024U),Error::Limit);
    result.blocks.resize(count);result.stripes.resize(groups);
    for (std::uint32_t i=0;i<count;++i) result.blocks[i].plain=std::uint32_t(std::min<std::uint64_t>(BlockSize,decoded-std::uint64_t(i)*BlockSize));
    for (std::uint32_t g=0;g<groups;++g) {
        auto &stripe=result.stripes[g];stripe.data=(count-1-g)/groups+1;stripe.parity=(2*stripe.data+4)/5;stripe.width=result.blocks[g].plain+16;
    }
    auto position=std::uint64_t(RootSize)+result.bootstrapEncoded;
    const auto start=position;
    for(std::uint32_t i=0;i<count;++i) {
        auto &block=result.blocks[i];block.first=position;position+=block.plain+16;
        const auto g=i%groups,j=i/groups;auto &stripe=result.stripes[g];const auto half=(stripe.parity+1)/2;
        const auto before=j*half/stripe.data,after=(j+1)*half/stripe.data;
        if(after>before){stripe.positions[after-1]=position;position+=stripe.width+64;}
    }
    result.firstSize=position-start;result.roots[1]=position;position+=RootSize+result.bootstrapEncoded;
    const auto second=position;
    for(std::uint32_t i=count;i-->0;) {
        auto &block=result.blocks[i];block.second=position;position+=block.plain+16;
        const auto g=i%groups,j=i/groups;auto &stripe=result.stripes[g];const auto half=stripe.parity/2;
        const auto before=j*half/stripe.data,after=(j+1)*half/stripe.data;
        if(after>before){stripe.positions[(stripe.parity+1)/2+after-1]=position;position+=stripe.width+64;}
    }
    result.secondSize=position-second;result.roots[2]=position;position+=RootSize+result.bootstrapEncoded;
    require(position<=maxFile(purpose),Error::Limit);result.fileSize=position;return result;
}
Root prepareRoot(const Metadata &metadata,std::uint32_t records,std::uint64_t dataSize,std::uint64_t manifestSize,std::uint64_t decoded) {
    require(known(metadata.purpose) && !metadata.creator.empty() && metadata.creator.size()<=32 && metadata.created<=253402300799ULL);
    require(records && records<=MaximumRecords && dataSize<=maxData(metadata.purpose) && metadata.bootstrap.size()<=MaximumBootstrap,Error::Limit);
    for(const auto c:metadata.creator) require(static_cast<unsigned char>(c)>=0x21 && static_cast<unsigned char>(c)<=0x7e);
    if(metadata.mode==Mode::Vault) {
        require(metadata.purpose==Purpose::LocalData || metadata.purpose==Purpose::EditorDraft);
        FormatBootstrap::Protection protection;require(FormatBootstrap::decode(metadata.bootstrap,protection) && FormatCrypto::equal(protection.id,metadata.vault));
    } else require(metadata.mode==Mode::Password && metadata.purpose!=Purpose::LocalData && metadata.purpose!=Purpose::EditorDraft
        && metadata.bootstrap.empty() && zero(metadata.vault));
    Root root;root.metadata=metadata;root.records=records;root.dataSize=dataSize;root.manifestSize=manifestSize;
    root.layout=layout(decoded,std::uint32_t(metadata.bootstrap.size()),metadata.purpose);
    require(manifestSize>=64+105ULL*records && manifestSize<=64+616ULL*records && 3*manifestSize<decoded);
    const auto recordsSize=decoded-3*manifestSize;
    require(recordsSize>=dataSize+129ULL*records && recordsSize<=dataSize+640ULL*records);
    root.manifests={0,manifestSize+recordsSize/2,2*manifestSize+recordsSize};
    root.descriptor.assign(DescriptorSize,0);auto &raw=root.descriptor;
    std::memcpy(raw.data(),"NITODC05",8);put(raw,8,archiveVersion(metadata.purpose),2);raw[10]=Byte(metadata.purpose);raw[11]=Byte(metadata.mode);
    put(raw,12,BlockSize,4);put(raw,16,root.layout.blocks.size(),4);put(raw,24,decoded,8);put(raw,32,metadata.bootstrap.size(),4);
    put(raw,36,root.layout.stripes.size(),4);put(raw,72,root.layout.fileSize,8);
    require(FormatCrypto::random(Mutable(raw).subspan(88,32)) && FormatCrypto::random(Mutable(raw).subspan(120,12))
        && FormatCrypto::random(Mutable(raw).subspan(132,32)) && FormatCrypto::random(Mutable(raw).subspan(416,12)),Error::Crypto);
    std::copy(metadata.vault.begin(),metadata.vault.end(),raw.begin()+164);
    if(metadata.mode==Mode::Password)for(const auto &field:{std::pair{228U,131072U},{232U,3U},{236U,4U},{240U,1U},{244U,0x13U}})put(raw,field.first,field.second,4);
    put(raw,248,metadata.creator.size(),2);std::copy(metadata.creator.begin(),metadata.creator.end(),raw.begin()+250);
    Digest hash{};require(FormatCrypto::sha3(metadata.bootstrap,hash),Error::Crypto);std::copy(hash.begin(),hash.end(),raw.begin()+282);
    for(const auto &field:{std::pair{346U,20U},{348U,8U},{350U,8U},{352U,4U},{354U,128U}})put(raw,field.first,field.second,2);
    put(raw,356,65552,4);put(raw,360,65616,4);put(raw,364,RootSize,4);
    put(raw,368,root.layout.firstSize,8);put(raw,376,root.layout.secondSize,8);put(raw,384,root.layout.bootstrapEncoded,8);
    put(raw,392,root.layout.roots[1],8);put(raw,400,root.layout.roots[2],8);put(raw,408,root.layout.blocks.front().first,8);
    root.publicInfo.version=archiveVersion(metadata.purpose);root.publicInfo.purpose=metadata.purpose;root.publicInfo.mode=metadata.mode;root.publicInfo.creator=metadata.creator;
    root.publicInfo.vault=metadata.vault;root.publicInfo.bootstrap=metadata.bootstrap;root.publicInfo.fileSize=root.layout.fileSize;
    return root;
}
bool publicRoot(View descriptor, Root &result) try {
    require(descriptor.size()==DescriptorSize && std::memcmp(descriptor.data(),"NITODC05",8)==0 && number(descriptor,8,2)==archiveVersion(Purpose(descriptor[10])));
    Digest checksum{};require(FormatCrypto::sha3(descriptor.first(928),checksum),Error::Crypto);
    require(FormatCrypto::equal(checksum,descriptor.subspan(928,32)));
    for(const auto &range:{std::pair{20U,4U},{40U,32U},{80U,8U},{196U,32U},{314U,32U},{992U,32U}})
        require(zero(descriptor.subspan(range.first,range.second)));
    const auto purpose=Purpose(descriptor[10]);const auto mode=Mode(descriptor[11]);require(known(purpose));
    require((purpose==Purpose::LocalData || purpose==Purpose::EditorDraft)?mode==Mode::Vault:mode==Mode::Password);
    const auto bootstrap=number(descriptor,32,4);require(bootstrap<=MaximumBootstrap);
    require(mode==Mode::Vault?bootstrap>=64:bootstrap==0);
    require(number(descriptor,12,4)==BlockSize);
    Root parsed;parsed.layout=layout(number(descriptor,24,8),std::uint32_t(bootstrap),purpose);
    require(number(descriptor,16,4)==parsed.layout.blocks.size() && number(descriptor,36,4)==parsed.layout.stripes.size());
    require(number(descriptor,72,8)==parsed.layout.fileSize && number(descriptor,368,8)==parsed.layout.firstSize
        && number(descriptor,376,8)==parsed.layout.secondSize && number(descriptor,384,8)==parsed.layout.bootstrapEncoded
        && number(descriptor,392,8)==parsed.layout.roots[1] && number(descriptor,400,8)==parsed.layout.roots[2]
        && number(descriptor,408,8)==parsed.layout.blocks.front().first);
    for(const auto &field:{std::pair{346U,20U},{348U,8U},{350U,8U},{352U,4U},{354U,128U}}) require(number(descriptor,field.first,2)==field.second);
    require(number(descriptor,356,4)==65552 && number(descriptor,360,4)==65616 && number(descriptor,364,4)==RootSize);
    for(const auto &field:{std::pair{228U,131072U},{232U,3U},{236U,4U},{240U,1U},{244U,0x13U}})
        require(number(descriptor,field.first,4)==(mode==Mode::Password?field.second:0));
    const auto version=number(descriptor,248,2);require(version && version<=32);
    for(std::size_t i=0;i<32;++i) require(i<version?(descriptor[250+i]>=0x21 && descriptor[250+i]<=0x7e):descriptor[250+i]==0);
    parsed.publicInfo.version=archiveVersion(purpose);parsed.publicInfo.purpose=purpose;parsed.publicInfo.mode=mode;parsed.publicInfo.fileSize=parsed.layout.fileSize;
    parsed.publicInfo.creator.assign(reinterpret_cast<const char *>(descriptor.data()+250),std::size_t(version));
    std::copy_n(descriptor.begin()+164,32,parsed.publicInfo.vault.begin());
    require(mode!=Mode::Password || zero(parsed.publicInfo.vault));
    parsed.metadata.purpose=purpose;parsed.metadata.mode=mode;parsed.metadata.creator=parsed.publicInfo.creator;parsed.metadata.vault=parsed.publicInfo.vault;
    parsed.descriptor.assign(descriptor.begin(),descriptor.end());parsed.publicInfo.descriptor=parsed.descriptor;
    const auto authenticated=material(descriptor);require(FormatCrypto::sha3(authenticated,parsed.rootHash),Error::Crypto);
    result=std::move(parsed);return true;
} catch(const Failure &){return false;}
bool keys(View master, const Root &root, KeySet &result) {
    constexpr std::array<const char *,6> labels{"Nito/v5/header","Nito/v5/block","Nito/v5/parity","Nito/v5/record","Nito/v5/manifest","Nito/v5/descriptor"};
    if(master.size()!=32 || root.descriptor.size()!=DescriptorSize) return false;
    for(std::size_t i=0;i<labels.size();++i) {
        const auto label=std::string_view(labels[i]);Bytes info(label.begin(),label.end());info.push_back(0);
        appendNumber(info,archiveVersion(root.metadata.purpose),2);info.push_back(Byte(root.metadata.mode));info.push_back(Byte(root.metadata.purpose));append(info,View(root.descriptor).subspan(132,32));
        if(!FormatCrypto::hkdf(master,View(root.descriptor).subspan(88,32),info,Mutable(result.bytes).subspan(i*32,32))) return false;
    }
    return true;
}
bool unlock(Root &root,const KeySet &key) try {
    const auto raw=View(root.descriptor);Digest mac{};const auto authenticated=material(raw);
    require(FormatCrypto::hmac(key.header(),authenticated,mac),Error::Crypto);
    if(!FormatCrypto::equal(mac,raw.subspan(960,32))) return false;
    root.headerAuthenticated=true;
    Bytes cipher;append(cipher,raw.subspan(428,500));Bytes plain;const auto associated=descriptorAad(raw);
    require(FormatCrypto::decrypt(key.descriptor(),raw.subspan(416,12),associated,cipher,plain),Error::HeaderDamaged);
    require(plain.size()==484 && std::memcmp(plain.data(),"NITOSEC5",8)==0 && zero(View(plain).subspan(28,4)) && zero(View(plain).subspan(128)));
    root.metadata.created=number(plain,8,8);root.records=std::uint32_t(number(plain,16,4));root.manifestSize=number(plain,24,4);
    require(root.metadata.created<=253402300799ULL && root.records && root.records<=MaximumRecords && number(plain,20,4)==root.records);
    const auto count=std::uint64_t(root.records);
    require(root.manifestSize>=64+105*count && root.manifestSize<=64+616*count && 3*root.manifestSize<root.layout.decoded);
    const auto recordsSize=root.layout.decoded-3*root.manifestSize;
    root.manifests={0,root.manifestSize+recordsSize/2,2*root.manifestSize+recordsSize};
    for(std::size_t i=0;i<3;++i) require(number(plain,32+8*i,8)==root.manifests[i]);
    std::copy_n(plain.begin()+56,32,root.metadata.revision.begin());std::copy_n(plain.begin()+88,32,root.manifestMac.begin());root.dataSize=number(plain,120,8);
    require(root.dataSize<=maxData(root.metadata.purpose) && recordsSize>=root.dataSize+129*count && recordsSize<=root.dataSize+640*count);
    const auto purpose=root.metadata.purpose;
    if(purpose==Purpose::SshKey || purpose==Purpose::StoredKey || purpose==Purpose::Network || purpose==Purpose::WrappedKey || purpose==Purpose::EditorDraft) require(root.records==1);
    return true;
} catch(const Failure &){return false;}
void sealRoot(Root &root,const KeySet &key) {
    auto &raw=root.descriptor;Bytes plain(484,0);std::memcpy(plain.data(),"NITOSEC5",8);
    put(plain,8,root.metadata.created,8);put(plain,16,root.records,4);put(plain,20,root.records,4);put(plain,24,root.manifestSize,4);
    for(std::size_t i=0;i<3;++i) put(plain,32+8*i,root.manifests[i],8);
    std::copy(root.metadata.revision.begin(),root.metadata.revision.end(),plain.begin()+56);
    std::copy(root.manifestMac.begin(),root.manifestMac.end(),plain.begin()+88);put(plain,120,root.dataSize,8);
    const auto associated=descriptorAad(raw);Bytes cipher;
    require(FormatCrypto::encrypt(key.descriptor(),View(raw).subspan(416,12),associated,plain,cipher) && cipher.size()==500,Error::Crypto);
    std::copy(cipher.begin(),cipher.end(),raw.begin()+428);Digest hash{};
    require(FormatCrypto::sha3(View(raw).first(928),hash),Error::Crypto);std::copy(hash.begin(),hash.end(),raw.begin()+928);
    const auto authenticated=material(raw);require(FormatCrypto::hmac(key.header(),authenticated,hash),Error::Crypto);
    std::copy(hash.begin(),hash.end(),raw.begin()+960);require(FormatCrypto::sha3(authenticated,root.rootHash),Error::Crypto);
    root.publicInfo.descriptor=raw;
}
Bytes rootFrame(View descriptor) {
    require(descriptor.size()==DescriptorSize);
    Bytes frame(RootSize,0);std::memcpy(frame.data(),"NITOENC5",8);put(frame,8,number(descriptor,8,2),2);put(frame,10,RootSize,2);
    std::array<std::span<const Byte>,8> inputs;std::array<std::span<Byte>,4> outputs;
    for(std::size_t i=0;i<8;++i) {std::copy_n(descriptor.begin()+i*128,128,frame.begin()+32+i*160);inputs[i]=View(frame).subspan(32+i*160,128);}
    for(std::size_t i=0;i<4;++i) outputs[i]=Mutable(frame).subspan(32+(8+i)*160,128);
    const FormatRs::Code code(8,4);require(code.encode(inputs,outputs),Error::Crypto);
    for(std::uint32_t i=0;i<12;++i){Digest hash{};const auto input=rootShard(i,View(frame).subspan(32+i*160,128));require(FormatCrypto::sha3(input,hash),Error::Crypto);std::copy(hash.begin(),hash.end(),frame.begin()+32+i*160+128);}
    return frame;
}
std::vector<RootCandidate> roots(RecoveryReader &reader,const Control &control,bool scan,bool &newer) {
    const auto &source=reader.source;
    require(source.size<=MaximumFile,Error::Limit);std::vector<RootCandidate> result;std::set<std::uint64_t> tried;
    const auto attempt=[&](std::uint64_t position) {
        check(control);if(!tried.insert(position).second || position>source.size || 12>source.size-position) return;
        std::array<Byte,12> prefix{};
        if(reader.read(position,prefix,control) != ReadResult::Missing && std::memcmp(prefix.data(),"NITOENC5",8)==0 && number(prefix,8,2)>Version) newer=true;
        RootCandidate candidate;if(!tryRoot(reader,position,candidate,control)) return;
        if(result.size()>=8) throw Failure{Error::HeaderDamaged};
        result.push_back(std::move(candidate));
    };
    attempt(0);
    if(source.size>=RootSize) attempt(source.size-RootSize);
    for(std::size_t i=0;i<result.size();++i) {
        const auto positions=result[i].root.layout.roots;
        for(const auto position:positions) attempt(position);
    }
    if(scan || result.empty()) {
        Bytes buffer(BlockSize+7);std::size_t carried=0;
        for(std::uint64_t offset=0;offset<source.size;) {
            check(control);const auto size=std::size_t(std::min<std::uint64_t>(BlockSize,source.size-offset));
            reader.read(offset,Mutable(buffer).subspan(carried,size),control);
            const auto complete=carried+size;
            for(std::size_t i=0;i+8<=complete;++i) if(std::memcmp(buffer.data()+i,"NITOENC5",8)==0) attempt(offset-carried+i);
            carried=std::min<std::size_t>(7,complete);std::memmove(buffer.data(),buffer.data()+complete-carried,carried);offset+=size;
            progress(control,Stage::Reading,offset,source.size);
        }
    }
    unchanged(source);return result;
}
Bytes encodeBootstrap(const Root &root) {
    const auto &plain=root.metadata.bootstrap;const auto positions=bootLayout(std::uint32_t(plain.size()));Bytes encoded(std::size_t(positions.size),0);
    for(std::uint32_t g=0;g<positions.groups;++g) {
        const auto &stripe=positions.stripes[g];std::vector<Bytes> data(stripe.data+stripe.parity,Bytes(stripe.width,0));
        std::vector<std::span<const Byte>> inputs;std::vector<std::span<Byte>> outputs;
        for(std::uint32_t j=0;j<stripe.data;++j) {
            const auto i=g+j*positions.groups;const auto &slot=positions.data[i];std::copy_n(plain.begin()+std::size_t(i)*1024,slot.length,data[j].begin());inputs.emplace_back(data[j]);
        }
        for(std::uint32_t j=0;j<stripe.parity;++j) outputs.emplace_back(data[stripe.data+j]);
        const FormatRs::Code code(stripe.data,stripe.parity);require(code.encode(inputs,outputs),Error::Crypto);
        for(std::uint32_t j=0;j<stripe.data+stripe.parity;++j) {
            const bool original=j<stripe.data;const auto i=g+(original?j:0)*positions.groups;
            const auto offset=original?positions.data[i].offset:stripe.positions[j-stripe.data];const auto length=original?positions.data[i].length:stripe.width;
            const auto value=View(data[j]).first(length);std::copy(value.begin(),value.end(),encoded.begin()+std::size_t(offset));
            const auto context=bootContext(root,g,j,value);Digest hash{};require(FormatCrypto::sha3(context,hash),Error::Crypto);std::copy(hash.begin(),hash.end(),encoded.begin()+std::size_t(offset)+length);
        }
    }
    return encoded;
}
bool decodeBootstrap(RecoveryReader &reader,Root &root,bool &repaired,const Control &control) {
    const auto positions=bootLayout(std::uint32_t(root.layout.bootstrapBytes));Bytes plain(std::size_t(root.layout.bootstrapBytes),0);
    for(std::uint32_t g=0;g<positions.groups;++g) {
        check(control);const auto &stripe=positions.stripes[g];std::vector<Bytes> data(stripe.data+stripe.parity,Bytes(stripe.width,0));
        std::vector<std::span<Byte>> views;std::vector<Byte> available(stripe.data+stripe.parity,0);
        for(std::uint32_t j=0;j<stripe.data+stripe.parity;++j) {
            const bool original=j<stripe.data;const auto i=g+(original?j:0)*positions.groups;
            const auto offset=original?positions.data[i].offset:stripe.positions[j-stripe.data];const auto length=original?positions.data[i].length:stripe.width;
            std::array<Bytes,3> copies;std::array<bool,3> valid{};
            for(std::size_t copy=0;copy<3;++copy){valid[copy]=bootSlot(reader,root,root.layout.roots[copy],offset,g,j,length,copies[copy],control);if(!valid[copy])repaired=true;}
            int chosen=-1;
            for(std::size_t copy=0;copy<3;++copy) if(valid[copy]) {
                if(chosen<0)chosen=int(copy);
                for(std::size_t other=copy+1;other<3;++other)if(valid[other] && FormatCrypto::equal(copies[copy],copies[other]))chosen=int(copy);
            }
            if(chosen>=0){std::copy(copies[std::size_t(chosen)].begin(),copies[std::size_t(chosen)].end(),data[j].begin());available[j]=1;}
            views.emplace_back(data[j]);
        }
        const FormatRs::Code code(stripe.data,stripe.parity);if(!code.recover(views,available,control.canceled))return false;
        for(std::uint32_t j=0;j<stripe.data;++j){const auto i=g+j*positions.groups;const auto &slot=positions.data[i];std::copy_n(data[j].begin(),slot.length,plain.begin()+std::size_t(i)*1024);}
    }
    Digest hash{};if(!FormatCrypto::sha3(plain,hash) || !FormatCrypto::equal(hash,View(root.descriptor).subspan(282,32)))return false;
    if(root.metadata.mode==Mode::Vault) {
        FormatBootstrap::Protection protection;if(!FormatBootstrap::decode(plain,protection) || !FormatCrypto::equal(protection.id,root.metadata.vault))return false;
    }
    root.metadata.bootstrap=plain;root.publicInfo.bootstrap=std::move(plain);
    const auto canonical=encodeBootstrap(root);Bytes raw(canonical.size());
    for(const auto position:root.layout.roots) {
        check(control);
        if(reader.read(position+RootSize,raw,control) != ReadResult::Complete || !FormatCrypto::equal(raw,canonical)) repaired=true;
    }
    return true;
}
Bytes blockAad(const Root &root,std::uint32_t index) {
    require(index<root.layout.blocks.size());auto bytes=domain("Nito/v5/block");appendNumber(bytes,archiveVersion(root.metadata.purpose),2);
    bytes.push_back(Byte(root.metadata.mode));bytes.push_back(Byte(root.metadata.purpose));append(bytes,root.rootHash);
    append(bytes,View(root.descriptor).subspan(132,32));append(bytes,root.metadata.revision);appendNumber(bytes,index,4);
    appendNumber(bytes,root.layout.blocks.size(),4);appendNumber(bytes,root.layout.blocks[index].plain,4);bytes.push_back(index+1==root.layout.blocks.size());return bytes;
}
std::array<Byte,12> blockNonce(const Root &root,std::uint32_t index) {
    std::array<Byte,12> nonce{};std::copy_n(root.descriptor.begin()+120,12,nonce.begin());
    std::array<Byte,8> number{};put(number,0,index,8);for(std::size_t i=0;i<8;++i)nonce[4+i]^=number[i];return nonce;
}
Bytes parityContext(const Root &root,std::uint32_t group,std::uint32_t index) {
    require(group<root.layout.stripes.size());auto bytes=domain("Nito/v5/parity");append(bytes,root.rootHash);
    appendNumber(bytes,group,4);appendNumber(bytes,index,4);appendNumber(bytes,root.layout.stripes[group].width,4);return bytes;
}
}
