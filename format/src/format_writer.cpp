#include "format_private.h"
#include <set>

namespace FileFormat5 {
namespace {
using namespace Detail;
struct Prepared {
    std::vector<Record> records;
    std::vector<Bytes> headers;
    Bytes manifest;
    std::uint64_t dataSize = 0, recordsSize = 0;
};
Prepared prepare(const std::vector<RecordSource> &sources,const Metadata &metadata,const Control &control) {
    require(!sources.empty() && sources.size()<=MaximumRecords,Error::Limit);
    Prepared result;result.records.reserve(sources.size());std::set<std::pair<RecordType,std::string>> ids;
    std::uint64_t manifestSize=64;
    for(const auto &source:sources) {
        check(control);require(permitted(metadata.purpose,metadata.mode,source.type),Error::InvalidRecord);
        require(!source.id.empty() && source.id.size()<=256 && source.name.size()<=256
            && validText(source.id) && validText(source.name,true) && ids.emplace(source.type,source.id).second,Error::InvalidRecord);
        require(source.data.size<=maxData(metadata.purpose)-result.dataSize && bool(source.data.read),Error::Limit);
        Record record;record.type=source.type;record.id=source.id;record.name=source.name;record.offset=result.recordsSize;
        record.dataSize=source.data.size;record.length=128+record.id.size()+record.name.size()+record.dataSize;
        record.revision=metadata.revision;result.dataSize+=record.dataSize;result.recordsSize+=record.length;
        manifestSize+=104+record.id.size()+record.name.size();result.records.push_back(std::move(record));
    }
    const auto purpose=metadata.purpose;
    if(purpose==Purpose::SshKey || purpose==Purpose::StoredKey || purpose==Purpose::Network || purpose==Purpose::WrappedKey || purpose==Purpose::EditorDraft)
        require(sources.size()==1,Error::InvalidRecord);
    require(3*manifestSize+result.recordsSize<=maxDecoded(metadata.purpose),Error::Limit);
    Bytes buffer(BlockSize);std::uint64_t done=0;
    progress(control,Stage::Preparing,0,result.dataSize);
    for(std::size_t i=0;i<sources.size();++i) {
        const auto &source=sources[i].data;unchanged(source);FormatCrypto::Hash hash;
        for(std::uint64_t offset=0;offset<source.size;) {
            check(control);const auto size=std::size_t(std::min<std::uint64_t>(buffer.size(),source.size-offset));
            require(read(source,offset,Mutable(buffer).first(size)),Error::Io);
            require(hash.add(View(buffer).first(size)),Error::Crypto);offset+=size;progress(control,Stage::Preparing,done+offset,result.dataSize);
        }
        require(hash.finish(result.records[i].digest),Error::Crypto);unchanged(source);done+=source.size;
    }
    result.manifest.assign(std::size_t(manifestSize),0);auto &manifest=result.manifest;
    std::memcpy(manifest.data(),"NITOTOC5",8);put(manifest,8,archiveVersion(metadata.purpose),2);put(manifest,12,result.records.size(),4);put(manifest,16,manifestSize,8);
    std::size_t offset=64;
    for(const auto &record:result.records) {
        const auto size=104+record.id.size()+record.name.size();auto entry=Mutable(manifest).subspan(offset,size);
        put(entry,0,std::uint16_t(record.type),2);put(entry,4,record.id.size(),4);put(entry,8,record.name.size(),4);
        put(entry,12,128+record.id.size()+record.name.size(),4);put(entry,16,record.offset,8);put(entry,24,record.length,8);put(entry,32,record.dataSize,8);
        std::copy(record.revision.begin(),record.revision.end(),entry.begin()+40);std::copy(record.digest.begin(),record.digest.end(),entry.begin()+72);
        std::copy(record.id.begin(),record.id.end(),entry.begin()+104);std::copy(record.name.begin(),record.name.end(),entry.begin()+104+record.id.size());offset+=size;
    }
    Digest hash{};require(FormatCrypto::sha3(View(manifest).subspan(64),hash),Error::Crypto);
    std::copy(hash.begin(),hash.end(),manifest.begin()+24);return result;
}
void headers(Prepared &prepared,Root &root,const KeySet &key) {
    auto authenticated=domain("Nito/v5/manifest");append(authenticated,View(root.descriptor).subspan(132,32));
    authenticated.push_back(Byte(root.metadata.mode));authenticated.push_back(Byte(root.metadata.purpose));append(authenticated,prepared.manifest);
    require(FormatCrypto::hmac(key.manifest(),authenticated,root.manifestMac),Error::Crypto);sealRoot(root,key);
    prepared.headers.reserve(prepared.records.size());
    for(const auto &record:prepared.records) {
        Bytes frame(128,0);std::memcpy(frame.data(),"NITOREC5",8);put(frame,8,std::uint16_t(record.type),2);
        put(frame,12,record.id.size(),4);put(frame,16,record.name.size(),4);put(frame,24,record.dataSize,8);
        std::copy(record.revision.begin(),record.revision.end(),frame.begin()+32);std::copy(record.digest.begin(),record.digest.end(),frame.begin()+64);
        auto context=domain("Nito/v5/record");append(context,root.rootHash);appendNumber(context,record.offset,8);append(context,View(frame).first(96));
        append(context,view(record.id));append(context,view(record.name));Digest mac{};
        require(FormatCrypto::hmac(key.record(),context,mac),Error::Crypto);std::copy(mac.begin(),mac.end(),frame.begin()+96);
        append(frame,view(record.id));append(frame,view(record.name));prepared.headers.push_back(std::move(frame));
    }
}
void recordBytes(const Prepared &prepared,const std::vector<RecordSource> &sources,std::uint64_t offset,Mutable output,const Control &control) {
    while(!output.empty()) {
        check(control);
        const auto found=std::upper_bound(prepared.records.begin(),prepared.records.end(),offset,[](std::uint64_t value,const Record &record){return value<record.offset;});
        require(found!=prepared.records.begin());const auto index=std::size_t(found-prepared.records.begin()-1);
        const auto &record=prepared.records[index];require(offset>=record.offset && offset-record.offset<record.length);
        const auto relative=offset-record.offset;const auto &header=prepared.headers[index];std::size_t size=0;
        if(relative<header.size()) {
            size=std::size_t(std::min<std::uint64_t>(output.size(),header.size()-relative));
            std::copy_n(header.begin()+std::size_t(relative),size,output.begin());
        } else {
            const auto position=relative-header.size();size=std::size_t(std::min<std::uint64_t>(output.size(),record.dataSize-position));
            require(size && read(sources[index].data,position,output.first(size)),Error::Io);
        }
        offset+=size;output=output.subspan(size);
    }
}
void plainBytes(const Root &root,const Prepared &prepared,const std::vector<RecordSource> &sources,
                std::uint64_t offset,Mutable output,const Control &control) {
    require(offset<=root.layout.decoded && output.size()<=root.layout.decoded-offset);
    while(!output.empty()) {
        check(control);bool manifest=false;
        for(const auto begin:root.manifests) if(offset>=begin && offset-begin<root.manifestSize) {
            const auto size=std::size_t(std::min<std::uint64_t>(output.size(),root.manifestSize-(offset-begin)));
            std::copy_n(prepared.manifest.begin()+std::size_t(offset-begin),size,output.begin());offset+=size;output=output.subspan(size);manifest=true;break;
        }
        if(manifest)continue;
        const auto beforeMiddle=offset<root.manifests[1];
        const auto end=beforeMiddle?root.manifests[1]:root.manifests[2];
        require(offset<end && offset>=root.manifestSize);
        const auto logical=offset-(beforeMiddle?root.manifestSize:2*root.manifestSize);
        const auto size=std::size_t(std::min<std::uint64_t>(output.size(),end-offset));
        recordBytes(prepared,sources,logical,output.first(size),control);offset+=size;output=output.subspan(size);
    }
}
void write(const Target &target,std::uint64_t offset,View bytes,const Control &control) {
    check(control);require(target.write && target.write(offset,bytes),Error::Io);
}
void encryptBlocks(const Root &root,const Prepared &prepared,const std::vector<RecordSource> &sources,
                   const KeySet &key,const Target &target,const Control &control) {
    const auto groups=std::uint32_t(root.layout.stripes.size());std::uint64_t done=0;
    progress(control,Stage::Encrypting,0,root.layout.decoded);
    for(std::uint32_t g=0;g<groups;++g) {
        check(control);const auto &stripe=root.layout.stripes[g];
        std::vector<Bytes> shards(stripe.data+stripe.parity,Bytes(stripe.width,0));
        std::vector<std::span<const Byte>> inputs;std::vector<std::span<Byte>> outputs;
        std::uint64_t completed=0;
        for(std::uint32_t j=0;j<stripe.data;++j) {
            const auto i=g+j*groups;const auto &block=root.layout.blocks[i];Bytes plain(block.plain);
            plainBytes(root,prepared,sources,std::uint64_t(i)*BlockSize,plain,control);
            const auto nonce=blockNonce(root,i);const auto associated=blockAad(root,i);Bytes cipher;
            require(FormatCrypto::encrypt(key.block(),nonce,associated,plain,cipher) && cipher.size()==block.plain+16,Error::Crypto);
            std::copy(cipher.begin(),cipher.end(),shards[j].begin());inputs.emplace_back(shards[j]);
            write(target,block.first,cipher,control);write(target,block.second,cipher,control);completed+=block.plain;
        }
        for(std::uint32_t j=0;j<stripe.parity;++j)outputs.emplace_back(shards[stripe.data+j]);
        const FormatRs::Code code(stripe.data,stripe.parity);
        require(code.encode(inputs,outputs,[&]{check(control);return false;}),Error::Crypto);
        for(std::uint32_t j=0;j<stripe.parity;++j) {
            const auto &data=shards[stripe.data+j];auto context=parityContext(root,g,j);append(context,data);Digest digest{},mac{};
            require(FormatCrypto::sha3(context,digest),Error::Crypto);context=parityContext(root,g,j);append(context,digest);
            require(FormatCrypto::hmac(key.parity(),context,mac),Error::Crypto);
            Bytes slot;
            slot.reserve(data.size()+digest.size()+mac.size());
            append(slot,data);append(slot,digest);append(slot,mac);
            write(target,stripe.positions[j],slot,control);
        }
        done+=completed;progress(control,Stage::Encrypting,done,root.layout.decoded);
    }
}
}
bool create(const std::vector<RecordSource> &sources,const Metadata &metadata,const Credential &credential,
            const Target &target,Report &report,const Control &control) try {
    report={};Detail::check(control);
    Detail::require(target.read && target.write && target.resize && target.flush,Error::Io);
    Detail::require(credential.mode==metadata.mode && (credential.mode==Mode::Password?validPassword(credential.secret):credential.secret.size()==32),Error::WrongPassword);
    auto prepared=prepare(sources,metadata,control);
    auto root=Detail::prepareRoot(metadata,std::uint32_t(prepared.records.size()),prepared.dataSize,prepared.manifest.size(),
                                 3*prepared.manifest.size()+prepared.recordsSize);
    SecureMemory::LockedBytes master(32);
    if(credential.mode==Mode::Password)Detail::require(FormatCrypto::argon(credential.secret,View(root.descriptor).subspan(88,32),master,control.canceled),Error::Crypto);
    else std::copy(credential.secret.begin(),credential.secret.end(),master.begin());
    Detail::KeySet key;Detail::require(Detail::keys(master,root,key),Error::Crypto);headers(prepared,root,key);
    Detail::check(control);Detail::require(target.resize(root.layout.fileSize),Error::Io);
    const auto frame=Detail::rootFrame(root.descriptor),bootstrap=Detail::encodeBootstrap(root);
    for(const auto position:root.layout.roots){write(target,position,frame,control);if(!bootstrap.empty())write(target,position+RootSize,bootstrap,control);}
    encryptBlocks(root,prepared,sources,key,target,control);
    for(const auto &source:sources)Detail::unchanged(source.data);
    Detail::check(control);Detail::require(target.flush(),Error::Io);
    Reader verify(Source{root.layout.fileSize,target.read,{}});
    if(!verify.open(credential,control)){report=verify.report();return false;}
    report=verify.report();Detail::require(report.health==Health::Healthy && report.readable==sources.size(),Error::Unreadable);
    for(const auto &source:sources)Detail::unchanged(source.data);
    Detail::check(control);return true;
} catch(const Detail::Failure &failure){report.error=failure.error;return false;}
  catch(const SecureMemory::LockError &){report.error=Error::Crypto;return false;}
  catch(const std::bad_alloc &){report.error=Error::Limit;return false;}
  catch(...){report.error=Error::Io;return false;}
}
