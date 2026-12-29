#!/usr/bin/env python3
"""Patch official CloudStream prerelease in place (semantic checks, no offsets assumed)."""
import argparse, base64, copy, hashlib, json, os, pathlib, re, struct, tempfile, zipfile, zlib
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import pkcs12, pkcs7

UPSTREAM_CERT = "c2755b1fbc6cefa6aa20739f527d09246525618a7e16edb2e2171c2c9de70c72"
ORANGE_CERT = "8d68b0c88ffef812851b212efb80bbc696b7232c7289cf1b0e7afb5335627f5c"
PACKAGE = "com.lagradost.cloudstream3.prerelease"
MIN_VERSION = 29970376
OLD = bytes.fromhex("0085ceff")
NEW = bytes.fromhex("0840f7ff")
UPSTREAM = "recloudstream/cloudstream"
SUFFIXES = ("/git/ref/tags/pre-release", "/releases")
U32 = lambda n: struct.pack("<I", n)
U64 = lambda n: struct.pack("<Q", n)
LP = lambda b: U32(len(b)) + b
u16 = lambda b,p: struct.unpack_from("<H",b,p)[0]
u32 = lambda b,p: struct.unpack_from("<I",b,p)[0]
u64 = lambda b,p: struct.unpack_from("<Q",b,p)[0]

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def lpread(b,p=0):
    n=u32(b,p); require(p+4+n<=len(b),"Invalid length-prefixed field")
    return b[p+4:p+4+n],p+4+n

def apk_digest(parts):
    chunks=[]
    for part in parts:
        for i in range(0,len(part),1048576):
            data=part[i:i+1048576]
            chunks.append(hashlib.sha256(b"\xa5"+U32(len(data))+data).digest())
    return hashlib.sha256(b"\x5a"+U32(len(chunks))+b"".join(chunks)).digest()

def verify_v2(raw):
    e=raw.rfind(b"PK\x05\x06"); require(e>=0,"EOCD missing")
    c=u32(raw,e+16); require(raw[c-16:c]==b"APK Sig Block 42","No APK v2 signing block")
    size=u64(raw,c-24); b=c-size-8
    require(b>=0 and u64(raw,b)==size,"Invalid signing block")
    p=b+8; v=None
    while p<c-24:
        n=u64(raw,p);require(n>=4 and p+8+n<=c-24,"Invalid signing block entry")
        if u32(raw,p+8)==0x7109871a: v=raw[p+12:p+8+n]
        p+=8+n
    require(v is not None and p==c-24,"No supported v2 signature")
    seq,end=lpread(v);require(end==len(v),"Invalid signer sequence")
    sr,end=lpread(seq);require(end==len(seq),"Expected one signer")
    sd,p=lpread(sr); sigs,p=lpread(sr,p); pub,p=lpread(sr,p)
    require(p==len(sr),"Invalid signer")
    dgs,p=lpread(sd); certs,p=lpread(sd,p); attrs,p=lpread(sd,p)
    require(p==len(sd) or sd[p:]==bytes(4),"Unsupported signed data")
    dr,_=lpread(dgs); sg,_=lpread(sigs); cert_der,_=lpread(certs)
    require(dr[:4]==sg[:4]==U32(0x103),"Expected RSA/SHA-256 v2")
    digest,_=lpread(dr,4);sig,_=lpread(sg,4);cert=x509.load_der_x509_certificate(cert_der)
    require(cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)==pub,"Public key mismatch")
    cert.public_key().verify(sig,sd,padding.PKCS1v15(),hashes.SHA256())
    eo=bytearray(raw[e:]);struct.pack_into("<I",eo,16,b)
    require(apk_digest([raw[:b],raw[c:e],eo])==digest,"APK content digest mismatch")
    return cert.fingerprint(hashes.SHA256()).hex()

def string_pool(a,base,index):
    if index==0xffffffff: return ""
    p=base+u32(a,base+20)+u32(a,base+u16(a,base+2)+index*4)
    if u32(a,base+16)&256:
        def length(p):
            return (((a[p]&127)<<8)|a[p+1],p+2) if a[p]&128 else (a[p],p+1)
        _,p=length(p);n,p=length(p)
        return a[p:p+n].decode("utf8")
    n=u16(a,p);p+=2
    if n&32768:n=((n&32767)<<16)|u16(a,p);p+=2
    return a[p:p+2*n].decode("utf-16le")

def manifest_info(z):
    a=z.read("AndroidManifest.xml"); p=8; pool=None; values={}
    while p<len(a):
        t,h,n=struct.unpack_from("<HHI",a,p);require(n>=h>=8,"Invalid manifest chunk")
        if t==1: pool=p
        if t==0x102 and pool is not None and string_pool(a,pool,u32(a,p+20))=="manifest":
            start=p+16+u16(a,p+24);size=u16(a,p+26);count=u16(a,p+28)
            for j in range(count):
                q=start+j*size;k=string_pool(a,pool,u32(a,q+4)); v=u32(a,q+16)
                values[k]=string_pool(a,pool,v) if a[q+15]==3 else v
            break
        p+=n
    require(values.get("package")==PACKAGE,"Wrong application ID")
    require(isinstance(values.get("versionCode"),int) and values["versionCode"]>=MIN_VERSION,"Version code predates installed build")
    require(isinstance(values.get("versionName"),str) and "PRE" in values["versionName"].upper(),"Not a prerelease")
    m=re.search(r'revision: "([0-9a-f]{40})"',z.read("META-INF/version-control-info.textproto").decode())
    require(m is not None,"Upstream revision missing")
    return {"package":PACKAGE,"version_code":values["versionCode"],"version":values["versionName"],"revision":m.group(1)}

def patch_resources(a):
    hits=[m.start() for m in re.finditer(re.escape(OLD),a)]
    require(len(hits)==2,"Resource orange count changed; review required")
    names={};p=12
    while p<len(a):
        t,h,n=struct.unpack_from("<HHI",a,p);require(n>=h>=8,"Invalid resource chunk")
        if t==0x200:
            keys=p+u32(a,p+276);types=p+u32(a,p+268);q=p+h
            while q<p+n:
                typ,hh,nn=struct.unpack_from("<HHI",a,q)
                require(nn>=hh>=8,"Invalid resource package chunk")
                for target in hits:
                    if typ==0x201 and q<=target<q+nn:
                        require(a[q+9]==0,"Resource table encoding changed")
                        start=q+u32(a,q+16)
                        offsets=(u32(a,q+hh+4*i) for i in range(u32(a,q+12)))
                        off=max(o for o in offsets if o!=0xffffffff and start+o<=target)
                        e=start+off
                        require(a[target-1]==0x1d,"Unexpected resource value type")
                        names[target]=(string_pool(a,types,a[q+8]-1),string_pool(a,keys,u32(a,e+4)))
                q+=nn
        p+=n
    require(set(names.values())=={("color","colorPrimaryOrange"),("style","OverlayPrimaryColorOrange")},"Expected resource names not found")
    return a.replace(OLD,NEW)

# Glass colors are ARGB, with alpha intentionally below FF. AMOLED page
# background, primary orange, text colors, and non-AMOLED theme values stay put.
GLASS_TOP = 0xC72D2A29
GLASS_BOTTOM = 0xD9171514

def named_resources(a, wanted):
    """Resolve only the named table entries, including config variants."""
    p=12; result={}
    while p<len(a):
        t,h,n=struct.unpack_from("<HHI",a,p)
        require(n>=h>=8,"Invalid resource chunk")
        if t==0x200:
            keys=p+u32(a,p+276);types=p+u32(a,p+268);q=p+h
            while q<p+n:
                tt,hh,nn=struct.unpack_from("<HHI",a,q)
                require(nn>=hh>=8,"Invalid resource type chunk")
                if tt==0x201:
                    tid=a[q+8];flags=a[q+9];typ=string_pool(a,types,tid-1)
                    if any(k[0]==typ for k in wanted):
                        num=u32(a,q+12);start=q+u32(a,q+16);loc=q+hh
                        if flags&1: offsets=((u16(a,loc+4*i),4*u16(a,loc+4*i+2)) for i in range(num))
                        elif flags&2: offsets=((i,4*u16(a,loc+2*i)) for i in range(num) if u16(a,loc+2*i)!=65535)
                        else:
                            require(flags==0,"Unsupported resource table encoding")
                            offsets=((i,u32(a,loc+4*i)) for i in range(num) if u32(a,loc+4*i)!=0xffffffff)
                        for i,off in offsets:
                            e=start+off;name=string_pool(a,keys,u32(a,e+4))
                            if (typ,name) in wanted:
                                rid=(u32(a,p+8)<<24)|(tid<<16)|i
                                result.setdefault((typ,name),[]).append((rid,e))
                q+=nn
        p+=n
    require(set(result)==wanted,"Missing named menu resources: "+repr(wanted-set(result)))
    return result

def patch_legacy_aerogel(a):
    attrs={"boxItemBackground","primaryGrayBackground","primaryBlackBackground","backgroundTint"}
    wanted={("attr",n) for n in attrs}|{("style",n) for n in ("AmoledMode","AppModalStyle","PopupMenu")}|{("color","black"),("drawable","dialog__window_background")}
    named=named_resources(a,wanted)
    def rid(k):
        ids={r for r,_ in named[k]};require(len(ids)==1,"Ambiguous resource "+repr(k));return ids.pop()
    b=bytearray(a)
    def change(style,attr,old_type,old_val,new_type,new_val):
        for _,e in named[("style",style)]:
            require(u16(a,e+2)&1,"Expected style map")
            loc=e+u16(a,e);count=u32(a,e+12)
            hits=[loc+12*j for j in range(count) if u32(a,loc+12*j)==attr]
            require(len(hits)==1,"Unexpected menu style attribute: "+style)
            q=hits[0];require(a[q+7]==old_type and u32(a,q+8)==old_val,"Unexpected menu style value: "+style)
            b[q+7]=new_type;struct.pack_into("<I",b,q+8,new_val)
    box=rid(("attr","boxItemBackground"));gray=rid(("attr","primaryGrayBackground"));blackbg=rid(("attr","primaryBlackBackground"))
    black=rid(("color","black"))
    change("AmoledMode",box,1,black,0x1c,GLASS_BOTTOM)
    change("AmoledMode",gray,1,black,0x1c,GLASS_TOP)
    change("AppModalStyle",rid(("attr","backgroundTint")),2,blackbg,2,box)
    change("PopupMenu",0x0101046b,2,blackbg,2,box)
    files=set()
    for _,e in named[("drawable","dialog__window_background")]:
        q=e+u16(a,e); require(not u16(a,e+2)&9 and a[q+3]==3,"Menu drawable path changed")
        files.add(string_pool(a,12,u32(a,q+4)))
    require(len(files)==1,"Unexpected dialog drawable variants")
    return bytes(b),files.pop(),(box,gray,blackbg)

def glass_dialog_xml(a,attrs):
    """Rebuild the legacy rounded alert drawable as a theme-aware gradient.

    Keep the original inset/shape hierarchy and radius; use themed color
    attributes so non-AMOLED palettes retain their own light/dark colors.
    """
    box,gray,blackbg=attrs
    p=8;pool=None;nodes=[]
    while p<len(a):
        t,h,n=struct.unpack_from("<HHI",a,p);require(n>=h>=8 and p+n<=len(a),"Invalid dialog XML")
        if t==1:pool=p
        if t==0x102:
            require(pool is not None,"Missing XML strings")
            tag=string_pool(a,pool,u32(a,p+20));start=p+16+u16(a,p+24);size=u16(a,p+26);count=u16(a,p+28)
            values=[]
            for j in range(count):
                q=start+size*j
                values.append((string_pool(a,pool,u32(a,q+4)),a[q+15],u32(a,q+16)))
            nodes.append((tag,values))
        p+=n
    require(nodes==[("inset",[]),("shape",[("shape",16,0)]),("corners",[("radius",5,0xa01)]),("solid",[("color",2,blackbg)])],"Unexpected original dialog drawable")
    # Android framework resource IDs for the standard GradientDrawable attrs.
    names=["color","width","radius","shape","startColor","endColor","angle","android","http://schemas.android.com/apk/res/android","inset","shape","corners","gradient","stroke"]
    # The attribute name 'shape' and element 'shape' use the same string.
    names=list(dict.fromkeys(names)); idx={n:i for i,n in enumerate(names)}
    ids=[0x010101a5,0x01010159,0x010101a8,0x0101019a,0x0101019d,0x0101019e,0x010101a0]
    data=b"";offs=[]
    for name in names:
        v=name.encode();offs.append(len(data));data+=bytes([len(name),len(v)])+v+b"\0"
    data+=bytes((-len(data))%4)
    def chunk(t,h,body):return struct.pack("<HHI",t,h,8+len(body))+body
    sp=chunk(1,28,struct.pack("<5I",len(names),0,0x100,28+4*len(names),0)+b"".join(U32(o) for o in offs)+data)
    rm=chunk(0x180,8,b"".join(U32(x) for x in ids))
    none=0xffffffff;ns=idx[names[8]]
    def node(t,body):return chunk(t,16,U32(1)+U32(none)+body)
    def start(name,values=()):
        # Attributes sorted by resource ID as required by AssetManager.
        v=b""
        for key,typ,val in sorted(values,key=lambda x:ids[idx[x[0]]]):
            v+=struct.pack("<IIIHBBI",ns,idx[key],none,8,0,typ,val)
        return node(0x102,struct.pack("<II6H",none,idx[name],20,20,len(values),0,0,0)+v)
    def end(name):return node(0x103,struct.pack("<II",none,idx[name]))
    body=sp+rm+node(0x100,struct.pack("<II",idx["android"],ns))
    body+=start("inset")+start("shape",[("shape",16,0)])+start("corners",[("radius",5,0xa01)])+end("corners")
    body+=start("gradient",[("startColor",2,gray),("endColor",2,box),("angle",4,0x43870000)])+end("gradient")
    body+=start("stroke",[("width",5,0x101),("color",0x1c,0x33ffffff)])+end("stroke")
    body+=end("shape")+end("inset")+node(0x101,struct.pack("<II",idx["android"],ns))
    return chunk(3,8,body)

def uleb(d,p):
    value=shift=0
    while True:
        b=d[p];p+=1;value|=(b&127)<<shift
        if not b&128:return value,p
        shift+=7
        require(shift<=35,"Invalid DEX uleb128")

def dex_strings(d):
    n,p=struct.unpack_from("<II",d,56)
    result=[]
    for i in range(n):
        off=u32(d,p+i*4);length,start=uleb(d,off)
        end=d.index(0,start)
        result.append((start,end,d[start:end]))
    return result

def dex_method_at(d,strings,target):
    _,typeoff=struct.unpack_from("<II",d,64);_,methoff=struct.unpack_from("<II",d,88)
    clsz,cloff=struct.unpack_from("<II",d,96)
    for i in range(clsz):
        p=u32(d,cloff+i*32+24)
        if not p:continue
        counts=[]
        for _ in range(4):v,p=uleb(d,p);counts.append(v)
        for _ in range(sum(counts[:2])):_,p=uleb(d,p);_,p=uleb(d,p)
        for count in counts[2:]:
            mi=0
            for _ in range(count):
                v,p=uleb(d,p);mi+=v;_,p=uleb(d,p);co,p=uleb(d,p)
                if co and co+16<=target<co+16+u32(d,co+12)*2:
                    c=u16(d,methoff+mi*8);n=u32(d,methoff+mi*8+4)
                    return strings[u32(d,typeoff+c*4)][2].decode(),strings[n][2].decode()
    return None

def endpoints(repo):
    require(re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+",repo) is not None,"Use owner/repository")
    require(repo.lower()!=UPSTREAM,"Do not publish to the official repository")
    require(len(repo)<=len(UPSTREAM),"Use a shorter repository name (owner/name <= 25 characters)")
    return {("https://api.github.com/repos/"+UPSTREAM+s).encode():("https://api.github.com/repos/"+repo+s).encode() for s in SUFFIXES}

def method_codes(d, strings, cl, method):
    """Find code items by DEX class and method name, never a file offset."""
    _,typeoff=struct.unpack_from("<II",d,64);_,methoff=struct.unpack_from("<II",d,88)
    clsz,cloff=struct.unpack_from("<II",d,96)
    for i in range(clsz):
        type_idx=u32(d,cloff+i*32)
        if strings[u32(d,typeoff+type_idx*4)][2].decode()!=cl:continue
        p=u32(d,cloff+i*32+24)
        if not p:continue
        counts=[]
        for _ in range(4):v,p=uleb(d,p);counts.append(v)
        for _ in range(sum(counts[:2])):_,p=uleb(d,p);_,p=uleb(d,p)
        for count in counts[2:]:
            mi=0
            for _ in range(count):
                v,p=uleb(d,p);mi+=v;_,p=uleb(d,p);co,p=uleb(d,p)
                if strings[u32(d,methoff+mi*8+4)][2].decode()==method and co:yield co

def patch_compose_updater(d,b,strings,repo,release_string):
    """Redirect the Compose GithubReleases singleton's dynamic API URLs.

    The legacy updater has fixed strings, whereas this singleton builds URLs
    from owner/repo/tag arguments. Reuse the already patched legacy release
    endpoint; take its repository prefix with String.substring(0, end). Keep
    the existing tag/latest suffixes, coroutine arguments, code item sizes and
    branch targets. The original bytecode blocks must match exactly.
    """
    cls="Lcom/lagradost/cloudstream3/ui/settings/GithubReleases;"
    factory="Lcom/lagradost/cloudstream3/MainActivityScreen;"
    def type_name(i):
        return strings[u32(d,typeoff+i*4)][2].decode()
    def unique(items,msg):
        items=list(items);require(len(items)==1,msg);return items[0]
    typlen,typeoff=struct.unpack_from("<II",d,64)
    methlen,methoff=struct.unpack_from("<II",d,88)
    _,protooff=struct.unpack_from("<II",d,72)
    def str_id(value):
        return unique((i for i,(_,_,s) in enumerate(strings) if s==value),"Missing/duplicate string: "+repr(value))
    def type_id(value):
        return unique((i for i in range(typlen) if type_name(i)==value),"Missing/duplicate type: "+value)
    def method_id(cl,name,params,ret):
        hits=[]
        for i in range(methlen):
            ci,pi,ni=struct.unpack_from("<HHI",d,methoff+i*8)
            if type_name(ci)!=cl or strings[ni][2].decode()!=name:continue
            pp=protooff+12*pi
            if type_name(u32(d,pp+4))!=ret:continue
            pa=u32(d,pp+8)
            args=tuple(type_name(u16(d,pa+4+2*j)) for j in range(u32(d,pa))) if pa else ()
            if args==params:hits.append(i)
        return unique(hits,"Missing/duplicate method: "+cl+name+repr(params))
    def pack(xs):return struct.pack("<"+"H"*len(xs),*xs)
    def code(method):
        co=unique(method_codes(d,strings,cls,method),"Compose updater code missing or ambiguous: "+method)
        require(u16(d,co+6)==0,"Unexpected protected code block in "+method)
        return co+16,d[co+16:co+16+2*u32(d,co+12)]
    def replace(method,original,replacement,expected):
        start,data=code(method);old=pack(original);new=pack(replacement)
        require(len(new)<=len(old),"Replacement does not fit")
        hits=[m.start() for m in re.finditer(re.escape(old),data) if m.start()%2==0]
        require(len(hits)==expected,"Unexpected Compose URL construction in "+method)
        for pos in hits:
            require(bytes(b[start+pos:start+pos+len(old)])==old,"Overlapping Compose updater patch")
            b[start+pos:start+pos+len(old)]=new+bytes(len(old)-len(new))
    # Confirm that the singleton is supplied to the main app updater.
    flen,foff=struct.unpack_from("<II",d,80)
    fi=unique((i for i in range(flen) if type_name(u16(d,foff+8*i))==cls and strings[u32(d,foff+8*i+4)][2]==b"INSTANCE"),"Compose singleton missing")
    refs=[]
    for m in re.finditer(b"\x62."+re.escape(struct.pack("<H",fi)),d,re.S):
        if m.start()%2==0:
            owner=dex_method_at(d,strings,m.start())
            if owner:refs.append(owner)
    require(refs==[(factory,"githubViewModel$lambda$0$0")],"Compose singleton has unexpected callers")
    prefix=str_id(b"https://api.github.com/repos/")
    slash=str_id(b"/")
    suffix=str_id(b"/git/ref/tags/")
    builder="Ljava/lang/StringBuilder;";string="Ljava/lang/String;"
    bt=type_id(builder)
    init=method_id(builder,"<init>",(string,),"V")
    append=method_id(builder,"append",(string,),builder)
    substr=method_id(string,"substring",("I","I"),string)
    base_len=len("https://api.github.com/repos/"+repo)
    # getRelease: common prefix, then two branches for tag/latest.
    replace("getRelease",[0x061a,prefix,0x0238,0x001f],[0x061a,release_string,0x0238,0x001f],1)
    old=[0x0822,bt,0x2070,init,0x0068,0x206e,append,0x0008,0x206e,append,0x0038,0x206e,append,0x0018]
    new=[0x0813,base_len,0x0312,0,0,0x306e,substr,0x0836,0x060c,0x0822,bt,0x2070,init,0x0068]
    replace("getRelease",old,new,2)
    # getSha: prefix and owner/repo append block; retain parameter moves for
    # the coroutine spill instructions, and retain the tag path construction.
    old=[0x0322,bt,0x051a,prefix,0x2070,init,0x0053,0x0508,0x0014,
         0x206e,append,0x0053,0x061a,slash,0x206e,append,0x0063,0x0608,0x0015,
         0x206e,append,0x0063,0x071a,suffix]
    new=[0x051a,release_string,0x0613,base_len,0x0712,0,0,
         0x306e,substr,0x0675,0x050c,0x0322,bt,0x2070,init,0x0053,
         0x0508,0x0014,0x0608,0x0015,0,0,0x071a,suffix]
    require(len(old)==len(new),"Compose SHA patch length mismatch")
    replace("getSha",old,new,1)
    return 3


def patch_compose_aerogel(d,b,strings):
    """Keep AMOLED background/surface black; make the two menu roles glass.

    Explicit CloudStream dialogs previously requested the page background
    instead of a menu role. Point their existing color getter at surfaceVariant.
    """
    prefix="Lcom/lagradost/cloudstream4/theme/"
    _,to=struct.unpack_from("<II",d,64);mn,mo=struct.unpack_from("<II",d,88)
    fn,fo=struct.unpack_from("<II",d,80)
    def typename(i):return strings[u32(d,to+4*i)][2].decode()
    def name_at(base,i):return strings[u32(d,base+8*i+4)][2].decode()
    def find(base,count,cls,name):
        matches=[i for i in range(count) if typename(u16(d,base+8*i))==cls and name_at(base,i)==name]
        require(len(matches)==1,"Missing/ambiguous glass symbol: "+cls+name);return matches[0]
    def method(cls,name):return find(mo,mn,cls,name)
    def code(cls,name):
        hits=list(method_codes(d,strings,cls,name));require(len(hits)==1,"Missing/ambiguous glass method: "+cls+name)
        off=hits[0];return off+16,struct.unpack_from("<"+"H"*u32(d,off+12),d,off+16)
    def words(xs):return struct.pack("<"+"H"*len(xs),*xs)
    scheme=prefix+"SchemeKt;";palette=prefix+"CloudStreamPalette;";colors=prefix+"CloudStreamColorScheme;"
    pos,w=code(scheme,"amoledScheme")
    field=find(fo,fn,palette,"INSTANCE");getter=method(palette,"getAmoledBlack-0d7_KjU")
    block=lambda reg:(0x0062,field,0x106e,getter,0,0x000b|(reg<<8))
    require(w[:4]==(0x0071,method(scheme,"darkScheme"),0,0x010c) and w[4:28]==block(2)+block(6)+block(4)+block(8),"AMOLED color layout changed")
    require(w[28:]==(0x1513,0x3f0,0x1613,0,0x0a16,0,0x0c16,0,0x0e16,0,0x1016,0,0x1216,0,0x1413,0,0x1677,method(colors,"copy-_k93930$default"),1,0x000c,0x0011),"AMOLED copy layout changed")
    # Compose's sRGB Color stores ARGB in the high 32 bits of its packed long.
    for start,reg,argb in ((16,4,GLASS_TOP),(22,8,GLASS_BOTTOM)):
        original=words(w[start:start+6]);new=struct.pack("<HQH",0x18|(reg<<8),argb<<32,0)
        require(len(original)==len(new)==12,"Glass block size changed")
        b[pos+2*start:pos+2*start+12]=new
    m3="Landroidx/compose/material3/ColorScheme;"
    old=method(m3,"getBackground-0d7_KjU");new=method(m3,"getSurfaceVariant-0d7_KjU")
    targets=[
        ("Lcom/lagradost/cloudstream3/ui/settings/logcat/LogcatDialogKt;","LogcatDialog"),
        ("Lcom/lagradost/cloudstream4/compose/ColorDialogKt;","ColorDialog-3IgeMak"),
        *[("Lcom/lagradost/cloudstream4/compose/DialogKt;",n) for n in ("ActionDialog","MultiSelectDialog-Ucaj_58","SingleSelectDialog-7nSa28Y","SingleSelectDialog-Ucaj_58")],
    ]
    for cls,name in targets:
        pos,w=code(cls,name)
        matches=[i for i in range(len(w)-3) if w[i]==0x106e and w[i+1]==old and w[i+2]<16 and w[i+3]&255==0x0b]
        require(len(matches)==1,"Dialog color call changed: "+name)
        struct.pack_into("<H",b,pos+2*(matches[0]+1),new)
    return 2+len(targets)

def patch_dex(d,repo):
    expect=endpoints(repo); found={"orange":0,"url":0,"compose":0,"aerogel":0}
    # Avoid traversing large DEX string/method tables unless a target is present.
    if not any(i in d for i in [OLD,*expect,b"Lcom/lagradost/cloudstream4/theme/SchemeKt;"]):return d,found
    require(d[:4]==b"dex\n","Unsupported DEX")
    require(d[12:32]==hashlib.sha1(d[32:]).digest() and u32(d,8)==zlib.adler32(d[12:])&0xffffffff,"Invalid input DEX checksums")
    strings=dex_strings(d); b=bytearray(d); replacements={}
    for old_url,new_url in expect.items():
        ids=[i for i,(_,_,s) in enumerate(strings) if s==old_url]
        if not ids:continue
        require(len(ids)==1,"Duplicate updater string")
        i=ids[0];start,end,_=strings[i];delta=len(old_url)-len(new_url)
        # A URI fragment is never sent in the HTTP request. Padding maintains DEX data item length.
        value=new_url+(b"#"+b"x"*(delta-1) if delta else b"")
        require(len(value)==end-start and urlsplit(value.decode())._replace(fragment="").geturl()==new_url.decode(),"Bad endpoint")
        replacements[i]=value
        b[start:end]=value;found["url"]+=1
    for i,value in replacements.items():
        require((i==0 or replacements.get(i-1,strings[i-1][2])<value) and (i+1==len(strings) or value<replacements.get(i+1,strings[i+1][2])),"DEX string ordering would change")
    # Both legacy endpoints and the Compose updater share this DEX. Fail closed
    # when the additional updater path changes or is absent.
    if b"Lcom/lagradost/cloudstream3/ui/settings/GithubReleases;" in d:
        release_id=[i for i,v in replacements.items() if v.startswith(("https://api.github.com/repos/"+repo+"/releases").encode())]
        require(len(release_id)==1,"Compose updater requires the legacy release URL string")
        found["compose"]=patch_compose_updater(d,b,strings,repo,release_id[0])
    if b"Lcom/lagradost/cloudstream4/theme/SchemeKt;" in d and list(method_codes(d,strings,"Lcom/lagradost/cloudstream4/theme/SchemeKt;","amoledScheme")):
        found["aerogel"]=patch_compose_aerogel(d,b,strings)
    for m in re.finditer(re.escape(OLD),d):
        p=m.start()
        require(p>=2 and p%2==0 and d[p-2]==0x18 and d[p+4:p+8]==bytes(4),"Unexpected orange constant instruction")
        require(dex_method_at(d,strings,p)==("Lcom/lagradost/cloudstream4/theme/CloudStreamPrimaryColor;","<clinit>"),"Unexpected orange constant method")
        b[p:p+4]=NEW;found["orange"]+=1
    if any(found.values()):
        b[12:32]=hashlib.sha1(b[32:]).digest();struct.pack_into("<I",b,8,zlib.adler32(b[12:])&0xffffffff)
    return bytes(b),found

def is_signature(n):
    u=n.upper()
    return u.startswith("META-INF/") and "/" not in u[9:] and (u.endswith((".SF",".RSA",".DSA",".EC")) or u=="META-INF/MANIFEST.MF" or u[9:].startswith("SIG-"))

def b64hash(data):return base64.b64encode(hashlib.sha256(data).digest())
def header(name,value):
    raw=name.encode()+b": "+value
    lines=[raw[:72]];raw=raw[72:]
    while raw:lines.append(b" "+raw[:71]);raw=raw[71:]
    return b"\r\n".join(lines)+b"\r\n"

def sign_v2(raw,key,cert):
    e=raw.rfind(b"PK\x05\x06");c=u32(raw,e+16)
    alg=U32(0x103);dg=apk_digest([raw[:c],raw[c:e],raw[e:]])
    signed=LP(LP(alg+LP(dg)))+LP(LP(cert.public_bytes(serialization.Encoding.DER)))+LP(b"")
    sig=key.sign(signed,padding.PKCS1v15(),hashes.SHA256())
    pub=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    val=LP(LP(LP(signed)+LP(LP(alg+LP(sig)))+LP(pub)))
    pair=U64(4+len(val))+U32(0x7109871a)+val
    padlen=(-(c+32+len(pair)+12))%4096
    pair+=U64(4+padlen)+U32(0x42726577)+bytes(padlen)
    size=len(pair)+24;block=U64(size)+pair+U64(size)+b"APK Sig Block 42"
    eo=bytearray(raw[e:]);struct.pack_into("<I",eo,16,c+len(block))
    return raw[:c]+block+raw[c:e]+eo

def build(src,out,repo,kit_data,password,revision=None,channel_revision=None):
    require(verify_v2(src.read_bytes())==UPSTREAM_CERT,"Official signing certificate mismatch")
    key,cert,_=pkcs12.load_key_and_certificates(kit_data,password.encode())
    require(key is not None and cert.fingerprint(hashes.SHA256()).hex()==ORANGE_CERT,"Incorrect Orange signing key")
    counts={"orange":0,"url":0,"compose":0,"aerogel":0}; changed={};sections=[]
    if channel_revision is not None:require(re.fullmatch("[0-9a-f]{40}",channel_revision) is not None,"Invalid Orange channel revision")
    with tempfile.TemporaryDirectory() as td:
        aligned=pathlib.Path(td)/"aligned.apk"
        with zipfile.ZipFile(src) as a,zipfile.ZipFile(aligned,"w",allowZip64=False) as b:
            info=manifest_info(a)
            require(revision is None or info["revision"]==revision,"APK and official tag revision differ")
            resources,glass_path,glass_attrs=patch_legacy_aerogel(patch_resources(a.read("resources.arsc")))
            require(glass_path in a.namelist(),"Menu drawable not present")
            mh=b"Manifest-Version: 1.0\r\nCreated-By: CloudStream Orange\r\n\r\n"
            for i in a.infolist():
                if is_signature(i.filename):continue
                d=a.read(i);j=copy.copy(i)
                if i.filename=="assets/git-hash.txt" and channel_revision is not None:
                    require(d==info["revision"][:7].encode(),"Unexpected embedded updater revision")
                    d=channel_revision[:7].encode();changed[i.filename]=hashlib.sha256(d).hexdigest()
                elif i.filename=="resources.arsc":
                    d=resources;changed[i.filename]=hashlib.sha256(d).hexdigest();j.compress_type=zipfile.ZIP_STORED
                elif i.filename==glass_path:
                    d=glass_dialog_xml(d,glass_attrs);changed[i.filename]=hashlib.sha256(d).hexdigest()
                elif re.fullmatch(r"classes\d*\.dex",i.filename):
                    d2,hits=patch_dex(d,repo)
                    for k,v in hits.items():counts[k]+=v
                    if d2!=d:changed[i.filename]=hashlib.sha256(d2).hexdigest()
                    d=d2
                if not i.is_dir():
                    sections.append((i.filename,header("Name",i.filename.encode())+header("SHA-256-Digest",b64hash(d))+b"\r\n"))
                if j.compress_type==zipfile.ZIP_STORED:
                    align=16384 if j.filename.startswith("lib/") and j.filename.endswith(".so") else 4
                    base=b.fp.tell()+30+len(j.filename.encode())+len(j.extra)
                    if base%align:j.extra+=struct.pack("<HH",0xd935,(-base-4)%align)+bytes((-base-4)%align)
                b.writestr(j,d,compress_type=j.compress_type,compresslevel=6)
            require(channel_revision is None or "assets/git-hash.txt" in changed,"Missing updater revision asset")
            require(glass_path in changed,"Menu drawable was not patched")
            require(counts=={"orange":1,"url":2,"compose":3,"aerogel":8},"Theme/updater layout changed; manual review required: "+repr(counts))
            manifest=mh+b"".join(sec for _,sec in sections)
            sf=b"Signature-Version: 1.0\r\nCreated-By: CloudStream Orange\r\nX-Android-APK-Signed: 2\r\n"+header("SHA-256-Digest-Manifest",b64hash(manifest))+header("SHA-256-Digest-Manifest-Main-Attributes",b64hash(mh))+b"\r\n"
            sf+=b"".join(header("Name",n.encode())+header("SHA-256-Digest",b64hash(sec))+b"\r\n" for n,sec in sections)
            cms=pkcs7.PKCS7SignatureBuilder().set_data(sf).add_signer(cert,key,hashes.SHA256()).sign(serialization.Encoding.DER,[pkcs7.PKCS7Options.DetachedSignature,pkcs7.PKCS7Options.Binary])
            for name,data in [("META-INF/MANIFEST.MF",manifest),("META-INF/CSORANGE.SF",sf),("META-INF/CSORANGE.RSA",cms)]:
                b.writestr(name,data,compress_type=zipfile.ZIP_DEFLATED)
            b.comment=a.comment
        raw=sign_v2(aligned.read_bytes(),key,cert)
        require(verify_v2(raw)==ORANGE_CERT,"Output v2 signature mismatch")
        with zipfile.ZipFile(__import__("io").BytesIO(raw)) as b,zipfile.ZipFile(src) as a:
            require(b.testzip() is None,"Output ZIP test failed")
            require(manifest_info(b)==info,"Output manifest changed")
            an={n for n in a.namelist() if not is_signature(n)};bn={n for n in b.namelist() if not is_signature(n)}
            require(an==bn,"Application files changed")
            for n in an:
                expected=changed.get(n) or hashlib.sha256(a.read(n)).hexdigest()
                require(hashlib.sha256(b.read(n)).hexdigest()==expected,"Unexpected content change: "+n)
            for i in b.infolist():
                if i.compress_type==zipfile.ZIP_STORED:
                    n,x=struct.unpack_from("<HH",raw,i.header_offset+26)
                    align=16384 if i.filename.startswith("lib/") and i.filename.endswith(".so") else 4
                    require((i.header_offset+30+n+x)%align==0,"Misaligned entry: "+i.filename)
            require(b.getinfo("resources.arsc").compress_type==0,"Compressed resources")
        out.parent.mkdir(parents=True,exist_ok=True)
        temp=out.with_suffix(".apk.tmp");temp.write_bytes(raw);temp.replace(out)
    info.update({"channel_revision":channel_revision or info["revision"],"sha256":hashlib.sha256(raw).hexdigest(),"size":len(raw),"signature_sha256":ORANGE_CERT,"update_repo":repo,"color":"#F74008","menu_style":"AMOLED aerogel (translucent, no live blur)","patch_counts":{"resources":2,"legacy_aerogel":5,**counts}})
    return info

def main():
    p=argparse.ArgumentParser();p.add_argument("source",type=pathlib.Path);p.add_argument("output",type=pathlib.Path);p.add_argument("--repo",required=True);p.add_argument("--revision");p.add_argument("--channel-revision",default=os.environ.get("CS_CHANNEL_REVISION"));p.add_argument("--signing-kit",type=pathlib.Path);p.add_argument("--metadata",type=pathlib.Path,required=True);args=p.parse_args()
    if args.signing_kit:
        with zipfile.ZipFile(args.signing_kit) as z:
            data=z.read("CloudStream_Orange.p12")
            password=re.search(r"PKCS12 password: ([^\r\n]+)",z.read("PRIVATE_README.txt").decode()).group(1)
    else:
        data=base64.b64decode(os.environ["CS_SIGNING_P12_B64"],validate=True);password=os.environ["CS_SIGNING_PASSWORD"]
    result=build(args.source,args.output,args.repo,data,password,args.revision,args.channel_revision)
    args.metadata.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":main()
