package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import java.util.function.Consumer;
import java.util.stream.Stream;

/** v3.3 fixed-layout dual-workspace store; the only password sketch on disk is a 60-byte AEAD blob. */
public final class VaultStorageV33 {
    public static final int ENVELOPE_BYTES = 96, MANIFEST_BYTES = 8208, MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;
    private static final byte[] MAGIC = "SVLT33\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MAN_MAGIC = "SV33MAN\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] COMMIT_DOMAIN = "SV33-WS-COMMIT".getBytes(StandardCharsets.US_ASCII);
    private final Path baseDir, vaultDir, headerFile, keysDir, ownerKeyFile, share1File, defaultShare2File, auditLog, auditKey;

    public static final class Header {
        public int shieldLevel, failedAttempts; public boolean hardLocked;
        public byte[] salt=new byte[16], pepperCommitment=new byte[32], auditGenesisHash=new byte[32], ownerPublicKey=new byte[0];
        public byte[] bloomBlob=new byte[60], envelopeA=new byte[96], commitA=new byte[32], manifestA=new byte[8208];
        public byte[] envelopeB=new byte[96], commitB=new byte[32], manifestB=new byte[8208];
        public void wipe(){ VaultStorage.wipe(salt);VaultStorage.wipe(pepperCommitment);VaultStorage.wipe(auditGenesisHash);VaultStorage.wipe(bloomBlob);VaultStorage.wipe(envelopeA);VaultStorage.wipe(commitA);VaultStorage.wipe(manifestA);VaultStorage.wipe(envelopeB);VaultStorage.wipe(commitB);VaultStorage.wipe(manifestB); }
    }
    public enum Role { NONE, PRIMARY, ALTERNATE }
    public record Workspace(Role role, byte[] seed, byte[] manifestKey, List<String> slots, List<String> paths, List<Long> sizes) {
        public boolean matched(){return role!=Role.NONE;}
        public void wipe(){VaultStorage.wipe(seed);VaultStorage.wipe(manifestKey);}
    }

    public VaultStorageV33(){ this(VaultStorage.resolveBaseDir()); }
    public VaultStorageV33(Path base){baseDir=base;vaultDir=base.resolve("v33");headerFile=vaultDir.resolve("vault_v33.header");keysDir=base.resolve("keys");ownerKeyFile=keysDir.resolve("owner_private_key_v33.svkey");share1File=vaultDir.resolve("pepper_share_1.svp");defaultShare2File=vaultDir.resolve("external_token_share_2.svp");auditLog=vaultDir.resolve("audit_chain.log");auditKey=vaultDir.resolve(".audit_chain.key");}
    public Path getVaultDir(){return vaultDir;} public Path getHeaderFile(){return headerFile;} public Path getOwnerKeyFile(){return ownerKeyFile;} public Path getShare1File(){return share1File;} public Path getDefaultShare2File(){return defaultShare2File;} public Path getAuditLogFile(){return auditLog;} public Path getAuditKeyFile(){return auditKey;} public void ensureDirectories() throws IOException{Files.createDirectories(vaultDir);Files.createDirectories(keysDir);} public boolean headerExists(){return Files.isRegularFile(headerFile);}

    public ShamirThresholdPepper.SplitResult armVault(List<Path> primaryFiles,char[] primaryPass,List<Path> alternateFiles,char[] alternatePass,char[] recoveryPass,Path share2Path,Consumer<String> logger) throws Exception {
        if(primaryFiles==null||primaryFiles.isEmpty()||primaryPass==null||primaryPass.length<4)throw new IllegalArgumentException("A primary file and password of at least four characters are required");
        boolean dual=alternatePass!=null&&alternatePass.length>0;if(dual&&Arrays.equals(primaryPass,alternatePass))throw new IllegalArgumentException("Workspace passwords must differ");
        ensureDirectories(); byte[] pepper=new byte[32];VaultStorage.fillRandomBytes(pepper);ShamirThresholdPepper.SplitResult split=null;
        try{
            split=ShamirThresholdPepper.split(pepper);Path s2=share2Path==null?defaultShare2File:share2Path;
            ShamirThresholdPepper.saveShareFile(share1File,split.share1(),logger);ShamirThresholdPepper.saveShareFile(s2,split.share2(),logger);
            Header h=new Header();VaultStorage.fillRandomBytes(h.salt);h.pepperCommitment=Arrays.copyOf(split.pepperSha3_256(),32);h.auditGenesisHash=ForwardSecureAuditLog.computeGenesisHash(h.salt);
            h.bloomBlob=PepperedBloomFilter.encrypt(primaryPass,pepper,h.salt,new SecureRandom());
            byte[] ownerPriv=null;KeyPair kp=VaultStorage.generateX25519KeyPair();
            try{h.ownerPublicKey=kp.getPublic().getEncoded();ownerPriv=kp.getPrivate().getEncoded();EncryptedKeyStore.saveEncryptedKey(ownerKeyFile,ownerPriv,recoveryPass,logger);}finally{VaultStorage.wipe(ownerPriv);VaultStorage.tryDestroy(kp.getPrivate());}
            Bundle a=createBundle(Role.PRIMARY,primaryFiles,primaryPass,h.salt,pepper,logger);
            Bundle b=dual?createBundle(Role.ALTERNATE,alternateFiles==null?List.of():alternateFiles,alternatePass,h.salt,pepper,logger):dummyBundle();
            byte[] coin=new byte[1];new SecureRandom().nextBytes(coin);if((coin[0]&1)==0){put(h,true,a);put(h,false,b);}else{put(h,true,b);put(h,false,a);}
            ForwardSecureAuditLog.initChainKey(auditKey,logger);saveHeader(h,logger);h.wipe();a.wipe();b.wipe();return split;
        }catch(Exception e){if(split!=null)split.wipeAllShares();throw e;}finally{VaultStorage.wipe(pepper);}
    }

    public byte[] reconstructPepper(Header h,ShamirThresholdPepper.Share other) throws Exception {ShamirThresholdPepper.Share one=ShamirThresholdPepper.loadShareFile(share1File);try{return ShamirThresholdPepper.reconstruct(one,other,h.pepperCommitment);}finally{one.wipe();}}
    public byte[] decryptBloom(Header h,byte[] pepper) throws GeneralSecurityException{return PepperedBloomFilter.decrypt(h.bloomBlob,pepper,h.salt);}

    public Workspace unlock(Header h,char[] password,byte[] pepper) throws Exception {
        SecretKey kek=VaultStorageV3.deriveCoreKekWithPepper(password,h.salt,pepper);byte[] pa=null,pb=null;
        try{
            pa=cryptEnvelope(h.envelopeA,kek,Cipher.DECRYPT_MODE);pb=cryptEnvelope(h.envelopeB,kek,Cipher.DECRYPT_MODE);
            Workspace a=match(pa,h.commitA,h.manifestA,pepper),b=match(pb,h.commitB,h.manifestB,pepper);
            if(a.matched()){b.wipe();return a;}if(b.matched())return b;
            byte[] decoy=MessageDigest.getInstance("SHA-256").digest(concat(pa,pb));return new Workspace(Role.NONE,decoy,null,List.of(),List.of(),List.of());
        }finally{VaultStorage.wipe(pa);VaultStorage.wipe(pb);VaultStorage.tryDestroy(kek);}
    }

    public void restoreWorkspace(Workspace w) throws Exception {if(!w.matched())throw new GeneralSecurityException("No workspace matched");for(int i=0;i<w.slots().size();i++){Path target=Path.of(w.paths().get(i));Path parent=target.getParent();if(parent!=null)Files.createDirectories(parent);byte[] file=readSlot(w.seed(),i,w.slots().get(i),target);try{Files.write(target,file);}finally{VaultStorage.wipe(file);}}}
    public void sealWorkspace(Workspace w,boolean deletePlaintext,Consumer<String> logger) throws Exception {if(!w.matched())throw new GeneralSecurityException("No workspace matched");List<Long> sizes=new ArrayList<>();List<byte[]> commitments=new ArrayList<>();try{for(int i=0;i<w.slots().size();i++){Path p=Path.of(w.paths().get(i));byte[] plain=Files.readAllBytes(p);sizes.add((long)plain.length);try{commitments.add(writeSlot(w.seed(),i,w.slots().get(i),p,plain,logger));}finally{VaultStorage.wipe(plain);}if(deletePlaintext)Files.deleteIfExists(p);} }finally{for(byte[] c:commitments)VaultStorage.wipe(c);}}
    public void logAlternate(Header h,byte[] seed) throws Exception {ForwardSecureAuditLog.appendPayloadEntry(auditLog,auditKey,h.auditGenesisHash,"verdict=COERCION_ACCESS seed="+hex(MessageDigest.getInstance("SHA-256").digest(seed)),null);}

    public void saveHeader(Header h,Consumer<String> logger)throws IOException{ensureDirectories();ByteArrayOutputStream b=new ByteArrayOutputStream();try(DataOutputStream o=new DataOutputStream(b)){o.write(MAGIC);o.writeInt(h.shieldLevel);o.writeInt(h.failedAttempts);o.writeBoolean(h.hardLocked);writeFixed(o,h.salt,16);writeFixed(o,h.pepperCommitment,32);writeFixed(o,h.auditGenesisHash,32);writeVar(o,h.ownerPublicKey);writeFixed(o,h.bloomBlob,60);writeFixed(o,h.envelopeA,96);writeFixed(o,h.commitA,32);writeFixed(o,h.manifestA,8208);writeFixed(o,h.envelopeB,96);writeFixed(o,h.commitB,32);writeFixed(o,h.manifestB,8208);}byte[] raw=b.toByteArray();try{EncryptedKeyStore.atomicWriteHardened(headerFile,raw,logger);}finally{VaultStorage.wipe(raw);}}
    public Header loadHeader()throws IOException{Header h=new Header();try(DataInputStream i=new DataInputStream(Files.newInputStream(headerFile))){byte[] magic=new byte[MAGIC.length];i.readFully(magic);if(!Arrays.equals(magic,MAGIC))throw new IOException("Invalid v3.3 header");h.shieldLevel=i.readInt();h.failedAttempts=i.readInt();h.hardLocked=i.readBoolean();h.salt=readFixed(i,16);h.pepperCommitment=readFixed(i,32);h.auditGenesisHash=readFixed(i,32);h.ownerPublicKey=readVar(i,1024);h.bloomBlob=readFixed(i,60);h.envelopeA=readFixed(i,96);h.commitA=readFixed(i,32);h.manifestA=readFixed(i,8208);h.envelopeB=readFixed(i,96);h.commitB=readFixed(i,32);h.manifestB=readFixed(i,8208);if(i.read()!=-1)throw new IOException("Trailing header bytes");}return h;}

    public List<Path> materializeHoney(Header h,byte[] seed,String verdict,char[] guess)throws Exception{Files.createDirectories(vaultDir.resolve("session_files"));List<Path> out=new ArrayList<>();List<Path> slots=listSlots();for(int x=0;x<Math.max(1,slots.size());x++){String name="document_"+x+".txt";Path p=vaultDir.resolve("session_files").resolve(name);byte[] d=HoneyDteCodec.generateExactSizeDecoy(seed,p,slots.isEmpty()?1024:Math.max(1,KeyCommittingAead.plaintextSizeFromSlotSize(Files.size(slots.get(x)))),x,CanaryTokenInjector.buildCanaryUrl(CanaryTokenInjector.deriveTokenId(h.salt,seed,x)));try{Files.write(p,d);}finally{VaultStorage.wipe(d);}out.add(p);}return out;}
    public List<Path> listSlots()throws IOException{List<Path> out=new ArrayList<>();try(DirectoryStream<Path>s=Files.newDirectoryStream(vaultDir,"v33_slot_*.vault")){for(Path p:s)out.add(p);}out.sort(Comparator.comparing(p->p.getFileName().toString()));return out;}

    private record Bundle(byte[] env,byte[] commit,byte[] manifest){void wipe(){VaultStorage.wipe(env);VaultStorage.wipe(commit);VaultStorage.wipe(manifest);}}
    private Bundle createBundle(Role role,List<Path> files,char[] password,byte[] salt,byte[] pepper,Consumer<String> logger)throws Exception{byte[] seed=new byte[32],mk=new byte[32],nonce=new byte[16];SecureRandom r=new SecureRandom();r.nextBytes(seed);r.nextBytes(mk);r.nextBytes(nonce);List<String> slots=new ArrayList<>(),paths=new ArrayList<>();List<Long> sizes=new ArrayList<>();List<byte[]> cs=new ArrayList<>();try{for(int i=0;i<files.size();i++){Path p=files.get(i).toAbsolutePath().normalize();byte[] plain=Files.readAllBytes(p);String sn=randomSlot();sizes.add((long)plain.length);try{cs.add(writeSlot(seed,i,sn,p,plain,logger));}finally{VaultStorage.wipe(plain);}Files.deleteIfExists(p);slots.add(sn);paths.add(p.toString());}byte[] batch=KeyCommittingAead.computeBatchCommitment(cs);byte[] man=encodeManifest(role,slots,paths,sizes,batch);byte[] manifest=encryptManifest(man,mk);byte[] envPlain=concat(seed,mk,nonce);SecretKey kek=VaultStorageV3.deriveCoreKekWithPepper(password,salt,pepper);byte[] env;try{env=cryptNewEnvelope(envPlain,kek);}finally{VaultStorage.tryDestroy(kek);VaultStorage.wipe(envPlain);VaultStorage.wipe(man);VaultStorage.wipe(batch);}return new Bundle(env,commit(pepper,seed,nonce),manifest);}finally{for(byte[] c:cs)VaultStorage.wipe(c);VaultStorage.wipe(seed);VaultStorage.wipe(mk);VaultStorage.wipe(nonce);}}
    private Bundle dummyBundle()throws Exception{byte[] e=new byte[96],c=new byte[32],m=new byte[8208];SecureRandom r=new SecureRandom();r.nextBytes(e);r.nextBytes(c);r.nextBytes(m);return new Bundle(e,c,m);}
    private Workspace match(byte[] plain,byte[] commitment,byte[] manifest,byte[] pepper)throws Exception{if(plain==null||plain.length!=80)return none();byte[] seed=Arrays.copyOfRange(plain,0,32),mk=Arrays.copyOfRange(plain,32,64),nonce=Arrays.copyOfRange(plain,64,80),expected=commit(pepper,seed,nonce);if(!MessageDigest.isEqual(commitment,expected)){VaultStorage.wipe(seed);VaultStorage.wipe(mk);VaultStorage.wipe(nonce);VaultStorage.wipe(expected);return none();}byte[] raw=decryptManifest(manifest,mk);Workspace w=decodeManifest(raw,seed,mk);VaultStorage.wipe(raw);VaultStorage.wipe(nonce);VaultStorage.wipe(expected);return w;}
    private Workspace decodeManifest(byte[] raw,byte[] seed,byte[] mk)throws Exception{try(DataInputStream i=new DataInputStream(new ByteArrayInputStream(raw))){byte[] m=new byte[8];i.readFully(m);if(!Arrays.equals(m,MAN_MAGIC))return none();int role=i.readUnsignedByte(),n=i.readInt();if(n<0||n>512)return none();List<String>s=new ArrayList<>(),p=new ArrayList<>();List<Long>z=new ArrayList<>();for(int x=0;x<n;x++){s.add(i.readUTF());p.add(i.readUTF());z.add(i.readLong());}Role r=role==1?Role.PRIMARY:role==2?Role.ALTERNATE:Role.NONE;if(r==Role.NONE)return none();return new Workspace(r,Arrays.copyOf(seed,32),Arrays.copyOf(mk,32),s,p,z);}catch(Exception ex){return none();}}
    private byte[] encodeManifest(Role role,List<String>s,List<String>p,List<Long>z,byte[] batch)throws Exception{ByteArrayOutputStream b=new ByteArrayOutputStream();try(DataOutputStream o=new DataOutputStream(b)){o.write(MAN_MAGIC);o.writeByte(role==Role.PRIMARY?1:2);o.writeInt(s.size());for(int i=0;i<s.size();i++){o.writeUTF(s.get(i));o.writeUTF(p.get(i));o.writeLong(z.get(i));}o.write(batch);}byte[] raw=b.toByteArray();if(raw.length>8192)throw new IOException("Workspace manifest exceeds fixed capacity");byte[] out=new byte[8192];System.arraycopy(raw,0,out,0,raw.length);byte[] pad=new byte[8192-raw.length];new SecureRandom().nextBytes(pad);System.arraycopy(pad,0,out,raw.length,pad.length);VaultStorage.wipe(raw);VaultStorage.wipe(pad);return out;}
    private byte[] encryptManifest(byte[] plain,byte[] key)throws Exception{byte[] iv=new byte[16];new SecureRandom().nextBytes(iv);Cipher c=Cipher.getInstance("AES/CTR/NoPadding");c.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(iv));byte[] ct=c.doFinal(plain);byte[] out=concat(iv,ct);VaultStorage.wipe(iv);VaultStorage.wipe(ct);return out;}
    private byte[] decryptManifest(byte[] blob,byte[] key)throws Exception{if(blob.length!=8208)throw new IOException("Invalid manifest size");Cipher c=Cipher.getInstance("AES/CTR/NoPadding");c.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(Arrays.copyOfRange(blob,0,16)));return c.doFinal(blob,16,8192);}
    private byte[] cryptNewEnvelope(byte[] plain,SecretKey key)throws Exception{byte[] iv=new byte[16];new SecureRandom().nextBytes(iv);Cipher c=Cipher.getInstance("AES/CTR/NoPadding");c.init(Cipher.ENCRYPT_MODE,key,new IvParameterSpec(iv));byte[] ct=c.doFinal(plain);byte[] out=concat(iv,ct);VaultStorage.wipe(iv);VaultStorage.wipe(ct);return out;}
    private byte[] cryptEnvelope(byte[] env,SecretKey key,int mode)throws Exception{if(env.length!=96)throw new IOException("Bad envelope size");Cipher c=Cipher.getInstance("AES/CTR/NoPadding");c.init(mode,key,new IvParameterSpec(Arrays.copyOfRange(env,0,16)));return c.doFinal(env,16,80);}
    private byte[] commit(byte[] pepper,byte[] seed,byte[] nonce)throws Exception{Mac m=Mac.getInstance("HmacSHA256");m.init(new SecretKeySpec(pepper,"HmacSHA256"));m.update(COMMIT_DOMAIN);m.update(seed);return m.doFinal(nonce);}
    private byte[] writeSlot(byte[] seed,int idx,String name,Path p,byte[] plain,Consumer<String> logger)throws Exception{byte[] key=VaultStorageV31.deriveSlotKey(seed,idx),fh=KeyCommittingAead.hashFilename(p);try{KeyCommittingAead.SealedSlot sealed=KeyCommittingAead.encryptSlot(key,idx,fh,plain);EncryptedKeyStore.atomicWriteHardened(vaultDir.resolve(name),sealed.envelope(),logger);return sealed.keyCommitment();}finally{VaultStorage.wipe(key);VaultStorage.wipe(fh);}}
    private byte[] readSlot(byte[] seed,int idx,String name,Path p)throws Exception{byte[] env=Files.readAllBytes(vaultDir.resolve(name)),key=VaultStorageV31.deriveSlotKey(seed,idx),fh=KeyCommittingAead.hashFilename(p);try{return KeyCommittingAead.decryptSlot(key,idx,fh,env);}finally{VaultStorage.wipe(env);VaultStorage.wipe(key);VaultStorage.wipe(fh);}}
    private static Workspace none(){return new Workspace(Role.NONE,new byte[32],null,List.of(),List.of(),List.of());}
    private static void put(Header h,boolean first,Bundle b){if(first){h.envelopeA=b.env;h.commitA=b.commit;h.manifestA=b.manifest;}else{h.envelopeB=b.env;h.commitB=b.commit;h.manifestB=b.manifest;}}
    private String randomSlot(){byte[] r=new byte[8];new SecureRandom().nextBytes(r);return "v33_slot_"+HexFormat.of().formatHex(r)+".vault";}
    private static byte[] concat(byte[]a,byte[]b){byte[]c=Arrays.copyOf(a,a.length+b.length);System.arraycopy(b,0,c,a.length,b.length);return c;}
    private static byte[] concat(byte[]a,byte[]b,byte[]c){return concat(concat(a,b),c);}
    private static void writeFixed(DataOutputStream o,byte[]b,int n)throws IOException{if(b.length!=n)throw new IOException("Invalid fixed field length");o.write(b);}
    private static byte[] readFixed(DataInputStream i,int n)throws IOException{byte[]b=new byte[n];i.readFully(b);return b;}
    private static void writeVar(DataOutputStream o,byte[]b)throws IOException{o.writeShort(b.length);o.write(b);}
    private static byte[] readVar(DataInputStream i,int max)throws IOException{int n=i.readUnsignedShort();if(n>max)throw new IOException("Oversized header field");return readFixed(i,n);}
    private static String hex(byte[]b){return HexFormat.of().formatHex(b);}
}