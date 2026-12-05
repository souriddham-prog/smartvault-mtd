package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.AEADBadTagException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

/** Isolated v3.3 cryptographic and storage regression checks. */
public final class V33SecuritySelfTest {
    private V33SecuritySelfTest() {}
    public static void main(String[] args)throws Exception{
        testBloom();testStorageAndShares();System.out.println("ALL V3.3.0 SECURITY TESTS: PASS");
    }
    private static void testBloom()throws Exception{
        byte[] pepper=new byte[32],salt=new byte[16],badPepper=new byte[32];VaultStorage.fillRandomBytes(pepper);VaultStorage.fillRandomBytes(salt);VaultStorage.fillRandomBytes(badPepper);char[] pw="StrongPass!33".toCharArray();
        byte[] filter=PepperedBloomFilter.encode(pw,pepper,salt),blob1=PepperedBloomFilter.encrypt(pw,pepper,salt,new java.security.SecureRandom()),blob2=PepperedBloomFilter.encrypt(pw,pepper,salt,new java.security.SecureRandom());
        byte[] plain=PepperedBloomFilter.decrypt(blob1,pepper,salt);check(Arrays.equals(filter,plain),"Bloom round-trip");check(blob1.length==60&&!Arrays.equals(blob1,blob2),"Fresh 60-byte GCM blobs");
        rejects(()->PepperedBloomFilter.decrypt(blob1,badPepper,salt),"wrong pepper");
        byte[] tampered=Arrays.copyOf(blob1,blob1.length);tampered[20]^=1;rejects(()->PepperedBloomFilter.decrypt(tampered,pepper,salt),"ciphertext tamper");
        byte[] wrongSalt=Arrays.copyOf(salt,salt.length);wrongSalt[0]^=1;rejects(()->PepperedBloomFilter.decrypt(blob1,pepper,wrongSalt),"AAD/salt tamper");
        byte[] candidate=PepperedBloomFilter.encode(pw,pepper,salt);check(PepperedBloomFilter.similarity(filter,candidate)==1.0,"Positional Bloom similarity");
        byte[] noisy=PepperedBloomFilter.applyRandomizedResponse(filter,Double.POSITIVE_INFINITY,new java.security.SecureRandom());check(Arrays.equals(filter,noisy),"Infinite-epsilon randomized-response identity");
        for(byte[] b:List.of(pepper,salt,badPepper,pwBytes(pw),filter,blob1,blob2,plain,tampered,wrongSalt,candidate,noisy))VaultStorage.wipe(b);VaultStorage.wipe(pw);
        System.out.println("[PASS] Pepper-bound Bloom AEAD round-trip, tamper/wrong-pepper rejection, randomized nonce, fixed 60-byte encoding, and DP helper.");
    }
    private static void testStorageAndShares()throws Exception{
        Path root=Files.createTempDirectory("sv33-selftest-");
        try{
            Path work=root.resolve("work");Files.createDirectories(work);Path pf=work.resolve("guarded_primary_alpha.txt"),af=work.resolve("guarded_alternate_beta.txt");Files.writeString(pf,"primary fixture content");Files.writeString(af,"alternate fixture content");
            char[] primary="Primary#Password33".toCharArray(),alternate="Alternate#Pass33".toCharArray(),recovery="RecoveryPassphrase33".toCharArray();
            VaultStorageV33 single=new VaultStorageV33(root.resolve("single")),dual=new VaultStorageV33(root.resolve("dual"));
            ShamirThresholdPepper.SplitResult ss=single.armVault(List.of(pf),primary,List.of(),new char[0],recovery,null,null);byte[] sHeader=Files.readAllBytes(single.getHeaderFile());ss.wipeAllShares();
            // Use a separate copy of the input for the dual vault.
            Path pf2=work.resolve("guarded_primary_dual.txt"),af2=work.resolve("guarded_alternate_dual.txt");Files.writeString(pf2,"primary fixture content");Files.writeString(af2,"alternate fixture content");
            ShamirThresholdPepper.SplitResult ds=dual.armVault(List.of(pf2),primary,List.of(af2),alternate,recovery,null,null);byte[] dHeader=Files.readAllBytes(dual.getHeaderFile());
            check(sHeader.length==dHeader.length,"Single/dual header fixed length");String[] forbidden={"guarded_primary_alpha","guarded_primary_dual","guarded_alternate_beta","guarded_alternate_dual"};for(String name:forbidden)check(!contains(sHeader,name.getBytes(StandardCharsets.UTF_8))&&!contains(dHeader,name.getBytes(StandardCharsets.UTF_8)),"No plaintext guarded filename");
            byte[] p=dual.reconstructPepper(dual.loadHeader(),new ShamirThresholdPepper.Share(2,Arrays.copyOf(ds.share2().y(),32)));byte[] bloom=dual.decryptBloom(dual.loadHeader(),p);check(bloom.length==32,"Header Bloom decrypt");
            VaultStorageV33.Header h=dual.loadHeader();VaultStorageV33.Workspace pr=dual.unlock(h,primary,p);check(pr.role()==VaultStorageV33.Role.PRIMARY,"Primary routing");dual.restoreWorkspace(pr);check(Files.readString(pf2).equals("primary fixture content"),"Primary restore");dual.sealWorkspace(pr,true,null);pr.wipe();
            h=dual.loadHeader();VaultStorageV33.Workspace ar=dual.unlock(h,alternate,p);check(ar.role()==VaultStorageV33.Role.ALTERNATE,"Alternate routing");dual.restoreWorkspace(ar);check(Files.readString(af2).equals("alternate fixture content"),"Alternate restore");dual.logAlternate(h,ar.seed());check(Files.readString(dual.getAuditLogFile()).contains("COERCION_ACCESS"),"Alternate audit");ar.wipe();
            VaultStorageV33.Workspace wrong=dual.unlock(h,"not-the-password".toCharArray(),p);check(!wrong.matched(),"Offline honey fallback");List<Path> decoys=dual.materializeHoney(h,wrong.seed(),"AUTOMATED_CRACKER","guess".toCharArray());check(!decoys.isEmpty(),"Fallback artifact materialization");wrong.wipe();
            byte[] key=EncryptedKeyStore.loadDecryptedKey(dual.getOwnerKeyFile(),recovery);check(key.length>0,".svkey recovery");VaultStorage.wipe(key);
            byte[] kbf=PepperedBloomFilter.hkdf(p,h.salt,"SV33-BLOOM-KEY".getBytes(StandardCharsets.US_ASCII));byte[] raw=Files.readAllBytes(dual.getHeaderFile());check(!contains(raw,kbf)&&!contains(raw,bloom),"No plaintext K_BF or Bloom bits in header");
            testSharePairs(ds,p);
            for(byte[] b:List.of(p,bloom,kbf,raw,sHeader,dHeader))VaultStorage.wipe(b);VaultStorage.wipe(primary);VaultStorage.wipe(alternate);VaultStorage.wipe(recovery);ds.wipeAllShares();
            System.out.println("[PASS] v3.3 fixed header, no plaintext Bloom key/filter or filenames, dual-workspace routing, audit, fallback, and .svkey recovery.");
            System.out.println("[PASS] Single and dual headers both serialize to "+sHeader.length+" bytes.");
        }finally{deleteTree(root);}
    }
    private static void testSharePairs(ShamirThresholdPepper.SplitResult split,byte[] expected)throws Exception{byte[] commitment=split.pepperSha3_256();ShamirThresholdPepper.Share a=split.share1(),b=split.share2(),c=split.share3();for(ShamirThresholdPepper.Share[] pair:List.of(new ShamirThresholdPepper.Share[]{a,b},new ShamirThresholdPepper.Share[]{a,c},new ShamirThresholdPepper.Share[]{b,c})){byte[] got=ShamirThresholdPepper.reconstruct(pair[0],pair[1],commitment);check(Arrays.equals(got,expected),"Shamir share pair");VaultStorage.wipe(got);}VaultStorage.wipe(commitment);}
    @FunctionalInterface private interface Checked{void run()throws Exception;}
    private static void rejects(Checked c,String label)throws Exception{try{c.run();throw new AssertionError("Accepted "+label);}catch(AEADBadTagException expected){} }
    private static void check(boolean ok,String label){if(!ok)throw new AssertionError(label);}
    private static byte[] pwBytes(char[] pw){return new String(pw).getBytes(StandardCharsets.UTF_8);}
    private static boolean contains(byte[] haystack,byte[] needle){outer:for(int i=0;i+needle.length<=haystack.length;i++){for(int j=0;j<needle.length;j++)if(haystack[i+j]!=needle[j])continue outer;return true;}return false;}
    private static void deleteTree(Path root){if(root==null||!Files.exists(root))return;try(Stream<Path>s=Files.walk(root)){s.sorted(java.util.Comparator.reverseOrder()).forEach(p->{try{Files.deleteIfExists(p);}catch(Exception ignored){}});}catch(Exception ignored){}}
}