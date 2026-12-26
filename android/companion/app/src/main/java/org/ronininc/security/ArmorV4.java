package org.ronininc.security;

import com.fasterxml.jackson.core.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.kems.*;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.*;
import org.bouncycastle.crypto.util.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;

/**
 * Strict, bounded, independent application of the published Scripture Armor v4
 * file envelope format. BC 1.87 implements the primitives; this class is only
 * framing, policy checks and key orchestration. It is NOT a vault, network
 * protocol, registry, owner approval, scanner or authorization service.
 */
public final class ArmorV4 {
    public static final int MAX_PLAINTEXT = 1024*1024;
    private static final int MAX_ENVELOPE_CHARS = MAX_PLAINTEXT*3 + 32768;
    private static final int MAX_FRAME = 16384;
    static final String[] FIELDS={"v","canary","created","expiry","commit","sender_sign_fp","sender_sign_pub",
        "sender_mldsa_fp","sender_mldsa_pub","recipient_seal_fp","recipient_kem_fp","armor_seed","eph_pub",
        "kem_alg","kem_ct","key_nonce","key_ct","file_nonce","scan_verdict","scan_digest","scan_report",
        "scan_override","armor_tier"};
    private static final JsonFactory JSON=JsonFactory.builder()
        .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
        .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(4).maxStringLength(MAX_FRAME).maxNumberLength(7).build()).build();

    public static final class PublicIdentity {
        final byte[] sealRaw, signRaw, kemDer, dsaDer;
        final X25519PublicKeyParameters seal;
        final Ed25519PublicKeyParameters sign;
        final MLKEMPublicKeyParameters kem;
        final MLDSAPublicKeyParameters dsa;
        public PublicIdentity(byte[] sealRaw,byte[] signRaw,byte[] kemDer,byte[] dsaDer) throws IOException {
            require(sealRaw.length==32&&signRaw.length==32&&kemDer.length<=2048&&dsaDer.length<=4096,"bad public identity");
            this.sealRaw=sealRaw.clone();this.signRaw=signRaw.clone();this.kemDer=kemDer.clone();this.dsaDer=dsaDer.clone();
            seal=new X25519PublicKeyParameters(sealRaw);sign=new Ed25519PublicKeyParameters(signRaw);
            AsymmetricKeyParameter k=PublicKeyFactory.createKey(kemDer), d=PublicKeyFactory.createKey(dsaDer);
            require(k instanceof MLKEMPublicKeyParameters && ((MLKEMPublicKeyParameters)k).getParameters()==MLKEMParameters.ml_kem_768,"need ML-KEM-768");
            require(d instanceof MLDSAPublicKeyParameters && ((MLDSAPublicKeyParameters)d).getParameters()==MLDSAParameters.ml_dsa_65,"need ML-DSA-65");
            kem=(MLKEMPublicKeyParameters)k;dsa=(MLDSAPublicKeyParameters)d;
            require(eq(kemDer,der(kem))&&eq(dsaDer,der(dsa)),"noncanonical public DER");
        }
        public String sealingFingerprint(){return hex(hash(sealRaw));}
        public String signingFingerprint(){return hex(hash(signRaw));}
        public String kemFingerprint(){return hex(hash(kemDer));}
        public String pqSigningFingerprint(){return hex(hash(dsaDer));}
        public byte[] sealingPublic(){return sealRaw.clone();}
        public byte[] signingPublic(){return signRaw.clone();}
        public byte[] kemPublicDer(){return kemDer.clone();}
        public byte[] pqSigningPublicDer(){return dsaDer.clone();}
        /** Standard public identity block. It contains no private key. Sharing is an explicit owner decision. */
        public String publicBlock(String label) {
            require(label!=null&&!label.isEmpty()&&label.length()<=128,"invalid label");
            Map<String,Object> f=new LinkedHashMap<>();f.put("v",1L);f.put("seal_pub",url(sealRaw));f.put("sign_pub",url(signRaw));f.put("label",label);f.put("kem_pub",b64(kemDer));f.put("mldsa_pub",b64(dsaDer));
            return b64(utf(json(f)));
        }
        /** Parsing is NOT trust; owner must independently compare all fingerprints before pinning. */
        public static PublicIdentity parsePublicBlock(String block)throws IOException {
            byte[] raw=b64d(block,8192);
            String json=new String(raw,StandardCharsets.UTF_8);require(eq(raw,utf(json)),"invalid UTF-8");
            Map<String,Object> f=parseMap(json);
            require(f.keySet().equals(new HashSet<>(Arrays.asList("v","seal_pub","sign_pub","label","kem_pub","mldsa_pub")))&&Long.valueOf(1).equals(f.get("v")),"need full v4-capable public identity block");
            require(s(f,"label").length()<=128&&!s(f,"label").isEmpty(),"invalid label");
            return new PublicIdentity(x64(s(f,"seal_pub"),32),x64(s(f,"sign_pub"),32),b64d(s(f,"kem_pub"),2048),b64d(s(f,"mldsa_pub"),4096));
        }
    }
    public static final class Identity implements AutoCloseable {
        final X25519PrivateKeyParameters seal;
        final Ed25519PrivateKeyParameters sign;
        final MLKEMPrivateKeyParameters kem;
        final MLDSAPrivateKeyParameters dsa;
        final PublicIdentity pub;
        private boolean closed;
        Identity(X25519PrivateKeyParameters seal,Ed25519PrivateKeyParameters sign,
            MLKEMPrivateKeyParameters kem,MLDSAPrivateKeyParameters dsa) throws IOException {
            require(kem.getParameters()==MLKEMParameters.ml_kem_768&&dsa.getParameters()==MLDSAParameters.ml_dsa_65,"wrong PQ parameter set");
            this.seal=seal;this.sign=sign;this.kem=kem;this.dsa=dsa;
            this.pub=new PublicIdentity(seal.generatePublicKey().getEncoded(), sign.generatePublicKey().getEncoded(),
                der(kem.getPublicKeyParameters()),der(dsa.getPublicKeyParameters()));
        }
        /** In-memory only; no persistence, enrollment, or production key creation implied. */
        public static Identity generate(SecureRandom random) throws IOException {
            MLKEMKeyPairGenerator kg=new MLKEMKeyPairGenerator();kg.init(new MLKEMKeyGenerationParameters(random,MLKEMParameters.ml_kem_768));
            MLDSAKeyPairGenerator dg=new MLDSAKeyPairGenerator();dg.init(new MLDSAKeyGenerationParameters(random,MLDSAParameters.ml_dsa_65));
            return new Identity(new X25519PrivateKeyParameters(random),new Ed25519PrivateKeyParameters(random),
                (MLKEMPrivateKeyParameters)kg.generateKeyPair().getPrivate(),(MLDSAPrivateKeyParameters)dg.generateKeyPair().getPrivate());
        }
        public PublicIdentity publicIdentity(){live();return pub;}
        private void live(){require(!closed,"identity closed");}
        @Override public void close(){if(!closed){closed=true;kem.destroy();dsa.destroy();}}
    }

    /** Caller must pin recipient public identity through independently verified owner-approved enrollment. */
    public static String seal(byte[] plaintext, Identity sender, PublicIdentity recipient, Instant expiry, SecureRandom random) throws Exception {
        sender.live();
        require(plaintext.length<=MAX_PLAINTEXT,"bounded plaintext exceeded");
        Instant created=Instant.now();
        require(expiry==null||expiry.isAfter(created),"expiry must be after creation");
        byte[] fileKey=rand(random,32), fileNonce=rand(random,12), keyNonce=rand(random,12), seed=rand(random,16);
        byte[] xs=null,ks=null,wk=null;SecretWithEncapsulation encapsulated=null;
        try {
            X25519PrivateKeyParameters ep=new X25519PrivateKeyParameters(random);
            byte[] epRaw=ep.generatePublicKey().getEncoded();xs=agree(ep,recipient.seal);
            encapsulated=new MLKEMGenerator(random).generateEncapsulated(recipient.kem);
            ks=encapsulated.getSecret();byte[] kemCt=encapsulated.getEncapsulation();
            require(ks.length==32&&kemCt.length==1088,"ML-KEM sizes");
            wk=wrapKey(xs,ks,epRaw,kemCt);
            Map<String,Object> f=new LinkedHashMap<>();
            f.put("v",4L);f.put("canary",UUID.randomUUID().toString());f.put("created",created.toString());f.put("expiry",expiry==null?null:expiry.toString());
            f.put("commit",commit(fileKey,plaintext));
            f.put("sender_sign_fp",sender.pub.signingFingerprint());f.put("sender_sign_pub",url(sender.pub.signRaw));
            f.put("sender_mldsa_fp",sender.pub.pqSigningFingerprint());f.put("sender_mldsa_pub",b64(sender.pub.dsaDer));
            f.put("recipient_seal_fp",recipient.sealingFingerprint());f.put("recipient_kem_fp",recipient.kemFingerprint());
            f.put("armor_seed",b64(seed));f.put("eph_pub",url(epRaw));f.put("kem_alg","ML-KEM-768");f.put("kem_ct",b64(kemCt));
            f.put("key_nonce",b64(keyNonce));f.put("key_ct",b64(aead(true,wk,keyNonce,fileKey)));f.put("file_nonce",b64(fileNonce));
            // This module never claims a scan or grants an override.
            f.put("scan_verdict",null);f.put("scan_digest",null);f.put("scan_report",null);f.put("scan_override",null);f.put("armor_tier",null);
            String body=encode(aead(true,fileKey,fileNonce,plaintext),seed);
            byte[] signatureInput=signData(f,body);
            Ed25519Signer sig=new Ed25519Signer();sig.init(true,sender.sign);sig.update(signatureInput,0,signatureInput.length);
            MLDSASigner pq=new MLDSASigner();pq.init(true,new ParametersWithRandom(sender.dsa,random));pq.update(signatureInput,0,signatureInput.length);
            f.put("sig",b64(sig.generateSignature()));f.put("sig_pq",b64(pq.generateSignature()));
            return "SCRIPTURE-ARMOR v4\n"+json(f)+"\n"+body+"\n";
        } finally {
            wipe(fileKey);wipe(xs);wipe(ks);wipe(wk);if(encapsulated!=null)encapsulated.destroy();
        }
    }

    /** Only authenticated/pin-verified metadata is passed to this hook. */
    public interface OpenAuthorization {
        boolean allow(VerifiedHeader header);
    }
    public static final class VerifiedHeader {
        public final String canary, senderSigningFingerprint, senderPqSigningFingerprint,
            recipientSealingFingerprint, recipientKemFingerprint, commitment, scanVerdict, scanDigest, scanReport;
        public final Instant created, expiry;
        VerifiedHeader(Map<String,Object> f, Instant created, Instant expiry) {
            this.canary=s(f,"canary");this.senderSigningFingerprint=s(f,"sender_sign_fp");
            this.senderPqSigningFingerprint=s(f,"sender_mldsa_fp");this.recipientSealingFingerprint=s(f,"recipient_seal_fp");
            this.recipientKemFingerprint=s(f,"recipient_kem_fp");this.commitment=s(f,"commit");
            this.scanVerdict=(String)f.get("scan_verdict");this.scanDigest=(String)f.get("scan_digest");
            this.scanReport=(String)f.get("scan_report");this.created=created;this.expiry=expiry;
        }
    }
    /**
     * No plaintext on failure. Caller must provide actual issuance/owner/replay/
     * revocation authorization BEFORE decryption; this module does not supply
     * those policy decisions. A signed scan claim does not itself authorize an
     * operation. Never auto-enroll from an envelope. Pin via external trusted
     * provisioning. Atomically reserve canary in policy before allowing; record
     * success/failure after this call under the same reservation.
     */
    public static byte[] open(String envelope, Identity recipient, PublicIdentity pinnedSender, Instant now, OpenAuthorization auth) throws Exception {
        recipient.live();Objects.requireNonNull(pinnedSender);Objects.requireNonNull(now);Objects.requireNonNull(auth);
        require(envelope.length()<=MAX_ENVELOPE_CHARS,"bounded envelope exceeded");
        int first=envelope.indexOf('\n'),second=envelope.indexOf('\n',first+1);
        require(first==18&&second>first&&second-first-1<=MAX_FRAME&&envelope.substring(0,first).equals("SCRIPTURE-ARMOR v4"),"need exact v4 header/frame");
        Map<String,Object> f=parseMap(envelope.substring(first+1,second));validateFields(f);
        String body=envelope.substring(second+1);
        // Match documented parser's trailing LF handling; implementation's body grammar ignores no other whitespace.
        int end=body.length();while(end>0&&body.charAt(end-1)=='\n')end--;body=body.substring(0,end);
        byte[] senderSign=x64(s(f,"sender_sign_pub"),32),senderPq=b64d(s(f,"sender_mldsa_pub"),4096);
        require(eq(senderSign,pinnedSender.signRaw)&&eq(senderPq,pinnedSender.dsaDer),"untrusted sender key");
        require(s(f,"sender_sign_fp").equals(pinnedSender.signingFingerprint())&&s(f,"sender_mldsa_fp").equals(pinnedSender.pqSigningFingerprint()),"sender fingerprint mismatch");
        require(s(f,"recipient_seal_fp").equals(recipient.pub.sealingFingerprint())&&s(f,"recipient_kem_fp").equals(recipient.pub.kemFingerprint()),"wrong recipient");
        require("ML-KEM-768".equals(s(f,"kem_alg")),"downgrade refused");
        byte[] sigBytes=exact64(s(f,"sig"),64),pqBytes=exact64(s(f,"sig_pq"),3309),signed=signData(f,body);
        Ed25519Signer ed=new Ed25519Signer();ed.init(false,pinnedSender.sign);ed.update(signed,0,signed.length);
        MLDSASigner pq=new MLDSASigner();pq.init(false,pinnedSender.dsa);pq.update(signed,0,signed.length);
        // Always require both; never substitute an advertised key for the pin.
        boolean classical=ed.verifySignature(sigBytes),post=pq.verifySignature(pqBytes);require(classical&&post,"dual signature verification failed");
        Instant created=Instant.parse(s(f,"created"));
        require(!created.isAfter(now.plusSeconds(300)),"future creation timestamp");
        Instant expires=f.get("expiry")==null?null:Instant.parse(s(f,"expiry"));
        require(expires==null||(expires.isAfter(created)&&expires.isAfter(now)),"expired package");
        require(auth.allow(new VerifiedHeader(f,created,expires)),"owner/registry authorization refused");
        byte[] seed=exact64(s(f,"armor_seed"),16),ep=x64(s(f,"eph_pub"),32),kemCt=exact64(s(f,"kem_ct"),1088),
            keyNonce=exact64(s(f,"key_nonce"),12),keyCt=exact64(s(f,"key_ct"),48),fileNonce=exact64(s(f,"file_nonce"),12);
        byte[] xs=null,ks=null,wk=null,fileKey=null,plain=null;
        try {
            xs=agree(recipient.seal,new X25519PublicKeyParameters(ep));
            ks=new MLKEMExtractor(recipient.kem).extractSecret(kemCt);
            wk=wrapKey(xs,ks,ep,kemCt);fileKey=aead(false,wk,keyNonce,keyCt);
            require(fileKey.length==32,"invalid file key");
            plain=aead(false,fileKey,fileNonce,decode(body,seed));
            require(plain.length<=MAX_PLAINTEXT&&MessageDigest.isEqual(unhex(s(f,"commit")),unhex(commit(fileKey,plain))),"content commitment mismatch");
            byte[] result=plain;plain=null;return result;
        } finally {wipe(xs);wipe(ks);wipe(wk);wipe(fileKey);wipe(plain);}
    }

    private static void validateFields(Map<String,Object> f) {
        Set<String> expected=new LinkedHashSet<>(Arrays.asList(FIELDS));expected.add("sig");expected.add("sig_pq");
        require(f.keySet().equals(expected),"missing/unknown frame fields");
        require(Long.valueOf(4).equals(f.get("v")),"downgrade refused");
        for(String k:FIELDS) {
            Object value=f.get(k);
            switch(k) {
                case "v":break;
                case "expiry":case "scan_verdict":case "scan_digest":case "scan_report":
                    require(value==null||value instanceof String,"invalid optional string");break;
                case "armor_tier":require(value==null||value instanceof Long,"invalid tier");break;
                // Critical overrides are outside scope of this minimal importer; refuse rather than discard authorization.
                case "scan_override":require(value==null,"scan override unsupported; use full Armor workflow");break;
                default:require(value instanceof String&&!((String)value).isEmpty(),"invalid required field");
            }
        }
        require(f.get("sig") instanceof String&&f.get("sig_pq") instanceof String,"dual signatures required");
        require(s(f,"commit").matches("[0-9a-f]{64}"),"invalid commitment");
        require(s(f,"canary").matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),"invalid canary");
    }
    static Map<String,Object> parseMap(String input)throws IOException {
        try(JsonParser p=JSON.createParser(input)){
            require(p.nextToken()==JsonToken.START_OBJECT,"expected object");
            Map<String,Object> map=new LinkedHashMap<>();
            while(p.nextToken()!=JsonToken.END_OBJECT){
                require(p.currentToken()==JsonToken.FIELD_NAME,"expected field");
                String k=p.currentName();JsonToken t=p.nextToken();Object v;
                if(t==JsonToken.VALUE_STRING)v=p.getText();
                else if(t==JsonToken.VALUE_NULL)v=null;
                else if(t==JsonToken.VALUE_NUMBER_INT)v=p.getLongValue();
                else throw new IllegalArgumentException("unsupported non-scalar field");
                require(!map.containsKey(k),"duplicate field");map.put(k,v);
            }
            require(p.nextToken()==null,"trailing JSON");return map;
        }
    }
    private static String json(Map<String,Object> map){
        StringBuilder b=new StringBuilder("{");boolean first=true;
        for(Map.Entry<String,Object> e:map.entrySet()){
            if(!first)b.append(',');first=false;quote(b,e.getKey());b.append(':');Object v=e.getValue();
            if(v==null)b.append("null");else if(v instanceof Long)b.append(v);else if(v instanceof String)quote(b,(String)v);else throw new IllegalArgumentException("unsupported JSON value");
        }
        return b.append('}').toString();
    }
    private static void quote(StringBuilder b,String s){
        b.append('"');
        for(int i=0;i<s.length();i++){
            char c=s.charAt(i);
            switch(c){
                case '"':b.append("\\\"");break;case '\\':b.append("\\\\");break;
                case '\b':b.append("\\b");break;case '\f':b.append("\\f");break;case '\n':b.append("\\n");break;case '\r':b.append("\\r");break;case '\t':b.append("\\t");break;
                default:if(c<32)b.append(String.format(Locale.ROOT,"\\u%04x",(int)c));
                    else if(Character.isHighSurrogate(c)){require(i+1<s.length()&&Character.isLowSurrogate(s.charAt(i+1)),"invalid Unicode");b.append(c).append(s.charAt(++i));}
                    else{require(!Character.isLowSurrogate(c),"invalid Unicode");b.append(c);}
            }
        }
        b.append('"');
    }
    private static byte[] signData(Map<String,Object> f,String body){
        Map<String,Object> ordered=new LinkedHashMap<>();for(String k:FIELDS)ordered.put(k,f.get(k));return utf(json(ordered)+"\n"+hex(hash(utf(body))));
    }
    private static String s(Map<String,Object> f,String k){Object v=f.get(k);require(v instanceof String,"missing string");return (String)v;}
    private static byte[] der(AsymmetricKeyParameter key)throws IOException{return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key).getEncoded("DER");}
    private static byte[] agree(X25519PrivateKeyParameters a,X25519PublicKeyParameters b){byte[] out=new byte[32];X25519Agreement x=new X25519Agreement();x.init(a);x.calculateAgreement(b,out,0);return out;}
    private static byte[] wrapKey(byte[] x,byte[] k,byte[] ep,byte[] ct){byte[] ikm=concat(x,k);try{return hkdf(ikm,concat(ep,ct),"scripture-wrap/file-key/v2",32);}finally{wipe(ikm);}}
    private static byte[] hkdf(byte[] ikm,byte[] salt,String info,int n){
        HKDFBytesGenerator h=new HKDFBytesGenerator(new SHA256Digest());h.init(new HKDFParameters(ikm,salt,utf(info)));byte[] out=new byte[n];h.generateBytes(out,0,n);return out;
    }
    private static String commit(byte[] fk,byte[] plain){byte[] key=hkdf(fk,new byte[0],"scripture-armor/commit/v1",32);try{
        org.bouncycastle.crypto.macs.HMac mac=new org.bouncycastle.crypto.macs.HMac(new SHA256Digest());mac.init(new KeyParameter(key));mac.update(plain,0,plain.length);byte[] out=new byte[32];mac.doFinal(out,0);return hex(out);
        }finally{wipe(key);}}
    private static byte[] aead(boolean seal,byte[] key,byte[] nonce,byte[] input)throws InvalidCipherTextException {
        ChaCha20Poly1305 a=new ChaCha20Poly1305();a.init(seal,new AEADParameters(new KeyParameter(key),128,nonce));
        byte[] out=new byte[a.getOutputSize(input.length)];try{int n=a.processBytes(input,0,input.length,out,0);n+=a.doFinal(out,n);require(n==out.length,"unexpected AEAD output");return out;}catch(RuntimeException|InvalidCipherTextException e){wipe(out);throw e;}
    }
    private static int[] alphabet(byte[] seed){
        int[] a=new int[256];for(int i=0;i<128;i++)a[i]=0xe000+i;for(int i=0;i<64;i++){a[128+i]=0x10600+i;a[192+i]=0x12000+i;}
        byte[] stream=hkdf(seed,utf("scripture-armor"),"glyph-perm/v1",4096);int cursor=0;
        for(int i=255;i>0;i--){int n=i+1,limit=65536-(65536%n),v;
            do{require(cursor+2<=stream.length,"permutation exhausted");v=(stream[cursor]&255)*256+(stream[cursor+1]&255);cursor+=2;}while(v>=limit);
            int j=v%n,temp=a[i];a[i]=a[j];a[j]=temp;
        }return a;
    }
    private static String encode(byte[] payload,byte[] seed){int[] a=alphabet(seed);StringBuilder out=new StringBuilder();int i=0;for(byte b:payload){if(i>0&&(i%48)==0)out.append('\n');out.appendCodePoint(a[b&255]);i++;}return out.toString();}
    private static byte[] decode(String body,byte[] seed){
        int[] a=alphabet(seed);Map<Integer,Integer> inverse=new HashMap<>();for(int i=0;i<256;i++)inverse.put(a[i],i);
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        for(int i=0;i<body.length();){int cp=body.codePointAt(i);i+=Character.charCount(cp);if(cp=='\n'||cp=='\r'||cp==' '||cp=='\t')continue;
            Integer v=inverse.get(cp);require(v!=null,"foreign glyph");require(bytes.size()<MAX_PLAINTEXT+16,"payload cap exceeded");bytes.write(v);}
        require(bytes.size()>=16,"missing AEAD tag");return bytes.toByteArray();
    }
    static byte[] utf(String s){return s.getBytes(StandardCharsets.UTF_8);}
    private static byte[] rand(SecureRandom r,int n){byte[] b=new byte[n];r.nextBytes(b);return b;}
    private static byte[] concat(byte[] a,byte[] b){byte[] out=Arrays.copyOf(a,a.length+b.length);System.arraycopy(b,0,out,a.length,b.length);return out;}
    static String b64(byte[] b){return Base64.getEncoder().encodeToString(b);}
    static String url(byte[] b){return Base64.getUrlEncoder().withoutPadding().encodeToString(b);}
    private static byte[] b64d(String s,int max){require(s.length()<=((max+2)/3)*4,"base64 limit");byte[] b=Base64.getDecoder().decode(s);require(b.length<=max&&b64(b).equals(s),"noncanonical base64");return b;}
    private static byte[] exact64(String s,int n){byte[] b=b64d(s,n);require(b.length==n,"bad base64 size");return b;}
    private static byte[] x64(String s,int n){require(s.length()<=((n+2)/3)*4,"base64url limit");byte[] b=Base64.getUrlDecoder().decode(s);require(b.length==n&&url(b).equals(s),"noncanonical base64url");return b;}
    private static byte[] hash(byte[] b){SHA256Digest h=new SHA256Digest();h.update(b,0,b.length);byte[] out=new byte[32];h.doFinal(out,0);return out;}
    private static String hex(byte[] b){return org.bouncycastle.util.encoders.Hex.toHexString(b);}
    private static byte[] unhex(String s){return org.bouncycastle.util.encoders.Hex.decodeStrict(s);}
    private static boolean eq(byte[] a,byte[] b){return MessageDigest.isEqual(a,b);}
    private static void wipe(byte[] b){if(b!=null)Arrays.fill(b,(byte)0);}
    private static void require(boolean p,String m){if(!p)throw new IllegalArgumentException(m);}
}
