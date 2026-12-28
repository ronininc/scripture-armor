package org.ronininc.security;
import java.io.*;
import java.nio.ByteBuffer;
import java.util.Arrays;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.util.*;
/** Package-private. Raw private identity encoding is only used inside encrypted local storage. */
final class IdentityKeyCodec {
    private static final byte[] MAGIC={'R','P','I',1};
    private IdentityKeyCodec(){}
    static byte[] encode(ArmorV4.Identity i)throws IOException {
        i.publicIdentity(); // assert open
        byte[] x=i.seal.getEncoded(),ed=i.sign.getEncoded(),
            k=PrivateKeyInfoFactory.createPrivateKeyInfo(i.kem).getEncoded("DER"),
            d=PrivateKeyInfoFactory.createPrivateKeyInfo(i.dsa).getEncoded("DER");
        try {
            if(x.length!=32||ed.length!=32||k.length>8192||d.length>8192)throw new IOException("identity limits");
            return ByteBuffer.allocate(4+32+32+4+k.length+4+d.length).put(MAGIC).put(x).put(ed).putInt(k.length).put(k).putInt(d.length).put(d).array();
        }finally{Arrays.fill(x,(byte)0);Arrays.fill(ed,(byte)0);Arrays.fill(k,(byte)0);Arrays.fill(d,(byte)0);}
    }
    static ArmorV4.Identity decode(byte[] record)throws IOException {
        if(record.length<76||record.length>16460)throw new IOException("invalid identity record size");
        ByteBuffer in=ByteBuffer.wrap(record);byte[] marker=new byte[4],x=new byte[32],ed=new byte[32],k=null,d=null;
        try{
            in.get(marker);if(!Arrays.equals(marker,MAGIC))throw new IOException("identity version refused");
            in.get(x);in.get(ed);int nk=in.getInt();if(nk<1||nk>8192||in.remaining()<nk+4)throw new IOException("identity KEM length");
            k=new byte[nk];in.get(k);int nd=in.getInt();if(nd<1||nd>8192||in.remaining()!=nd)throw new IOException("identity DSA length");
            d=new byte[nd];in.get(d);
            return new ArmorV4.Identity(new X25519PrivateKeyParameters(x),new Ed25519PrivateKeyParameters(ed),
                (MLKEMPrivateKeyParameters)PrivateKeyFactory.createKey(k),(MLDSAPrivateKeyParameters)PrivateKeyFactory.createKey(d));
        }catch(RuntimeException e){throw new IOException("invalid identity record",e);}
        finally{Arrays.fill(x,(byte)0);Arrays.fill(ed,(byte)0);if(k!=null)Arrays.fill(k,(byte)0);if(d!=null)Arrays.fill(d,(byte)0);}
    }
}
