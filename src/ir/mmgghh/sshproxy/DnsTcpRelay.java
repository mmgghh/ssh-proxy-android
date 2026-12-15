package ir.mmgghh.sshproxy;

import java.io.*;
import java.util.Arrays;

/** Translates only configured resolver packets from hev's local UDP framing to DNS over TCP. */
final class DnsTcpRelay {
    static final byte[] PRIMARY = {1,1,1,1}, SECONDARY = {1,0,0,1};
    interface Exchange { byte[] query(String host, byte[] request) throws IOException; }
    static void run(InputStream input, OutputStream output, Exchange exchange) throws IOException {
        DataInputStream in = new DataInputStream(input);
        DataOutputStream out = new DataOutputStream(output);
        while (true) {
            int length = in.readUnsignedShort();
            int header = in.readUnsignedByte(), atyp = in.readUnsignedByte();
            if (atyp == 4 && header == 22) {
                byte[] mapped = new byte[16]; in.readFully(mapped);
                for (int i=0;i<10;i++) if (mapped[i]!=0) throw new IOException("UDP unavailable");
                if (mapped[10]!=(byte)255 || mapped[11]!=(byte)255) throw new IOException("UDP unavailable");
                int port = in.readUnsignedShort();
                forward(in,out,exchange,Arrays.copyOfRange(mapped,12,16),port,length,mapped);
            } else if (atyp == 1 && header == 10) {
                byte[] address = new byte[4]; in.readFully(address);
                int port = in.readUnsignedShort();
                forward(in,out,exchange,address,port,length,address);
            } else throw new IOException("UDP unavailable");
        }
    }
    private static void forward(DataInputStream in, DataOutputStream out, Exchange exchange,
        byte[] address, int port, int length, byte[] wireAddress) throws IOException {
        String host = Arrays.equals(address,PRIMARY) ? "1.1.1.1" : Arrays.equals(address,SECONDARY) ? "1.0.0.1" : null;
        if (host == null || port != 53 || length < 12 || length > 4096) throw new IOException("UDP unavailable");
        byte[] request = new byte[length];
        in.readFully(request);
        if ((request[2] & 0x80) != 0) throw new IOException("Invalid query");
        byte[] answer = exchange.query(host,request);
        if (answer.length < 12 || answer.length > 65535 || answer[0] != request[0] || answer[1] != request[1]
            || (answer[2] & 0x80) == 0) throw new IOException("Invalid DNS reply");
        // Preserve the original relay destination and DNS transaction ID.
        out.writeShort(answer.length); out.writeByte(wireAddress.length + 6);
        out.writeByte(wireAddress.length == 4 ? 1 : 4); out.write(wireAddress); out.writeShort(53);
        out.write(answer); out.flush();
    }
}
