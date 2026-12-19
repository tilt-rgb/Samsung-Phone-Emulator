package dev.skernel;
import java.io.*;
public class Hello {
    public static void main(String[] args) throws Exception {
        String msg = "P7-HELLO from guest ART java.version=" + System.getProperty("java.version")
            + " os=" + System.getProperty("os.name") + "/" + System.getProperty("os.arch");
        long s=0; for(int i=1;i<=100000;i++) s+=i;
        msg += " sum=" + s + "\nP7-JAVA PASS\n";
        System.out.println(msg);
        System.err.println(msg);
        FileWriter w = new FileWriter("/data/p7-hello.txt");
        w.write(msg); w.close();
    }
}
