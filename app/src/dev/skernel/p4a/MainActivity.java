package dev.skernel.p4a;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.zip.GZIPInputStream;

/**
 * P4a: prove skernel + guest servicemanager work in untrusted_app domain.
 * Extracts bundled rootfs-p3.tar.gz to filesDir, runs the capability
 * probe, then execs skernel from nativeLibraryDir running p3-test and
 * streams everything to UI + logcat (tag P4A).
 */
public class MainActivity extends Activity {
    private static final String TAG = "P4A";
    private TextView out;
    private ScrollView scroll;
    private volatile boolean running = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        Button run = new Button(this);
        run.setText("Run P4a test again");
        run.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startTest(); }
        });
        root.addView(run);
        scroll = new ScrollView(this);
        out = new TextView(this);
        out.setTextSize(11);
        out.setTypeface(android.graphics.Typeface.MONOSPACE);
        out.setTextIsSelectable(true);
        scroll.addView(out);
        root.addView(scroll);
        setContentView(root);
        startTest();
    }

    private void log(final String line) {
        Log.i(TAG, line);
        runOnUiThread(new Runnable() {
            @Override public void run() {
                out.append(line + "\n");
                scroll.post(new Runnable() {
                    @Override public void run() {
                        scroll.fullScroll(View.FOCUS_DOWN);
                    }
                });
            }
        });
    }

    private void startTest() {
        if (running) { log("P4A already running"); return; }
        running = true;
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    runTest();
                } catch (Throwable t) {
                    log("P4A-RESULT FAIL exception: " + t);
                    Log.e(TAG, "exception", t);
                } finally {
                    running = false;
                }
            }
        }, "p4a").start();
    }

    private String readSmall(File f) {
        try {
            byte[] b = Files.readAllBytes(f.toPath());
            return new String(b, StandardCharsets.UTF_8).trim();
        } catch (Throwable t) {
            return "<unreadable: " + t.getMessage() + ">";
        }
    }

    private void runTest() throws Exception {
        ApplicationInfo ai = getApplicationInfo();
        File files = getFilesDir();
        File rootfs = new File(files, "rootfs");
        log("P4A-STEP start uid=" + Process.myUid() + " pid=" + Process.myPid());
        log("P4A selinux_context=" + readSmall(new File("/proc/self/attr/current")));
        log("P4A nativeLibraryDir=" + ai.nativeLibraryDir);
        log("P4A filesDir=" + files.getAbsolutePath());

        log("P4A-STEP extract rootfs");
        deleteRec(rootfs);
        extractTarGz(getAssets().open("rootfs-p3.tar.gz"), files);
        File p3test = new File(rootfs, "system/bin/p3-test");
        log("P4A extract done p3-test exists=" + p3test.exists());

        File probe = new File(ai.nativeLibraryDir, "libprobe.so");
        log("P4A-STEP probe exec " + probe.getAbsolutePath()
                + " exists=" + probe.exists() + " canExecute=" + probe.canExecute());
        // One syscall per process: a SIGSYS kill (exit 159) or the
        // probe's own SIGSYS handler (exit 42 + trapped syscall nr)
        // isolates exactly which mechanism untrusted_app denies.
        String[] tests = {"hello", "set_robust_list", "rseq", "membarrier",
                "memfd_create", "memfd_exec", "anon_exec", "clone", "clone3",
                "pidfd_open", "pidfd_getfd", "process_vm_readv",
                "process_vm_writev", "prctl_no_new_privs", "seccomp_notify",
                "execve_self"};
        for (String t : tests) {
            int rc = runProcess(new String[]{probe.getAbsolutePath(), t,
                    probe.getAbsolutePath()}, files, 15);
            log("P4A probe test=" + t + " exit=" + rc
                    + (rc == 159 ? " (SIGSYS kill)" : rc == 42 ? " (SIGSYS trapped, see above)" : ""));
        }

        File skernel = new File(ai.nativeLibraryDir, "libskernel.so");
        File logFile = new File(files, "p4a.log");
        log("P4A-STEP skernel exec " + skernel.getAbsolutePath()
                + " exists=" + skernel.exists() + " canExecute=" + skernel.canExecute());
        String[] cmd = new String[]{
                skernel.getAbsolutePath(),
                "--log", logFile.getAbsolutePath(),
                "--timeout", "60",
                rootfs.getAbsolutePath(),
                "/system/bin/sh", "/system/bin/p3-test"};
        StringBuilder captured = new StringBuilder();
        int rc = runProcess(cmd, files, 120, captured);
        log("P4A skernel exit=" + rc);
        String s = captured.toString();
        boolean pass = s.contains("Found 1 services")
                && s.contains("manager:")
                && s.contains("Service manager: found");
        log(pass ? "P4A-RESULT PASS (Found 1 manager in app domain)"
                 : "P4A-RESULT FAIL (see output above; log=" + logFile + ")");
        log("P4A hint: adb logcat -s P4A ; avc denials: adb logcat | grep -i avc");
    }

    private int runProcess(String[] cmd, File cwd, int timeoutSec) throws Exception {
        return runProcess(cmd, cwd, timeoutSec, null);
    }

    private int runProcess(String[] cmd, File cwd, final int timeoutSec,
                           final StringBuilder captured) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(cwd);
        pb.redirectErrorStream(true);
        final java.lang.Process p;
        try {
            p = pb.start();
        } catch (IOException e) {
            log("P4A-EXEC-FAIL " + cmd[0] + ": " + e);
            return -1;
        }
        Thread watchdog = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    Thread.sleep(timeoutSec * 1000L);
                    if (p.isAlive()) {
                        log("P4A watchdog killing process after " + timeoutSec + "s");
                        p.destroyForcibly();
                    }
                } catch (InterruptedException ignored) { }
            }
        });
        watchdog.setDaemon(true);
        watchdog.start();
        BufferedReader br = new BufferedReader(
                new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
        String line;
        while ((line = br.readLine()) != null) {
            log(line);
            if (captured != null) captured.append(line).append('\n');
        }
        int rc = p.waitFor();
        watchdog.interrupt();
        return rc;
    }

    private void deleteRec(File f) throws IOException {
        if (!f.exists() && !Files.isSymbolicLink(f.toPath())) return;
        if (f.isDirectory() && !Files.isSymbolicLink(f.toPath())) {
            File[] kids = f.listFiles();
            if (kids != null) for (File k : kids) deleteRec(k);
        }
        Files.deleteIfExists(f.toPath());
    }

    /** Minimal ustar extractor: regular files, dirs, symlinks. */
    private void extractTarGz(InputStream raw, File destDir) throws IOException {
        GZIPInputStream gz = new GZIPInputStream(raw);
        byte[] header = new byte[512];
        byte[] buf = new byte[65536];
        while (true) {
            int n = readFully(gz, header);
            if (n < 512) break;
            if (header[0] == 0) break; // end blocks
            String name = tarString(header, 0, 100);
            String prefix = tarString(header, 345, 155);
            if (!prefix.isEmpty()) name = prefix + "/" + name;
            long size = tarOctal(header, 124, 12);
            char type = (char) header[156];
            String link = tarString(header, 157, 100);
            File outFile = new File(destDir, name);
            if (!outFile.getCanonicalPath().startsWith(destDir.getCanonicalPath())) {
                throw new IOException("tar path escape: " + name);
            }
            if (type == '5') {
                outFile.mkdirs();
            } else if (type == '2') {
                outFile.getParentFile().mkdirs();
                Files.deleteIfExists(outFile.toPath());
                Files.createSymbolicLink(outFile.toPath(), Paths.get(link));
            } else if (type == '0' || type == 0) {
                outFile.getParentFile().mkdirs();
                try (FileOutputStream fos = new FileOutputStream(outFile)) {
                    long remaining = size;
                    while (remaining > 0) {
                        int r = gz.read(buf, 0, (int) Math.min(buf.length, remaining));
                        if (r < 0) throw new IOException("tar truncated at " + name);
                        fos.write(buf, 0, r);
                        remaining -= r;
                    }
                }
                long mode = tarOctal(header, 100, 8);
                if ((mode & 0111) != 0) outFile.setExecutable(true, false);
            } else {
                log("P4A tar skip type=" + type + " name=" + name);
                skipFully(gz, size);
            }
            long pad = (512 - (size % 512)) % 512;
            if (type != '0' && type != 0) {
                // non-regular entries still carry padded data blocks (size 0 here)
                skipFully(gz, pad);
            } else {
                skipFully(gz, pad);
            }
        }
        gz.close();
    }

    private static int readFully(InputStream in, byte[] b) throws IOException {
        int off = 0;
        while (off < b.length) {
            int r = in.read(b, off, b.length - off);
            if (r < 0) break;
            off += r;
        }
        return off;
    }

    private static void skipFully(InputStream in, long n) throws IOException {
        byte[] tmp = new byte[8192];
        while (n > 0) {
            int r = in.read(tmp, 0, (int) Math.min(tmp.length, n));
            if (r < 0) return;
            n -= r;
        }
    }

    private static String tarString(byte[] h, int off, int len) {
        int end = off;
        while (end < off + len && h[end] != 0) end++;
        return new String(h, off, end - off, StandardCharsets.UTF_8);
    }

    private static long tarOctal(byte[] h, int off, int len) {
        String s = tarString(h, off, len).trim();
        if (s.isEmpty()) return 0;
        return Long.parseLong(s, 8);
    }
}
