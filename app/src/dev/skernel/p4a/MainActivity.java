package dev.skernel.p4a;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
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
    private SurfaceView surface;
    private volatile boolean running = false;
    private volatile int lastFrameSeq = -1;
    private volatile long frameNotBefore = 0;
    private volatile int lastNotifySpam = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        Button run = new Button(this);
        run.setText("Run P4 test again");
        run.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startTest(); }
        });
        root.addView(run);
        // P4b: guest-drawn frame lands here. Supervisor composites
        // queued guest buffers to filesDir/frame.bin; a poller
        // thread blits it to this SurfaceView (software present;
        // AHardwareBuffer zero-copy is P4c).
        surface = new SurfaceView(this);
        root.addView(surface, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 900));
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
        // P7 fix2: fix1 tar lost the rootfs/ prefix and extracted
        // ./system/... straight into filesDir; clear that stale tree.
        for (String stale : new String[]{"system","vendor","product",
                "system_ext","odm","apex","data","dev","proc","sys"})
            deleteRec(new File(files, stale));
        extractTarGz(getAssets().open("rootfs-p5.tar.gz"), files);
        File p3test = new File(rootfs, "system/bin/p3-test");
        log("P4A extract done p3-test exists=" + p3test.exists()
                + " p4-test exists=" + new File(rootfs, "system/bin/p4-test").exists()
                + " p5-test exists=" + new File(rootfs, "system/bin/p5-test").exists()
                + " p6-test exists=" + new File(rootfs, "system/bin/p6-test").exists());
        if (!new File(rootfs, "system/bin/p7-test").exists()
                || !new File(rootfs, "system/build.prop").exists())
            log("P4A-EXTRACT-FAIL rootfs prefix missing in tar");
        log("P4A rootfs-version="
                + readSmall(new File(rootfs,
                        "system/etc/skernel-rootfs-version")));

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
                    probe.getAbsolutePath()}, files, 5);
            log("P4A probe test=" + t + " exit=" + rc
                    + (rc == 159 ? " (SIGSYS kill)" : rc == 42 ? " (SIGSYS trapped, see above)" : ""));
        }

        File skernel = new File(ai.nativeLibraryDir, "libskernel.so");
        File logFile = new File(files, "p4a.log");
        log("P4A-STEP skernel exec " + skernel.getAbsolutePath()
                + " exists=" + skernel.exists() + " canExecute=" + skernel.canExecute());
        File frameFile = new File(files, "frame.bin");
        frameFile.delete();
        startFramePoller(frameFile);
        String[] cmd = new String[]{
                skernel.getAbsolutePath(),
                "--log", logFile.getAbsolutePath(),
                "--timeout", "60",
                "--frame-file", frameFile.getAbsolutePath(),
                rootfs.getAbsolutePath(),
                "/system/bin/sh", "/system/bin/p3-test"};
        StringBuilder captured = new StringBuilder();
        int rc = runProcess(cmd, files, 75, captured);
        log("P4A skernel exit=" + rc);
        String s = captured.toString();
        boolean p3pass = s.contains("Found 1 services")
                && s.contains("manager:")
                && s.contains("Service manager: found")
                && s.contains("BINDER_TEST PASSED");
        log(p3pass ? "P4A-RESULT PASS (Found 1 manager in app domain)"
                 : "P4A-RESULT FAIL (see output above; log=" + logFile + ")");
        // P4b: hwservicemanager claim + first guest-drawn frame.
        File log4 = new File(files, "p4b.log");
        String[] cmd4 = new String[]{
                skernel.getAbsolutePath(),
                "--log", log4.getAbsolutePath(),
                "--timeout", "60",
                "--frame-file", frameFile.getAbsolutePath(),
                rootfs.getAbsolutePath(),
                "/system/bin/sh", "/system/bin/p4-test"};
        StringBuilder captured4 = new StringBuilder();
        int rc4 = runProcess(cmd4, files, 75, captured4);
        log("P4B skernel exit=" + rc4);
        String s4 = captured4.toString();
        boolean p4pass = s4.contains("FRAME-TEST PASS")
                && lastFrameSeq > 0;
        log(p4pass ? "P4B-RESULT PASS (guest frame on SurfaceView, seq="
                        + lastFrameSeq + ")"
                   : "P4B-RESULT FAIL (see output above; log=" + log4
                        + " frameSeq=" + lastFrameSeq + ")");
        // P5a: real guest libgui client + fake gralloc mapper.
        // Pattern is diagonal gradient + white square + magenta
        // border, distinct from frame_test's vertical bars.
        frameNotBefore = System.currentTimeMillis();
        lastFrameSeq = -1; frameFile.delete();
        int seqBefore5 = lastFrameSeq;
        File log5 = new File(files, "p5a.log");
        String[] cmd5 = new String[]{
                skernel.getAbsolutePath(),
                "--log", log5.getAbsolutePath(),
                "--timeout", "60",
                "--frame-file", frameFile.getAbsolutePath(),
                rootfs.getAbsolutePath(),
                "/system/bin/sh", "/system/bin/p5-test"};
        StringBuilder captured5 = new StringBuilder();
        int rc5 = runProcess(cmd5, files, 75, captured5);
        log("P5A skernel exit=" + rc5);
        String s5 = captured5.toString();
        boolean p5pass = s5.contains("LIBGUI-TEST PASS")
                && lastFrameSeq > seqBefore5;
        log(p5pass ? "P5A-RESULT PASS (real libgui frame on SurfaceView, seq="
                        + lastFrameSeq + ")"
                   : "P5A-RESULT FAIL (see output above; log=" + log5
                        + " frameSeq=" + lastFrameSeq + ")");
        printDiagSummary(s5, rc5, log5);
        // P6: real Samsung bootanimation (QMG via BLASTBufferQueue
        // -> supervisor setTransactionState present + release).
        frameNotBefore = System.currentTimeMillis();
        lastFrameSeq = -1; frameFile.delete();
        int seqBefore6 = lastFrameSeq;
        File log6 = new File(files, "p6a.log");
        String[] cmd6 = new String[]{
                skernel.getAbsolutePath(),
                "--log", log6.getAbsolutePath(),
                "--timeout", "60",
                "--frame-file", frameFile.getAbsolutePath(),
                rootfs.getAbsolutePath(),
                "/system/bin/sh", "/system/bin/p6-test"};
        StringBuilder captured6 = new StringBuilder();
        int rc6 = runProcess(cmd6, files, 75, captured6);
        log("P6A skernel exit=" + rc6);
        String s6 = captured6.toString();
        int frames6 = lastFrameSeq > seqBefore6
                ? lastFrameSeq - Math.max(seqBefore6, 0) : 0;
        boolean p6pass = s6.contains("P6-BOOTANIM ALIVE")
                && frames6 >= 10;
        log(p6pass ? "P6A-RESULT PASS (Samsung bootanimation on "
                        + "SurfaceView, frames=" + frames6
                        + " seq=" + lastFrameSeq + ")"
                   : "P6A-RESULT FAIL (see output above; log=" + log6
                        + " frames=" + frames6
                        + " frameSeq=" + lastFrameSeq + ")");
        printDiagSummary(s6, rc6, log6);
        // P7: guest ART + app_process64 smallest proof.
        File log7 = new File(files, "p7.log");
        String[] cmd7 = new String[]{
                skernel.getAbsolutePath(),
                "--log", log7.getAbsolutePath(),
                "--timeout", "240",
                "--frame-file", frameFile.getAbsolutePath(),
                rootfs.getAbsolutePath(),
                "/system/bin/sh", "/system/bin/p7-test"};
        StringBuilder captured7 = new StringBuilder();
        int rc7 = runProcess(cmd7, files, 260, captured7);
        log("P7 skernel exit=" + rc7);
        String s7 = captured7.toString();
        boolean p7pass = s7.contains("P7-JAVA PASS");
        log(p7pass ? "P7-RESULT PASS (guest ART executed Java class)"
                   : "P7-RESULT FAIL (see DIAG below; log=" + log7 + ")");
        printDiagSummary(s7, rc7, log7);
        log("P4A hint: adb logcat -s P4A ; avc denials: adb logcat | grep -i avc");
    }

    /**
     * P5a diagnostic summary: last ~25 relevant lines from the P5 run
     * (libgui checkpoints, mapper entries, fatal/signal/exit) so one
     * screenshot shows how far libgui_test got before a crash, with
     * no adb logcat needed. Notify spam is counted, not shown.
     */
    private void printDiagSummary(String captured, int rc, File logFile) {
        java.util.regex.Pattern pat = java.util.regex.Pattern.compile(
                "CKPT|LIBGUI|gralloc|skernel-mapper|skernel-allocator|fatal|signal|abort|exit="
                        + "|sf: (dequeue|request|connect)"
                        + "|guestlog|passthrough|dlopen|hal-open|hal-path"
                        + "|sku |check exit|rootfs-version|hwservicemanager"
                        + "|transport|waited|could not|missing|killed"
                        + "|hw: |context manager|killed by signal|death-req|BR_DEAD|BR_FAILED|proc-died"
                        + "|BootAnimation|bootanim|qmg|QMG|P6-|P7-|P7 |props |setprop|sf: (virt|txnDump|layerState|bufferData|setTransactionState|frame #|getDynamicDisplayInfo|createSurface|setPowerMode|release|transactionCompleted)|binder: (checkService|getService|registry)|spin",
                java.util.regex.Pattern.CASE_INSENSITIVE);
        // fix4 photo: DIAG tail was startup openat(mapper@*.so)
        // spam; decisive lines (guestlog/passthrough/hal-open)
        // were cut. openat lines only count for vintf/hw paths,
        // which the supervisor now mirrors as hal-open anyway.
        java.util.ArrayList<String> hits = new java.util.ArrayList<String>();
        // Supervisor sf:/guestlog lines go to the --log file, not
        // stdout; merge both sources (stdout checkpoints first,
        // then log-file lines not already seen). fix3 DIAG missed
        // sf dequeue/request for exactly this reason.
        java.util.HashSet<String> seen = new java.util.HashSet<String>();
        for (String line : captured.split("\n")) {
            if (line.contains("skernel: notify #")) continue;
            if (line.contains("openat(") || line.contains("readlinkat(")
                        || line.contains("faccessat(")) continue;
            if (pat.matcher(line).find() && seen.add(line.trim())) {
                hits.add(line.length() > 160
                        ? line.substring(0, 160) + "..." : line);
            }
        }
        try {
            String logText = new String(Files.readAllBytes(
                    logFile.toPath()), StandardCharsets.UTF_8);
            for (String line : logText.split("\n")) {
                String t = line.trim();
                if (t.contains("skernel: notify #")) continue;
                if (t.contains("openat(") || t.contains("readlinkat(")
                        || t.contains("faccessat(")) continue;
                if (pat.matcher(t).find() && seen.add(t)) {
                    hits.add(t.length() > 160
                            ? t.substring(0, 160) + "..." : t);
                }
            }
        } catch (Throwable ignored) {
            // log file unreadable: stdout hits still shown
        }
        // P6 fix2: fix1 photo DIAG tail was startup/hal-open/spin
        // lines; sf: virt + guestlog BootAnimation lines were cut
        // by the plain last-40 slice. Tier-1 lines (SF txns,
        // guestlog, P6 markers, death) always survive; tier-2
        // fills the rest. Chronological order preserved.
        java.util.regex.Pattern tier1 = java.util.regex.Pattern.compile(
                "sf: (virt|reply|createSurface|setTransactionState|txnDump|layerState|bufferData|frame #"
                + "|getDynamicDisplayInfo|setPowerMode|layerState|bufferData"
                + "|release|transactionCompleted|unhandled)"
                + "|guestlog.*BootAnimation|P6-|bootanimation (pid|exit)"
                + "|hal-open.*(qmg|PowerOn|lcd|sec/led)|skernel-(mapper|allocator)"
                + "|fatal|killed|signal|rootfs-version"
                + "|checkService\\(SurfaceFlinger|getService\\(SurfaceFlinger",
                java.util.regex.Pattern.CASE_INSENSITIVE);
        // P6 fix3: guestlog BootAnimation lines (the actual
        // error + doCleanup/kill Call) were crowded out by sf:
        // virt/reply lines in the shared tier-1 quota. Reserve
        // separate quotas: last 14 guestlog, last 26 other tier1.
        java.util.regex.Pattern guestPat = java.util.regex.Pattern.compile(
                "guestlog.*(BootAnimation|dalvikvm|AndroidRuntime|nativeloader|nativebridge|app_process|abilist|RuntimeInit|JNIHelp|ziparchive|SystemServer|SystemServiceManager|Installer|ActivityManager|PackageManager|PowerManager|DisplayManager|Watchdog|boot_progress)|P7-|P7 |P7-ERR|abilist64=",
                java.util.regex.Pattern.CASE_INSENSITIVE);
        java.util.ArrayList<Integer> keep = new java.util.ArrayList<Integer>();
        int t1 = 0, g1 = 0;
        // P6 fix6: txnDump was in tier1 but NOT in the first pat
        // filter, so it never reached hits (fix5 photo identical
        // to fix4, no dump). Reserve explicit quotas so the
        // rootfs version and the last txnDump lines always
        // survive into the final DIAG block.
        java.util.regex.Pattern dumpPat = java.util.regex.Pattern.compile(
                "sf: txnDump", java.util.regex.Pattern.CASE_INSENSITIVE);
        int d1 = 0;
        for (int i = hits.size() - 1; i >= 0 && d1 < 8; i--) {
            if (dumpPat.matcher(hits.get(i)).find()) { keep.add(i); d1++; }
        }
        for (int i = hits.size() - 1; i >= 0; i--) {
            if (hits.get(i).contains("rootfs-version")) {
                if (!keep.contains(i)) keep.add(i);
                break;
            }
        }
        for (int i = hits.size() - 1; i >= 0 && g1 < 30; i--) {
            if (!keep.contains(i) && guestPat.matcher(hits.get(i)).find()) {
                keep.add(i); g1++;
            }
        }
        for (int i = hits.size() - 1; i >= 0 && t1 < 20; i--) {
            if (!keep.contains(i) && tier1.matcher(hits.get(i)).find()) {
                keep.add(i); t1++;
            }
        }
        int t2 = 0;
        for (int i = hits.size() - 1; i >= 0 && t2 < 6; i--) {
            if (!keep.contains(i)) { keep.add(i); t2++; }
        }
        java.util.Collections.sort(keep);
        log("==== DIAG (skernel exit=" + rc + ", notify spam filtered="
                + lastNotifySpam + ", showing " + keep.size()
                + "/" + hits.size() + " relevant lines, tier1=" + t1
                + ") ====");
        for (int i : keep) log("DIAG " + hits.get(i));
        log("==== DIAG END (screenshot this block) ====");
    }

    /** Poll supervisor frame file (SKFR header + RGBA) and blit. */
    private void startFramePoller(final File frameFile) {
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                Paint paint = new Paint();
                paint.setFilterBitmap(true);
                while (true) {
                    try {
                        Thread.sleep(33);
                        if (!frameFile.exists()
                                || frameFile.lastModified() < frameNotBefore) continue;
                        byte[] d = Files.readAllBytes(frameFile.toPath());
                        if (d.length < 20) continue;
                        java.nio.ByteBuffer bb =
                                java.nio.ByteBuffer.wrap(d)
                                        .order(java.nio.ByteOrder.LITTLE_ENDIAN);
                        int magic = bb.getInt(0);
                        int w = bb.getInt(4), h = bb.getInt(8);
                        int seq = bb.getInt(16);
                        if (magic != 0x534b4652 || w <= 0 || h <= 0
                                || w > 4096 || h > 4096
                                || d.length < 20 + w * h * 4
                                || seq == lastFrameSeq) continue;
                        int[] px = new int[w * h];
                        for (int i = 0; i < px.length; i++) {
                            int v = bb.getInt(20 + i * 4); // ABGR
                            px[i] = (v & 0xff00ff00)
                                    | ((v & 0xff) << 16)
                                    | ((v >> 16) & 0xff); // -> ARGB
                        }
                        Bitmap bmp = Bitmap.createBitmap(px, w, h,
                                Bitmap.Config.ARGB_8888);
                        SurfaceHolder holder = surface.getHolder();
                        Canvas c = holder.lockCanvas();
                        if (c == null) continue;
                        try {
                            c.drawColor(0xff000000);
                            int cw = c.getWidth(), ch = c.getHeight();
                            float scale = Math.min((float) cw / w,
                                                   (float) ch / h);
                            int dw = (int) (w * scale);
                            int dh = (int) (h * scale);
                            Rect dst = new Rect((cw - dw) / 2,
                                    (ch - dh) / 2, (cw + dw) / 2,
                                    (ch + dh) / 2);
                            c.drawBitmap(bmp, null, dst, paint);
                        } finally {
                            holder.unlockCanvasAndPost(c);
                        }
                        if (lastFrameSeq < 0)
                            log("P4B first guest frame seq=" + seq
                                    + " " + w + "x" + h);
                        lastFrameSeq = seq;
                    } catch (Throwable ignored) {
                        // partial write / surface not ready: retry
                    }
                }
            }
        }, "frame-poller");
        t.setDaemon(true);
        t.start();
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
        int notifySpam = 0;
        while ((line = br.readLine()) != null) {
            if (captured != null) captured.append(line).append('\n');
            // Supervisor seccomp-notify spam: count, don't display
            // (full output still captured above for pass checks/diag).
            if (line.contains("skernel: notify #")) { notifySpam++; continue; }
            log(line);
        }
        lastNotifySpam = notifySpam;
        if (notifySpam > 0)
            log("P4A filtered " + notifySpam + " skernel notify lines");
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
            } else if (type == '1') {
                // P7: ART libs hardlinked into system/lib64
                outFile.getParentFile().mkdirs();
                File target = new File(destDir, link);
                Files.deleteIfExists(outFile.toPath());
                try {
                    Files.createLink(outFile.toPath(), target.toPath());
                } catch (Throwable e) {
                    Files.copy(target.toPath(), outFile.toPath());
                }
                outFile.setExecutable(true, false);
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
