package lk.thiwak.fya;

import android.app.ActivityManager;
import android.content.ContentResolver;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Debug;
import android.provider.Settings;
import android.util.Log;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileFilter;
import java.io.FilenameFilter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * Generic, version-resilient integrity/root/debug hardening applied in every
 * package listed in {@link Scope}. It covers the common detection primitives
 * used by MyDialog, WOW, ViU+/Dialog Play, Sri Lankan banking/payment apps and
 * ISP apps (file probes, shell commands, package lookups, RootBeer, settings
 * and debugger state) without depending on target-specific obfuscated class names.
 */
public class Hardening {
    private static final String TAG = "fya:Hardening";

    private static final String[] HIDDEN_SETTINGS_KEYS = {
            "adb_enabled",
            "adb_wifi_enabled",
            "development_settings_enabled",
            "mock_location",
            "install_non_market_apps"
    };

    private static final Set<String> HIDDEN_PATHS = new HashSet<>(Arrays.asList(
            "/system/bin/su",
            "/system/xbin/su",
            "/system/sbin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/system/bin/.ext",
            "/system/bin/.ext/.su",
            "/system/xbin/mu",
            "/system/xbin/busybox",
            "/sbin/su",
            "/su/bin/su",
            "/su/bin",
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/data/local/tmp/frida",
            "/data/local/tmp/frida-server",
            "/data/local/tmp/re.frida.server",
            "/data/local/tmp/linjector",
            "/cache/su",
            "/data/su",
            "/dev/su",
            "/system/app/superuser.apk",
            "/system/app/magiskmanager",
            "/system/etc/init.d/99supersudaemon",
            "/system/etc/init.d/magisk",
            "/system/recovery-from-boot.p",
            "/system/recovery-resource.dat",
            "/system/bin/app_process32_xposed",
            "/system/bin/app_process64_xposed",
            "/system/usr/we-need-root",
            "/data/adb/magisk.db",
            "/data/adb/magisk_simple",
            "/data/adb/ksu",
            "/data/adb/ap",
            "/data/adb/apatch",
            "/dev/com.koushikdutta.superuser.daemon",
            "/dev/socket/magisk",
            "/system/bin/magisk",
            "/system/xbin/magisk",
            "/system/bin/ksud",
            "/system/xbin/ksud",
            "/system/bin/apd",
            "/system/bin/frida-server",
            "/system/xbin/frida-server",
            "/sdcard/frida-server",
            "/sdcard/frida",
            "/debug_ramdisk/su",
            "/debug_ramdisk/.magisk",
            "/system/lib/libc_malloc_debug_qemu.so",
            "/system/bin/qemu-props",
            "/dev/socket/qemud",
            "/dev/qemu_pipe",
            "/sys/qemu_trace"
    ));

    private static final String[] HIDDEN_PATH_PREFIXES = {
            "/data/adb/magisk",
            "/data/adb/modules",
            "/data/adb/lspd",
            "/data/adb/service.d",
            "/data/adb/post-fs-data.d",
            "/data/adb/ksu",
            "/data/adb/ap",
            "/data/adb/apatch",
            "/sbin/.magisk",
            "/cache/.magisk",
            "/debug_ramdisk/.magisk",
            "/system/app/magiskmanager",
            "/dev/com.koushikdutta.superuser.daemon"
    };

    private static final String[] HIDDEN_PACKAGE_KEYWORDS = {
            "magisk", "supersu", "superuser", "rootcloak", "appquarantine",
            "hidemyroot", "hideroot", "lsposed", "edxposed", "xposed",
            "substrate", "frida", "luckypatcher", "lackypatch", "kingroot",
            "framaroot", "temproot", "saurik", "topjohnwu", "chainfire",
            "noshufou", "yellowes", "koushikdutta", "ramdroid", "devadvance",
            "amphoras", "dimonvideo", "chelpus", "zachspong", "huskydg",
            "kernelsu", "apatch", "kingo", "oneclickroot", "rootgenius",
            "rootmaster", "baiduroot", "360root", "vroot", "xmodgames",
            "gameguardian", "proxydroid", "postern", "httpcanary", "fiddler",
            "mitmproxy", "burp", "ssltrustkiller", "justtrustme",
            "sslkillswitch", "trustmealready"
    };

    private static final String[] HIDDEN_PROCESS_KEYWORDS = {
            "frida", "magisk", "lsposed", "xposed", "supersu", "superuser",
            "rootcloak", "linjector", "kingroot", "re.frida", "pool-frida",
            "gum-js-loop", "gmain", "ksud", "magiskd", "zygiskd"
    };

    private static final Map<String, String> SPOOFED_PROPS = new HashMap<>();
    static {
        SPOOFED_PROPS.put("ro.debuggable", "0");
        SPOOFED_PROPS.put("ro.secure", "1");
        SPOOFED_PROPS.put("ro.build.tags", "release-keys");
        SPOOFED_PROPS.put("ro.build.type", "user");
        SPOOFED_PROPS.put("service.adb.tcp.port", "-1");
    }

    private final String targetPackage;

    public Hardening(String targetPackage) {
        this.targetPackage = targetPackage;
    }

    public void apply(final ClassLoader cl) {
        try {
            XposedBridge.log(TAG + ": applying generic hardening for " + targetPackage);
            hookFileChecks();
            hookProcessExecution();
            hookSocketChecks();
            hookPackageQueries(cl);
            hookRootBeer(cl);
            hookSystemAndSettings(cl);
            hookDebugChecks(cl);
            hookActivityManager(cl);
            hookInstallerSpoof(cl);
            spoofBuildFields();
        } catch (Throwable t) {
            Log.e(TAG, "Hardening failed on " + targetPackage, t);
        }
    }

    // ------------------------------------------------------------------------------------
    // Root / Frida file probes
    // ------------------------------------------------------------------------------------

    private void hookFileChecks() {
        XC_MethodHook fileProbeHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                Object thiz = param.thisObject;
                if (thiz instanceof File) {
                    try {
                        if (isHiddenPath(((File) thiz).getPath())) {
                            param.setResult(false);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        };

        for (String method : new String[]{"exists", "isFile", "isDirectory", "canRead", "canExecute"}) {
            hookIfExists(File.class, method, new Class<?>[0], fileProbeHook);
        }

        hookIfExists(File.class, "length", new Class<?>[0], new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                Object thiz = param.thisObject;
                if (thiz instanceof File) {
                    try {
                        if (isHiddenPath(((File) thiz).getPath())) {
                            param.setResult(0L);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        });

        XC_MethodHook listFilesHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                Object result = param.getResult();
                if (!(result instanceof File[])) return;
                File[] files = (File[]) result;
                if (files.length == 0) return;

                List<File> kept = new ArrayList<>();
                boolean changed = false;
                for (File f : files) {
                    if (f != null && isHiddenFileName(f.getName())) {
                        changed = true;
                        continue;
                    }
                    kept.add(f);
                }
                if (changed) {
                    param.setResult(kept.toArray(new File[0]));
                }
            }
        };

        hookIfExists(File.class, "listFiles", new Class<?>[0], listFilesHook);
        hookIfExists(File.class, "listFiles", new Class<?>[]{FilenameFilter.class}, listFilesHook);
        hookIfExists(File.class, "listFiles", new Class<?>[]{FileFilter.class}, listFilesHook);
    }

    private static boolean isHiddenFileName(String name) {
        if (name == null) return false;
        String n = name.toLowerCase(Locale.US);
        return n.contains("frida")
                || n.contains("linjector")
                || n.contains("magisk")
                || n.contains("superuser")
                || n.contains("supersu")
                || n.contains("ksu")
                || n.contains("apatch")
                || n.contains("xposed")
                || n.contains("lsposed")
                || n.contains("substrate");
    }

    private static boolean isHiddenPath(String path) {
        if (path == null || path.isEmpty()) return false;

        String p = path.replace('\\', '/');
        while (p.length() > 1 && p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        String lower = p.toLowerCase(Locale.US);

        if (HIDDEN_PATHS.contains(lower)) return true;

        for (String prefix : HIDDEN_PATH_PREFIXES) {
            if (lower.equals(prefix) || lower.startsWith(prefix + "/")) return true;
        }

        int slash = lower.lastIndexOf('/');
        String name = slash >= 0 ? lower.substring(slash + 1) : lower;

        if (name.contains("frida") || name.contains("linjector")) return true;

        if ("su".equals(name)
                && (lower.startsWith("/system/")
                || lower.startsWith("/sbin/")
                || lower.startsWith("/su/")
                || lower.startsWith("/data/local/")
                || lower.startsWith("/cache/")
                || lower.startsWith("/dev/")
                || lower.startsWith("/data/adb/"))) {
            return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------------------
    // Shell command probes (RootBeer, emulator checks, Frida process scans, ...)
    // ------------------------------------------------------------------------------------

    private void hookProcessExecution() {
        XC_MethodHook execHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    List<String> command = null;
                    if (param.thisObject instanceof ProcessBuilder) {
                        command = ((ProcessBuilder) param.thisObject).command();
                    } else if (param.thisObject instanceof Runtime) {
                        command = extractCommand(param.args);
                    }
                    if (command != null && isSuspiciousCommand(command)) {
                        Log.d(TAG, "Blocked probe command: " + command);
                        param.setResult(new FakeProcess());
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "process hook error: " + t);
                }
            }
        };

        hookIfExists(ProcessBuilder.class, "start", new Class<?>[0], execHook);

        Class<?>[][] runtimeExecSignatures = {
                {String.class},
                {String[].class},
                {String.class, String[].class},
                {String[].class, String[].class},
                {String.class, String[].class, File.class},
                {String[].class, String[].class, File.class}
        };
        for (Class<?>[] signature : runtimeExecSignatures) {
            hookIfExists(Runtime.class, "exec", signature, execHook);
        }
    }

    private static List<String> extractCommand(Object[] args) {
        if (args == null || args.length == 0) return null;
        Object first = args[0];
        if (first instanceof String[]) {
            String[] array = (String[]) first;
            if (array.length == 0) return null;
            return Arrays.asList(array);
        }
        if (first instanceof String) {
            String command = ((String) first).trim();
            if (command.isEmpty()) return null;
            return Arrays.asList(command.split("\\s+"));
        }
        return null;
    }

    // ------------------------------------------------------------------------------------
    // Local Frida server socket probes (default ports 27042/27043)
    // ------------------------------------------------------------------------------------

    private void hookSocketChecks() {
        XC_MethodHook connectHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args.length == 0 || !(param.args[0] instanceof InetSocketAddress)) return;
                InetSocketAddress address = (InetSocketAddress) param.args[0];
                int port = address.getPort();
                if (port != 27042 && port != 27043) return;

                boolean loopback;
                if (address.getAddress() != null) {
                    loopback = address.getAddress().isLoopbackAddress();
                } else {
                    String host = address.getHostString();
                    loopback = "127.0.0.1".equals(host)
                            || "::1".equals(host)
                            || "localhost".equalsIgnoreCase(host);
                }
                if (loopback) {
                    Log.d(TAG, "Blocked local socket probe on port " + port);
                    param.setThrowable(new ConnectException("Connection refused"));
                }
            }
        };

        hookIfExists(Socket.class, "connect", new Class<?>[]{SocketAddress.class}, connectHook);
        hookIfExists(Socket.class, "connect", new Class<?>[]{SocketAddress.class, int.class}, connectHook);
    }

    private static boolean isSuspiciousCommand(List<String> command) {
        if (command == null || command.isEmpty()) return false;

        String exe = command.get(0);
        if (exe == null) return false;
        String base = exe.toLowerCase(Locale.US);
        int slash = base.lastIndexOf('/');
        if (slash >= 0) base = base.substring(slash + 1);

        switch (base) {
            case "su":
            case "magisk":
            case "frida":
            case "frida-server":
            case "re.frida.server":
            case "linjector":
            case "busybox":
            case "getprop":
            case "mount":
            case "ps":
            case "id":
            case "whoami":
                return true;
            case "which":
            case "command":
                for (int i = 1; i < command.size(); i++) {
                    String arg = command.get(i);
                    if (arg != null) {
                        String a = arg.toLowerCase(Locale.US);
                        if (a.equals("su") || a.contains("frida") || a.contains("magisk")) {
                            return true;
                        }
                    }
                }
                return false;
            default:
                break;
        }

        StringBuilder sb = new StringBuilder();
        for (String part : command) {
            if (part != null) sb.append(part.toLowerCase(Locale.US)).append(' ');
        }
        String joined = sb.toString();

        if (joined.contains("frida")
                || joined.contains("magisk")
                || joined.contains("linjector")
                || joined.contains("xposed")
                || joined.contains("supersu")
                || joined.contains("superuser")
                || joined.contains("ro.debuggable")
                || joined.contains("test-keys")) {
            return true;
        }

        if (base.equals("sh") || base.equals("bash") || base.equals("toybox") || base.equals("toolbox")) {
            return joined.contains(" su")
                    || joined.contains("which su")
                    || joined.contains("getprop")
                    || joined.contains(" mount")
                    || joined.contains(" ps")
                    || joined.contains("whoami")
                    || joined.contains(" id ");
        }
        return false;
    }

    /** Minimal Process implementation used to answer probe commands with empty output. */
    private static final class FakeProcess extends Process {
        private static final InputStream EMPTY_IN = new ByteArrayInputStream(new byte[0]);
        private static final OutputStream SINK = new OutputStream() {
            @Override
            public void write(int b) throws IOException {
            }

            @Override
            public void write(byte[] b, int off, int len) throws IOException {
            }
        };

        @Override
        public OutputStream getOutputStream() {
            return SINK;
        }

        @Override
        public InputStream getInputStream() {
            return EMPTY_IN;
        }

        @Override
        public InputStream getErrorStream() {
            return EMPTY_IN;
        }

        @Override
        public int waitFor() {
            return 1;
        }

        @Override
        public int exitValue() {
            return 1;
        }

        @Override
        public void destroy() {
        }

        @Override
        public Process destroyForcibly() {
            return this;
        }

        @Override
        public boolean isAlive() {
            return false;
        }
    }

    // ------------------------------------------------------------------------------------
    // Package manager filtering
    // ------------------------------------------------------------------------------------

    private void hookPackageQueries(ClassLoader cl) {
        final Class<?> apm = XposedHelpers.findClassIfExists("android.app.ApplicationPackageManager", cl);
        if (apm == null) return;

        final XC_MethodHook singlePackageHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args.length == 0 || !(param.args[0] instanceof String)) return;
                String pkg = (String) param.args[0];
                if (isHiddenPackage(pkg)) {
                    Log.d(TAG, "Hid package lookup: " + pkg);
                    param.setThrowable(new PackageManager.NameNotFoundException(pkg));
                }
            }
        };

        final XC_MethodHook packageListHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                Object result = param.getResult();
                if (!(result instanceof List)) return;
                try {
                    List<?> list = (List<?>) result;
                    List<Object> filtered = new ArrayList<>();
                    boolean changed = false;
                    for (Object item : list) {
                        String pkg = null;
                        if (item instanceof PackageInfo) {
                            pkg = ((PackageInfo) item).packageName;
                        } else if (item instanceof ApplicationInfo) {
                            pkg = ((ApplicationInfo) item).packageName;
                        }
                        if (pkg != null && isHiddenPackage(pkg)) {
                            changed = true;
                            continue;
                        }
                        filtered.add(item);
                    }
                    if (changed) {
                        param.setResult(filtered);
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "package list filter failed: " + t);
                }
            }
        };

        for (String name : new String[]{"getPackageInfo", "getApplicationInfo"}) {
            hookIfExists(apm, name, new Class<?>[]{String.class, int.class}, singlePackageHook);
        }
        hookIfExists(apm, "getPackageInfoAsUser", new Class<?>[]{String.class, int.class, int.class}, singlePackageHook);
        hookIfExists(apm, "getApplicationInfoAsUser", new Class<?>[]{String.class, int.class, int.class}, singlePackageHook);

        // Android 13+ flags overloads
        Class<?> packageInfoFlags = XposedHelpers.findClassIfExists(
                "android.content.pm.PackageManager$PackageInfoFlags", cl);
        Class<?> applicationInfoFlags = XposedHelpers.findClassIfExists(
                "android.content.pm.PackageManager$ApplicationInfoFlags", cl);
        if (packageInfoFlags != null) {
            hookIfExists(apm, "getPackageInfo", new Class<?>[]{String.class, packageInfoFlags}, singlePackageHook);
            hookIfExists(apm, "getPackageInfoAsUser", new Class<?>[]{String.class, packageInfoFlags, int.class}, singlePackageHook);
            hookIfExists(apm, "getInstalledPackages", new Class<?>[]{packageInfoFlags}, packageListHook);
        }
        if (applicationInfoFlags != null) {
            hookIfExists(apm, "getApplicationInfo", new Class<?>[]{String.class, applicationInfoFlags}, singlePackageHook);
            hookIfExists(apm, "getApplicationInfoAsUser", new Class<?>[]{String.class, applicationInfoFlags, int.class}, singlePackageHook);
            hookIfExists(apm, "getInstalledApplications", new Class<?>[]{applicationInfoFlags}, packageListHook);
        }

        hookIfExists(apm, "getInstalledPackages", new Class<?>[]{int.class}, packageListHook);
        hookIfExists(apm, "getInstalledPackagesAsUser", new Class<?>[]{int.class, int.class}, packageListHook);
        hookIfExists(apm, "getInstalledApplications", new Class<?>[]{int.class}, packageListHook);
        hookIfExists(apm, "getInstalledApplicationsAsUser", new Class<?>[]{int.class, int.class}, packageListHook);
    }

    private static boolean isHiddenPackage(String pkg) {
        if (pkg == null) return false;
        String lower = pkg.toLowerCase(Locale.US);
        for (String keyword : HIDDEN_PACKAGE_KEYWORDS) {
            if (lower.contains(keyword)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------------------
    // RootBeer (used by MyDialog and likely by the other Dialog apps)
    // ------------------------------------------------------------------------------------

    private void hookRootBeer(ClassLoader cl) {
        Class<?> rootBeer = XposedHelpers.findClassIfExists("com.scottyab.rootbeer.RootBeer", cl);
        if (rootBeer != null) {
            for (Method m : rootBeer.getDeclaredMethods()) {
                if (Modifier.isStatic(m.getModifiers())) continue;
                Class<?> ret = m.getReturnType();
                if (ret != boolean.class && ret != Boolean.class) continue;
                try {
                    m.setAccessible(true);
                    XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.FALSE));
                } catch (Throwable t) {
                    Log.w(TAG, "Failed to hook RootBeer#" + m.getName() + ": " + t);
                }
            }
        }

        Class<?> rootBeerNative = XposedHelpers.findClassIfExists("com.scottyab.rootbeer.RootBeerNative", cl);
        if (rootBeerNative != null) {
            try {
                XposedHelpers.findAndHookMethod(rootBeerNative, "checkForRoot", Object[].class,
                        XC_MethodReplacement.returnConstant(0));
            } catch (Throwable t) {
                Log.w(TAG, "RootBeerNative#checkForRoot hook skipped: " + t);
            }
        }
    }

    // ------------------------------------------------------------------------------------
    // System properties / Settings / debugger state
    // ------------------------------------------------------------------------------------

    private void hookSystemAndSettings(ClassLoader cl) {
        XC_MethodHook systemPropertyHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args.length == 0 || !(param.args[0] instanceof String)) return;
                String key = (String) param.args[0];
                if ("ro.xposed.bridge".equals(key)) {
                    param.setResult(null);
                    return;
                }
                String replacement = SPOOFED_PROPS.get(key);
                if (replacement != null) {
                    param.setResult(replacement);
                }
            }
        };

        try {
            XposedHelpers.findAndHookMethod(System.class, "getProperty", String.class, systemPropertyHook);
            XposedHelpers.findAndHookMethod(System.class, "getProperty", String.class, String.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length == 0 || !(param.args[0] instanceof String)) return;
                    String key = (String) param.args[0];
                    if ("ro.xposed.bridge".equals(key)) {
                        param.setResult(param.args.length > 1 ? param.args[1] : null);
                        return;
                    }
                    String replacement = SPOOFED_PROPS.get(key);
                    if (replacement != null) {
                        param.setResult(replacement);
                    }
                }
            });
        } catch (Throwable t) {
            Log.w(TAG, "Failed to hook System#getProperty: " + t);
        }

        Class<?> systemProperties = XposedHelpers.findClassIfExists("android.os.SystemProperties", cl);
        if (systemProperties != null) {
            XC_MethodHook spHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length == 0 || !(param.args[0] instanceof String)) return;
                    String key = (String) param.args[0];
                    if ("ro.xposed.bridge".equals(key)) {
                        param.setResult(null);
                        return;
                    }
                    String replacement = SPOOFED_PROPS.get(key);
                    if (replacement != null) {
                        param.setResult(replacement);
                    }
                }
            };
            hookIfExists(systemProperties, "get", new Class<?>[]{String.class}, spHook);
            hookIfExists(systemProperties, "get", new Class<?>[]{String.class, String.class}, spHook);
        }

        final Set<String> hiddenKeys = new HashSet<>(Arrays.asList(HIDDEN_SETTINGS_KEYS));
        for (final Class<?> settingsClass : new Class<?>[]{Settings.Secure.class, Settings.Global.class}) {
            XC_MethodHook intHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 2 && param.args[1] instanceof String
                            && hiddenKeys.contains(param.args[1])) {
                        param.setResult(0);
                    }
                }
            };
            XC_MethodHook longHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 2 && param.args[1] instanceof String
                            && hiddenKeys.contains(param.args[1])) {
                        param.setResult(0L);
                    }
                }
            };
            XC_MethodHook stringHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 2 && param.args[1] instanceof String
                            && hiddenKeys.contains(param.args[1])) {
                        param.setResult("0");
                    }
                }
            };

            hookIfExists(settingsClass, "getInt", new Class<?>[]{ContentResolver.class, String.class, int.class}, intHook);
            hookIfExists(settingsClass, "getInt", new Class<?>[]{ContentResolver.class, String.class}, intHook);
            hookIfExists(settingsClass, "getLong", new Class<?>[]{ContentResolver.class, String.class, long.class}, longHook);
            hookIfExists(settingsClass, "getLong", new Class<?>[]{ContentResolver.class, String.class}, longHook);
            hookIfExists(settingsClass, "getString", new Class<?>[]{ContentResolver.class, String.class}, stringHook);
        }
    }

    private void hookDebugChecks(ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod(Debug.class, "isDebuggerConnected",
                    XC_MethodReplacement.returnConstant(false));
        } catch (Throwable t) {
            Log.w(TAG, "Failed to hook Debug#isDebuggerConnected: " + t);
        }

        try {
            XposedHelpers.findAndHookMethod(Debug.class, "waitingForDebugger",
                    XC_MethodReplacement.returnConstant(false));
        } catch (Throwable t) {
            Log.w(TAG, "Failed to hook Debug#waitingForDebugger: " + t);
        }

        Class<?> activityManager = XposedHelpers.findClassIfExists("android.app.ActivityManager", cl);
        if (activityManager != null) {
            try {
                XposedHelpers.findAndHookMethod(activityManager, "isUserAMonkey",
                        XC_MethodReplacement.returnConstant(false));
            } catch (Throwable t) {
                Log.w(TAG, "Failed to hook ActivityManager#isUserAMonkey: " + t);
            }
        }
    }

    // ------------------------------------------------------------------------------------
    // Running process / service list filtering
    // ------------------------------------------------------------------------------------

    private void hookActivityManager(ClassLoader cl) {
        Class<?> activityManager = XposedHelpers.findClassIfExists("android.app.ActivityManager", cl);
        if (activityManager == null) return;

        try {
            XposedHelpers.findAndHookMethod(activityManager, "getRunningAppProcesses", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object result = param.getResult();
                    if (!(result instanceof List)) return;
                    try {
                        List<?> list = (List<?>) result;
                        List<Object> filtered = new ArrayList<>();
                        boolean changed = false;
                        for (Object item : list) {
                            if (item instanceof ActivityManager.RunningAppProcessInfo) {
                                ActivityManager.RunningAppProcessInfo info = (ActivityManager.RunningAppProcessInfo) item;
                                if (isHiddenProcessName(info.processName)) {
                                    changed = true;
                                    continue;
                                }
                            }
                            filtered.add(item);
                        }
                        if (changed) {
                            param.setResult(filtered);
                        }
                    } catch (Throwable t) {
                        Log.w(TAG, "process list filter failed: " + t);
                    }
                }
            });
        } catch (Throwable t) {
            Log.w(TAG, "Failed to hook ActivityManager#getRunningAppProcesses: " + t);
        }
    }

    private static boolean isHiddenProcessName(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.US);
        for (String keyword : HIDDEN_PROCESS_KEYWORDS) {
            if (lower.contains(keyword)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------------------------
    // Installer spoofing ("installed from Play Store")
    // ------------------------------------------------------------------------------------

    private void hookInstallerSpoof(ClassLoader cl) {
        final Class<?> apm = XposedHelpers.findClassIfExists("android.app.ApplicationPackageManager", cl);
        if (apm != null) {
            hookIfExists(apm, "getInstallerPackageName", new Class<?>[]{String.class}, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length > 0 && targetPackage.equals(param.args[0])) {
                        param.setResult("com.android.vending");
                    }
                }
            });
        }

        // Android 11+ InstallSourceInfo (used by newer installer/source checks)
        Class<?> installSourceInfo = XposedHelpers.findClassIfExists("android.content.pm.InstallSourceInfo", cl);
        if (installSourceInfo != null) {
            XC_MethodReplacement vending = XC_MethodReplacement.returnConstant("com.android.vending");
            hookIfExists(installSourceInfo, "getInstallingPackageName", new Class<?>[0], vending);
            hookIfExists(installSourceInfo, "getInitiatingPackageName", new Class<?>[0], vending);
            hookIfExists(installSourceInfo, "getOriginatingPackageName", new Class<?>[0], vending);
        }
    }

    // ------------------------------------------------------------------------------------
    // Build fingerprint / tags smoothing (rooted/custom ROM and emulator probes)
    // ------------------------------------------------------------------------------------

    private void spoofBuildFields() {
        try {
            XposedHelpers.setStaticObjectField(Build.class, "TAGS", "release-keys");
            XposedHelpers.setStaticObjectField(Build.class, "TYPE", "user");
        } catch (Throwable t) {
            Log.w(TAG, "Failed to spoof Build.TAGS/TYPE: " + t);
        }

        try {
            String fp = Build.FINGERPRINT != null ? Build.FINGERPRINT.toLowerCase(Locale.US) : "";
            String hw = Build.HARDWARE != null ? Build.HARDWARE.toLowerCase(Locale.US) : "";
            String model = Build.MODEL != null ? Build.MODEL.toLowerCase(Locale.US) : "";
            String product = Build.PRODUCT != null ? Build.PRODUCT.toLowerCase(Locale.US) : "";
            boolean emulator = fp.startsWith("generic")
                    || fp.startsWith("unknown")
                    || fp.contains("emulator")
                    || fp.contains("sdk_gphone")
                    || hw.equals("goldfish")
                    || hw.equals("ranchu")
                    || hw.equals("vbox86")
                    || model.contains("emulator")
                    || model.contains("android sdk built for")
                    || product.startsWith("sdk")
                    || product.startsWith("vbox86");
            if (emulator) {
                XposedHelpers.setStaticObjectField(Build.class, "FINGERPRINT",
                        "google/redfin/redfin:13/TQ3A.230805.001/10316531:user/release-keys");
                XposedHelpers.setStaticObjectField(Build.class, "MODEL", "Pixel 5");
                XposedHelpers.setStaticObjectField(Build.class, "BRAND", "google");
                XposedHelpers.setStaticObjectField(Build.class, "MANUFACTURER", "Google");
                XposedHelpers.setStaticObjectField(Build.class, "DEVICE", "redfin");
                XposedHelpers.setStaticObjectField(Build.class, "PRODUCT", "redfin");
                XposedHelpers.setStaticObjectField(Build.class, "HARDWARE", "redfin");
                XposedHelpers.setStaticObjectField(Build.class, "BOARD", "redfin");
                Log.d(TAG, "Spoofed emulator Build fields");
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed to spoof emulator Build fields: " + t);
        }
    }

    // ------------------------------------------------------------------------------------
    // Helper
    // ------------------------------------------------------------------------------------

    private static void hookIfExists(Class<?> cls, String methodName, Class<?>[] paramTypes, XC_MethodHook callback) {
        try {
            if (cls == null) return;
            Method m = XposedHelpers.findMethodExactIfExists(cls, methodName, (Object[]) paramTypes);
            if (m != null) {
                XposedBridge.hookMethod(m, callback);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed to hook " + (cls != null ? cls.getName() : "null") + "#" + methodName + ": " + t);
        }
    }
}
