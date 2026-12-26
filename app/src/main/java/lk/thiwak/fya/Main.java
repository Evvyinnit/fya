package lk.thiwak.fya;

import android.util.Log;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

public class Main implements IXposedHookZygoteInit, IXposedHookLoadPackage {
    private static final String TAG = "fya";

    @Override
    public void initZygote(StartupParam startupParam) throws Throwable {
        Log.d(TAG, "initZygote");
        MyDialog.patchZygote();
    }

    @Override
    public void handleLoadPackage(final LoadPackageParam lpparam) throws Throwable {
        String pkg = lpparam.packageName;
        Log.d(TAG, "handleLoadPackage: " + pkg);

        if (MyDialog.TARGET_PKG.equals(pkg)) {
            new MyDialog().patch(lpparam);
        } else if (Scope.isSupported(pkg)) {
            XposedBridge.log(TAG + ": Applying generic hardening to " + pkg);
            new Hardening(pkg).apply(lpparam.classLoader);
        }
    }
}
