  <div align="center">
  <h1>fya Xposed</h1>
  <br>
  <p>
    <a href="https://github.com/Evvyinnit/fya/releases/latest">
      <img src="https://img.shields.io/github/v/release/Evvyinnit/fya?color=green&logoColor=green&label=Download&logo=android" alt="Latest Release">
    </a> <a href="https://github.com/Evvyinnit/fya/releases">
      <img src="https://img.shields.io/github/downloads/Evvyinnit/fya/total?color=yellow&label=Downloads" alt="Total Downloads">
    </a>
  </p>
</div>

**fya Xposed module — renamed and expanded from FDia by thiwaK 🇱🇰**

> **fya 1.5-fya** is the renamed continuation of FDia Redux. It bundles the MyDialog 18.7.x / Android 13–17 fixes (including MyDialog 18.7.3), a generic hardening engine for Sri Lankan banking and ISP apps, and extended scope for Dialog, SLT-Mobitel, PeoTV, Hutch and Airtel apps.

fya is an LSPosed/Xposed module that patches app checks to improve mod/tool compatibility by disabling specific runtime detections.

>[!IMPORTANT]  
> - I am not responsible for any complications that may occur when using this module. Use at your own risk.
> - App and version support is not guaranteed. Always read release notes before updating/downloading.
> - Issues without logs or reproduction steps will be ignored.


## Downloads 
<p>Get fya from GitHub Releases:</p>
<ul>
  <li>
    <a href="https://github.com/Evvyinnit/fya/releases/latest"><strong>Latest Release (APK)</strong></a><br>
  </li>
  <li>
    <a href="https://github.com/Evvyinnit/fya/releases"><strong>All Releases</strong></a><br>
  </li>
</ul>

## Credits
**fya** is a renamed and expanded derivative of the original **FDia** Xposed module by **thiwaK**.

- Original author and project: **thiwaK** — https://github.com/thiwaK/FDia
- All credit for the original FDia module, hooks and foundation belongs to thiwaK.

## Patches

### MyDialog (`net.omobio.dialogsc`) — 18.3.x to 18.7.3

App-specific hooks:
- Google Play Integrity Check
- Comprehensive Security Check
- App Signature Check
- Xposed Detection
- Root Management Apps Detection
- Advanced Root Detection
- Tamper Detection
- Runtime Checks
- Developer Options Detection
- Hook Detection
- Debugging Detection
- SSL Class Modification Detection
- SSL Pinning Bypass Detection
- Frida Detection (binary paths, `/proc/self/maps`, `ps`, localhost socket)
- Magisk Detection (paths, packages, `/proc/self/maps`)
- Root binary (`su`) and root app detection
- Emulator Detection
- TaintDroid (`dalvik.system.Taint`) Detection
- Installer check (`verifyInstallerId`)
- AppsFlyer Analytics (Manifest)
- Facebook SDK (Manifest)
- Unwanted Permissions Removed (Manifest)

### Generic hardening engine (`Hardening.java`)
Version-resilient, app-agnostic hooks applied to every scoped target:
- Root / Frida / Magisk / KernelSU / APatch / emulator artifact file probes (`File.exists`, `isFile`, `isDirectory`, `canRead`, `canExecute`, `length`, `listFiles` incl. filter overloads)
- Shell probe commands answered with empty output (`su`, `which su`, `getprop`, `mount`, `ps`, `id`, `whoami`, `busybox`, ...), hooked at both `ProcessBuilder.start` and all `Runtime.exec` overloads
- Local Frida server socket probes (loopback ports 27042/27043) refused
- Root / Xposed / Frida / KernelSU / APatch / proxy-app packages hidden from `PackageManager`
- Suspicious processes hidden from `ActivityManager`
- RootBeer Java and native checks
- Developer options / ADB / mock location settings hidden
- Debugger and monkey state hidden
- Spoofed system properties (`ro.debuggable`, `ro.secure`, `ro.build.tags`, `ro.build.type`, `service.adb.tcp.port`)
- `Build.TAGS` / `Build.TYPE` normalized and generic emulator fingerprints replaced
- Installer spoofed as `com.android.vending` (both `getInstallerPackageName` and Android 11+ `InstallSourceInfo`)

### Extended scope (96 packages)

All packages below are listed in LSPosed `module_scope` (`arrays.xml`) and dispatched by
`Scope.java`. MyDialog gets app-specific hooks + generic hardening; every other package
gets generic hardening.

**Dialog Axiata**
- `net.omobio.dialogsc` — MyDialog (full hooks)
- `lk.wow.superman` — WOW Superapp
- `com.dialog.dialoggo` — Dialog Play / ViU+
- `com.dialog.app.atv` — Dialog Play (TV)
- `com.dialog.tv` — Dialog Television
- `lk.dialog.smarthome` — Dialog Smart Home
- `lk.dialog.smartlife` — Dialog SmartLife
- `lk.tc.finpal` — Dialog Pay
- `lk.geniebiz` — Dialog Pay Business
- `dialog.com.ezcash.merchant` — eZ Cash Merchant

**SLT / Mobitel / PeoTV**
- `com.slt.selfcare` — MySLT
- `com.slt.mybusiness` — SLT MyBusiness
- `com.slt.lynked` — SLT-Mobitel Lynked
- `com.slt.neylie2` — SLT NEYLIE
- `com.slt.smarthome` — SLT Smart Home
- `com.mobitel.selfcare` — Mobitel Selfcare
- `family.mobitel.mconnect` — SLTMobitel mConnect
- `family.mobitel.mcash` — Mobitel mCash
- `family.mobitel.mpay` — Mobitel mPay
- `family.mobitel.finx` — finX App
- `com.peotvgo` — PEO MOBILE
- `lk.com.peotv.atvpls.android.tv` — PEOTV

**Hutch / Airtel / other internet providers**
- `com.omobio.etisalatone` — Hutch App
- `com.hutch.retailer` — HUTCH SMART SANDI
- `lk.etisalat.cloud.fwd.smpl` — cliQ
- `com.tsdc.selfcare` — My Airtel
- `com.slbfe.lankakonect` — LankaKonect

**Sri Lankan banks, finance and payment apps**
- Bank of Ceylon: `com.ofss.fcdb.mobile.android.phone.boc.launcher`, `com.ofss.fcdb.mobile.android.tablet.boc.launcher`, `com.bankofceylon.flex`, `com.bankofceylon.smartpay`, `com.bankofceylon.smartpaymerchant`, `com.boc.itdiv.smartpassbook`
- People's Bank: `com.peoplesbank.retailbanking`, `com.pb.peoplespayrc`, `com.peoplesbank.corporatebanking`, `com.peoplesbank3258.mobile.production`, `com.pb.peoples_remittance`
- Commercial Bank: `combank.com.combankdigital`, `com.cbb.cbcdigital`, `net.combank.eslip`, `net.combank.passbook`, `com.combankdigital.RemitPlus`, `com.euronetindia.combankqpluscustomer`, `com.euronetindia.combankqplusmerchant`
- HNB: `com.hnb.DigitalApp`, `com.hnb.digital.payApp`, `com.hnb.authenticator`, `lk.hnblife.app`, `com.fg.hnbf`
- Sampath Bank: `lk.sampath.sampathvishwa`, `lk.sampath.iwallet`, `lk.paymedia.sampath_remittance_info`, `com.mycompany.sampathloyalty`
- Seylan Bank: `com.fg.seylan`, `com.euronetindia.seylanpay`, `com.euronetindia.seylanpaymerchant`, `fg.com.softtoken`
- Nations Trust Bank: `com.nationstrust.mobilebanking`, `com.nationstrust.frimi`
- NDB / DFCC / Union Bank / Pan Asia Bank: `com.ndb.mobilebanking`, `com.dfcc.digitalapp`, `com.epic.ubmobilebank`, `com.panasia.retail.digital`
- Amana Bank / Cargills Bank / MCB / HBL: `lk.amanabank.onlinebanking`, `com.craftsilicon.amanamobile`, `com.mobile.amanabank.amanaconnect`, `com.fg.wallet`, `com.mcb.mobilebanking`, `com.hblmobileinternational.srilanka`
- Standard Chartered / HSBC / Citi: `com.sc.mobilebanking.lk`, `com.htsu.hsbcpersonalbanking`, `lk.hsbc.hsbcsrilanka`, `com.citi.citimobile`, `com.citi.mobile.cdbe`
- SBI / Indian Bank / IOB / Bank of China: `com.YONOLKMobileApp`, `com.iexceed.ib.digitalbankingprod`, `com.iob.iobconnect`, `com.boc.bocsoft.bocmbovsa.buss`
- NSB / RDB / Sanasa / CDB: `lk.nsbpay.user`, `lk.rdbquick.app`, `com.sdb.sdb_app`, `lk.cdb.digitalbanking`
- Finance, leasing and payments: `com.kashmi.bank` (FLASH), `com.cashinmobile.lb.customer`, `com.cashinmobile.lb.merchant`, `com.plc.mobilebanking`, `com.plc.intapp`, `com.comcredit.ccui.comapp`, `com.AsiaAsset.luckewallet`, `com.ipay.mobile`, `com.paymentservices.upay`, `com.megapaysl.paygo`, `lk.onepay.merchant.android`, `com.genietech.geniepay`, `lk.cache.pay`

## Installation
- Download/build the fya APK.
- Install the APK on your Android device.
- Activate the module in LSPosed (or your preferred Xposed manager).
- Select the target apps in the module scope.
- Force stop the target app and relaunch it, or reboot the device.

## Usage Notes
- Confirm the module is enabled in LSPosed (and set to run in the appropriate process. Sometimes app-specific activation may be required).
- If a patched app updates, you may need to re-check compatibility or update fya.
- If something breaks, disable the module and reboot to revert behavior.

## Troubleshooting
- App still fails integrity checks
  - Ensure fya is enabled for the app's process
  - Force stop relevant app/apps and open again
  - Reboot the device if still failing
- Module causing instability? 
  - Disable fya in LSPosed/Xposed manager and you may need to reboot
  - Then open an issue with logs/screenshots and steps to reproduce
- Error loading page (Error Code : 3)
  - Disable your `SSL-Unpinner` and try again

## Contributions & Issues
- Report bugs or request patches via the repository issues page.
- Contributions welcome — fork the repo, make changes, and submit a pull request.

## Building from source

Requirements: JDK 17 and Android SDK (compileSdk 32).

```bash
./gradlew assembleDebug
```

The Xposed API is resolved as `compileOnly 'de.robv.android.xposed:api:82'` through the
repositories in `settings.gradle` (including the Aliyun public Maven mirror, which
currently serves the artifact), so no local `libs/classes.jar` is needed.

## Changelog

### fya rename and expanded scope (1.5-fya, 2026-12-27)
- Renamed module/project branding from FDia Redux to **fya**.
- Renamed Java package/applicationId from `lk.thiwak.fdia` to `lk.thiwak.fya`
  (xposed_init, namespace, tests, TAGs and README updated).
- Added `Scope.java` with 96 supported packages and synchronized LSPosed `module_scope`.
- Added generic hardening scope for Dialog Axiata, SLT-Mobitel, PeoTV, Hutch, Airtel,
  LankaKonect, and Sri Lankan banking/finance/payment apps.
- Kept MyDialog app-specific hooks limited to `net.omobio.dialogsc`; all other
  scoped packages receive version-resilient generic hardening.

### Redux changes (1.4-redux, 2026-12-26)
- Merged community PR #3 (MyDialog 18.7.x support, Android 13–17 build/hook fixes).
- Statically validated hooks against the downloaded MyDialog 18.7.3 DEX (`MainActivity` l–s, `SecurityManager` helpers, `NativeUtilsModule`, `IntegrityHelper`, `a.bs0` security thread vs. `a.Oq0` startup helper).
- Fixed Play Integrity skip to also work when `IntegrityHelper` passes `ReactApplicationContext`.
- Added `Hardening.java`: file/command/package/process/RootBeer/settings/debugger/property spoofing.
- Added experimental scope for WOW (`lk.wow.superman`) and ViU+ / Dialog Play (`com.dialog.dialoggo`).
- Refined the MainActivity thread guard so plain helper threads are not blocked.
- Switched the Xposed dependency to Maven and removed `jcenter()`.

## License
- See the repository for license details.
