package lk.thiwak.fya;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Scope of the fya module: Dialog Axiata, SLT-Mobitel/PeoTV, Hutch, Airtel,
 * other Sri Lankan internet providers, and Sri Lankan banking / payment apps.
 * Keep this list in sync with res/values/arrays.xml (module_scope).
 */
public final class Scope {
    private Scope() {}

    public static final Set<String> DIALOG_SCOPE = set(
            "net.omobio.dialogsc",
            "lk.wow.superman",
            "com.dialog.dialoggo",
            "com.dialog.app.atv",
            "com.dialog.tv",
            "lk.dialog.smarthome",
            "lk.dialog.smartlife",
            "lk.tc.finpal",
            "lk.geniebiz",
            "dialog.com.ezcash.merchant"
    );

    public static final Set<String> SLT_MOBITEL_SCOPE = set(
            "com.slt.selfcare",
            "com.slt.mybusiness",
            "com.slt.lynked",
            "com.slt.neylie2",
            "com.slt.smarthome",
            "com.mobitel.selfcare",
            "family.mobitel.mconnect",
            "family.mobitel.mcash",
            "family.mobitel.mpay",
            "family.mobitel.finx",
            "com.peotvgo",
            "lk.com.peotv.atvpls.android.tv"
    );

    public static final Set<String> OTHER_ISP_SCOPE = set(
            "com.omobio.etisalatone",
            "com.hutch.retailer",
            "lk.etisalat.cloud.fwd.smpl",
            "com.tsdc.selfcare",
            "com.slbfe.lankakonect"
    );

    public static final Set<String> BANKING_SCOPE = set(
            "com.ofss.fcdb.mobile.android.phone.boc.launcher",
            "com.ofss.fcdb.mobile.android.tablet.boc.launcher",
            "com.bankofceylon.flex",
            "com.bankofceylon.smartpay",
            "com.bankofceylon.smartpaymerchant",
            "com.boc.itdiv.smartpassbook",
            "com.peoplesbank.retailbanking",
            "com.pb.peoplespayrc",
            "com.peoplesbank.corporatebanking",
            "com.peoplesbank3258.mobile.production",
            "com.pb.peoples_remittance",
            "combank.com.combankdigital",
            "com.cbb.cbcdigital",
            "net.combank.eslip",
            "net.combank.passbook",
            "com.combankdigital.RemitPlus",
            "com.euronetindia.combankqpluscustomer",
            "com.euronetindia.combankqplusmerchant",
            "com.hnb.DigitalApp",
            "com.hnb.digital.payApp",
            "com.hnb.authenticator",
            "lk.hnblife.app",
            "com.fg.hnbf",
            "lk.sampath.sampathvishwa",
            "lk.sampath.iwallet",
            "lk.paymedia.sampath_remittance_info",
            "com.mycompany.sampathloyalty",
            "com.fg.seylan",
            "com.euronetindia.seylanpay",
            "com.euronetindia.seylanpaymerchant",
            "fg.com.softtoken",
            "com.nationstrust.mobilebanking",
            "com.nationstrust.frimi",
            "com.ndb.mobilebanking",
            "com.dfcc.digitalapp",
            "com.epic.ubmobilebank",
            "com.panasia.retail.digital",
            "lk.amanabank.onlinebanking",
            "com.craftsilicon.amanamobile",
            "com.mobile.amanabank.amanaconnect",
            "com.fg.wallet",
            "com.mcb.mobilebanking",
            "com.hblmobileinternational.srilanka",
            "com.sc.mobilebanking.lk",
            "com.htsu.hsbcpersonalbanking",
            "lk.hsbc.hsbcsrilanka",
            "com.citi.citimobile",
            "com.citi.mobile.cdbe",
            "com.YONOLKMobileApp",
            "com.iexceed.ib.digitalbankingprod",
            "com.iob.iobconnect",
            "com.boc.bocsoft.bocmbovsa.buss",
            "lk.nsbpay.user",
            "lk.rdbquick.app",
            "com.sdb.sdb_app",
            "lk.cdb.digitalbanking",
            "com.kashmi.bank",
            "com.cashinmobile.lb.customer",
            "com.cashinmobile.lb.merchant",
            "com.plc.mobilebanking",
            "com.plc.intapp",
            "com.comcredit.ccui.comapp",
            "com.AsiaAsset.luckewallet",
            "com.ipay.mobile",
            "com.paymentservices.upay",
            "com.megapaysl.paygo",
            "lk.onepay.merchant.android",
            "com.genietech.geniepay",
            "lk.cache.pay"
    );

    public static final Set<String> ALL = buildAll();

    public static boolean isSupported(String packageName) {
        return packageName != null && ALL.contains(packageName);
    }

    private static Set<String> set(String... packages) {
        return Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(packages)));
    }

    private static Set<String> buildAll() {
        LinkedHashSet<String> result = new LinkedHashSet<>();
        result.addAll(DIALOG_SCOPE);
        result.addAll(SLT_MOBITEL_SCOPE);
        result.addAll(OTHER_ISP_SCOPE);
        result.addAll(BANKING_SCOPE);
        return Collections.unmodifiableSet(result);
    }
}
