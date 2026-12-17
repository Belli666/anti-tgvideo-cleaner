package io.antitgvideo.cleaner.engine;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import io.antitgvideo.cleaner.model.AppInspectionData;
import io.antitgvideo.cleaner.model.ScanResult;

import org.junit.Test;

public class SignatureEngineTest {

    @Test
    public void detectsStage1DropperByPackageAndCert() {
        AppInspectionData app = new AppInspectionData.Builder()
                .packageName("com.sftunsibx.bswz")
                .appLabel("Mi Video-Short Video Download.")
                .addCertSha256("AD:7D:09:5D:66:8C:39:4C:61:32:C3:47:6B:54:56:21:2D:AB:52:35:FF:4E:6B:1F:8F:D3:D0:E1:49:4E:C9:6B")
                .addApkEntry("assets/ladonujugx.bin")
                .addApkEntry("assets/bloom.html")
                .declaresVpnService(true)
                .hasVpnServiceNamedMink(true)
                .build();

        ScanResult res = SignatureEngine.evaluate(app);
        assertEquals(ScanResult.Verdict.CONFIRMED_THREAT, res.verdict);
        assertTrue(res.totalScore >= 300);
        assertFalse(res.requiresSafeMode);
    }

    @Test
    public void detectsRandomizedStage2WithHardPersistence() {
        AppInspectionData app = new AppInspectionData.Builder()
                .packageName("com.glqwcw.gzignq")
                .appLabel("System Tools")
                .addNativeLib("libldslfxi.so")
                .addNativeLib("libreality_transport.so")
                .addApkEntry("assets/vdnakc/krfrzcor.bin")
                .addComponent("com.glqwcw.gzignq.CraneService")
                .addProviderAuthority("com.glqwcw.gzignq.qpfnrapt")
                .hasNormalLauncher(false)
                .hasLeanbackLauncher(true)
                .accessibilityActive(true)
                .deviceAdminActive(true)
                .isDefaultSmsApp(true)
                .build();

        ScanResult res = SignatureEngine.evaluate(app);
        assertEquals(ScanResult.Verdict.CONFIRMED_THREAT, res.verdict);
        assertTrue(res.requiresSafeMode);
        assertTrue(res.totalScore >= 400);
    }

    @Test
    public void detectsRepackedUnknownVariantByBehaviorAlone() {
        AppInspectionData app = new AppInspectionData.Builder()
                .packageName("com.random.repack99")
                .appLabel("System Tools")
                .hasNormalLauncher(false)
                .hasLeanbackLauncher(true)
                .accessibilityActive(true)
                .deviceAdminActive(true)
                .build();

        ScanResult res = SignatureEngine.evaluate(app);
        assertEquals(ScanResult.Verdict.CONFIRMED_THREAT, res.verdict);
        assertTrue(res.requiresSafeMode);
    }

    @Test
    public void ignoresLegitimateUserApps() {
        AppInspectionData telegram = new AppInspectionData.Builder()
                .packageName("org.telegram.messenger")
                .appLabel("Telegram")
                .hasNormalLauncher(true)
                .build();

        AppInspectionData miVideo = new AppInspectionData.Builder()
                .packageName("com.miui.videoplayer")
                .appLabel("Mi Video")
                .systemApp(true)
                .hasNormalLauncher(true)
                .build();

        assertEquals(ScanResult.Verdict.SAFE, SignatureEngine.evaluate(telegram).verdict);
        assertEquals(ScanResult.Verdict.SAFE, SignatureEngine.evaluate(miVideo).verdict);
    }

    @Test
    public void ignoresSelfPackage() {
        AppInspectionData self = new AppInspectionData.Builder()
                .packageName(SignatureEngine.SELF_PACKAGE)
                .appLabel("Anti-TgVideo Cleaner")
                .build();

        assertEquals(ScanResult.Verdict.SAFE, SignatureEngine.evaluate(self).verdict);
    }
}
