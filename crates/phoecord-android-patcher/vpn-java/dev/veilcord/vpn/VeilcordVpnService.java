package dev.veilcord.vpn;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.File;

/**
 * Per-app Android VpnService injected into the patched Veilcord APK.
 * Routes ONLY this app's UID (addAllowedApplication(getPackageName())) through a local TUN
 * served by the embedded Rust Arti Tor engine inside libpcl.so.
 * Fail-closed: all non-DNS UDP (WebRTC/STUN/TURN/voice) is dropped in Rust, and TCP is
 * rejected until Tor bootstrap completes.
 */
public final class VeilcordVpnService extends VpnService {
    public static final String ACTION_START = "dev.veilcord.vpn.START";
    public static final String ACTION_STOP = "dev.veilcord.vpn.STOP";

    static {
        try {
            System.loadLibrary("pcl");
        } catch (Throwable ignored) {
            // libpcl.so may already be mapped by libapp.so via DT_NEEDED
        }
    }

    private ParcelFileDescriptor tun;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopTunnel();
            stopSelf();
            return START_NOT_STICKY;
        }
        startTunnel();
        return START_NOT_STICKY;
    }

    private synchronized void startTunnel() {
        stopTunnel();
        Builder builder = new Builder();
        builder.setSession("Veilcord Tor");
        builder.setMtu(1500);
        builder.addAddress("10.89.0.2", 32);
        builder.addAddress("fd89::2", 128);
        builder.addRoute("0.0.0.0", 0);
        builder.addRoute("::", 0);
        builder.addDnsServer("10.89.0.1");
        builder.setBlocking(true);
        try {
            builder.addAllowedApplication(getPackageName());
        } catch (PackageManager.NameNotFoundException e) {
            nativeOnVpnError("Per-app VPN scoping failed: " + e.getMessage());
            stopSelf();
            return;
        }

        ParcelFileDescriptor established = builder.establish();
        if (established == null) {
            nativeOnVpnDenied();
            stopSelf();
            return;
        }

        tun = established;
        int fd = established.detachFd();
        tun = null;

        File stateDir = new File(getFilesDir(), "veilcord-arti-state");
        File cacheDir = new File(getCacheDir(), "veilcord-arti-cache");
        stateDir.mkdirs();
        cacheDir.mkdirs();
        nativeStartTorVpn(this, fd, stateDir.getAbsolutePath(), cacheDir.getAbsolutePath());
    }

    private synchronized void stopTunnel() {
        nativeStopTorVpn();
        if (tun != null) {
            try {
                tun.close();
            } catch (Throwable ignored) {
            }
            tun = null;
        }
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        super.onDestroy();
    }

    public static native void nativeStartTorVpn(VpnService service, int tunFd, String stateDir, String cacheDir);
    public static native void nativeStopTorVpn();
    public static native void nativeOnVpnDenied();
    public static native void nativeOnVpnError(String message);
}
