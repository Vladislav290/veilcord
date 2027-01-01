package dev.veilcord.vpn;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

/**
 * Translucent helper activity started by libpcl.so when the user enables Tor VPN in
 * Veilcord Settings. Shows Android's system VPN consent dialog on first use, then starts
 * VeilcordVpnService.
 */
public final class VeilcordVpnActivity extends Activity {
    private static final int REQ_VPN = 7401;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent prep = VpnService.prepare(this);
        if (prep != null) {
            startActivityForResult(prep, REQ_VPN);
        } else {
            launchService();
            finish();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                launchService();
            } else {
                try {
                    VeilcordVpnService.nativeOnVpnDenied();
                } catch (Throwable ignored) {
                }
            }
        }
        finish();
    }

    private void launchService() {
        Intent svc = new Intent(this, VeilcordVpnService.class);
        svc.setAction(VeilcordVpnService.ACTION_START);
        startService(svc);
    }
}
