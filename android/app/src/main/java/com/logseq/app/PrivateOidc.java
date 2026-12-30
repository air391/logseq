package com.logseq.app;

import android.content.Intent;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;

@CapacitorPlugin(name = "PrivateOidc")
public class PrivateOidc extends Plugin {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private PluginCall pending;
    private String state;

    private URL endpoint(PluginCall call) throws Exception {
        URL url = new URL(call.getString("url"));
        if (!"https".equals(url.getProtocol()) || url.getUserInfo() != null || url.getRef() != null)
            throw new IllegalArgumentException();
        return url;
    }

    @PluginMethod
    public void authorize(PluginCall call) {
        handler.post(() -> {
            if (pending != null) {
                call.reject("Login in progress");
                return;
            }
            try {
                Uri uri = Uri.parse(endpoint(call).toString());
                state = uri.getQueryParameter("state");
                if (state == null || !"io.github.air391.logseq.notes:/oidc".equals(uri.getQueryParameter("redirect_uri")))
                    throw new IllegalArgumentException();
                pending = call;
                getActivity().startActivity(new Intent(Intent.ACTION_VIEW, uri));
                handler.postDelayed(() -> {
                    if (pending == call) {
                        pending = null;
                        call.reject("Login timeout");
                    }
                }, 180000);
            } catch (Exception e) {
                pending = null;
                call.reject("Unable to open login");
            }
        });
    }

    @Override
    protected void handleOnNewIntent(Intent intent) {
        Uri uri = intent.getData();
        if (pending == null || uri == null || !uri.isHierarchical()
            || !"io.github.air391.logseq.notes".equals(uri.getScheme())
            || !"/oidc".equals(uri.getPath()) || uri.getAuthority() != null
            || !state.equals(uri.getQueryParameter("state"))) return;
        JSObject result = new JSObject();
        result.put("url", uri.toString());
        pending.resolve(result);
        pending = null;
    }

    @PluginMethod
    public void request(PluginCall call) {
        send(call, false);
    }

    @PluginMethod
    public void graphList(PluginCall call) {
        send(call, true);
    }

    private void send(PluginCall call, boolean graphs) {
        getBridge().execute(() -> {
            HttpsURLConnection conn = null;
            try {
                URL url = endpoint(call);
                String body = call.getString("body", "");
                String token = call.getString("token", "");
                if (graphs) {
                    if (!body.isEmpty() || !url.getPath().endsWith("/graphs") || url.getQuery() != null
                            || !token.matches("[a-zA-Z0-9_-]+\\.[a-zA-Z0-9_-]+\\.[a-zA-Z0-9_-]+"))
                        throw new IllegalArgumentException();
                } else if (body.isEmpty() ? !(url.getPath().endsWith("/.well-known/openid-configuration")
                    || url.getPath().endsWith("/protocol/openid-connect/certs"))
                    : !url.getPath().endsWith("/protocol/openid-connect/token"))
                    throw new IllegalArgumentException();
                conn = (HttpsURLConnection) url.openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(15000);
                conn.setUseCaches(false);
                if (graphs) conn.setRequestProperty("Authorization", "Bearer " + token);
                if (!body.isEmpty()) {
                    conn.setRequestMethod("POST");
                    conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
                    conn.setDoOutput(true);
                    try (OutputStream out = conn.getOutputStream()) {
                        out.write(body.getBytes(StandardCharsets.UTF_8));
                    }
                }
                int status = conn.getResponseCode();
                try (InputStream in = status >= 400 ? conn.getErrorStream() : conn.getInputStream()) {
                    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    byte[] buffer = new byte[8192];
                    for (int n; in != null && (n = in.read(buffer)) != -1;) {
                        if (bytes.size() + n > 1048576) throw new IllegalArgumentException();
                        bytes.write(buffer, 0, n);
                    }
                    JSObject result = new JSObject();
                    result.put("status", status);
                    result.put("body", bytes.toString("UTF-8"));
                    call.resolve(result);
                }
            } catch (Exception e) {
                call.reject("OIDC request failed");
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }
}
