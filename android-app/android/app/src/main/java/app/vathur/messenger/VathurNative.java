package app.vathur.messenger;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;

import androidx.core.content.FileProvider;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Small native helper for VATHUR.
 *
 * - put(): raw binary PUT for ntfy attachment uploads. CapacitorHttp cannot be used for
 *   this: a Uint8Array does not survive the JS->native bridge (it is JSON-serialized), and
 *   the built-in dataType:"file" base64 path does not write a body below API 26.
 * - saveImage(): writes to Pictures/VATHUR via MediaStore on API >= 29; below that it hands
 *   the file to the system share sheet (no storage permission needed on API 24/25/28).
 * - shareFile(): hands a file to the Android share sheet (backup export, saved report).
 * - deviceInfo(): model / OS / app version for the "Report a problem" feature.
 *
 * This class never sets an Origin or Referer header: HttpURLConnection does not add them
 * and we never set them — that is exactly what makes publishing from the app acceptable
 * to ntfy.sh (which has blocked browser-Origin publishes since Dec 2026).
 * It never logs URLs, request bodies, keys or topics.
 */
@CapacitorPlugin(name = "VathurNative")
public class VathurNative extends Plugin {

    private final ExecutorService io = Executors.newCachedThreadPool();
    private static final int MAX_RESPONSE_BYTES = 1 << 20;   // ntfy JSON replies are tiny

    @PluginMethod
    public void put(PluginCall call) {
        final String url = call.getString("url");
        final String b64 = call.getString("base64");
        final JSObject headers = call.getObject("headers", new JSObject());
        final Integer connectTimeout = call.getInt("connectTimeout", 20000);
        final Integer readTimeout = call.getInt("readTimeout", 60000);
        if (url == null || b64 == null) {
            call.reject("url and base64 are required");
            return;
        }
        io.submit(() -> {
            HttpURLConnection conn = null;
            try {
                byte[] body = Base64.decode(b64, Base64.DEFAULT);
                conn = (HttpURLConnection) new URL(url).openConnection();
                conn.setRequestMethod("PUT");
                conn.setConnectTimeout(connectTimeout);
                conn.setReadTimeout(readTimeout);
                conn.setDoOutput(true);
                conn.setFixedLengthStreamingMode(body.length);
                // Deliberately no Origin / Referer — see the class comment.
                Iterator<String> keys = headers.keys();          // JSONObject.keys() is an Iterator, not an Iterable
                while (keys.hasNext()) {
                    String key = keys.next();
                    String value = headers.getString(key);
                    if (value != null && !key.equalsIgnoreCase("origin") && !key.equalsIgnoreCase("referer")) conn.setRequestProperty(key, value);
                }
                if (conn.getRequestProperty("Content-Type") == null) {
                    conn.setRequestProperty("Content-Type", "application/octet-stream");
                }
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(body);
                }
                call.resolve(readResponse(conn));
            } catch (Exception e) {
                call.reject("PUT failed: " + e.getClass().getSimpleName(), "EPUT", e);
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }

    @PluginMethod
    public void saveImage(PluginCall call) {
        final String b64 = call.getString("base64");
        final String mime = call.getString("mime", "image/jpeg");
        final String filename = call.getString("filename", "image.jpg");
        if (b64 == null) {
            call.reject("base64 is required");
            return;
        }
        io.submit(() -> {
            try {
                byte[] bytes = Base64.decode(b64, Base64.DEFAULT);
                JSObject out = new JSObject();
                if (Build.VERSION.SDK_INT >= 29) {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.Images.Media.DISPLAY_NAME, filename);
                    values.put(MediaStore.Images.Media.MIME_TYPE, mime);
                    values.put(MediaStore.Images.Media.RELATIVE_PATH, Environment.DIRECTORY_PICTURES + "/VATHUR");
                    values.put(MediaStore.Images.Media.IS_PENDING, 1);
                    ContentResolver resolver = getContext().getContentResolver();
                    Uri uri = resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values);
                    if (uri == null) {
                        call.reject("could not create a media entry");
                        return;
                    }
                    try (OutputStream os = resolver.openOutputStream(uri)) {
                        if (os == null) throw new IOExceptionLike("no output stream");
                        os.write(bytes);
                    }
                    values.clear();
                    values.put(MediaStore.Images.Media.IS_PENDING, 0);
                    resolver.update(uri, values, null, null);
                    out.put("mode", "saved");
                    out.put("path", "Pictures/VATHUR/" + filename);
                } else {
                    // API 24-28: write to the app-specific pictures dir (no permission needed),
                    // then open the share sheet so the user can save it wherever they like.
                    File dir = new File(getContext().getExternalFilesDir(Environment.DIRECTORY_PICTURES), "VATHUR");
                    if (!dir.exists() && !dir.mkdirs()) throw new IOExceptionLike("could not create dir");
                    File file = new File(dir, filename);
                    try (FileOutputStream os = new FileOutputStream(file)) {
                        os.write(bytes);
                    }
                    shareFile(file, mime);
                    out.put("mode", "shared");
                    out.put("path", file.getAbsolutePath());
                }
                call.resolve(out);
            } catch (Exception e) {
                call.reject("save failed: " + e.getClass().getSimpleName(), "ESAVE", e);
            }
        });
    }

    @PluginMethod
    public void shareFile(PluginCall call) {
        final String name = call.getString("name", "file.txt");
        final String mime = call.getString("mime", "text/plain");
        final String b64 = call.getString("base64");
        if (b64 == null) {
            call.reject("base64 is required");
            return;
        }
        io.submit(() -> {
            try {
                byte[] bytes = Base64.decode(b64, Base64.DEFAULT);
                File dir = new File(getContext().getCacheDir(), "share");
                if (!dir.exists() && !dir.mkdirs()) throw new IOExceptionLike("could not create dir");
                File[] old = dir.listFiles();                      // don't leave earlier exports (backups, reports) in the cache
                if (old != null) for (File f : old) f.delete();
                // keep the name flat and safe — it becomes a file name on disk
                File file = new File(dir, new File(name).getName());
                try (FileOutputStream os = new FileOutputStream(file)) {
                    os.write(bytes);
                }
                shareFile(file, mime);
                call.resolve(new JSObject());
            } catch (Exception e) {
                call.reject("share failed: " + e.getClass().getSimpleName(), "ESHARE", e);
            }
        });
    }

    @PluginMethod
    public void deviceInfo(PluginCall call) {
        JSObject out = new JSObject();
        out.put("model", Build.MODEL);
        out.put("manufacturer", Build.MANUFACTURER);
        out.put("release", Build.VERSION.RELEASE);
        out.put("sdkInt", Build.VERSION.SDK_INT);
        try {
            String versionName = getContext().getPackageManager().getPackageInfo(getContext().getPackageName(), 0).versionName;
            out.put("versionName", versionName == null ? "" : versionName);
        } catch (Exception ignored) {
            // version is optional for the report
        }
        call.resolve(out);
    }

    private void shareFile(File file, String mime) {
        Context context = getContext();
        Uri uri = FileProvider.getUriForFile(context, context.getPackageName() + ".fileprovider", file);
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType(mime);
        intent.putExtra(Intent.EXTRA_STREAM, uri);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        Intent chooser = Intent.createChooser(intent, null);
        chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(chooser);
    }

    private JSObject readResponse(HttpURLConnection conn) throws Exception {
        int status = conn.getResponseCode();
        InputStream is = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
        StringBuilder sb = new StringBuilder();
        if (is != null) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0 && sb.length() < MAX_RESPONSE_BYTES) {
                sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
            }
            is.close();
        }
        JSObject out = new JSObject();
        out.put("status", status);
        out.put("data", sb.toString());
        return out;
    }

    private static final class IOExceptionLike extends Exception {
        IOExceptionLike(String message) { super(message); }
    }
}
