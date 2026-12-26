package com.j4k.pakra;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Generates a complete, standalone Android overlay mod-menu project
 * as a zip the user can open in Android Studio and build.
 *
 * <p>The generated project is framework-only Java (no AndroidX):
 * a {@code MainActivity} that requests the draw-over-other-apps
 * permission and starts/stops a {@code ModMenuService}, and the
 * service itself, which shows a draggable floating icon that opens
 * a collapsible panel of toggles, sliders and buttons. Feature
 * values persist in {@code SharedPreferences}. The feature list is
 * baked into a generated {@code FeatureConfig.java}.
 *
 * <p>Honest scope, also stated in the generated README: this is a
 * standalone overlay app. Injecting its compiled dex into another
 * APK with Pakra does not by itself make the menu appear inside
 * that app - Android only starts a service that is declared in the
 * host app's manifest, and Pakra's string-pool edits cannot insert
 * a new manifest component. The supported route is to run the menu
 * as its own overlay app beside an app you own or may modify.
 *
 * <p>All user input (app name, package name, feature labels) is
 * sanitized and escaped before it lands in generated Java/XML, so a
 * quote or angle bracket in a label cannot break the project.
 */
public final class ModMenuTemplate {

    private ModMenuTemplate() {
    }

    private static final int MAX_FEATURES = 50;
    private static final int MAX_LABEL_CHARS = 60;
    private static final int MAX_APP_NAME_CHARS = 40;

    private static final int KIND_TOGGLE = 0;
    private static final int KIND_SLIDER = 1;
    private static final int KIND_BUTTON = 2;

    /** One parsed feature line. */
    private static final class Feature {
        final int kind;
        final String label;
        final int min;
        final int max;
        final int def;

        Feature(int kind, String label, int min, int max, int def) {
            this.kind = kind;
            this.label = label;
            this.min = min;
            this.max = max;
            this.def = def;
        }
    }

    /**
     * Example feature lines, one per line, in the accepted format:
     * {@code toggle:Label}, {@code slider:Label:min:max:default},
     * {@code button:Label}. Show this in the UI as the starting
     * text the user edits.
     */
    public static String defaultFeaturesText() {
        return "toggle:Example Toggle\n"
                + "slider:Example Slider:0:100:50\n"
                + "button:Example Button\n";
    }

    /**
     * Write the project zip into {@code destDir} and return it.
     * The file is named {@code <app-slug>-modmenu-project.zip},
     * made unique with {@link ZipTools#uniqueFile(File)}.
     *
     * @param features feature lines (see
     *        {@link #defaultFeaturesText()}); each list item may
     *        itself contain several lines. Null/empty falls back
     *        to the defaults; invalid lines are skipped, and if
     *        nothing valid remains the defaults are used.
     */
    public static File generateProjectZip(File destDir, String appName,
                                          String packageName,
                                          List<String> features)
            throws Exception {
        if (destDir == null) {
            throw new IOException("Destination folder is required.");
        }
        if (!destDir.exists() && !destDir.mkdirs()) {
            throw new IOException("Cannot create folder "
                    + destDir.getAbsolutePath());
        }
        final String cleanAppName = sanitizeAppName(appName);
        final String cleanPackage = sanitizePackage(packageName);
        final List<Feature> parsed = parseFeatures(features);
        final String packagePath = cleanPackage.replace('.', '/');

        File dest = ZipTools.uniqueFile(new File(destDir,
                slug(cleanAppName) + "-modmenu-project.zip"));
        boolean ok = false;
        try (ZipOutputStream zip = new ZipOutputStream(
                new BufferedOutputStream(new FileOutputStream(dest)))) {
            writeEntry(zip, "settings.gradle", settingsGradle(cleanAppName));
            writeEntry(zip, "build.gradle", rootBuildGradle());
            writeEntry(zip, "gradle.properties", gradleProperties());
            writeEntry(zip, "app/build.gradle", appBuildGradle(cleanPackage));
            writeEntry(zip, "app/src/main/AndroidManifest.xml",
                    manifestXml(cleanAppName));
            writeEntry(zip, "app/src/main/res/values/strings.xml",
                    stringsXml(cleanAppName));
            writeEntry(zip, "app/src/main/java/" + packagePath
                    + "/FeatureConfig.java",
                    featureConfigJava(cleanAppName, cleanPackage, parsed));
            writeEntry(zip, "app/src/main/java/" + packagePath
                    + "/MainActivity.java",
                    mainActivityJava(cleanPackage));
            writeEntry(zip, "app/src/main/java/" + packagePath
                    + "/ModMenuService.java",
                    modMenuServiceJava(cleanPackage));
            writeEntry(zip, "README.md",
                    readme(cleanAppName, cleanPackage, parsed));
            writeEntry(zip, "smali/hook-examples.txt",
                    hookExamples(cleanPackage));
            zip.finish();
            ok = dest.isFile() && dest.length() > 0;
            if (!ok) {
                throw new IOException("Project zip was not written.");
            }
        } finally {
            if (!ok && dest.exists() && !dest.delete()) {
                dest.deleteOnExit();
            }
        }
        return dest;
    }

    // ==================================================================
    // Input parsing / sanitizing
    // ==================================================================

    private static List<Feature> parseFeatures(List<String> features) {
        List<Feature> result = new ArrayList<>();
        if (features != null) {
            for (String item : features) {
                if (item == null) {
                    continue;
                }
                for (String rawLine : item.split("\n")) {
                    if (result.size() >= MAX_FEATURES) {
                        break;
                    }
                    Feature feature = parseFeatureLine(rawLine,
                            result.size() + 1);
                    if (feature != null) {
                        result.add(feature);
                    }
                }
            }
        }
        if (result.isEmpty()) {
            for (String rawLine : defaultFeaturesText().split("\n")) {
                Feature feature = parseFeatureLine(rawLine,
                        result.size() + 1);
                if (feature != null) {
                    result.add(feature);
                }
            }
        }
        return result;
    }

    /** Parse one line; returns null for blank/unknown lines. */
    private static Feature parseFeatureLine(String rawLine, int index) {
        if (rawLine == null) {
            return null;
        }
        String line = rawLine.trim();
        if (line.isEmpty() || line.startsWith("#")) {
            return null;
        }
        int colon = line.indexOf(':');
        if (colon <= 0) {
            return null;
        }
        String kindText = line.substring(0, colon).trim()
                .toLowerCase(Locale.US);
        String rest = line.substring(colon + 1).trim();
        if ("toggle".equals(kindText)) {
            return new Feature(KIND_TOGGLE, sanitizeLabel(rest, index),
                    0, 1, 0);
        }
        if ("button".equals(kindText)) {
            return new Feature(KIND_BUTTON, sanitizeLabel(rest, index),
                    0, 1, 0);
        }
        if ("slider".equals(kindText)) {
            // slider:Label:min:max:default - the label itself must
            // not contain ':'; documented in the generated README.
            String[] parts = rest.split(":", -1);
            String label = parts.length > 0 ? parts[0] : "";
            int min = parseIntOr(parts.length > 1 ? parts[1] : null, 0);
            int max = parseIntOr(parts.length > 2 ? parts[2] : null, 100);
            int def = parseIntOr(parts.length > 3 ? parts[3] : null,
                    min + (max - min) / 2);
            if (max <= min) {
                max = min + 1;
            }
            if (max - min > 100000) {
                max = min + 100000;
            }
            def = Math.max(min, Math.min(max, def));
            return new Feature(KIND_SLIDER, sanitizeLabel(label, index),
                    min, max, def);
        }
        return null;
    }

    private static int parseIntOr(String text, int fallback) {
        if (text == null) {
            return fallback;
        }
        try {
            return Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static String sanitizeLabel(String label, int index) {
        String clean = stripControls(label == null ? "" : label).trim();
        if (clean.length() > MAX_LABEL_CHARS) {
            clean = clean.substring(0, MAX_LABEL_CHARS).trim();
        }
        return clean.isEmpty() ? "Feature " + index : clean;
    }

    private static String sanitizeAppName(String appName) {
        String clean = stripControls(appName == null ? "" : appName)
                .trim();
        // Never let the name collide with a template placeholder.
        while (clean.contains("__")) {
            clean = clean.replace("__", "_");
        }
        if (clean.length() > MAX_APP_NAME_CHARS) {
            clean = clean.substring(0, MAX_APP_NAME_CHARS).trim();
        }
        return clean.isEmpty() ? "Mod Menu" : clean;
    }

    private static String stripControls(String text) {
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            out.append(c < 0x20 || c == 0x7F ? ' ' : c);
        }
        return out.toString();
    }

    /**
     * Force a valid Java package name: lowercase segments of
     * [a-z0-9_], never starting with a digit, never a Java keyword,
     * at least two segments.
     */
    private static String sanitizePackage(String packageName) {
        String raw = packageName == null ? ""
                : packageName.trim().toLowerCase(Locale.US);
        List<String> segments = new ArrayList<>();
        for (String part : raw.split("\\.")) {
            StringBuilder segment = new StringBuilder();
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                        || c == '_') {
                    segment.append(c);
                }
            }
            String clean = segment.toString();
            if (clean.isEmpty()) {
                continue;
            }
            if (clean.charAt(0) >= '0' && clean.charAt(0) <= '9') {
                clean = "a" + clean;
            }
            if (isJavaKeyword(clean)) {
                clean = clean + "x";
            }
            if (clean.length() > 30) {
                clean = clean.substring(0, 30);
            }
            segments.add(clean);
            if (segments.size() >= 6) {
                break;
            }
        }
        if (segments.isEmpty()) {
            return "com.example.modmenu";
        }
        if (segments.size() == 1) {
            segments.add(0, "com");
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < segments.size(); i++) {
            if (i > 0) {
                out.append('.');
            }
            out.append(segments.get(i));
        }
        return out.toString();
    }

    private static boolean isJavaKeyword(String word) {
        switch (word) {
            case "abstract": case "assert": case "boolean":
            case "break": case "byte": case "case": case "catch":
            case "char": case "class": case "const": case "continue":
            case "default": case "do": case "double": case "else":
            case "enum": case "extends": case "final": case "finally":
            case "float": case "for": case "goto": case "if":
            case "implements": case "import": case "instanceof":
            case "int": case "interface": case "long": case "native":
            case "new": case "package": case "private":
            case "protected": case "public": case "return":
            case "short": case "static": case "strictfp": case "super":
            case "switch": case "synchronized": case "this":
            case "throw": case "throws": case "transient": case "try":
            case "void": case "volatile": case "while":
            case "true": case "false": case "null":
                return true;
            default:
                return false;
        }
    }

    private static String slug(String appName) {
        StringBuilder out = new StringBuilder();
        String lower = appName.toLowerCase(Locale.US);
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                out.append(c);
            } else if (out.length() > 0
                    && out.charAt(out.length() - 1) != '-') {
                out.append('-');
            }
        }
        String slug = out.toString();
        while (slug.endsWith("-")) {
            slug = slug.substring(0, slug.length() - 1);
        }
        return slug.isEmpty() ? "modmenu" : slug;
    }

    /** Escape a string for use inside a Java "..." literal. */
    private static String escapeJava(String text) {
        StringBuilder out = new StringBuilder(text.length() + 8);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20 || c == 0x7F) {
                        out.append(String.format(Locale.US,
                                "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                    break;
            }
        }
        return out.toString();
    }

    /** Escape a string for XML text / attribute values. */
    private static String escapeXml(String text) {
        return text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&apos;");
    }

    private static void writeEntry(ZipOutputStream zip, String name,
                                   String content) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(System.currentTimeMillis());
        zip.putNextEntry(entry);
        zip.write(content.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
    }

    // ==================================================================
    // Gradle / manifest templates
    // ==================================================================

    private static String settingsGradle(String appName) {
        return """
                pluginManagement {
                    repositories {
                        google()
                        mavenCentral()
                        gradlePluginPortal()
                    }
                }
                dependencyResolutionManagement {
                    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
                    repositories {
                        google()
                        mavenCentral()
                    }
                }
                rootProject.name = '__APP_NAME__'
                include ':app'
                """.replace("__APP_NAME__", appName
                        .replace("\\", "\\\\").replace("'", "\\'"));
    }

    private static String rootBuildGradle() {
        return """
                // Top-level build file. Framework-only project: no
                // AndroidX and no third-party dependencies.
                plugins {
                    id 'com.android.application' version '8.5.2' apply false
                }
                """;
    }

    private static String gradleProperties() {
        return """
                org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8
                android.nonTransitiveRClass=true
                """;
    }

    private static String appBuildGradle(String packageName) {
        return """
                plugins {
                    id 'com.android.application'
                }

                android {
                    namespace '__PACKAGE__'
                    compileSdk 34

                    defaultConfig {
                        applicationId '__PACKAGE__'
                        minSdk 26
                        targetSdk 34
                        versionCode 1
                        versionName '1.0'
                    }

                    buildTypes {
                        release {
                            minifyEnabled false
                        }
                    }

                    compileOptions {
                        sourceCompatibility JavaVersion.VERSION_17
                        targetCompatibility JavaVersion.VERSION_17
                    }
                }
                """.replace("__PACKAGE__", packageName);
    }

    private static String manifestXml(String appName) {
        return """
                <?xml version="1.0" encoding="utf-8"?>
                <manifest xmlns:android="http://schemas.android.com/apk/res/android">

                    <!-- Draw the floating icon/panel over other apps.
                         The user must also grant it in Settings; see
                         MainActivity. -->
                    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />
                    <!-- Keep the overlay service alive in the background. -->
                    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
                    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE" />

                    <application
                        android:allowBackup="true"
                        android:label="@string/app_name"
                        android:supportsRtl="true"
                        android:theme="@android:style/Theme.Material.NoActionBar">

                        <activity
                            android:name=".MainActivity"
                            android:exported="true">
                            <intent-filter>
                                <action android:name="android.intent.action.MAIN" />
                                <category android:name="android.intent.category.LAUNCHER" />
                            </intent-filter>
                        </activity>

                        <service
                            android:name=".ModMenuService"
                            android:exported="false"
                            android:foregroundServiceType="specialUse">
                            <property
                                android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"
                                android:value="User-controlled overlay mod menu panel" />
                        </service>
                    </application>
                </manifest>
                """.replace("__APP_NAME__", escapeXml(appName));
    }

    private static String stringsXml(String appName) {
        return """
                <?xml version="1.0" encoding="utf-8"?>
                <resources>
                    <string name="app_name">__APP_NAME__</string>
                </resources>
                """.replace("__APP_NAME__", escapeXml(appName));
    }

    // ==================================================================
    // Generated Java: FeatureConfig
    // ==================================================================

    private static String featureConfigJava(String appName,
                                            String packageName,
                                            List<Feature> features) {
        StringBuilder rows = new StringBuilder();
        for (Feature feature : features) {
            rows.append("            new Feature(")
                    .append(kindConstant(feature.kind)).append(", \"")
                    .append(escapeJava(feature.label)).append("\", ")
                    .append(feature.min).append(", ")
                    .append(feature.max).append(", ")
                    .append(feature.def).append("),\n");
        }
        return """
                package __PACKAGE__;

                /**
                 * Generated by Pakra ModMenuTemplate. Edit the feature
                 * list here, or regenerate the project from Pakra with
                 * new feature lines:
                 *   toggle:Label
                 *   slider:Label:min:max:default
                 *   button:Label
                 */
                public final class FeatureConfig {

                    public static final String APP_NAME = "__APP_NAME__";
                    public static final String PACKAGE_NAME = "__PACKAGE__";

                    public static final int KIND_TOGGLE = 0;
                    public static final int KIND_SLIDER = 1;
                    public static final int KIND_BUTTON = 2;

                    public static final class Feature {
                        public final int kind;
                        public final String label;
                        public final int min;
                        public final int max;
                        public final int def;

                        public Feature(int kind, String label,
                                       int min, int max, int def) {
                            this.kind = kind;
                            this.label = label;
                            this.min = min;
                            this.max = max;
                            this.def = def;
                        }
                    }

                    public static final Feature[] FEATURES = {
                __FEATURE_ROWS__    };

                    private FeatureConfig() {
                    }
                }
                """.replace("__PACKAGE__", packageName)
                .replace("__APP_NAME__", escapeJava(appName))
                .replace("__FEATURE_ROWS__", rows.toString());
    }

    private static String kindConstant(int kind) {
        switch (kind) {
            case KIND_SLIDER:
                return "KIND_SLIDER";
            case KIND_BUTTON:
                return "KIND_BUTTON";
            case KIND_TOGGLE:
            default:
                return "KIND_TOGGLE";
        }
    }

    // ==================================================================
    // Generated Java: MainActivity
    // ==================================================================

    private static String mainActivityJava(String packageName) {
        return """
                package __PACKAGE__;

                import android.app.Activity;
                import android.content.Intent;
                import android.net.Uri;
                import android.os.Bundle;
                import android.provider.Settings;
                import android.view.View;
                import android.widget.Button;
                import android.widget.LinearLayout;
                import android.widget.TextView;
                import android.widget.Toast;

                /**
                 * Launcher screen: asks for the draw-over-other-apps
                 * permission, then starts/stops the overlay service.
                 * Framework-only (no AndroidX).
                 */
                public class MainActivity extends Activity {

                    private TextView statusView;

                    @Override
                    protected void onCreate(Bundle savedInstanceState) {
                        super.onCreate(savedInstanceState);

                        LinearLayout root = new LinearLayout(this);
                        root.setOrientation(LinearLayout.VERTICAL);
                        int pad = dp(24);
                        root.setPadding(pad, pad, pad, pad);

                        TextView title = new TextView(this);
                        title.setText(FeatureConfig.APP_NAME);
                        title.setTextSize(24);
                        root.addView(title);

                        statusView = new TextView(this);
                        statusView.setPadding(0, dp(12), 0, dp(12));
                        root.addView(statusView);

                        Button permissionButton = new Button(this);
                        permissionButton.setText("Grant overlay permission");
                        permissionButton.setOnClickListener(
                                new View.OnClickListener() {
                                    @Override
                                    public void onClick(View v) {
                                        requestOverlayPermission();
                                    }
                                });
                        root.addView(permissionButton);

                        Button startButton = new Button(this);
                        startButton.setText("Start mod menu");
                        startButton.setOnClickListener(
                                new View.OnClickListener() {
                                    @Override
                                    public void onClick(View v) {
                                        startMenu();
                                    }
                                });
                        root.addView(startButton);

                        Button stopButton = new Button(this);
                        stopButton.setText("Stop mod menu");
                        stopButton.setOnClickListener(
                                new View.OnClickListener() {
                                    @Override
                                    public void onClick(View v) {
                                        stopService(new Intent(
                                                MainActivity.this,
                                                ModMenuService.class));
                                        Toast.makeText(MainActivity.this,
                                                "Mod menu stopped",
                                                Toast.LENGTH_SHORT).show();
                                    }
                                });
                        root.addView(stopButton);

                        TextView hint = new TextView(this);
                        hint.setPadding(0, dp(16), 0, 0);
                        hint.setText("After starting, a floating MOD icon "
                                + "appears. Drag it anywhere; tap it to "
                                + "open or close the panel. Feature "
                                + "values are saved on this device.");
                        root.addView(hint);

                        setContentView(root);
                    }

                    @Override
                    protected void onResume() {
                        super.onResume();
                        refreshStatus();
                    }

                    private void refreshStatus() {
                        if (statusView == null) {
                            return;
                        }
                        statusView.setText(Settings.canDrawOverlays(this)
                                ? "Overlay permission: granted"
                                : "Overlay permission: not granted yet");
                    }

                    private void requestOverlayPermission() {
                        if (Settings.canDrawOverlays(this)) {
                            Toast.makeText(this,
                                    "Overlay permission already granted",
                                    Toast.LENGTH_SHORT).show();
                            refreshStatus();
                            return;
                        }
                        Intent intent = new Intent(
                                Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                                Uri.parse("package:" + getPackageName()));
                        startActivity(intent);
                    }

                    private void startMenu() {
                        if (!Settings.canDrawOverlays(this)) {
                            Toast.makeText(this,
                                    "Grant the overlay permission first",
                                    Toast.LENGTH_LONG).show();
                            requestOverlayPermission();
                            return;
                        }
                        startForegroundService(new Intent(this,
                                ModMenuService.class));
                        Toast.makeText(this, "Mod menu started",
                                Toast.LENGTH_SHORT).show();
                    }

                    private int dp(int value) {
                        return Math.round(value * getResources()
                                .getDisplayMetrics().density);
                    }
                }
                """.replace("__PACKAGE__", packageName);
    }

    // ==================================================================
    // Generated Java: ModMenuService
    // ==================================================================

    private static String modMenuServiceJava(String packageName) {
        return """
                package __PACKAGE__;

                import android.app.Notification;
                import android.app.NotificationChannel;
                import android.app.NotificationManager;
                import android.app.Service;
                import android.content.Context;
                import android.content.Intent;
                import android.content.SharedPreferences;
                import android.graphics.Color;
                import android.graphics.PixelFormat;
                import android.graphics.drawable.GradientDrawable;
                import android.os.IBinder;
                import android.provider.Settings;
                import android.view.Gravity;
                import android.view.MotionEvent;
                import android.view.View;
                import android.view.WindowManager;
                import android.widget.Button;
                import android.widget.CompoundButton;
                import android.widget.LinearLayout;
                import android.widget.ScrollView;
                import android.widget.SeekBar;
                import android.widget.Switch;
                import android.widget.TextView;
                import android.widget.Toast;

                /**
                 * Floating overlay mod menu: a draggable icon that opens
                 * a collapsible panel of toggles, sliders and buttons
                 * from FeatureConfig.FEATURES. Values persist in
                 * SharedPreferences ("modmenu" file, keys feature_N).
                 *
                 * Put your own logic in onFeatureChanged /
                 * onFeatureButton. This template only stores and
                 * reports values; it does not reach inside other apps.
                 */
                public class ModMenuService extends Service {

                    private static final String PREFS = "modmenu";
                    private static final String CHANNEL_ID = "modmenu";
                    private static final int NOTIFICATION_ID = 1;

                    private WindowManager windowManager;
                    private SharedPreferences prefs;
                    private TextView iconView;
                    private LinearLayout panelView;
                    private WindowManager.LayoutParams iconParams;
                    private WindowManager.LayoutParams panelParams;
                    private boolean panelShown;

                    @Override
                    public void onCreate() {
                        super.onCreate();
                        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
                        windowManager = (WindowManager) getSystemService(
                                Context.WINDOW_SERVICE);
                        startInForeground();
                        if (!Settings.canDrawOverlays(this)
                                || windowManager == null) {
                            Toast.makeText(this,
                                    "Overlay permission is not granted",
                                    Toast.LENGTH_LONG).show();
                            stopSelf();
                            return;
                        }
                        showIcon();
                        buildPanel();
                    }

                    @Override
                    public int onStartCommand(Intent intent, int flags,
                                              int startId) {
                        return START_STICKY;
                    }

                    @Override
                    public IBinder onBind(Intent intent) {
                        return null;
                    }

                    @Override
                    public void onDestroy() {
                        removeView(iconView);
                        if (panelShown) {
                            removeView(panelView);
                            panelShown = false;
                        }
                        super.onDestroy();
                    }

                    // --------------------------------------------------
                    // Foreground notification (required to keep running)
                    // --------------------------------------------------

                    private void startInForeground() {
                        NotificationManager manager = (NotificationManager)
                                getSystemService(NOTIFICATION_SERVICE);
                        if (manager != null) {
                            NotificationChannel channel =
                                    new NotificationChannel(CHANNEL_ID,
                                            FeatureConfig.APP_NAME,
                                            NotificationManager
                                                    .IMPORTANCE_LOW);
                            manager.createNotificationChannel(channel);
                        }
                        Notification notification =
                                new Notification.Builder(this, CHANNEL_ID)
                                        .setContentTitle(
                                                FeatureConfig.APP_NAME)
                                        .setContentText(
                                                "Mod menu is running")
                                        .setSmallIcon(android.R.drawable
                                                .ic_dialog_info)
                                        .setOngoing(true)
                                        .build();
                        startForeground(NOTIFICATION_ID, notification);
                    }

                    // --------------------------------------------------
                    // Floating icon (drag to move, tap to toggle panel)
                    // --------------------------------------------------

                    private void showIcon() {
                        iconView = new TextView(this);
                        iconView.setText("MOD");
                        iconView.setTextColor(Color.WHITE);
                        iconView.setTextSize(13);
                        iconView.setGravity(Gravity.CENTER);
                        GradientDrawable bg = new GradientDrawable();
                        bg.setShape(GradientDrawable.OVAL);
                        bg.setColor(0xE61B5E20);
                        bg.setStroke(dp(2), Color.WHITE);
                        iconView.setBackground(bg);

                        iconParams = overlayParams(dp(56), dp(56));
                        iconParams.gravity = Gravity.TOP | Gravity.START;
                        iconParams.x = dp(16);
                        iconParams.y = dp(160);

                        iconView.setOnTouchListener(
                                new View.OnTouchListener() {
                                    private int startX;
                                    private int startY;
                                    private float downRawX;
                                    private float downRawY;
                                    private boolean moved;

                                    @Override
                                    public boolean onTouch(View v,
                                                           MotionEvent e) {
                                        switch (e.getAction()) {
                                            case MotionEvent.ACTION_DOWN:
                                                startX = iconParams.x;
                                                startY = iconParams.y;
                                                downRawX = e.getRawX();
                                                downRawY = e.getRawY();
                                                moved = false;
                                                return true;
                                            case MotionEvent.ACTION_MOVE:
                                                int dx = Math.round(
                                                        e.getRawX()
                                                                - downRawX);
                                                int dy = Math.round(
                                                        e.getRawY()
                                                                - downRawY);
                                                if (Math.abs(dx) > dp(4)
                                                        || Math.abs(dy)
                                                        > dp(4)) {
                                                    moved = true;
                                                }
                                                iconParams.x = Math.max(0,
                                                        startX + dx);
                                                iconParams.y = Math.max(0,
                                                        startY + dy);
                                                updateView(iconView,
                                                        iconParams);
                                                return true;
                                            case MotionEvent.ACTION_UP:
                                                if (!moved) {
                                                    togglePanel();
                                                }
                                                return true;
                                            default:
                                                return false;
                                        }
                                    }
                                });
                        windowManager.addView(iconView, iconParams);
                    }

                    // --------------------------------------------------
                    // Collapsible panel
                    // --------------------------------------------------

                    private void buildPanel() {
                        panelView = new LinearLayout(this);
                        panelView.setOrientation(LinearLayout.VERTICAL);
                        GradientDrawable bg = new GradientDrawable();
                        bg.setCornerRadius(dp(14));
                        bg.setColor(0xF2121212);
                        bg.setStroke(dp(1), 0xFF2E7D32);
                        panelView.setBackground(bg);
                        panelView.setPadding(dp(14), dp(10), dp(14),
                                dp(12));

                        LinearLayout header = new LinearLayout(this);
                        header.setOrientation(LinearLayout.HORIZONTAL);
                        header.setGravity(Gravity.CENTER_VERTICAL);

                        TextView title = new TextView(this);
                        title.setText(FeatureConfig.APP_NAME);
                        title.setTextColor(Color.WHITE);
                        title.setTextSize(16);
                        header.addView(title, new LinearLayout.LayoutParams(
                                0, LinearLayout.LayoutParams.WRAP_CONTENT,
                                1f));

                        TextView close = new TextView(this);
                        close.setText("X");
                        close.setTextColor(Color.WHITE);
                        close.setTextSize(16);
                        close.setPadding(dp(10), dp(2), dp(4), dp(2));
                        close.setOnClickListener(
                                new View.OnClickListener() {
                                    @Override
                                    public void onClick(View v) {
                                        togglePanel();
                                    }
                                });
                        header.addView(close);
                        panelView.addView(header);

                        ScrollView scroll = new ScrollView(this);
                        LinearLayout content = new LinearLayout(this);
                        content.setOrientation(LinearLayout.VERTICAL);
                        for (int i = 0; i < FeatureConfig.FEATURES.length;
                                i++) {
                            content.addView(featureRow(i,
                                    FeatureConfig.FEATURES[i]));
                        }
                        scroll.addView(content);
                        panelView.addView(scroll,
                                new LinearLayout.LayoutParams(
                                        LinearLayout.LayoutParams
                                                .MATCH_PARENT,
                                        LinearLayout.LayoutParams
                                                .WRAP_CONTENT));

                        panelParams = overlayParams(dp(280),
                                WindowManager.LayoutParams.WRAP_CONTENT);
                        panelParams.gravity = Gravity.TOP | Gravity.START;
                    }

                    private void togglePanel() {
                        if (panelView == null || windowManager == null) {
                            return;
                        }
                        try {
                            if (panelShown) {
                                windowManager.removeView(panelView);
                                panelShown = false;
                            } else {
                                panelParams.x = Math.max(0, iconParams.x);
                                panelParams.y = Math.max(0,
                                        iconParams.y + dp(64));
                                windowManager.addView(panelView,
                                        panelParams);
                                panelShown = true;
                            }
                        } catch (RuntimeException ignored) {
                            panelShown = false;
                        }
                    }

                    // --------------------------------------------------
                    // Feature rows
                    // --------------------------------------------------

                    private View featureRow(final int index,
                                            final FeatureConfig.Feature f) {
                        final String key = "feature_" + index;
                        if (f.kind == FeatureConfig.KIND_SLIDER) {
                            return sliderRow(key, f);
                        }
                        if (f.kind == FeatureConfig.KIND_BUTTON) {
                            Button button = new Button(this);
                            button.setText(f.label);
                            button.setAllCaps(false);
                            button.setOnClickListener(
                                    new View.OnClickListener() {
                                        @Override
                                        public void onClick(View v) {
                                            int count = prefs.getInt(
                                                    key + "_count", 0) + 1;
                                            prefs.edit().putInt(
                                                    key + "_count", count)
                                                    .apply();
                                            onFeatureButton(f.label, count);
                                        }
                                    });
                            return button;
                        }
                        LinearLayout row = new LinearLayout(this);
                        row.setOrientation(LinearLayout.HORIZONTAL);
                        row.setGravity(Gravity.CENTER_VERTICAL);
                        row.setPadding(0, dp(6), 0, dp(6));
                        TextView label = new TextView(this);
                        label.setText(f.label);
                        label.setTextColor(Color.WHITE);
                        row.addView(label, new LinearLayout.LayoutParams(0,
                                LinearLayout.LayoutParams.WRAP_CONTENT,
                                1f));
                        Switch toggle = new Switch(this);
                        toggle.setChecked(prefs.getBoolean(key, false));
                        toggle.setOnCheckedChangeListener(
                                new CompoundButton
                                        .OnCheckedChangeListener() {
                                    @Override
                                    public void onCheckedChanged(
                                            CompoundButton buttonView,
                                            boolean isChecked) {
                                        prefs.edit().putBoolean(key,
                                                isChecked).apply();
                                        onFeatureChanged(f.label,
                                                isChecked ? 1 : 0);
                                    }
                                });
                        row.addView(toggle);
                        return row;
                    }

                    private View sliderRow(final String key,
                                           final FeatureConfig.Feature f) {
                        LinearLayout box = new LinearLayout(this);
                        box.setOrientation(LinearLayout.VERTICAL);
                        box.setPadding(0, dp(6), 0, dp(6));

                        final TextView label = new TextView(this);
                        label.setTextColor(Color.WHITE);
                        box.addView(label);

                        int saved = prefs.getInt(key, f.def);
                        final int current = Math.max(f.min,
                                Math.min(f.max, saved));
                        label.setText(f.label + ": " + current);

                        SeekBar seek = new SeekBar(this);
                        seek.setMax(Math.max(1, f.max - f.min));
                        seek.setProgress(current - f.min);
                        seek.setOnSeekBarChangeListener(
                                new SeekBar.OnSeekBarChangeListener() {
                                    @Override
                                    public void onProgressChanged(
                                            SeekBar seekBar, int progress,
                                            boolean fromUser) {
                                        int value = f.min + progress;
                                        label.setText(f.label + ": "
                                                + value);
                                        if (fromUser) {
                                            prefs.edit().putInt(key, value)
                                                    .apply();
                                        }
                                    }

                                    @Override
                                    public void onStartTrackingTouch(
                                            SeekBar seekBar) {
                                    }

                                    @Override
                                    public void onStopTrackingTouch(
                                            SeekBar seekBar) {
                                        onFeatureChanged(f.label,
                                                f.min + seekBar
                                                        .getProgress());
                                    }
                                });
                        box.addView(seek);
                        return box;
                    }

                    // --------------------------------------------------
                    // Your logic goes here
                    // --------------------------------------------------

                    /** Called when a toggle flips or a slider settles. */
                    protected void onFeatureChanged(String label,
                                                    int value) {
                        Toast.makeText(this, label + " = " + value,
                                Toast.LENGTH_SHORT).show();
                    }

                    /** Called when a feature button is tapped. */
                    protected void onFeatureButton(String label,
                                                   int tapCount) {
                        Toast.makeText(this,
                                label + " (tap " + tapCount + ")",
                                Toast.LENGTH_SHORT).show();
                    }

                    // --------------------------------------------------
                    // Helpers
                    // --------------------------------------------------

                    private WindowManager.LayoutParams overlayParams(
                            int width, int height) {
                        return new WindowManager.LayoutParams(width, height,
                                WindowManager.LayoutParams
                                        .TYPE_APPLICATION_OVERLAY,
                                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
                                PixelFormat.TRANSLUCENT);
                    }

                    private void updateView(View view,
                                            WindowManager.LayoutParams p) {
                        try {
                            windowManager.updateViewLayout(view, p);
                        } catch (RuntimeException ignored) {
                            // View already removed; nothing to update.
                        }
                    }

                    private void removeView(View view) {
                        if (view == null || windowManager == null) {
                            return;
                        }
                        try {
                            windowManager.removeView(view);
                        } catch (RuntimeException ignored) {
                            // View was not attached.
                        }
                    }

                    private int dp(int value) {
                        return Math.round(value * getResources()
                                .getDisplayMetrics().density);
                    }
                }
                """.replace("__PACKAGE__", packageName);
    }

    // ==================================================================
    // README / smali examples
    // ==================================================================

    private static String readme(String appName, String packageName,
                                 List<Feature> features) {
        StringBuilder featureList = new StringBuilder();
        for (Feature feature : features) {
            featureList.append("- ").append(kindName(feature.kind))
                    .append(": ").append(feature.label);
            if (feature.kind == KIND_SLIDER) {
                featureList.append(" (").append(feature.min)
                        .append("..").append(feature.max)
                        .append(", default ").append(feature.def)
                        .append(")");
            }
            featureList.append("\n");
        }
        return """
                # __APP_NAME__ - overlay mod menu

                Generated by Pakra (ModMenuTemplate). Package:
                `__PACKAGE__`. Framework-only Java, no AndroidX, no
                third-party dependencies.

                ## Features in this build

                __FEATURE_LIST__
                Feature line format used to generate this project (one
                per line; slider labels must not contain ':'):

                    toggle:Label
                    slider:Label:min:max:default
                    button:Label

                To change features, edit
                `app/src/main/java/.../FeatureConfig.java` directly, or
                regenerate the project from Pakra with new lines.

                ## Build steps

                1. Unzip this project.
                2. Open the folder in Android Studio (this zip has no
                   Gradle wrapper; Android Studio will offer to create
                   one, or run `gradle wrapper` with a local Gradle).
                3. Let it sync, then Build > Build APK(s), or run the
                   `app` configuration on your phone.
                4. Install the APK, open __APP_NAME__, tap "Grant overlay
                   permission" and allow "Display over other apps".
                5. Tap "Start mod menu". A floating MOD icon appears:
                   drag it to move, tap it to open/close the panel.
                   Toggle/slider values persist in SharedPreferences.

                ## Where your logic goes

                `ModMenuService.onFeatureChanged(label, value)` and
                `onFeatureButton(label, tapCount)` are the hooks. The
                template only stores and reports values; what a feature
                actually does is your code. Only mod apps you own or
                have permission to modify.

                ## Standalone overlay use (supported route)

                Run this menu as its own app, floating over an app you
                own or may modify. The overlay cannot read or change
                another app's memory or code by itself; features that
                need that require code running inside the target app
                (see below) and the target owner's permission.

                ## Inject route (honest limits)

                You can compile this project, take its `classes.dex`,
                and use Pakra's Mod Studio "inject dex" to add it to a
                copy of another APK, then re-sign. But that alone does
                NOT make the menu appear inside that app: Android only
                starts services declared in the host app's
                AndroidManifest.xml, and Pakra's string-pool edits
                cannot insert a new `<service>` component into a binary
                manifest. The injected dex would sit unused unless the
                host app already declares the service or you rebuild
                the host manifest with a full manifest editor. The
                re-signed copy also has a different signature than the
                original, so it will not install over the original;
                uninstall first (this can erase the app's data), and
                the app may detect the change and refuse to run.

                See `smali/hook-examples.txt` for method-hook snippets
                to use with a smali editor on apps you own.
                """.replace("__APP_NAME__", appName)
                .replace("__PACKAGE__", packageName)
                .replace("__FEATURE_LIST__", featureList.toString());
    }

    private static String kindName(int kind) {
        switch (kind) {
            case KIND_SLIDER:
                return "slider";
            case KIND_BUTTON:
                return "button";
            case KIND_TOGGLE:
            default:
                return "toggle";
        }
    }

    private static String hookExamples(String packageName) {
        String descriptor = "L" + packageName.replace('.', '/')
                + "/ModMenuService;";
        return """
                Smali hook examples for __PACKAGE__
                ==================================

                Use with a smali editor (baksmali/apktool class of tool)
                on an app you own or have permission to modify. Pakra's
                Mod Studio can also print these snippets in-app. After
                any smali edit: rebuild the dex/APK, re-sign (Pakra Mod
                Studio > rebuild and re-sign), uninstall the original
                (different signature), then install and test. The app
                may detect tampering and refuse to run.

                Registers reminder: .locals N declares N local registers
                (v0..vN-1); parameters follow as p0, p1, ... (p0 is
                'this' in instance methods). If you add code that uses
                a new v-register, increase .locals. Keep the original
                .locals if you only reuse existing registers.

                ----------------------------------------------------------------
                1) Entry log - see when a method runs
                ----------------------------------------------------------------
                Insert at the top of the target method body:

                    const-string v0, "ModHook"
                    const-string v1, "target method entered"
                    invoke-static {v0, v1}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
                    move-result v0

                Needs .locals >= 2 in that method.

                ----------------------------------------------------------------
                2) Return true / false - force a boolean method result
                ----------------------------------------------------------------
                Replace the method body (method must return Z):

                    .method public isEnabled()Z
                        .locals 1
                        const/4 v0, 0x1
                        return v0
                    .end method

                Use const/4 v0, 0x0 for false.

                ----------------------------------------------------------------
                3) Return an int - force a numeric method result
                ----------------------------------------------------------------
                Replace the method body (method must return I):

                    .method public getLevel()I
                        .locals 1
                        const/16 v0, 0x64
                        return v0
                    .end method

                0x64 = 100. Use const (32-bit) for larger values.

                ----------------------------------------------------------------
                4) Call a static helper at method entry
                ----------------------------------------------------------------
                Insert at the top of the target method body, pointing at
                a public static no-arg method in your own injected dex:

                    invoke-static {}, __DESCRIPTOR__->onHook()V

                You must add that method to your dex and inject the dex
                (Pakra Mod Studio > inject dex). A missing class/method
                crashes the app at runtime, so test on your own build
                first. Note the overlay service itself still needs a
                <service> entry in the host manifest to be started by
                Android; see README.md "Inject route (honest limits)".
                """.replace("__PACKAGE__", packageName)
                .replace("__DESCRIPTOR__", descriptor);
    }
}
