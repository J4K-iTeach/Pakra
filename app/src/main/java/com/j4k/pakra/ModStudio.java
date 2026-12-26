package com.j4k.pakra;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Modder engine: inject dex / native libs / assets into an APK copy,
 * patch same-length strings, explain the overlay-permission limit,
 * generate smali hook snippets, and rebuild + re-sign.
 *
 * <p>Honest scope: this only edits APKs the user owns or has
 * permission to modify (their own apps, open-source builds, test
 * builds). It contains no license, DRM, or payment bypass. Every
 * edit writes a new {@code <base>_mod.apk} copy; the original is
 * untouched. A modified APK must be re-signed before it installs,
 * and the new signature will differ from the original, so it cannot
 * install over the original. Apps with tamper detection may refuse
 * to run after any edit - that is reported, never hidden.
 *
 * <p>All methods do file IO and must be called off the UI thread.
 * Inputs are validated defensively (zip-slip guard on entry paths,
 * DEX/ELF magic checks, size caps); failures throw with a
 * user-readable reason instead of producing a broken APK.
 */
public final class ModStudio {

    /** Result of an operation that produces a file plus a report. */
    public static final class Result {
        /** Output file, or null when no change was made. */
        public final File file;
        /** Human-readable report of what happened. */
        public final String report;

        public Result(File file, String report) {
            this.file = file;
            this.report = report == null ? "" : report;
        }
    }

    private ModStudio() {
    }

    private static final String OVERLAY_PERMISSION =
            "android.permission.SYSTEM_ALERT_WINDOW";
    private static final long MAX_ENTRY_BYTES = 128L * 1024L * 1024L;
    private static final int MAX_ENTRIES = 200_000;

    // ==================================================================
    // Guide
    // ==================================================================

    /** In-app explanation of the full modding workflow. */
    public static String workflowGuide() {
        StringBuilder out = new StringBuilder();
        out.append("Mod Studio workflow\n");
        out.append("===================\n\n");
        out.append("Use this only on apps you own or have permission to "
                + "modify: your own apps, open-source builds, or test "
                + "builds. Mod Studio has no license, DRM, or payment "
                + "bypass, and patching someone else's app to remove "
                + "paid features is not supported.\n\n");
        out.append("1. Analyze the APK\n");
        out.append("   Open the APK in Pakra: manifest, permissions, "
                + "components, dex classes, native libs, anti-tamper "
                + "scan. Know what the app is before touching it.\n\n");
        out.append("2. Find the target\n");
        out.append("   Search dex strings, class names, and method "
                + "lists for the class/method/string you want to "
                + "change. Note the exact class descriptor "
                + "(Lcom/example/Foo;) and method signature.\n\n");
        out.append("3. Patch\n");
        out.append("   Same-length string patches can be done here "
                + "directly (patchString). Logic changes need a "
                + "smali edit: use the hook snippets as a starting "
                + "point, edit, and rebuild the dex with your usual "
                + "tooling, then inject the new dex.\n\n");
        out.append("4. Inject\n");
        out.append("   Add a new classesN.dex, a native .so for the "
                + "right ABI, or assets. Each inject writes a fresh "
                + "<name>_mod.apk copy and strips the old signature "
                + "files; the original APK is never touched.\n\n");
        out.append("5. Add an overlay mod menu (optional)\n");
        out.append("   Generate the mod-menu project template, build "
                + "it as its own app, and run it as a standalone "
                + "overlay. Injecting its dex into another app also "
                + "needs its service declared in that app's manifest, "
                + "which a string-pool edit cannot do - see "
                + "addOverlayPermission for the honest limit.\n\n");
        out.append("6. Rebuild and re-sign\n");
        out.append("   Any edit breaks the original signature, so "
                + "re-signing is required before install. Keep the "
                + "generated keystore and password: future updates "
                + "must use the same key.\n\n");
        out.append("7. Install and test\n");
        out.append("   The re-signed APK has a different signature "
                + "than the original, so uninstall the original "
                + "first (back up its data). Then install and test "
                + "on a real device.\n\n");
        out.append("Honest limits\n");
        out.append("- Re-signing is always required after an edit.\n");
        out.append("- Tamper detection (signature checks, packers, "
                + "integrity checks) may make a modified app refuse "
                + "to run. The anti-tamper scan only hints at this; "
                + "it cannot prove an app will accept edits.\n");
        out.append("- String patches here are exact-length only; a "
                + "different length needs a full dex/pool rebuild.\n");
        out.append("- Adding a manifest permission or component "
                + "needs a real binary-XML rebuild, not a "
                + "string-pool edit.\n");
        return out.toString();
    }

    // ==================================================================
    // Inject: generic entry / dex / native lib / asset
    // ==================================================================

    /**
     * Copies {@code apk} to a unique {@code <base>_mod.apk} in
     * {@code destDir}, adding or replacing {@code entryPath} with
     * the contents of {@code src}. Old META-INF signature files
     * (.SF/.RSA/.DSA/.EC) are stripped; MANIFEST.MF is kept (the
     * signer rewrites it). Compression method is preserved where
     * safe: copied STORED entries keep STORED with their original
     * CRC/size, a replaced STORED entry is re-stored with a fresh
     * CRC/size, and new .so / resources.arsc entries are STORED.
     */
    public static File injectEntry(File apk, File src, String entryPath,
                                   File destDir) throws Exception {
        requireApk(apk);
        requireFile(src, "File to inject");
        final String cleanPath = validateEntryPath(entryPath);
        Map<String, EntrySource> inject =
                new LinkedHashMap<String, EntrySource>();
        inject.put(cleanPath, EntrySource.fromFile(src));
        return rewriteApk(apk, destDir, inject);
    }

    /**
     * Injects {@code dex} as the next free {@code classesN.dex}
     * (classes.dex if the APK has none, otherwise max N + 1).
     * The dex magic is validated before anything is written.
     */
    public static File injectDex(File apk, File dex, File destDir)
            throws Exception {
        requireApk(apk);
        requireFile(dex, "DEX file");
        byte[] head = readHead(dex, 8);
        if (!DexEditor.isDex(head)) {
            throw new IllegalArgumentException(
                    "Not a DEX file (bad magic): " + dex.getName()
                            + ". Compile your code to a real .dex first.");
        }
        int max = 0;
        for (String name : entryNames(apk)) {
            int n = dexIndex(name);
            if (n > max) {
                max = n;
            }
        }
        String entryName = max == 0 ? "classes.dex"
                : "classes" + (max + 1) + ".dex";
        return injectEntry(apk, dex, entryName, destDir);
    }

    /**
     * Injects a native library as {@code lib/<abi>/<name>}.
     * The ELF magic and the ABI name are validated first.
     */
    public static File injectNativeLib(File apk, File so, String abi,
                                       File destDir) throws Exception {
        requireApk(apk);
        requireFile(so, "Native library");
        final String cleanAbi = validateAbi(abi);
        String name = so.getName();
        if (name == null || !name.toLowerCase(Locale.US).endsWith(".so")
                || name.indexOf('/') >= 0 || name.indexOf('\\') >= 0) {
            throw new IllegalArgumentException(
                    "Native library name must be a plain .so file name: "
                            + name);
        }
        byte[] head = readHead(so, 4);
        if (head.length < 4 || head[0] != 0x7F || head[1] != 'E'
                || head[2] != 'L' || head[3] != 'F') {
            throw new IllegalArgumentException(
                    "Not an ELF native library (bad magic): " + name);
        }
        return injectEntry(apk, so, "lib/" + cleanAbi + "/" + name, destDir);
    }

    /** Injects {@code src} as {@code assets/<assetName>}. */
    public static File addAsset(File apk, File src, String assetName,
                                File destDir) throws Exception {
        requireApk(apk);
        requireFile(src, "Asset file");
        String name = assetName == null ? "" : assetName.trim();
        if (name.startsWith("assets/")) {
            name = name.substring("assets/".length());
        }
        final String clean = validateEntryPath("assets/" + name);
        return injectEntry(apk, src, clean, destDir);
    }

    // ==================================================================
    // Patch strings
    // ==================================================================

    /**
     * Exact-length string patch across every {@code classes*.dex}
     * (via {@link DexEditor#replaceStringSameLength}) and the
     * string pools of AndroidManifest.xml / resources.arsc (via
     * {@link DexEditor#replacePoolString}). The replacement must
     * have the same UTF-8 byte length as the original; anything
     * else is refused honestly instead of corrupting offsets.
     * The report lists the match count per entry scanned.
     *
     * @throws IllegalArgumentException if lengths differ, or the
     *         string is found nowhere (no file is written then)
     */
    public static Result patchString(File apk, String find, String replace,
                                     File destDir) throws Exception {
        requireApk(apk);
        if (find == null || find.isEmpty()) {
            throw new IllegalArgumentException(
                    "Text to find must not be empty.");
        }
        if (replace == null) {
            throw new IllegalArgumentException(
                    "Replacement text must not be null.");
        }
        if (find.equals(replace)) {
            throw new IllegalArgumentException(
                    "Replacement is identical to the original text.");
        }
        int findBytes = find.getBytes(StandardCharsets.UTF_8).length;
        int replaceBytes = replace.getBytes(StandardCharsets.UTF_8).length;
        if (findBytes != replaceBytes) {
            throw new IllegalArgumentException(
                    "Exact-length only: \"" + find + "\" is " + findBytes
                            + " UTF-8 bytes but \"" + replace + "\" is "
                            + replaceBytes + ". A different length needs "
                            + "a full dex/string-pool rebuild, which this "
                            + "patch does not fake. Pad or trim the "
                            + "replacement to " + findBytes + " bytes.");
        }

        StringBuilder report = new StringBuilder();
        report.append("Patch string in ").append(apk.getName()).append('\n');
        report.append("Find: \"").append(find).append("\" (")
                .append(findBytes).append(" UTF-8 bytes)\n");
        report.append("Replace: \"").append(replace).append("\"\n\n");

        Map<String, EntrySource> inject =
                new LinkedHashMap<String, EntrySource>();
        int totalPatched = 0;
        int scanned = 0;
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            int seen = 0;
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (++seen > MAX_ENTRIES) {
                    throw new IOException("APK has too many entries (>"
                            + MAX_ENTRIES + "); refusing to rewrite it.");
                }
                String name = entry.getName();
                boolean isDex = dexIndex(name) > 0;
                boolean isPool = "AndroidManifest.xml".equals(name)
                        || "resources.arsc".equals(name);
                if (!isDex && !isPool) {
                    continue;
                }
                scanned++;
                byte[] data = readEntryBytes(zip, entry);
                int count = isDex
                        ? DexEditor.countDexString(data, find)
                        : DexEditor.countPoolString(data, find);
                report.append(name).append(": ").append(count)
                        .append(count == 1 ? " match" : " matches");
                if (count == 0) {
                    report.append('\n');
                    continue;
                }
                try {
                    byte[] patched = isDex
                            ? DexEditor.replaceStringSameLength(
                                    data, find, replace)
                            : DexEditor.replacePoolString(
                                    data, find, replace);
                    inject.put(name, EntrySource.fromBytes(patched));
                    totalPatched += count;
                    report.append(" - patched\n");
                } catch (IllegalArgumentException e) {
                    report.append(" - NOT patched: ")
                            .append(e.getMessage()).append('\n');
                }
            }
        }
        if (scanned == 0) {
            throw new IllegalArgumentException(
                    "No classes*.dex, AndroidManifest.xml, or "
                            + "resources.arsc found in " + apk.getName()
                            + "; nothing to patch.\n" + report);
        }
        if (totalPatched == 0) {
            throw new IllegalArgumentException(
                    "\"" + find + "\" was not patched anywhere "
                            + "(see counts below). Check spelling/case, "
                            + "or the string may be built at runtime, "
                            + "split, or obfuscated.\n" + report);
        }
        File out = rewriteApk(apk, destDir, inject);
        report.append("\nPatched ").append(totalPatched)
                .append(totalPatched == 1 ? " occurrence" : " occurrences")
                .append(" in ").append(inject.size())
                .append(inject.size() == 1 ? " entry.\n" : " entries.\n");
        report.append("Output: ").append(out.getAbsolutePath()).append('\n');
        report.append("Old signature files were stripped. Re-sign "
                + "before installing (rebuildAndResign); the new "
                + "signature will differ from the original.\n");
        return new Result(out, report.toString());
    }

    // ==================================================================
    // Permissions / overlay
    // ==================================================================

    /**
     * Permission risk report (delegates to
     * {@link ApkParsers#permissionsRisk}) plus an explicit check
     * for the overlay permission SYSTEM_ALERT_WINDOW.
     */
    public static String permissionReport(File apk, Context ctx) {
        StringBuilder out = new StringBuilder();
        if (apk == null || !apk.isFile()) {
            return "APK not found: "
                    + (apk == null ? "(null)" : apk.getAbsolutePath());
        }
        boolean overlay = false;
        boolean overlayChecked = false;
        if (ctx != null) {
            try {
                PackageManager pm = ctx.getPackageManager();
                PackageInfo info = pm.getPackageArchiveInfo(
                        apk.getAbsolutePath(),
                        PackageManager.GET_PERMISSIONS);
                if (info != null) {
                    overlayChecked = true;
                    String[] requested = info.requestedPermissions;
                    if (requested != null) {
                        for (String perm : requested) {
                            if (OVERLAY_PERMISSION.equals(perm)) {
                                overlay = true;
                                break;
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
                // Fall through: overlayChecked stays false.
            }
            try {
                String risk = ApkParsers.permissionsRisk(apk, ctx);
                if (risk != null) {
                    out.append(risk);
                    if (!risk.endsWith("\n")) {
                        out.append('\n');
                    }
                }
            } catch (Throwable e) {
                out.append("Permission risk report failed: ")
                        .append(e.getMessage()).append('\n');
            }
        } else {
            out.append("No Context supplied, so PackageManager could "
                    + "not read the manifest permissions.\n");
        }
        out.append('\n');
        if (!overlayChecked) {
            // Fall back to the manifest string pool.
            overlay = manifestHasString(apk, OVERLAY_PERMISSION);
            overlayChecked = true;
            out.append("Overlay permission check used the manifest "
                    + "string pool (PackageManager unavailable).\n");
        }
        out.append("Overlay (").append(OVERLAY_PERMISSION).append("): ")
                .append(overlay
                        ? "PRESENT - this app can ask to draw over "
                                + "other apps."
                        : "not requested - an injected overlay menu "
                                + "service would not be allowed to draw.")
                .append('\n');
        return out.toString();
    }

    /**
     * Attempts to add the overlay permission. Honest behaviour:
     * if it is already present, reports no change; if a same-length
     * placeholder permission string exists in the manifest pool,
     * that placeholder (never a real permission) is replaced;
     * otherwise no file is produced, because inserting a new
     * uses-permission element into binary AndroidManifest.xml
     * cannot be done by a string-pool edit. The report then gives
     * the exact manifest snippet and the template route.
     */
    public static Result addOverlayPermission(File apk, File destDir)
            throws Exception {
        requireApk(apk);
        byte[] manifest = readNamedEntry(apk, "AndroidManifest.xml");
        if (manifest == null) {
            return new Result(null,
                    "No AndroidManifest.xml found in " + apk.getName()
                            + "; cannot check or add the overlay "
                            + "permission. No file was written.\n"
                            + overlaySnippetText());
        }
        if (DexEditor.countPoolString(manifest, OVERLAY_PERMISSION) > 0) {
            return new Result(null,
                    OVERLAY_PERMISSION + " is already requested by "
                            + apk.getName() + ". No change made and no "
                            + "file written. The user still has to grant "
                            + "\"draw over other apps\" in Settings.\n");
        }
        String placeholder = findPlaceholderPermission(manifest);
        if (placeholder != null) {
            byte[] patched = DexEditor.replacePoolString(
                    manifest, placeholder, OVERLAY_PERMISSION);
            Map<String, EntrySource> inject =
                    new LinkedHashMap<String, EntrySource>();
            inject.put("AndroidManifest.xml",
                    EntrySource.fromBytes(patched));
            File out = rewriteApk(apk, destDir, inject);
            return new Result(out,
                    "Replaced placeholder permission \"" + placeholder
                            + "\" with " + OVERLAY_PERMISSION + " in "
                            + "AndroidManifest.xml.\nOutput: "
                            + out.getAbsolutePath() + "\nOld signature "
                            + "files were stripped; re-sign before "
                            + "installing. The user still has to grant "
                            + "\"draw over other apps\" in Settings.\n");
        }
        return new Result(null,
                "Overlay permission NOT added - no file written.\n\n"
                        + "Why: " + OVERLAY_PERMISSION + " is not in "
                        + "the manifest, and inserting a new "
                        + "<uses-permission> element into binary "
                        + "AndroidManifest.xml needs a real binary-XML "
                        + "rebuild (new string-pool entry, new element "
                        + "chunk, shifted offsets). A same-length "
                        + "string-pool edit cannot do that, and this "
                        + "tool will not overwrite a real permission "
                        + "to fake it. No same-length placeholder "
                        + "permission string was found either.\n\n"
                        + overlaySnippetText());
    }

    private static String overlaySnippetText() {
        return "Add this to the target app's AndroidManifest.xml "
                + "(inside <manifest>, before <application>), then "
                + "rebuild and re-sign:\n\n"
                + "    <uses-permission android:name=\""
                + OVERLAY_PERMISSION + "\" />\n\n"
                + "Routes that actually work:\n"
                + "1. Your own app: add the line above in source and "
                + "rebuild - done.\n"
                + "2. Standalone overlay: build the generated "
                + "mod-menu template as its own app; it declares the "
                + "permission itself and draws over the target app "
                + "without modifying it.\n"
                + "3. Injected dex: the menu service must ALSO be "
                + "declared as a <service> in the target manifest, "
                + "so this needs the same binary-XML rebuild.\n";
    }

    /**
     * Finds a manifest pool string that is clearly a placeholder
     * (never a real permission) and exactly the same length as the
     * overlay permission, so it can be safely replaced in place.
     */
    private static String findPlaceholderPermission(byte[] manifest) {
        List<String> pool = DexEditor.poolStrings(manifest, 100_000);
        for (String value : pool) {
            if (value == null
                    || value.length() != OVERLAY_PERMISSION.length()) {
                continue;
            }
            String lower = value.toLowerCase(Locale.US);
            boolean placeholder = lower.contains("placeholder")
                    || lower.contains("unused_permission")
                    || lower.contains("pakra_placeholder")
                    || lower.endsWith(".unused")
                    || lower.contains("todo_permission");
            if (placeholder) {
                return value;
            }
        }
        return null;
    }

    // ==================================================================
    // Smali hook snippets
    // ==================================================================

    /**
     * Smali hook snippet for {@code className.methodName} with the
     * given signature. Hook types: entry-log, return-true,
     * return-false, return-int, call-static. Inputs are sanitized;
     * invalid names fall back to safe placeholders with a note.
     */
    public static String smaliHookSnippet(String className, String methodName,
                                          String signature, String hookType) {
        StringBuilder notes = new StringBuilder();
        String descriptor = sanitizeClassDescriptor(className, notes);
        String method = sanitizeMethodName(methodName, notes);
        String sig = sanitizeSignature(signature, notes);
        String type = hookType == null ? ""
                : hookType.trim().toLowerCase(Locale.US);
        if (!"entry-log".equals(type) && !"return-true".equals(type)
                && !"return-false".equals(type)
                && !"return-int".equals(type)
                && !"call-static".equals(type)) {
            notes.append("Unknown hook type \"").append(hookType)
                    .append("\"; showing entry-log instead. Valid: "
                            + "entry-log, return-true, return-false, "
                            + "return-int, call-static.\n");
            type = "entry-log";
        }
        String returnType = sig.substring(sig.indexOf(')') + 1);

        StringBuilder out = new StringBuilder();
        out.append("Smali hook: ").append(type).append('\n');
        out.append("Target: ").append(descriptor).append("->")
                .append(method).append(sig).append('\n');
        if (notes.length() > 0) {
            out.append(notes);
        }
        out.append('\n');
        out.append("Where to insert: open the target class in your "
                + "smali editor, find the .method below, and paste "
                + "the marked lines right after its .locals/.registers "
                + "line (before the original body). For return-* hooks "
                + "the paste replaces the whole body instead.\n\n");
        out.append("Registers: v0, v1, ... are locals; p0 is `this` "
                + "(instance methods) or the first parameter (static), "
                + "p1, p2, ... are the parameters. The snippet uses "
                + "v0/v1, so make sure .locals is at least 2, and do "
                + "not clobber a local the original body still needs "
                + "after the hook (entry-log/call-static return to "
                + "the original code).\n\n");

        out.append(".method public ").append(method).append(sig)
                .append('\n');
        out.append("    .locals 2\n\n");

        if ("entry-log".equals(type)) {
            out.append("    # --- hook: log entry, then run original ---\n");
            out.append("    const-string v0, \"PakraHook\"\n");
            out.append("    const-string v1, \"")
                    .append(descriptor).append("->").append(method)
                    .append(" called\"\n");
            out.append("    invoke-static {v0, v1}, "
                    + "Landroid/util/Log;->d(Ljava/lang/String;"
                    + "Ljava/lang/String;)I\n");
            out.append("    # --- end hook; original body follows ---\n");
            out.append("    # ... original instructions ...\n");
            appendReturnStub(out, returnType);
        } else if ("return-true".equals(type)
                || "return-false".equals(type)) {
            boolean value = "return-true".equals(type);
            if (!"Z".equals(returnType)) {
                out.append("    # WARNING: signature returns ")
                        .append(returnType).append(", not Z (boolean). "
                                + "Returning a boolean here will fail "
                                + "verification; adjust the value/type "
                                + "to match the real return type.\n");
            }
            out.append("    # --- hook: return ").append(value)
                    .append(" immediately; original body removed ---\n");
            out.append("    const/4 v0, ").append(value ? "0x1" : "0x0")
                    .append('\n');
            out.append("    return v0\n");
        } else if ("return-int".equals(type)) {
            if (!"I".equals(returnType) && !"B".equals(returnType)
                    && !"S".equals(returnType) && !"C".equals(returnType)) {
                out.append("    # WARNING: signature returns ")
                        .append(returnType).append(", not an int-like "
                                + "type. Adjust the value/type to match "
                                + "the real return type.\n");
            }
            out.append("    # --- hook: return a fixed int; edit the "
                    + "value ---\n");
            out.append("    const v0, 0x64    # 100 decimal\n");
            out.append("    return v0\n");
        } else { // call-static
            out.append("    # --- hook: call your own static method, "
                    + "then run original ---\n");
            out.append("    # Replace with a class/method that exists "
                    + "in an injected dex:\n");
            out.append("    invoke-static {}, "
                    + "Lcom/example/modmenu/Hooks;->onHook()V\n");
            out.append("    # --- end hook; original body follows ---\n");
            out.append("    # ... original instructions ...\n");
            appendReturnStub(out, returnType);
        }
        out.append(".end method\n\n");
        out.append("After editing: rebuild the dex, inject it with "
                + "Mod Studio (or replace the existing classesN.dex), "
                + "then re-sign and reinstall. Keep the access flags "
                + "(public/private/static) of the real method - the "
                + "\"public\" above is only a placeholder. Only hook "
                + "apps you own or have permission to modify.\n");
        return out.toString();
    }

    private static void appendReturnStub(StringBuilder out,
                                         String returnType) {
        if ("V".equals(returnType)) {
            out.append("    return-void\n");
        } else if ("J".equals(returnType) || "D".equals(returnType)) {
            out.append("    const-wide/16 v0, 0x0\n");
            out.append("    return-wide v0\n");
        } else if (returnType.startsWith("L")
                || returnType.startsWith("[")) {
            out.append("    const/4 v0, 0x0\n");
            out.append("    return-object v0\n");
        } else {
            out.append("    const/4 v0, 0x0\n");
            out.append("    return v0\n");
        }
    }

    private static String sanitizeClassDescriptor(String className,
                                                  StringBuilder notes) {
        String fallback = "Lcom/example/Target;";
        if (className == null || className.trim().isEmpty()) {
            notes.append("No class name given; using ")
                    .append(fallback).append(" as a placeholder.\n");
            return fallback;
        }
        String name = className.trim();
        if (name.startsWith("L") && name.endsWith(";")) {
            name = name.substring(1, name.length() - 1);
        }
        name = name.replace('.', '/');
        if (!name.matches("[A-Za-z_$][A-Za-z0-9_$]*(/[A-Za-z_$]"
                + "[A-Za-z0-9_$]*)*")) {
            notes.append("Class name \"").append(className)
                    .append("\" is not a valid class name; using ")
                    .append(fallback).append(" instead.\n");
            return fallback;
        }
        return "L" + name + ";";
    }

    private static String sanitizeMethodName(String methodName,
                                             StringBuilder notes) {
        if (methodName == null || methodName.trim().isEmpty()) {
            notes.append("No method name given; using \"targetMethod\" "
                    + "as a placeholder.\n");
            return "targetMethod";
        }
        String name = methodName.trim();
        if ("<init>".equals(name) || "<clinit>".equals(name)) {
            return name;
        }
        if (!name.matches("[A-Za-z_$][A-Za-z0-9_$]*")) {
            notes.append("Method name \"").append(methodName)
                    .append("\" is not a valid identifier; using "
                            + "\"targetMethod\" instead.\n");
            return "targetMethod";
        }
        return name;
    }

    private static String sanitizeSignature(String signature,
                                            StringBuilder notes) {
        if (signature == null || signature.trim().isEmpty()) {
            notes.append("No signature given; assuming ()V. Use the "
                    + "real parameter/return types from the method "
                    + "list.\n");
            return "()V";
        }
        String sig = signature.trim().replace(" ", "");
        if (!sig.matches("\\([ZBCSIJFD\\[L;/A-Za-z0-9_$]*\\)"
                + "(V|Z|B|C|S|I|J|F|D|L[A-Za-z0-9_$/]+;|\\[+"
                + "(Z|B|C|S|I|J|F|D|L[A-Za-z0-9_$/]+;))")) {
            notes.append("Signature \"").append(signature)
                    .append("\" does not look like a dex signature "
                            + "such as (I)Z or ()V; assuming ()V.\n");
            return "()V";
        }
        return sig;
    }

    // ==================================================================
    // Native libs / rebuild+resign / before-after
    // ==================================================================

    /** Native library summary (delegates to ApkParsers). */
    public static String nativeLibSummary(File apk) {
        if (apk == null || !apk.isFile()) {
            return "APK not found: "
                    + (apk == null ? "(null)" : apk.getAbsolutePath());
        }
        try {
            String report = ApkParsers.nativeLibs(apk);
            return report == null ? "No native library report.\n" : report;
        } catch (Throwable e) {
            return "Native library scan failed: " + e.getMessage() + "\n";
        }
    }

    /**
     * Verifies the APK zip is readable, generates a fresh keystore
     * in {@code destDir}, and signs with
     * {@link PowerTools#signApk}. The report names the signed file
     * and keystore and warns that the new signature differs from
     * the original (no install-over; keep the keystore).
     */
    public static Result rebuildAndResign(File apk, File destDir,
                                          String password) throws Exception {
        requireApk(apk);
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException(
                    "A keystore password is required to generate the "
                            + "signing key. Choose one and keep it with "
                            + "the keystore file.");
        }
        File dir = ensureDestDir(destDir, apk);

        int entries = 0;
        boolean hasManifest = false;
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> all = zip.entries();
            while (all.hasMoreElements()) {
                ZipEntry entry = all.nextElement();
                entries++;
                if ("AndroidManifest.xml".equals(entry.getName())) {
                    hasManifest = true;
                }
            }
        } catch (IOException e) {
            throw new IOException("APK zip is not readable: "
                    + e.getMessage(), e);
        }
        if (entries == 0) {
            throw new IllegalArgumentException(
                    "APK zip is empty; nothing to sign.");
        }
        if (!hasManifest) {
            throw new IllegalArgumentException(
                    "No AndroidManifest.xml in " + apk.getName()
                            + "; this does not look like an installable "
                            + "APK, so it was not signed.");
        }

        // PowerTools.signApk writes beside its input, so sign a copy
        // inside destDir when the APK lives elsewhere.
        File toSign = apk;
        File apkParent = apk.getAbsoluteFile().getParentFile();
        if (apkParent == null
                || !dir.getAbsolutePath().equals(
                        apkParent.getAbsolutePath())) {
            toSign = ZipTools.uniqueFile(new File(dir,
                    baseName(apk.getName()) + "_to_sign.apk"));
            copyFile(apk, toSign);
        }

        File keystore = ZipTools.uniqueFile(
                new File(dir, "modstudio-keystore.p12"));
        final String alias = "pakra-mod";
        PowerTools.generateKeystore(keystore, password, alias);
        File signed = PowerTools.signApk(
                toSign, keystore, password, alias, password);

        StringBuilder report = new StringBuilder();
        report.append("Rebuild + re-sign complete\n");
        report.append("Input: ").append(apk.getAbsolutePath())
                .append(" (").append(entries).append(" entries, zip "
                        + "readable, manifest present)\n");
        report.append("Signed APK: ").append(signed.getAbsolutePath())
                .append(" (").append(signed.length()).append(" bytes)\n");
        report.append("Keystore: ").append(keystore.getAbsolutePath())
                .append(" (alias \"").append(alias).append("\")\n\n");
        report.append("Keep the keystore file and its password safe: "
                + "every future update of this modified app must be "
                + "signed with the same key.\n");
        report.append("WARNING: this signature is different from the "
                + "original app's. The signed APK will NOT install "
                + "over the original - uninstall the original first "
                + "(back up its data), then install this one. Apps "
                + "with tamper detection may still refuse to run.\n");
        return new Result(signed, report.toString());
    }

    /**
     * Before/after comparison: signature details for both APKs,
     * anti-tamper scan of the modified one, sizes, and entry-count
     * difference.
     */
    public static String beforeAfterCheck(Context ctx, File before,
                                          File after) {
        StringBuilder out = new StringBuilder();
        out.append("Before / after check\n");
        out.append("====================\n\n");
        appendFileLine(out, "Before", before);
        appendFileLine(out, "After ", after);
        int beforeCount = countEntries(before);
        int afterCount = countEntries(after);
        out.append("Entries: before=").append(countText(beforeCount))
                .append(", after=").append(countText(afterCount));
        if (beforeCount >= 0 && afterCount >= 0) {
            int diff = afterCount - beforeCount;
            out.append(", diff=").append(diff >= 0 ? "+" : "")
                    .append(diff);
        }
        out.append("\n\n");

        out.append("--- Signature: before ---\n");
        out.append(signatureDetails(ctx, before)).append("\n\n");
        out.append("--- Signature: after ---\n");
        out.append(signatureDetails(ctx, after)).append("\n\n");
        out.append("--- Anti-tamper scan: after ---\n");
        if (after != null && after.isFile()) {
            try {
                String scan = ApkAdvanced.antiTamperScan(after, ctx);
                out.append(scan == null ? "(no scan output)\n" : scan);
            } catch (Throwable e) {
                out.append("Anti-tamper scan failed: ")
                        .append(e.getMessage()).append('\n');
            }
        } else {
            out.append("After APK not found; scan skipped.\n");
        }
        out.append("\nReminder: a different signature after editing "
                + "is expected. Uninstall the original before "
                + "installing the modified APK, and keep the "
                + "keystore used to sign it.\n");
        return out.toString();
    }

    private static void appendFileLine(StringBuilder out, String label,
                                       File file) {
        out.append(label).append(": ");
        if (file == null) {
            out.append("(null)\n");
        } else if (!file.isFile()) {
            out.append(file.getAbsolutePath()).append(" (not found)\n");
        } else {
            out.append(file.getAbsolutePath()).append(" (")
                    .append(file.length()).append(" bytes)\n");
        }
    }

    private static String countText(int count) {
        return count < 0 ? "unreadable" : String.valueOf(count);
    }

    private static String signatureDetails(Context ctx, File apk) {
        if (apk == null || !apk.isFile()) {
            return "APK not found: "
                    + (apk == null ? "(null)" : apk.getAbsolutePath());
        }
        try {
            String details = PowerTools.apkSignatureDetails(ctx, apk);
            return details == null ? "(no signature details)" : details;
        } catch (Throwable e) {
            return "Signature details failed: " + e.getMessage();
        }
    }

    // ==================================================================
    // Zip rewrite core
    // ==================================================================

    /** One entry to inject: either a file on disk or raw bytes. */
    private static final class EntrySource {
        final File file;
        final byte[] bytes;

        private EntrySource(File file, byte[] bytes) {
            this.file = file;
            this.bytes = bytes;
        }

        static EntrySource fromFile(File file) {
            return new EntrySource(file, null);
        }

        static EntrySource fromBytes(byte[] bytes) {
            return new EntrySource(null, bytes);
        }

        long length() {
            return bytes != null ? bytes.length : file.length();
        }
    }

    /**
     * Writes {@code <base>_mod.apk} (unique) in {@code destDir}:
     * copies every entry except old signature files, replacing or
     * adding the {@code inject} entries. STORED is preserved where
     * safe (see {@link #injectEntry}).
     */
    private static File rewriteApk(File apk, File destDir,
                                   Map<String, EntrySource> inject)
            throws Exception {
        File dir = ensureDestDir(destDir, apk);
        File dest = ZipTools.uniqueFile(new File(dir,
                baseName(apk.getName()) + "_mod.apk"));
        Map<String, EntrySource> pending =
                new LinkedHashMap<String, EntrySource>(inject);
        boolean ok = false;
        try (ZipFile zip = new ZipFile(apk);
             ZipOutputStream out = new ZipOutputStream(
                     new BufferedOutputStream(new FileOutputStream(dest)))) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            int seen = 0;
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (++seen > MAX_ENTRIES) {
                    throw new IOException("APK has too many entries (>"
                            + MAX_ENTRIES + "); refusing to rewrite it.");
                }
                String name = entry.getName();
                if (isSignatureFile(name)) {
                    continue;
                }
                EntrySource replacement = pending.remove(name);
                if (replacement != null) {
                    writeInjected(out, name, replacement,
                            entry.getMethod() == ZipEntry.STORED);
                    continue;
                }
                ZipEntry copy = new ZipEntry(name);
                copy.setTime(entry.getTime());
                if (entry.getMethod() == ZipEntry.STORED
                        && entry.getCrc() >= 0 && entry.getSize() >= 0) {
                    copy.setMethod(ZipEntry.STORED);
                    copy.setSize(entry.getSize());
                    copy.setCompressedSize(entry.getSize());
                    copy.setCrc(entry.getCrc());
                }
                out.putNextEntry(copy);
                if (!entry.isDirectory()) {
                    try (InputStream in = zip.getInputStream(entry)) {
                        if (in != null) {
                            copyStream(in, out);
                        }
                    }
                }
                out.closeEntry();
            }
            for (Map.Entry<String, EntrySource> left
                    : pending.entrySet()) {
                String name = left.getKey();
                boolean stored = name.toLowerCase(Locale.US)
                        .endsWith(".so")
                        || "resources.arsc".equals(name);
                writeInjected(out, name, left.getValue(), stored);
            }
            ok = true;
        } finally {
            if (!ok && dest.exists() && !dest.delete()) {
                dest.deleteOnExit();
            }
        }
        return dest;
    }

    private static void writeInjected(ZipOutputStream out, String name,
                                      EntrySource source, boolean stored)
            throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(System.currentTimeMillis());
        if (stored) {
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(source.length());
            entry.setCompressedSize(source.length());
            entry.setCrc(crc32(source));
        }
        out.putNextEntry(entry);
        if (source.bytes != null) {
            out.write(source.bytes);
        } else {
            try (InputStream in = new BufferedInputStream(
                    new FileInputStream(source.file))) {
                copyStream(in, out);
            }
        }
        out.closeEntry();
    }

    private static long crc32(EntrySource source) throws IOException {
        CRC32 crc = new CRC32();
        if (source.bytes != null) {
            crc.update(source.bytes);
            return crc.getValue();
        }
        try (InputStream in = new BufferedInputStream(
                new FileInputStream(source.file))) {
            byte[] buffer = new byte[64 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) {
                crc.update(buffer, 0, n);
            }
        }
        return crc.getValue();
    }

    /** META-INF signature files (.SF/.RSA/.DSA/.EC); MANIFEST.MF kept. */
    private static boolean isSignatureFile(String name) {
        if (name == null) {
            return false;
        }
        String upper = name.toUpperCase(Locale.US);
        if (!upper.startsWith("META-INF/")) {
            return false;
        }
        String rest = upper.substring("META-INF/".length());
        if (rest.indexOf('/') >= 0) {
            return false;
        }
        return rest.endsWith(".SF") || rest.endsWith(".RSA")
                || rest.endsWith(".DSA") || rest.endsWith(".EC");
    }

    // ==================================================================
    // Validation / small helpers
    // ==================================================================

    private static void requireApk(File apk) throws IOException {
        requireFile(apk, "APK");
    }

    private static void requireFile(File file, String label)
            throws IOException {
        if (file == null) {
            throw new IllegalArgumentException(label + " file is required.");
        }
        if (!file.isFile()) {
            throw new IOException(label + " not found: "
                    + file.getAbsolutePath());
        }
    }

    private static File ensureDestDir(File destDir, File apk)
            throws IOException {
        File dir = destDir;
        if (dir == null) {
            dir = apk.getAbsoluteFile().getParentFile();
        }
        if (dir == null) {
            throw new IOException("No destination folder available.");
        }
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IOException("Cannot create folder "
                    + dir.getAbsolutePath());
        }
        if (!dir.isDirectory()) {
            throw new IOException("Destination is not a folder: "
                    + dir.getAbsolutePath());
        }
        return dir;
    }

    /** File name without its extension ("app.apk" -> "app"). */
    private static String baseName(String name) {
        if (name == null || name.isEmpty()) {
            return "app";
        }
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(0, dot) : name;
    }

    /**
     * Zip-slip guard: entry paths must be relative, use forward
     * slashes, and contain no "..", "." or empty segments.
     */
    private static String validateEntryPath(String entryPath) {
        if (entryPath == null) {
            throw new IllegalArgumentException("Entry path is required.");
        }
        String path = entryPath.trim();
        if (path.isEmpty()) {
            throw new IllegalArgumentException("Entry path is empty.");
        }
        if (path.indexOf('\\') >= 0 || path.indexOf('\0') >= 0) {
            throw new IllegalArgumentException(
                    "Entry path must use forward slashes only: " + path);
        }
        if (path.startsWith("/") || path.endsWith("/")
                || path.matches("^[A-Za-z]:.*")) {
            throw new IllegalArgumentException(
                    "Entry path must be a relative file path inside "
                            + "the APK: " + path);
        }
        String[] segments = path.split("/", -1);
        for (String segment : segments) {
            if (segment.isEmpty() || ".".equals(segment)
                    || "..".equals(segment)) {
                throw new IllegalArgumentException(
                        "Entry path contains an unsafe segment \""
                                + segment + "\": " + path);
            }
        }
        return path;
    }

    private static String validateAbi(String abi) {
        String clean = abi == null ? "" : abi.trim().toLowerCase(Locale.US);
        if ("arm64-v8a".equals(clean) || "armeabi-v7a".equals(clean)
                || "armeabi".equals(clean) || "x86".equals(clean)
                || "x86_64".equals(clean) || "riscv64".equals(clean)) {
            return clean;
        }
        throw new IllegalArgumentException(
                "Unknown ABI \"" + abi + "\". Use one of: arm64-v8a, "
                        + "armeabi-v7a, armeabi, x86, x86_64, riscv64. "
                        + "It must match the ABI the .so was built for "
                        + "and the device it runs on.");
    }

    /** 1 for classes.dex, N for classesN.dex, 0 for anything else. */
    private static int dexIndex(String name) {
        if (name == null || name.indexOf('/') >= 0) {
            return 0;
        }
        if ("classes.dex".equals(name)) {
            return 1;
        }
        if (name.startsWith("classes") && name.endsWith(".dex")
                && name.length() > "classes.dex".length()) {
            String digits = name.substring("classes".length(),
                    name.length() - ".dex".length());
            try {
                int n = Integer.parseInt(digits);
                return n >= 2 ? n : 0;
            } catch (NumberFormatException e) {
                return 0;
            }
        }
        return 0;
    }

    private static List<String> entryNames(File apk) throws IOException {
        List<String> names = new ArrayList<String>();
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            int seen = 0;
            while (entries.hasMoreElements()) {
                if (++seen > MAX_ENTRIES) {
                    throw new IOException("APK has too many entries (>"
                            + MAX_ENTRIES + ").");
                }
                names.add(entries.nextElement().getName());
            }
        }
        return names;
    }

    private static int countEntries(File apk) {
        if (apk == null || !apk.isFile()) {
            return -1;
        }
        int count = 0;
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                entries.nextElement();
                count++;
            }
        } catch (Throwable e) {
            return -1;
        }
        return count;
    }

    private static byte[] readHead(File file, int max) throws IOException {
        byte[] buffer = new byte[max];
        int total = 0;
        try (InputStream in = new BufferedInputStream(
                new FileInputStream(file))) {
            while (total < max) {
                int n = in.read(buffer, total, max - total);
                if (n == -1) {
                    break;
                }
                total += n;
            }
        }
        if (total == max) {
            return buffer;
        }
        byte[] head = new byte[total];
        System.arraycopy(buffer, 0, head, 0, total);
        return head;
    }

    private static byte[] readEntryBytes(ZipFile zip, ZipEntry entry)
            throws IOException {
        long size = entry.getSize();
        if (size > MAX_ENTRY_BYTES) {
            throw new IOException("Entry " + entry.getName() + " is "
                    + size + " bytes, over the "
                    + (MAX_ENTRY_BYTES / (1024 * 1024))
                    + " MB patch limit.");
        }
        try (InputStream in = zip.getInputStream(entry);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            if (in == null) {
                throw new IOException(
                        "Cannot read entry " + entry.getName());
            }
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            int n;
            while ((n = in.read(buffer)) != -1) {
                total += n;
                if (total > MAX_ENTRY_BYTES) {
                    throw new IOException("Entry " + entry.getName()
                            + " exceeds the patch size limit.");
                }
                out.write(buffer, 0, n);
            }
            return out.toByteArray();
        }
    }

    private static byte[] readNamedEntry(File apk, String entryName)
            throws IOException {
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry entry = zip.getEntry(entryName);
            if (entry == null) {
                return null;
            }
            return readEntryBytes(zip, entry);
        }
    }

    private static boolean manifestHasString(File apk, String value) {
        try {
            byte[] manifest = readNamedEntry(apk, "AndroidManifest.xml");
            return manifest != null
                    && DexEditor.countPoolString(manifest, value) > 0;
        } catch (Throwable e) {
            return false;
        }
    }

    private static void copyFile(File from, File to) throws IOException {
        boolean ok = false;
        try (InputStream in = new BufferedInputStream(
                     new FileInputStream(from));
             OutputStream out = new BufferedOutputStream(
                     new FileOutputStream(to))) {
            copyStream(in, out);
            ok = true;
        } finally {
            if (!ok && to.exists() && !to.delete()) {
                to.deleteOnExit();
            }
        }
    }

    private static void copyStream(InputStream in, OutputStream out)
            throws IOException {
        byte[] buffer = new byte[64 * 1024];
        int n;
        while ((n = in.read(buffer)) != -1) {
            out.write(buffer, 0, n);
        }
    }
}
