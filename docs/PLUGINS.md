# Pakra Plugins

Pakra can hand a file to another app — a plugin — when the user
long-presses a file and picks your app from the plugin list. There
is no SDK to depend on and no Pakra library to bundle: a plugin is
just an exported Android activity that handles one intent action.
This document is the complete contract (plugin API version **1**).

## How it works

1. Your app declares an exported activity for the action
   `com.j4k.pakra.action.PLUGIN`.
2. Pakra discovers it with `PackageManager.queryIntentActivities`
   and shows it by its activity label, with your optional
   description underneath.
3. When the user picks your plugin for a file, Pakra launches your
   activity with an explicit intent carrying a read-only
   `content://` URI for the file plus the extras below.
4. You read the file through the URI, do your work, and optionally
   return a result.

## Manifest declaration

Add this to your `AndroidManifest.xml`. The activity label is what
users see in Pakra's plugin list, so give it your plugin's name,
not your app's generic name.

```xml
<activity
    android:name=".PakraPluginActivity"
    android:exported="true"
    android:label="My Plugin">
    <intent-filter>
        <action android:name="com.j4k.pakra.action.PLUGIN" />
        <category android:name="android.intent.category.DEFAULT" />
    </intent-filter>

    <!-- Optional: one-line description shown under your label. -->
    <meta-data
        android:name="com.j4k.pakra.plugin.DESCRIPTION"
        android:value="Converts images to WebP" />

    <!-- Optional: plugin API version you target (this doc = 1). -->
    <meta-data
        android:name="com.j4k.pakra.plugin.API_VERSION"
        android:value="1" />
</activity>
```

Meta-data may also be placed on the `<application>` element;
activity-level meta-data wins. If you declare several plugin
activities, each one is listed separately, so one app can offer
several distinct tools.

To appear only for certain files, add a `<data>` element with the
MIME types you handle — but note Pakra lists every discovered
plugin and lets the user choose, so a clear label/description
matters more than filtering.

## Invocation intent

| Part | Value |
| --- | --- |
| Action | `com.j4k.pakra.action.PLUGIN` |
| Component | Your activity (explicit intent) |
| Data | `content://com.j4k.pakra.files/file/...` URI for the file |
| Type | MIME type of the file (inferred from the extension when unknown, `*/*` as a last resort) |
| Flags | `FLAG_GRANT_READ_URI_PERMISSION` (read-only; never write) |

### Extras

| Key | Type | Meaning |
| --- | --- | --- |
| `com.j4k.pakra.extra.FILE_PATH` | String | Absolute path of the file. **Informational only** — see Security. |
| `com.j4k.pakra.extra.FILE_NAME` | String | Display name, e.g. `photo.jpg`. |
| `com.j4k.pakra.extra.MIME_TYPE` | String | Same MIME type as the intent type. |
| `com.j4k.pakra.extra.ACTION_REQUESTED` | String | What Pakra asks you to do: `view`, `edit`, or `process`. |
| `com.j4k.pakra.extra.API_VERSION` | int | Plugin API version of the invoking Pakra (currently `1`). |

Unknown extras may be added in future versions; ignore the ones
you do not recognize. Extras are never removed or re-typed within
a major API version.

## Reading the file

Always read through the content URI. Pakra grants your package
temporary read access to that one URI:

```kotlin
val uri = intent.data ?: return
contentResolver.openInputStream(uri)?.use { input ->
    // stream the file from here
}
```

The grant lasts while your activity (and its task) is alive. If
you need the file later — after a restart, or in a background
service that outlives the activity — copy it into your own storage
during the invocation. Do not persist the URI expecting it to keep
working.

## Returning a result

Returning a result is optional; Pakra launches plugins in a way
that works whether or not you set one. If you do:

```kotlin
val result = Intent().apply {
    putExtra("com.j4k.pakra.extra.RESULT_MESSAGE", "Converted to WebP")
    // Optional: URI of an output file. Grant Pakra read access:
    // data = outputUri
    // addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
}
setResult(RESULT_OK, result)
finish()
```

| Key | Type | Meaning |
| --- | --- | --- |
| `com.j4k.pakra.extra.RESULT_MESSAGE` | String | Short message Pakra may show the user. |
| `com.j4k.pakra.extra.RESULT_URI` | Uri | Output file, if your plugin produced one. Also set it as the result intent's data and grant read permission. |

Use `RESULT_CANCELED` (the default) when the user backs out or
your plugin cannot handle the file.

## Example

Kotlin:

```kotlin
class PakraPluginActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val uri = intent.data
        val name = intent.getStringExtra("com.j4k.pakra.extra.FILE_NAME")
        val mime = intent.getStringExtra("com.j4k.pakra.extra.MIME_TYPE")
        val requested =
            intent.getStringExtra("com.j4k.pakra.extra.ACTION_REQUESTED")

        if (uri == null) {
            finish()
            return
        }
        // Read via contentResolver.openInputStream(uri), show your UI,
        // then setResult(...) and finish() when done.
    }
}
```

Java:

```java
public class PakraPluginActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        Uri uri = getIntent().getData();
        String name = getIntent()
                .getStringExtra("com.j4k.pakra.extra.FILE_NAME");
        String mime = getIntent()
                .getStringExtra("com.j4k.pakra.extra.MIME_TYPE");
        String requested = getIntent()
                .getStringExtra("com.j4k.pakra.extra.ACTION_REQUESTED");

        if (uri == null) {
            finish();
            return;
        }
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            // Read the file from `in`.
        } catch (IOException e) {
            // Report the failure in your own UI.
        }
    }
}
```

## Security notes

- **Read the URI, not the path.** `FILE_PATH` is informational
  (for display, or for tools that genuinely need a path). Under
  scoped storage your app usually cannot open that path directly,
  and the path may not even be a real file Pakra can guarantee.
  The `content://` URI is the supported, permission-granted route.
- **Read-only, one file.** Pakra grants read access to exactly the
  file the user picked. It never grants write access, directory
  access, or access to any other file. If your plugin produces
  output, write it to your own storage or ask the user where to
  save it (for example with `ACTION_CREATE_DOCUMENT`).
- **Your activity is exported.** Any app — not just Pakra — can
  send your activity this intent with arbitrary extras and URIs.
  Validate everything: check the URI scheme, treat the file name
  and MIME type as untrusted display strings, and never execute,
  install, or blindly extract the file you receive.
- **No caller authentication.** Android does not tell you which
  app launched you. Do not make trust decisions based on the
  extras; the user choosing your plugin in Pakra is a UX signal,
  not a security boundary.
- **User consent is the gate.** Pakra only invokes a plugin when
  the user explicitly selects it for a specific file. There is no
  background or automatic invocation.

## Versioning

- The current contract is API version **1**, sent as
  `com.j4k.pakra.extra.API_VERSION` and declared by plugins with
  the `com.j4k.pakra.plugin.API_VERSION` meta-data (absent means
  version 1).
- Within a version, changes are additive only: new optional
  extras, new `ACTION_REQUESTED` values, new meta-data keys.
  Handle unknown `ACTION_REQUESTED` values by treating them like
  `view` or by politely declining.
- A breaking change would ship as a new API version with a new
  intent action, so version 1 plugins keep working.

## Testing without Pakra

You can simulate an invocation with adb (the URI grant will not be
present, so file reading will fail, but your UI and extra parsing
can be checked):

```sh
adb shell am start -a com.j4k.pakra.action.PLUGIN \
  -n com.example.myplugin/.PakraPluginActivity \
  --es com.j4k.pakra.extra.FILE_NAME test.txt \
  --es com.j4k.pakra.extra.MIME_TYPE text/plain \
  --es com.j4k.pakra.extra.ACTION_REQUESTED view \
  --ei com.j4k.pakra.extra.API_VERSION 1
```
