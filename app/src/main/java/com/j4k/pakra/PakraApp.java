package com.j4k.pakra;

import android.app.Application;

public final class PakraApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        CrashReport.install(this);
    }
}
