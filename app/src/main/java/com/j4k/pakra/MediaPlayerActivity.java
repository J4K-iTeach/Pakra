package com.j4k.pakra;

import android.app.Activity;
import android.app.PictureInPictureParams;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.media.AudioAttributes;
import android.media.MediaMetadataRetriever;
import android.media.MediaPlayer;
import android.media.PlaybackParams;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Rational;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.SeekBar;
import android.widget.TextView;
import android.widget.Toast;
import android.widget.VideoView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pakra media player: video and audio in one flat screen.
 *
 * Video plays in a VideoView with custom flat controls (no container
 * buttons, no three-dots menu anywhere): play/pause, previous/next when
 * a playlist exists, seek bar with position/duration, playback speed,
 * sidecar .srt subtitles, picture-in-picture and an immersive
 * fullscreen toggle. Tapping the video shows or hides the controls;
 * they also hide themselves while playing.
 *
 * Audio plays through MediaPlayer with a playlist built from the same
 * folder (or EXTRA_PLAYLIST_DIR when given): previous/next, auto-next
 * on completion, seek bar, speed, embedded artwork and title/artist
 * from MediaMetadataRetriever.
 *
 * The parent must declare this activity in the manifest with
 * android:supportsPictureInPicture="true" and configChanges covering
 * orientation|screenSize|smallestScreenSize|screenLayout|uiMode, or
 * picture-in-picture will be refused by the system.
 */
public class MediaPlayerActivity extends Activity {

    public static final String EXTRA_PATH = "path";
    /** Optional folder to build the playlist from instead of the parent. */
    public static final String EXTRA_PLAYLIST_DIR = "playlist_dir";

    private static final float[] SPEEDS = {0.5f, 1f, 1.25f, 1.5f, 2f};
    private static final String[] AUDIO_EXTS = {
            "mp3", "m4a", "aac", "ogg", "oga", "opus", "flac", "wav",
            "wma", "amr", "awb", "mid", "midi", "mp4a", "3ga", "aiff",
            "ape", "mka"
    };

    private Ui ui;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private boolean videoMode;
    private final List<File> playlist = new ArrayList<>();
    private int index;
    private File current;

    private VideoView videoView;
    private MediaPlayer audioPlayer;
    private MediaPlayer videoPlayer;
    private boolean prepared;
    private boolean destroyed;
    private boolean wasPlayingBeforePause;
    private boolean inPip;
    private boolean fullscreen;
    private boolean chromeVisible = true;
    private boolean scrubbing;
    private int speedIndex = 1;
    private int videoWidth;
    private int videoHeight;

    private LinearLayout topBar;
    private LinearLayout bottomBar;
    private TextView titleText;
    private TextView artistText;
    private TextView counterText;
    private TextView positionText;
    private TextView durationText;
    private TextView speedText;
    private TextView subtitleToggleText;
    private TextView subtitleText;
    private ImageView artworkView;
    private ImageButton playButton;
    private SeekBar seekBar;

    private final List<Cue> cues = new ArrayList<>();
    private boolean subtitlesOn = true;
    private boolean subtitlesAvailable;

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            updateProgressUi();
            handler.postDelayed(this, 250);
        }
    };

    private final Runnable autoHide = () -> {
        if (videoMode && isPlaying() && !inPip) setChromeVisible(false);
    };

    private static final class Cue {
        final long startMs;
        final long endMs;
        final String text;

        Cue(long startMs, long endMs, String text) {
            this.startMs = startMs;
            this.endMs = endMs;
            this.text = text;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String path = getIntent().getStringExtra(EXTRA_PATH);
        File start = path == null ? null : new File(path);
        if (start == null || !start.isFile()) {
            Toast.makeText(this, "File not found", Toast.LENGTH_SHORT)
                    .show();
            finish();
            return;
        }
        videoMode = isVideoFile(start);
        buildPlaylist(start);
        buildUi();
        playAt(index, true);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    // ---- setup ----------------------------------------------------------------

    private boolean isVideoFile(File file) {
        if (Thumbs.isVideo(file.getName())) return true;
        if (isAudioName(file.getName())) return false;
        MediaMetadataRetriever retriever = new MediaMetadataRetriever();
        try {
            retriever.setDataSource(file.getAbsolutePath());
            String hasVideo = retriever.extractMetadata(
                    MediaMetadataRetriever.METADATA_KEY_HAS_VIDEO);
            return "yes".equals(hasVideo);
        } catch (RuntimeException e) {
            return false;
        } finally {
            releaseRetriever(retriever);
        }
    }

    private static boolean isAudioName(String name) {
        String ext = LanguageIcons.extension(name);
        for (String audioExt : AUDIO_EXTS) {
            if (audioExt.equals(ext)) return true;
        }
        return false;
    }

    private void buildPlaylist(File start) {
        String playlistDir = getIntent().getStringExtra(EXTRA_PLAYLIST_DIR);
        File dir = playlistDir != null ? new File(playlistDir)
                : start.getParentFile();
        // Audio always gets its folder as a playlist. Video only when
        // the caller explicitly handed over a playlist folder.
        if (dir != null && dir.isDirectory()
                && (!videoMode || playlistDir != null)) {
            File[] siblings = dir.listFiles();
            if (siblings != null) {
                for (File sibling : siblings) {
                    if (!sibling.isFile()) continue;
                    boolean match = videoMode
                            ? Thumbs.isVideo(sibling.getName())
                            : isAudioName(sibling.getName());
                    if (match) playlist.add(sibling);
                }
            }
            Collections.sort(playlist, (a, b) -> a.getName()
                    .compareToIgnoreCase(b.getName()));
        }
        index = indexOf(start);
        if (index < 0) {
            playlist.clear();
            playlist.add(start);
            index = 0;
        }
    }

    private int indexOf(File file) {
        String target = canonical(file);
        for (int i = 0; i < playlist.size(); i++) {
            if (canonical(playlist.get(i)).equals(target)) return i;
        }
        return -1;
    }

    private static String canonical(File file) {
        try {
            return file.getCanonicalPath();
        } catch (Exception e) {
            return file.getAbsolutePath();
        }
    }

    // ---- UI ---------------------------------------------------------------------

    private ImageButton iconButton(int res, String desc, int tint,
                                   int sizeDp, Runnable action) {
        ImageButton button = new ImageButton(this);
        button.setImageResource(res);
        button.setColorFilter(tint);
        button.setBackground(ui.ripple());
        button.setContentDescription(desc);
        int pad = ui.dp(9);
        button.setPadding(pad, pad, pad, pad);
        button.setLayoutParams(new LinearLayout.LayoutParams(
                ui.dp(sizeDp), ui.dp(sizeDp)));
        button.setOnClickListener(v -> action.run());
        ui.pressable(button);
        return button;
    }

    /** Flat text action on the player chrome; never a container button. */
    private TextView flatAction(String label, int color, Runnable action) {
        TextView text = ui.text(label, 13, color, true);
        text.setPadding(ui.dp(14), ui.dp(11), ui.dp(14), ui.dp(11));
        text.setBackground(ui.ripple());
        text.setClickable(true);
        text.setFocusable(true);
        text.setOnClickListener(v -> action.run());
        ui.pressable(text);
        return text;
    }

    private void buildUi() {
        int chromeText = videoMode ? 0xFFFFFFFF : ui.text;
        int chromeMuted = videoMode ? 0xFFCCCCCC : ui.muted;
        int chromeBg = videoMode ? 0x99000000 : ui.surface;

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(videoMode ? 0xFF000000 : ui.bg);

        if (videoMode) {
            videoView = new VideoView(this);
            root.addView(videoView, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));
            videoView.setOnClickListener(v -> {
                setChromeVisible(!chromeVisible);
                scheduleAutoHide();
            });
            videoView.setOnPreparedListener(mp -> {
                videoPlayer = mp;
                prepared = true;
                videoWidth = mp.getVideoWidth();
                videoHeight = mp.getVideoHeight();
                applySpeed();
                updatePlayIcon();
                updateProgressUi();
            });
            videoView.setOnCompletionListener(mp -> onPlaybackComplete());
            videoView.setOnErrorListener((mp, what, extra) -> {
                Toast.makeText(this, "Cannot play this video",
                        Toast.LENGTH_LONG).show();
                setChromeVisible(true);
                updatePlayIcon();
                return true;
            });
        } else {
            LinearLayout center = new LinearLayout(this);
            center.setOrientation(LinearLayout.VERTICAL);
            center.setGravity(Gravity.CENTER);
            center.setPadding(ui.dp(28), ui.dp(72), ui.dp(28), ui.dp(170));
            artworkView = new ImageView(this);
            artworkView.setImageResource(R.drawable.ic_music);
            artworkView.setColorFilter(ui.accent);
            artworkView.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            center.addView(artworkView, new LinearLayout.LayoutParams(
                    ui.dp(168), ui.dp(168)));
            root.addView(center, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));
        }

        // Subtitle overlay, above the bottom controls.
        subtitleText = ui.text("", 16, 0xFFFFFFFF, true);
        subtitleText.setGravity(Gravity.CENTER);
        subtitleText.setBackgroundColor(0x99000000);
        subtitleText.setPadding(ui.dp(14), ui.dp(7), ui.dp(14), ui.dp(7));
        subtitleText.setVisibility(View.GONE);
        FrameLayout.LayoutParams subtitleParams =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        subtitleParams.gravity = Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL;
        subtitleParams.bottomMargin = ui.dp(168);
        subtitleParams.leftMargin = ui.dp(20);
        subtitleParams.rightMargin = ui.dp(20);
        root.addView(subtitleText, subtitleParams);

        // Top bar: back, title/artist, PiP and fullscreen for video.
        topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setBackgroundColor(chromeBg);
        topBar.setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(4));
        topBar.addView(iconButton(R.drawable.ic_back, "Back", chromeText,
                42, () -> {
                    finish();
                    overridePendingTransition(R.anim.screen_enter_back,
                            R.anim.screen_exit_back);
                }));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        titleText = ui.text("", 15, chromeText, true);
        titleText.setSingleLine(true);
        titleText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        artistText = ui.text("", 12, chromeMuted, false);
        artistText.setSingleLine(true);
        artistText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        counterText = ui.text("", 11, chromeMuted, false);
        titles.addView(titleText);
        titles.addView(artistText);
        titles.addView(counterText);
        topBar.addView(titles);
        if (videoMode) {
            topBar.addView(flatAction("PiP", chromeText, this::enterPip));
            topBar.addView(iconButton(R.drawable.ic_fullscreen,
                    "Fullscreen", chromeText, 42, this::toggleFullscreen));
        }
        FrameLayout.LayoutParams topParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        topParams.gravity = Gravity.TOP;
        root.addView(topBar, topParams);

        // Bottom controls: seek row, transport row, options row.
        bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.VERTICAL);
        bottomBar.setBackgroundColor(chromeBg);
        bottomBar.setPadding(ui.dp(10), ui.dp(6), ui.dp(10), ui.dp(10));

        LinearLayout seekRow = new LinearLayout(this);
        seekRow.setOrientation(LinearLayout.HORIZONTAL);
        seekRow.setGravity(Gravity.CENTER_VERTICAL);
        positionText = ui.text("0:00", 12, chromeMuted, false);
        durationText = ui.text("0:00", 12, chromeMuted, false);
        seekBar = new SeekBar(this);
        seekBar.setMax(1000);
        seekBar.setProgressTintList(ColorStateList.valueOf(ui.accent));
        seekBar.setThumbTintList(ColorStateList.valueOf(ui.accent));
        seekBar.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        seekBar.setOnSeekBarChangeListener(
                new SeekBar.OnSeekBarChangeListener() {
                    @Override
                    public void onProgressChanged(SeekBar bar, int progress,
                                                  boolean fromUser) {
                        if (fromUser) {
                            int duration = durationMs();
                            if (duration > 0) {
                                positionText.setText(formatTime(
                                        duration * progress / 1000));
                            }
                        }
                    }

                    @Override
                    public void onStartTrackingTouch(SeekBar bar) {
                        scrubbing = true;
                        handler.removeCallbacks(autoHide);
                    }

                    @Override
                    public void onStopTrackingTouch(SeekBar bar) {
                        scrubbing = false;
                        int duration = durationMs();
                        if (duration > 0 && prepared) {
                            seekToMs(duration * bar.getProgress() / 1000);
                        }
                        updateProgressUi();
                        scheduleAutoHide();
                    }
                });
        seekRow.addView(positionText);
        seekRow.addView(seekBar);
        seekRow.addView(durationText);
        bottomBar.addView(seekRow);

        LinearLayout transport = new LinearLayout(this);
        transport.setOrientation(LinearLayout.HORIZONTAL);
        transport.setGravity(Gravity.CENTER);
        if (playlist.size() > 1) {
            transport.addView(iconButton(R.drawable.ic_chevron_left,
                    "Previous", chromeText, 48, () -> playRelative(-1)));
        }
        playButton = iconButton(R.drawable.ic_pause, "Play or pause",
                chromeText, 60, this::togglePlay);
        transport.addView(playButton);
        if (playlist.size() > 1) {
            transport.addView(iconButton(R.drawable.ic_chevron_right,
                    "Next", chromeText, 48, () -> playRelative(1)));
        }
        bottomBar.addView(transport);

        LinearLayout options = new LinearLayout(this);
        options.setOrientation(LinearLayout.HORIZONTAL);
        options.setGravity(Gravity.CENTER);
        speedText = flatAction(speedLabel(), chromeText, this::cycleSpeed);
        options.addView(speedText);
        subtitleToggleText = flatAction("Subtitles", chromeText,
                this::toggleSubtitles);
        subtitleToggleText.setVisibility(View.GONE);
        options.addView(subtitleToggleText);
        // PiP and Fullscreen live in the top bar only; repeating
        // them here showed the same two actions twice on screen.
        bottomBar.addView(options);

        FrameLayout.LayoutParams bottomParams =
                new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        bottomParams.gravity = Gravity.BOTTOM;
        root.addView(bottomBar, bottomParams);

        setContentView(root);
        ui.fadeInScreen(root);
    }

    private void setChromeVisible(boolean visible) {
        chromeVisible = visible;
        int visibility = visible ? View.VISIBLE : View.GONE;
        if (topBar != null) topBar.setVisibility(visibility);
        if (bottomBar != null) bottomBar.setVisibility(visibility);
    }

    private void scheduleAutoHide() {
        handler.removeCallbacks(autoHide);
        if (videoMode && chromeVisible) {
            handler.postDelayed(autoHide, 3500);
        }
    }

    // ---- playback -----------------------------------------------------------------

    private void playAt(int newIndex, boolean autoplay) {
        if (playlist.isEmpty()) return;
        index = Math.max(0, Math.min(newIndex, playlist.size() - 1));
        current = playlist.get(index);
        prepared = false;
        cues.clear();
        subtitlesAvailable = false;
        subtitleText.setVisibility(View.GONE);
        subtitleToggleText.setVisibility(View.GONE);
        titleText.setText(current.getName());
        artistText.setText(videoMode ? "Video" : "Audio");
        counterText.setText(playlist.size() > 1
                ? (index + 1) + " / " + playlist.size() : "");
        positionText.setText("0:00");
        durationText.setText("0:00");
        seekBar.setProgress(0);
        if (artworkView != null) {
            artworkView.setImageResource(R.drawable.ic_music);
            artworkView.setColorFilter(ui.accent);
        }
        loadMetadata(current);
        loadSubtitles(current);
        if (videoMode) {
            videoPlayer = null;
            videoView.setVideoPath(current.getAbsolutePath());
            if (autoplay) videoView.start();
        } else {
            playAudio(current, autoplay);
        }
        updatePlayIcon();
        setChromeVisible(true);
        scheduleAutoHide();
    }

    private void playAudio(File file, boolean autoplay) {
        releaseAudio();
        audioPlayer = new MediaPlayer();
        final MediaPlayer player = audioPlayer;
        player.setAudioAttributes(new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                .build());
        player.setOnPreparedListener(mp -> {
            if (destroyed || mp != audioPlayer) return;
            prepared = true;
            applySpeed();
            if (autoplay) mp.start();
            updatePlayIcon();
            updateProgressUi();
        });
        player.setOnCompletionListener(mp -> {
            if (mp == audioPlayer) onPlaybackComplete();
        });
        player.setOnErrorListener((mp, what, extra) -> {
            if (mp == audioPlayer) {
                Toast.makeText(this, "Cannot play this audio",
                        Toast.LENGTH_LONG).show();
                updatePlayIcon();
            }
            return true;
        });
        try {
            player.setDataSource(file.getAbsolutePath());
            player.prepareAsync();
        } catch (Exception e) {
            Toast.makeText(this, "Cannot play this audio",
                    Toast.LENGTH_LONG).show();
        }
    }

    private void playRelative(int delta) {
        if (playlist.size() <= 1) return;
        int next = index + delta;
        if (next < 0) next = playlist.size() - 1;
        if (next >= playlist.size()) next = 0;
        playAt(next, true);
    }

    private void onPlaybackComplete() {
        if (index + 1 < playlist.size()) {
            playAt(index + 1, true);
            return;
        }
        setChromeVisible(true);
        updatePlayIcon();
        updateProgressUi();
    }

    private boolean isPlaying() {
        try {
            if (videoMode) {
                return videoView != null && videoView.isPlaying();
            }
            return audioPlayer != null && prepared
                    && audioPlayer.isPlaying();
        } catch (IllegalStateException e) {
            return false;
        }
    }

    private void togglePlay() {
        if (isPlaying()) {
            pausePlayback();
        } else {
            startPlayback();
        }
        updatePlayIcon();
        scheduleAutoHide();
    }

    private void startPlayback() {
        try {
            if (videoMode) {
                if (videoView != null) videoView.start();
            } else if (audioPlayer != null && prepared) {
                // Restart from the top after a finished track.
                int duration = durationMs();
                if (duration > 0 && positionMs() >= duration - 300) {
                    audioPlayer.seekTo(0);
                }
                audioPlayer.start();
            }
        } catch (IllegalStateException ignored) {
            // Player is still preparing; the prepared callback starts it.
        }
        keepScreenOn(true);
    }

    private void pausePlayback() {
        try {
            if (videoMode) {
                if (videoView != null && videoView.isPlaying()) {
                    videoView.pause();
                }
            } else if (audioPlayer != null && prepared
                    && audioPlayer.isPlaying()) {
                audioPlayer.pause();
            }
        } catch (IllegalStateException ignored) {
            // Already stopped or released.
        }
        keepScreenOn(false);
    }

    private int positionMs() {
        try {
            if (videoMode) {
                return videoView == null ? 0
                        : Math.max(0, videoView.getCurrentPosition());
            }
            return audioPlayer == null || !prepared ? 0
                    : Math.max(0, audioPlayer.getCurrentPosition());
        } catch (IllegalStateException e) {
            return 0;
        }
    }

    private int durationMs() {
        try {
            if (videoMode) {
                return videoView == null ? 0
                        : Math.max(0, videoView.getDuration());
            }
            return audioPlayer == null || !prepared ? 0
                    : Math.max(0, audioPlayer.getDuration());
        } catch (IllegalStateException e) {
            return 0;
        }
    }

    private void seekToMs(int ms) {
        try {
            if (videoMode) {
                if (videoView != null) videoView.seekTo(ms);
            } else if (audioPlayer != null && prepared) {
                audioPlayer.seekTo(ms);
            }
        } catch (IllegalStateException ignored) {
            // Seek before prepare is dropped; the bar snaps back on tick.
        }
    }

    private void updatePlayIcon() {
        if (playButton == null) return;
        playButton.setImageResource(isPlaying()
                ? R.drawable.ic_pause : R.drawable.ic_play);
        keepScreenOn(isPlaying());
    }

    private void keepScreenOn(boolean on) {
        if (on) {
            getWindow().addFlags(
                    WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        } else {
            getWindow().clearFlags(
                    WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }
    }

    private void updateProgressUi() {
        if (destroyed || seekBar == null) return;
        int duration = durationMs();
        int position = positionMs();
        if (!scrubbing) {
            positionText.setText(formatTime(position));
            seekBar.setProgress(duration > 0
                    ? (int) (position * 1000L / duration) : 0);
        }
        durationText.setText(formatTime(duration));
        updateSubtitle(position);
        updatePlayIcon();
    }

    private static String formatTime(int ms) {
        int totalSeconds = Math.max(0, ms / 1000);
        int hours = totalSeconds / 3600;
        int minutes = (totalSeconds % 3600) / 60;
        int seconds = totalSeconds % 60;
        if (hours > 0) {
            return String.format(Locale.ROOT, "%d:%02d:%02d",
                    hours, minutes, seconds);
        }
        return String.format(Locale.ROOT, "%d:%02d", minutes, seconds);
    }

    // ---- speed, PiP, fullscreen -----------------------------------------------------

    private String speedLabel() {
        float speed = SPEEDS[speedIndex];
        String value = speed == Math.floor(speed)
                ? String.valueOf((int) speed)
                : String.valueOf(speed);
        return "Speed " + value + "x";
    }

    private void cycleSpeed() {
        speedIndex = (speedIndex + 1) % SPEEDS.length;
        speedText.setText(speedLabel());
        applySpeed();
        scheduleAutoHide();
    }

    private void applySpeed() {
        if (Build.VERSION.SDK_INT < 23 || !prepared) return;
        MediaPlayer player = videoMode ? videoPlayer : audioPlayer;
        if (player == null) return;
        boolean wasPlaying = isPlaying();
        try {
            player.setPlaybackParams(new PlaybackParams()
                    .setSpeed(SPEEDS[speedIndex]));
        } catch (IllegalStateException | IllegalArgumentException e) {
            Toast.makeText(this, "Speed not supported for this file",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        // Some devices resume playback when params change while paused.
        if (!wasPlaying) pausePlayback();
    }

    private void enterPip() {
        if (!videoMode) return;
        if (Build.VERSION.SDK_INT < 26) {
            Toast.makeText(this, "Picture-in-picture needs Android 8+",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            PictureInPictureParams.Builder builder =
                    new PictureInPictureParams.Builder();
            if (videoWidth > 0 && videoHeight > 0) {
                builder.setAspectRatio(new Rational(videoWidth, videoHeight));
            } else {
                builder.setAspectRatio(new Rational(16, 9));
            }
            enterPictureInPictureMode(builder.build());
        } catch (IllegalStateException | IllegalArgumentException e) {
            Toast.makeText(this, "Picture-in-picture not available",
                    Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    public void onPictureInPictureModeChanged(boolean isInPip,
                                              Configuration newConfig) {
        super.onPictureInPictureModeChanged(isInPip, newConfig);
        inPip = isInPip;
        // The PiP window is video only; chrome comes back on return.
        setChromeVisible(!isInPip);
        if (!isInPip) scheduleAutoHide();
    }

    private void toggleFullscreen() {
        fullscreen = !fullscreen;
        applyImmersive();
        setChromeVisible(!fullscreen);
        if (!fullscreen) scheduleAutoHide();
    }

    @SuppressWarnings("deprecation")
    private void applyImmersive() {
        View decor = getWindow().getDecorView();
        if (fullscreen) {
            decor.setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                    | View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                    | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                    | View.SYSTEM_UI_FLAG_LAYOUT_STABLE);
        } else {
            decor.setSystemUiVisibility(View.SYSTEM_UI_FLAG_LAYOUT_STABLE);
        }
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus && fullscreen) applyImmersive();
    }

    // ---- metadata and subtitles -------------------------------------------------------

    private void loadMetadata(final File file) {
        io.execute(() -> {
            String title = null;
            String artist = null;
            Bitmap artwork = null;
            MediaMetadataRetriever retriever = new MediaMetadataRetriever();
            try {
                retriever.setDataSource(file.getAbsolutePath());
                title = retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_TITLE);
                artist = retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_ARTIST);
                if (artist == null) {
                    artist = retriever.extractMetadata(
                            MediaMetadataRetriever.METADATA_KEY_ALBUMARTIST);
                }
                String album = retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_ALBUM);
                if (album != null && !album.isEmpty()) {
                    artist = artist == null || artist.isEmpty()
                            ? album : artist + " - " + album;
                }
                byte[] picture = retriever.getEmbeddedPicture();
                if (picture != null && picture.length > 0) {
                    artwork = BitmapFactory.decodeByteArray(
                            picture, 0, picture.length);
                }
            } catch (RuntimeException ignored) {
                // Filename fallback already on screen.
            } finally {
                releaseRetriever(retriever);
            }
            final String finalTitle = title;
            final String finalArtist = artist;
            final Bitmap finalArtwork = artwork;
            handler.post(() -> {
                if (destroyed || current != file) return;
                if (finalTitle != null && !finalTitle.isEmpty()) {
                    titleText.setText(finalTitle);
                }
                if (finalArtist != null && !finalArtist.isEmpty()) {
                    artistText.setText(finalArtist);
                }
                if (finalArtwork != null && artworkView != null) {
                    artworkView.clearColorFilter();
                    artworkView.setImageBitmap(finalArtwork);
                }
            });
        });
    }

    private static void releaseRetriever(MediaMetadataRetriever retriever) {
        try {
            retriever.release();
        } catch (RuntimeException ignored) {
            // Already released.
        }
    }

    private void toggleSubtitles() {
        if (!subtitlesAvailable) return;
        subtitlesOn = !subtitlesOn;
        subtitleToggleText.setText(subtitlesOn
                ? "Subtitles On" : "Subtitles Off");
        if (!subtitlesOn) subtitleText.setVisibility(View.GONE);
        updateSubtitle(positionMs());
        scheduleAutoHide();
    }

    private void loadSubtitles(final File file) {
        io.execute(() -> {
            File srt = findSidecarSrt(file);
            List<Cue> parsed = srt == null
                    ? Collections.emptyList() : parseSrt(srt);
            handler.post(() -> {
                if (destroyed || current != file) return;
                cues.clear();
                cues.addAll(parsed);
                subtitlesAvailable = !cues.isEmpty();
                subtitleToggleText.setVisibility(subtitlesAvailable
                        ? View.VISIBLE : View.GONE);
                subtitleToggleText.setText(subtitlesOn
                        ? "Subtitles On" : "Subtitles Off");
                updateSubtitle(positionMs());
            });
        });
    }

    /** Same-basename .srt next to the media file, case-insensitive. */
    private static File findSidecarSrt(File file) {
        String name = file.getName();
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        File parent = file.getParentFile();
        if (parent == null) return null;
        File exact = new File(parent, stem + ".srt");
        if (exact.isFile()) return exact;
        File[] siblings = parent.listFiles();
        if (siblings != null) {
            for (File sibling : siblings) {
                if (sibling.isFile()
                        && sibling.getName().equalsIgnoreCase(stem + ".srt")) {
                    return sibling;
                }
            }
        }
        return null;
    }

    private static List<Cue> parseSrt(File srt) {
        List<Cue> out = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(srt),
                        StandardCharsets.UTF_8))) {
            String line;
            long start = -1;
            long end = -1;
            StringBuilder text = new StringBuilder();
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.contains("-->")) {
                    if (start >= 0 && text.length() > 0) {
                        out.add(new Cue(start, end, text.toString()));
                    }
                    String[] parts = trimmed.split("-->");
                    start = parts.length > 0 ? parseSrtTime(parts[0]) : -1;
                    end = parts.length > 1 ? parseSrtTime(parts[1]) : -1;
                    text.setLength(0);
                } else if (trimmed.isEmpty()) {
                    if (start >= 0 && text.length() > 0) {
                        out.add(new Cue(start, end, text.toString()));
                        start = -1;
                        end = -1;
                        text.setLength(0);
                    }
                } else if (start >= 0 && !isCueNumber(trimmed)) {
                    if (text.length() > 0) text.append('\n');
                    text.append(stripTags(trimmed));
                }
            }
            if (start >= 0 && text.length() > 0) {
                out.add(new Cue(start, end, text.toString()));
            }
        } catch (Exception ignored) {
            // A broken .srt simply means no subtitles.
        }
        Collections.sort(out, (a, b) -> Long.compare(a.startMs, b.startMs));
        return out;
    }

    private static boolean isCueNumber(String line) {
        for (int i = 0; i < line.length(); i++) {
            if (!Character.isDigit(line.charAt(i))) return false;
        }
        return line.length() > 0;
    }

    private static String stripTags(String line) {
        return line.replaceAll("<[^>]*>", "")
                .replaceAll("\\{\\\\[^}]*\\}", "").trim();
    }

    /** Parses "00:01:23,456" (also ".456" and "01:23,456") to millis. */
    private static long parseSrtTime(String value) {
        try {
            String cleaned = value.trim().split("\\s+")[0]
                    .replace(',', '.');
            String[] parts = cleaned.split(":");
            double seconds = Double.parseDouble(parts[parts.length - 1]);
            long minutes = parts.length > 1
                    ? Long.parseLong(parts[parts.length - 2]) : 0;
            long hours = parts.length > 2
                    ? Long.parseLong(parts[parts.length - 3]) : 0;
            return ((hours * 60 + minutes) * 60_000L)
                    + Math.round(seconds * 1000.0);
        } catch (RuntimeException e) {
            return -1;
        }
    }

    private void updateSubtitle(int positionMs) {
        if (subtitleText == null) return;
        if (!subtitlesOn || cues.isEmpty()) {
            subtitleText.setVisibility(View.GONE);
            return;
        }
        String active = null;
        int low = 0;
        int high = cues.size() - 1;
        int candidate = -1;
        while (low <= high) {
            int mid = (low + high) / 2;
            if (cues.get(mid).startMs <= positionMs) {
                candidate = mid;
                low = mid + 1;
            } else {
                high = mid - 1;
            }
        }
        if (candidate >= 0) {
            Cue cue = cues.get(candidate);
            if (cue.endMs < 0 || positionMs <= cue.endMs) {
                active = cue.text;
            }
        }
        if (active == null || active.isEmpty()) {
            subtitleText.setVisibility(View.GONE);
        } else {
            if (!active.equals(subtitleText.getText().toString())) {
                subtitleText.setText(active);
            }
            subtitleText.setVisibility(View.VISIBLE);
        }
    }

    // ---- lifecycle ----------------------------------------------------------------------

    @Override
    protected void onResume() {
        super.onResume();
        handler.removeCallbacks(tick);
        handler.post(tick);
        if (wasPlayingBeforePause && !inPip) {
            wasPlayingBeforePause = false;
            startPlayback();
            updatePlayIcon();
        }
        scheduleAutoHide();
    }

    @Override
    protected void onPause() {
        boolean pipNow = inPip || (Build.VERSION.SDK_INT >= 24
                && isInPictureInPictureMode());
        if (!pipNow && isPlaying()) {
            wasPlayingBeforePause = true;
            pausePlayback();
        }
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        handler.removeCallbacksAndMessages(null);
        io.shutdownNow();
        releaseAudio();
        if (videoView != null) {
            videoView.stopPlayback();
        }
        videoPlayer = null;
        keepScreenOn(false);
        super.onDestroy();
    }

    private void releaseAudio() {
        if (audioPlayer != null) {
            try {
                audioPlayer.release();
            } catch (RuntimeException ignored) {
                // Already released.
            }
            audioPlayer = null;
        }
    }
}
