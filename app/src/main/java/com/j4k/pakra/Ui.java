package com.j4k.pakra;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.OvershootInterpolator;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * Pakra design system V0.3.
 *
 * Flat professional surfaces: no container / boxed / pill buttons anywhere.
 * Rows are icon + label with ripple and press-scale feedback only.
 * Animations are normal and everywhere (drawer, sheets, lists, bars,
 * screen transitions) and can be turned off in Settings.
 */
public final class Ui {

    public boolean dark;
    public boolean animations = true;
    public int bg, surface, text, muted, accent, accentSoft, cream, divider,
            selectedBg, headerBg, danger, success;

    private final Context context;

    public Ui(Activity activity) {
        this.context = activity;
        SharedPreferences prefs =
                activity.getSharedPreferences("pakra", Context.MODE_PRIVATE);
        String theme = prefs.getString("theme", "system");
        if ("dark".equals(theme)) {
            dark = true;
        } else if ("light".equals(theme)) {
            dark = false;
        } else {
            dark = (activity.getResources().getConfiguration().uiMode
                    & Configuration.UI_MODE_NIGHT_MASK)
                    == Configuration.UI_MODE_NIGHT_YES;
        }
        animations = prefs.getBoolean("animations", true);
        if (dark) {
            bg = 0xFF171114;
            surface = 0xFF21181C;
            headerBg = 0xFF21181C;
            text = 0xFFF7EDE3;
            muted = 0xFFB9A49C;
            accent = 0xFFE5484D;
            accentSoft = 0xFF4A1E22;
            cream = 0xFFFFF3D6;
            divider = 0xFF332227;
            selectedBg = 0xFF4A1E22;
        } else {
            bg = 0xFFFFFBF2;
            surface = 0xFFFFFFFF;
            headerBg = 0xFFFFFFFF;
            text = 0xFF2B1A17;
            muted = 0xFF8A736A;
            accent = 0xFFB31217;
            accentSoft = 0xFFFFE9D9;
            cream = 0xFFFFF3D6;
            divider = 0xFFF1E2D2;
            selectedBg = 0xFFFFE3D6;
        }
        danger = 0xFFD32F2F;
        success = 0xFF2E9E5B;
        Window window = activity.getWindow();
        window.setStatusBarColor(headerBg);
        window.setNavigationBarColor(surface);
        if (Build.VERSION.SDK_INT >= 23) {
            int flags = window.getDecorView().getSystemUiVisibility();
            if (!dark) flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            else flags &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            window.getDecorView().setSystemUiVisibility(flags);
        }
    }

    private float density = -1f;

    public int dp(int v) {
        if (density < 0f) {
            density = context.getResources().getDisplayMetrics().density;
        }
        return Math.round(v * density);
    }

    public TextView text(String value, int sp, int color, boolean bold) {
        TextView t = new TextView(context);
        t.setText(value);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setIncludeFontPadding(false);
        if (bold) t.setTypeface(Typeface.create("sans-serif-medium",
                Typeface.BOLD));
        return t;
    }

    /** Ripple-only background. No border, no box, no pill. */
    public RippleDrawable ripple() {
        int rippleColor = dark ? 0x33FFFFFF : 0x1FB31217;
        return new RippleDrawable(ColorStateList.valueOf(rippleColor),
                null, new ColorDrawable(Color.WHITE));
    }

    public RippleDrawable rippleOn(int baseColor) {
        int rippleColor = dark ? 0x33FFFFFF : 0x1FB31217;
        return new RippleDrawable(ColorStateList.valueOf(rippleColor),
                new ColorDrawable(baseColor), new ColorDrawable(Color.WHITE));
    }

    /** Press feedback: quick scale down, spring back. */
    public void pressable(final View view) {
        view.setOnTouchListener((v, event) -> {
            if (!animations) return false;
            if (event.getAction() == MotionEvent.ACTION_DOWN) {
                v.animate().scaleX(0.94f).scaleY(0.94f)
                        .setDuration(90).start();
            } else if (event.getAction() == MotionEvent.ACTION_UP
                    || event.getAction() == MotionEvent.ACTION_CANCEL) {
                v.animate().scaleX(1f).scaleY(1f).setDuration(220)
                        .setInterpolator(new OvershootInterpolator(2.2f))
                        .start();
            }
            return false;
        });
    }

    public void haptic(View view) {
        view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
    }

    public ImageView icon(int res, int sizeDp, int tint) {
        ImageView iv = new ImageView(context);
        iv.setImageResource(res);
        if (tint != 0) iv.setColorFilter(tint);
        iv.setLayoutParams(new LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp)));
        return iv;
    }

    /**
     * Flat menu / drawer / tools row: icon + label (+ optional subtitle
     * and trailing text). Ripple + press scale, never a container.
     */
    public LinearLayout flatRow(int iconRes, String label, String subtitle,
                                String trailing, int iconTint,
                                final Runnable action) {
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(18), dp(11), dp(18), dp(11));
        // Info rows (null action) are not buttons: no ripple, no
        // click, no press animation pretending they do something.
        if (action != null) {
            row.setBackground(ripple());
            row.setClickable(true);
            row.setFocusable(true);
        }
        if (iconRes != 0) row.addView(icon(iconRes, 24, iconTint));
        LinearLayout texts = new LinearLayout(context);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(dp(iconRes == 0 ? 0 : 16), 0, 0, 0);
        texts.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView title = text(label, 15, text, false);
        title.setSingleLine(true);
        title.setEllipsize(android.text.TextUtils.TruncateAt.END);
        texts.addView(title);
        if (subtitle != null && !subtitle.isEmpty()) {
            TextView sub = text(subtitle, 12, muted, false);
            sub.setSingleLine(true);
            sub.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
            sub.setPadding(0, dp(2), 0, 0);
            texts.addView(sub);
        }
        row.addView(texts);
        if (trailing != null && !trailing.isEmpty()) {
            TextView trail = text(trailing, 12, muted, false);
            trail.setSingleLine(true);
            trail.setEllipsize(android.text.TextUtils.TruncateAt.END);
            row.addView(trail);
        }
        if (action != null) {
            row.setOnClickListener(v -> action.run());
            pressable(row);
        }
        return row;
    }

    public View divider() {
        View v = new View(context);
        v.setBackgroundColor(divider);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 1));
        return v;
    }

    public TextView sectionHeader(String label) {
        TextView t = text(label, 11, accent, true);
        t.setLetterSpacing(0.12f);
        t.setPadding(dp(18), dp(18), dp(18), dp(6));
        return t;
    }

    // ---- animations ---------------------------------------------------------

    public void fadeSlideIn(View view, long delayMs) {
        if (!animations) return;
        view.setAlpha(0f);
        view.setTranslationY(dp(18));
        view.animate().alpha(1f).translationY(0)
                .setStartDelay(delayMs).setDuration(320)
                .setInterpolator(new DecelerateInterpolator(1.6f)).start();
    }

    public void listItemIn(View view, int position) {
        if (!animations) return;
        view.setAlpha(0f);
        view.setTranslationY(dp(14));
        view.animate().alpha(1f).translationY(0)
                .setStartDelay(Math.min(position, 8) * 18L)
                .setDuration(220)
                .setInterpolator(new DecelerateInterpolator(1.5f)).start();
    }

    public void scalePop(View view) {
        if (!animations) return;
        view.setScaleX(0.86f);
        view.setScaleY(0.86f);
        view.animate().scaleX(1f).scaleY(1f).setDuration(280)
                .setInterpolator(new OvershootInterpolator(2.4f)).start();
    }

    public void slideBarIn(View view) {
        view.setVisibility(View.VISIBLE);
        if (!animations) return;
        view.setTranslationY(dp(64));
        view.setAlpha(0f);
        view.animate().translationY(0).alpha(1f).setDuration(300)
                .setInterpolator(new DecelerateInterpolator(1.7f)).start();
    }

    public void slideBarOut(final View view) {
        if (!animations) {
            view.setVisibility(View.GONE);
            return;
        }
        view.animate().translationY(dp(64)).alpha(0f).setDuration(220)
                .setInterpolator(new DecelerateInterpolator(1.4f))
                .withEndAction(() -> {
                    view.setVisibility(View.GONE);
                    view.setTranslationY(0);
                    view.setAlpha(1f);
                }).start();
    }

    /** Animated horizontal bar (storage usage, analyzer categories). */
    public LinearLayout animatedBar(float fraction, int color, int heightDp) {
        final LinearLayout track = new LinearLayout(context);
        track.setOrientation(LinearLayout.HORIZONTAL);
        GradientDrawable trackBg = new GradientDrawable();
        trackBg.setColor(divider);
        trackBg.setCornerRadius(dp(heightDp));
        track.setBackground(trackBg);
        track.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(heightDp)));
        final View fill = new View(context);
        GradientDrawable fillBg = new GradientDrawable();
        fillBg.setColor(color);
        fillBg.setCornerRadius(dp(heightDp));
        fill.setBackground(fillBg);
        fill.setLayoutParams(new LinearLayout.LayoutParams(0, dp(heightDp)));
        track.addView(fill);
        track.post(() -> {
            int target = Math.round(track.getWidth()
                    * Math.max(0f, Math.min(1f, fraction)));
            if (!animations) {
                fill.getLayoutParams().width = target;
                fill.requestLayout();
                return;
            }
            ValueAnimator animator = ValueAnimator.ofInt(0, target);
            animator.setDuration(800);
            animator.setInterpolator(new DecelerateInterpolator(1.8f));
            animator.addUpdateListener(a -> {
                fill.getLayoutParams().width = (Integer) a.getAnimatedValue();
                fill.requestLayout();
            });
            animator.start();
        });
        return track;
    }

    // ---- bottom sheet ---------------------------------------------------------

    public static final class Sheet {
        public final Dialog dialog;
        public final LinearLayout content;

        Sheet(Dialog dialog, LinearLayout content) {
            this.dialog = dialog;
            this.content = content;
        }

        public void dismiss() {
            dialog.dismiss();
        }
    }

    /**
     * Rich bottom sheet: slides up with a grab handle, flat icon rows,
     * no boxed buttons. Header shows icon + title + subtitle.
     */
    public Sheet bottomSheet(Activity activity, String title, String subtitle) {
        final Dialog dialog = new Dialog(activity);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bgDrawable = new GradientDrawable();
        bgDrawable.setColor(surface);
        float r = dp(22);
        bgDrawable.setCornerRadii(new float[]{r, r, r, r, 0, 0, 0, 0});
        root.setBackground(bgDrawable);
        root.setPadding(0, dp(8), 0, dp(14));

        View handle = new View(activity);
        GradientDrawable handleBg = new GradientDrawable();
        handleBg.setColor(muted);
        handleBg.setCornerRadius(dp(3));
        handle.setBackground(handleBg);
        LinearLayout.LayoutParams handleParams =
                new LinearLayout.LayoutParams(dp(42), dp(4));
        handleParams.gravity = Gravity.CENTER_HORIZONTAL;
        handleParams.setMargins(0, dp(2), 0, dp(10));
        root.addView(handle, handleParams);

        if (title != null) {
            TextView titleView = text(title, 16, text, true);
            titleView.setSingleLine(true);
            titleView.setEllipsize(
                    android.text.TextUtils.TruncateAt.MIDDLE);
            titleView.setPadding(dp(18), 0, dp(18), 0);
            root.addView(titleView);
        }
        if (subtitle != null && !subtitle.isEmpty()) {
            TextView sub = text(subtitle, 12, muted, false);
            sub.setSingleLine(true);
            sub.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
            sub.setPadding(dp(18), dp(3), dp(18), dp(6));
            root.addView(sub);
        }

        ScrollView scroll = new ScrollView(activity);
        LinearLayout content = new LinearLayout(activity);
        content.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(content);
        root.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        dialog.setContentView(root);
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setGravity(Gravity.BOTTOM);
            window.setLayout(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            window.setWindowAnimations(animations
                    ? R.style.PakraSheetAnimation : 0);
        }
        dialog.setCanceledOnTouchOutside(true);
        return new Sheet(dialog, content);
    }


    /**
     * Compact floating hold-tools panel: anchored to the bottom,
     * at most 45% of the screen tall, 94% wide, light scrim, so the
     * file list stays visible behind it while holding a file.
     * Scrollable inside. This is the ONLY long-press tools surface.
     */
    public Sheet floatingTools(Activity activity, String title,
                               String subtitle) {
        final Dialog dialog = new Dialog(activity);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bgDrawable = new GradientDrawable();
        bgDrawable.setColor(surface);
        bgDrawable.setCornerRadius(dp(22));
        root.setBackground(bgDrawable);
        root.setElevation(dp(18));
        root.setPadding(0, dp(8), 0, dp(10));

        View handle = new View(activity);
        GradientDrawable handleBg = new GradientDrawable();
        handleBg.setColor(muted);
        handleBg.setCornerRadius(dp(3));
        handle.setBackground(handleBg);
        LinearLayout.LayoutParams handleParams =
                new LinearLayout.LayoutParams(dp(42), dp(4));
        handleParams.gravity = Gravity.CENTER_HORIZONTAL;
        handleParams.setMargins(0, dp(2), 0, dp(8));
        root.addView(handle, handleParams);

        if (title != null) {
            TextView titleView = text(title, 16, text, true);
            titleView.setSingleLine(true);
            titleView.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
            titleView.setPadding(dp(18), 0, dp(18), 0);
            root.addView(titleView);
        }
        if (subtitle != null && !subtitle.isEmpty()) {
            TextView sub = text(subtitle, 12, muted, false);
            sub.setSingleLine(true);
            sub.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
            sub.setPadding(dp(18), dp(3), dp(18), dp(6));
            root.addView(sub);
        }

        final int maxHeight = (int) (activity.getResources()
                .getDisplayMetrics().heightPixels * 0.45f);
        ScrollView scroll = new ScrollView(activity) {
            @Override
            protected void onMeasure(int widthSpec, int heightSpec) {
                int capped = MeasureSpec.makeMeasureSpec(maxHeight,
                        MeasureSpec.AT_MOST);
                super.onMeasure(widthSpec, capped);
            }
        };
        LinearLayout content = new LinearLayout(activity);
        content.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(content);
        root.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        dialog.setContentView(root);
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setGravity(Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
            int width = (int) (activity.getResources().getDisplayMetrics()
                    .widthPixels * 0.94f);
            window.setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
            android.view.WindowManager.LayoutParams params =
                    window.getAttributes();
            params.y = dp(18);
            params.dimAmount = 0.12f;
            window.setAttributes(params);
            window.setWindowAnimations(animations
                    ? R.style.PakraSheetAnimation : 0);
        }
        dialog.setCanceledOnTouchOutside(true);
        return new Sheet(dialog, content);
    }

    /** Compact two-column feature cell for the About screen grid. */
    public LinearLayout featureCell(int iconRes, String label,
                                    String subtitle) {
        LinearLayout cell = new LinearLayout(context);
        cell.setOrientation(LinearLayout.VERTICAL);
        cell.setPadding(dp(18), dp(12), dp(12), dp(12));
        cell.addView(icon(iconRes, 26, accent));
        TextView title = text(label, 14, text, true);
        title.setPadding(0, dp(7), 0, 0);
        cell.addView(title);
        if (subtitle != null && !subtitle.isEmpty()) {
            TextView sub = text(subtitle, 11, muted, false);
            sub.setPadding(0, dp(2), 0, 0);
            cell.addView(sub);
        }
        return cell;
    }

    public void sheetRow(Sheet sheet, int iconRes, String label,
                         String subtitle, final Runnable action) {
        if (action == null) {
            // Information row: tapping must not dismiss the sheet.
            sheet.content.addView(flatRow(iconRes, label, subtitle,
                    null, accent, null));
            return;
        }
        sheet.content.addView(flatRow(iconRes, label, subtitle, null,
                accent, () -> {
                    sheet.dismiss();
                    action.run();
                }));
    }

    public void sheetRowTinted(Sheet sheet, int iconRes, String label,
                               String subtitle, int tint,
                               final Runnable action) {
        if (action == null) {
            sheet.content.addView(flatRow(iconRes, label, subtitle,
                    null, tint, null));
            return;
        }
        sheet.content.addView(flatRow(iconRes, label, subtitle, null,
                tint, () -> {
                    sheet.dismiss();
                    action.run();
                }));
    }

    /** Center dialog with fade/scale entrance, flat content supplied. */
    public Dialog centerDialog(Activity activity, View content) {
        Dialog dialog = new Dialog(activity);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        GradientDrawable bgDrawable = new GradientDrawable();
        bgDrawable.setColor(surface);
        bgDrawable.setCornerRadius(dp(20));
        content.setBackground(bgDrawable);
        dialog.setContentView(content);
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            int width = (int) (activity.getResources().getDisplayMetrics()
                    .widthPixels * 0.92f);
            window.setLayout(width, ViewGroup.LayoutParams.WRAP_CONTENT);
            window.setWindowAnimations(animations
                    ? R.style.PakraDialogAnimation : 0);
        }
        return dialog;
    }

    /** Flat text action (Cancel / Save / Delete) - no container button. */
    public TextView flatAction(String label, int color, Runnable action) {
        TextView t = text(label, 14, color, true);
        t.setPadding(dp(16), dp(12), dp(16), dp(12));
        t.setBackground(ripple());
        t.setClickable(true);
        t.setFocusable(true);
        t.setOnClickListener(v -> {
            if (action != null) action.run();
        });
        pressable(t);
        return t;
    }

    public void animateDrawerIn(View panel, View scrim, int panelWidthPx) {
        scrim.setVisibility(View.VISIBLE);
        panel.setVisibility(View.VISIBLE);
        if (!animations) return;
        scrim.setAlpha(0f);
        scrim.animate().alpha(1f).setDuration(260).start();
        panel.setTranslationX(-panelWidthPx);
        panel.animate().translationX(0).setDuration(340)
                .setInterpolator(new DecelerateInterpolator(1.7f)).start();
    }

    public void animateDrawerOut(final View panel, final View scrim,
                                 int panelWidthPx) {
        if (!animations) {
            panel.setVisibility(View.GONE);
            scrim.setVisibility(View.GONE);
            return;
        }
        scrim.animate().alpha(0f).setDuration(220).start();
        panel.animate().translationX(-panelWidthPx).setDuration(260)
                .setInterpolator(new DecelerateInterpolator(1.4f))
                .withEndAction(() -> {
                    panel.setVisibility(View.GONE);
                    panel.setTranslationX(0);
                    scrim.setVisibility(View.GONE);
                    scrim.setAlpha(1f);
                }).start();
    }

    public void crossfade(final View out, final View in) {
        in.setVisibility(View.VISIBLE);
        if (!animations) {
            out.setVisibility(View.GONE);
            return;
        }
        in.setAlpha(0f);
        in.setScaleX(0.98f);
        in.setScaleY(0.98f);
        in.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(300)
                .setInterpolator(new DecelerateInterpolator(1.6f)).start();
        out.animate().alpha(0f).setDuration(200)
                .withEndAction(() -> {
                    out.setVisibility(View.GONE);
                    out.setAlpha(1f);
                }).start();
    }

    public ObjectAnimator pulse(View view) {
        ObjectAnimator animator = ObjectAnimator.ofFloat(view, "alpha",
                1f, 0.35f, 1f);
        animator.setDuration(900);
        animator.setRepeatCount(ValueAnimator.INFINITE);
        if (animations) animator.start();
        return animator;
    }

    public void fadeInScreen(View root) {
        if (!animations) return;
        root.setAlpha(0f);
        root.setTranslationY(dp(24));
        root.animate().alpha(1f).translationY(0).setDuration(360)
                .setInterpolator(new DecelerateInterpolator(1.7f)).start();
    }
}
