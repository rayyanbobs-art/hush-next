/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.DateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Displays the live in-memory ring buffer of Spotify DNS queries and lets the user block
 * or NXDOMAIN any forwarded ad/beacon domain in one tap.
 */
public class DnsInspectorActivity extends Activity {
    private final Handler ui = new Handler(Looper.getMainLooper());
    private LinearLayout list;
    private final Runnable refreshHook = () -> ui.post(this::render);

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_dns_inspector);
        Insets.apply(this, findViewById(R.id.root));
        list = findViewById(R.id.list);
        findViewById(R.id.back).setOnClickListener(v -> finish());
        findViewById(R.id.clear).setOnClickListener(v -> DnsQueryLog.clear());
    }

    @Override protected void onResume() {
        super.onResume();
        DnsQueryLog.addListener(refreshHook);
        render();
    }

    @Override protected void onPause() {
        super.onPause();
        DnsQueryLog.removeListener(refreshHook);
    }

    private void render() {
        list.removeAllViews();
        List<DnsQueryLog.Entry> entries = DnsQueryLog.snapshot();
        if (entries.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText(R.string.inspector_empty);
            empty.setTextColor(getColor(R.color.text_dim));
            empty.setTextSize(14f);
            int pad = Math.round(16 * getResources().getDisplayMetrics().density);
            empty.setPadding(pad, pad, pad, pad);
            list.addView(empty);
            return;
        }
        DateFormat fmt = DateFormat.getTimeInstance(DateFormat.MEDIUM, Locale.getDefault());
        LayoutInflater inf = LayoutInflater.from(this);
        for (int i = 0; i < entries.size(); i++) {
            DnsQueryLog.Entry e = entries.get(i);
            View row = inf.inflate(R.layout.row_dns_query, list, false);
            ((TextView) row.findViewById(R.id.domain)).setText(e.domain);
            String rttPart = ("FWD".equals(e.action) && e.rttMs > 0) ? (" · " + e.rttMs + " ms") : "";
            ((TextView) row.findViewById(R.id.meta)).setText(
                    fmt.format(new Date(e.ts)) + " · " + e.qtype + rttPart);
            ((TextView) row.findViewById(R.id.badge)).setText(e.action);

            int dotColor = R.color.neutral;
            if ("BLOCK".equals(e.action) || "NXDOMAIN".equals(e.action)) dotColor = R.color.bad;
            else if ("REDIRECT".equals(e.action) || "IP".equals(e.action)) dotColor = R.color.warn;
            else if ("CACHE".equals(e.action)) dotColor = R.color.good;
            ((ImageView) row.findViewById(R.id.dot))
                    .setImageTintList(ColorStateList.valueOf(getColor(dotColor)));

            if ("FWD".equals(e.action) || "CACHE".equals(e.action)) {
                row.setOnClickListener(v -> promptAddRule(e.domain));
            }
            list.addView(row);
            if (i + 1 < entries.size()) {
                View div = new View(this);
                int h = Math.max(1, Math.round(getResources().getDisplayMetrics().density));
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, h);
                int m = Math.round(16 * getResources().getDisplayMetrics().density);
                lp.setMarginStart(m);
                lp.setMarginEnd(m);
                div.setLayoutParams(lp);
                div.setBackgroundColor(getColor(R.color.divider));
                list.addView(div);
            }
        }
    }

    private void promptAddRule(String domain) {
        if (!Rules.isDomain(domain)) return;
        new AlertDialog.Builder(this)
                .setTitle(domain)
                .setMessage(R.string.inspector_rule_prompt)
                .setPositiveButton(R.string.inspector_btn_block, (d, w) -> appendRule("block " + domain))
                .setNeutralButton(R.string.inspector_btn_nxdomain, (d, w) -> appendRule("nxdomain " + domain))
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void appendRule(String ruleLine) {
        try {
            File f = Rules.file(this);
            String existing = f.exists()
                    ? new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8)
                    : Rules.DEFAULTS;
            String updated = existing.endsWith("\n") ? existing + ruleLine + "\n" : existing + "\n" + ruleLine + "\n";
            String err = Rules.validate(updated);
            if (err != null) {
                Toast.makeText(this, err, Toast.LENGTH_LONG).show();
                return;
            }
            try (OutputStreamWriter w = new OutputStreamWriter(new FileOutputStream(f), StandardCharsets.UTF_8)) {
                w.write(updated);
            }
            if (DnsVpnService.running) {
                startService(new Intent(this, DnsVpnService.class).setAction(DnsVpnService.ACTION_RELOAD));
            }
            Events.add(this, Events.INFO, "Added DNS rule: " + ruleLine);
            Toast.makeText(this, R.string.rules_saved, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, R.string.rules_write_failed, Toast.LENGTH_LONG).show();
        }
    }
}
