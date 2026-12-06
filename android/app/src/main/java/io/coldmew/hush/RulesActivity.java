/*
 * Copyright (C) 2026 Hush Next contributors (forked from coldMEW/Hush)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package io.coldmew.hush;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.EditText;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

// Editor for rules.txt with curated packs, upstream resolver selector, live host tester, and inspector shortcut.
public class RulesActivity extends Activity {
    private EditText editor, testHost;
    private TextView error, testResult;
    private View packVideo, packBeacons, packPodcast, optUpstream;
    private boolean syncing;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(R.layout.activity_rules);
        Insets.apply(this, findViewById(R.id.root));
        editor = findViewById(R.id.editor);
        error = findViewById(R.id.error);
        testHost = findViewById(R.id.test_host);
        testResult = findViewById(R.id.test_result);

        packVideo = bindPack(R.id.pack_video, R.string.pack_video, R.string.pack_video_desc, RulePacks.Pack.VIDEO);
        packBeacons = bindPack(R.id.pack_beacons, R.string.pack_beacons, R.string.pack_beacons_desc, RulePacks.Pack.BEACONS);
        packPodcast = bindPack(R.id.pack_podcast, R.string.pack_podcast, R.string.pack_podcast_desc, RulePacks.Pack.PODCAST_ADS);
        optUpstream = findViewById(R.id.opt_upstream);
        ((TextView) optUpstream.findViewById(R.id.title)).setText(R.string.rules_upstream);
        optUpstream.setOnClickListener(v -> chooseUpstream());

        File f = Rules.file(this);
        String text = Rules.DEFAULTS;
        try { if (f.exists()) text = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8); } catch (Exception ignored) {}
        if (b == null) {
            syncing = true;
            editor.setText(text);
            syncing = false;
        }
        syncPackStates();

        editor.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                if (!syncing) syncPackStates();
            }
        });

        findViewById(R.id.back).setOnClickListener(v -> finish());
        findViewById(R.id.live_inspector).setOnClickListener(v -> startActivity(new Intent(this, DnsInspectorActivity.class)));
        findViewById(R.id.reset).setOnClickListener(v -> {
            syncing = true;
            editor.setText(Rules.DEFAULTS);
            syncing = false;
            error.setVisibility(View.GONE);
            syncPackStates();
        });
        findViewById(R.id.save).setOnClickListener(v -> save());
        findViewById(R.id.test_btn).setOnClickListener(v -> testDomain());
    }

    private View bindPack(int id, int title, int desc, RulePacks.Pack pack) {
        View row = findViewById(id);
        ((TextView) row.findViewById(R.id.title)).setText(title);
        ((TextView) row.findViewById(R.id.summary)).setText(desc);
        row.setOnClickListener(v -> {
            String current = editor.getText().toString();
            boolean next = !RulePacks.isEnabled(current, pack);
            syncing = true;
            editor.setText(RulePacks.setEnabled(current, pack, next));
            syncing = false;
            syncPackStates();
        });
        return row;
    }

    private void syncPackStates() {
        String text = editor.getText().toString();
        ((Switch) packVideo.findViewById(R.id.toggle)).setChecked(RulePacks.isEnabled(text, RulePacks.Pack.VIDEO));
        ((Switch) packBeacons.findViewById(R.id.toggle)).setChecked(RulePacks.isEnabled(text, RulePacks.Pack.BEACONS));
        ((Switch) packPodcast.findViewById(R.id.toggle)).setChecked(RulePacks.isEnabled(text, RulePacks.Pack.PODCAST_ADS));
        ((TextView) optUpstream.findViewById(R.id.summary)).setText(RulePacks.currentUpstream(text));
    }

    private void chooseUpstream() {
        String current = RulePacks.currentUpstream(editor.getText().toString());
        int checked = -1;
        for (int i = 0; i < RulePacks.UPSTREAM_IPS.length; i++) {
            if (RulePacks.UPSTREAM_IPS[i].equals(current)) { checked = i; break; }
        }
        new AlertDialog.Builder(this)
                .setTitle(R.string.rules_upstream)
                .setSingleChoiceItems(RulePacks.UPSTREAM_LABELS, checked, (d, which) -> {
                    d.dismiss();
                    syncing = true;
                    editor.setText(RulePacks.setUpstream(editor.getText().toString(), RulePacks.UPSTREAM_IPS[which]));
                    syncing = false;
                    syncPackStates();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void testDomain() {
        String host = testHost.getText().toString().trim();
        testResult.setVisibility(View.VISIBLE);
        if (!Rules.isDomain(host)) {
            testResult.setTextColor(getColor(R.color.warn));
            testResult.setText(R.string.rules_test_invalid);
            return;
        }
        String text = editor.getText().toString();
        Rules.Rule r = Rules.matchString(text, host);
        if (r == null) {
            testResult.setTextColor(getColor(R.color.neutral));
            testResult.setText(getString(R.string.rules_test_fwd, RulePacks.currentUpstream(text)));
        } else {
            testResult.setTextColor(getColor(R.color.good));
            String detail = r.arg == null ? r.kind : (r.kind + " -> " + r.arg);
            testResult.setText(getString(R.string.rules_test_match, detail));
        }
    }

    private void save() {
        String text = editor.getText().toString();
        String problem = Rules.validate(text);
        if (problem != null) {
            error.setText(getString(R.string.rules_invalid, problem));
            error.setVisibility(View.VISIBLE);
            return;
        }
        error.setVisibility(View.GONE);
        try (OutputStreamWriter w = new OutputStreamWriter(new FileOutputStream(Rules.file(this)), StandardCharsets.UTF_8)) {
            w.write(text.endsWith("\n") ? text : text + "\n");
            w.flush();
            if (DnsVpnService.running)
                startService(new Intent(this, DnsVpnService.class).setAction(DnsVpnService.ACTION_RELOAD));
            Events.add(this, Events.INFO, "DNS rules updated");
            Toast.makeText(this, R.string.rules_saved, Toast.LENGTH_SHORT).show();
            finish();
        } catch (Exception e) {
            Toast.makeText(this, R.string.rules_write_failed, Toast.LENGTH_LONG).show();
        }
    }
}
