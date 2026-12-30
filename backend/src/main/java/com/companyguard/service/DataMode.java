package com.companyguard.service;

import com.companyguard.domain.AppSetting;
import com.companyguard.repo.AppSettingRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

/**
 * DEMO until the first real Wazuh agent enrolls, then LIVE for good. LIVE means: no demo data,
 * devices and alerts come from Wazuh, and every user must have MFA on (privacy policy).
 */
@Service
public class DataMode {
    static final String KEY = "data.mode";
    private final AppSettingRepository settings;
    private volatile Boolean live;

    public DataMode(AppSettingRepository settings) {
        this.settings = settings;
    }

    public boolean isLive() {
        Boolean l = live;
        if (l == null) {
            l = settings.findById(KEY).map(s -> "LIVE".equals(s.getValue())).orElse(false);
            live = l;
        }
        return l;
    }

    @Transactional
    public void setLive() {
        AppSetting s = settings.findById(KEY).orElseGet(() -> new AppSetting(KEY, "LIVE"));
        s.setValue("LIVE");
        settings.save(s);
        live = true;
    }

    public Optional<String> get(String key) {
        return settings.findById(key).map(AppSetting::getValue);
    }

    @Transactional
    public void put(String key, String value) {
        AppSetting s = settings.findById(key).orElseGet(() -> new AppSetting(key, value));
        s.setValue(value);
        settings.save(s);
    }
}
