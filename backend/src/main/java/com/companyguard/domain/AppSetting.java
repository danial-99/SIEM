package com.companyguard.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** Small key/value settings the portal changes itself (data mode, import watermarks). */
@Entity
public class AppSetting {
    @Id @Column(name = "setting_key", length = 64)
    private String name;

    @Column(name = "setting_value", length = 500)
    private String value;

    private Instant updatedAt = Instant.now();

    protected AppSetting() {}

    public AppSetting(String name, String value) {
        this.name = name;
        this.value = value;
    }

    public String getName() { return name; }
    public String getValue() { return value; }
    public void setValue(String value) { this.value = value; this.updatedAt = Instant.now(); }
    public Instant getUpdatedAt() { return updatedAt; }
}
