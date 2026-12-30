package com.companyguard.service;

import com.companyguard.domain.Device;
import com.companyguard.domain.DeviceCategory;
import com.companyguard.domain.DeviceStatus;
import com.companyguard.repo.DeviceRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Devices entered and edited by hand (asset register). A device with a Wazuh agent keeps its name, IP and OS
 * from Wazuh; only the "who / where" fields can be edited, because the agent sync would overwrite the rest.
 */
@Service
public class DeviceAdminService {
    static final String NAME_RE = "[A-Za-z0-9._-]{2,64}";
    public static final String MANUAL = "Manual entry";

    private final DeviceRepository devices;
    private final AuditService audit;

    public DeviceAdminService(DeviceRepository devices, AuditService audit) {
        this.devices = devices;
        this.audit = audit;
    }

    public record Fields(String hostname, String ipAddress, String os, DeviceCategory category, String owner,
                         String department, String location, String note) {}

    @Transactional
    public Device create(String user, Fields f) {
        String name = name(f.hostname());
        devices.findByHostnameIgnoreCase(name).ifPresent(d -> { throw ApiException.conflict("A device named " + name + " already exists"); });
        Device d = new Device(name, ip(f.ipAddress()), text(f.os(), 60, "Unknown"), f.category() == null ? DeviceCategory.LAPTOP : f.category(), MANUAL);
        d.setStatus(DeviceStatus.UNMONITORED);
        d.setLastSeen(null);
        d.setOwner(text(f.owner(), 80, null));
        d.setDepartment(text(f.department(), 60, null));
        d.setLocation(text(f.location(), 80, null));
        d.setNote(text(f.note(), 200, null));
        d = devices.save(d);
        audit.record(user, "DEVICE_CREATE", d.getHostname() + " " + d.getIpAddress() + " (" + d.getOs() + ")"
                + (d.getOwner() != null ? ", used by " + d.getOwner() : ""), true);
        return d;
    }

    @Transactional
    public Device update(String user, Long id, Fields f) {
        Device d = devices.findById(id).orElseThrow(() -> ApiException.notFound("Device"));
        if (d.isProtectedAsset()) throw ApiException.forbidden(d.getHostname() + " is a protected asset and is managed in the configuration");
        boolean agent = d.getWazuhAgentId() != null && d.getStatus() != DeviceStatus.REMOVED;
        List<String> changes = new ArrayList<>();
        if (!agent) {
            if (f.hostname() != null && !f.hostname().trim().equalsIgnoreCase(d.getHostname())) {
                String name = name(f.hostname());
                devices.findByHostnameIgnoreCase(name).ifPresent(o -> { throw ApiException.conflict("A device named " + name + " already exists"); });
                changes.add("name " + d.getHostname() + " -> " + name);
                d.setHostname(name);
            }
            if (f.ipAddress() != null && !f.ipAddress().trim().equals(d.getIpAddress())) {
                String ip = ip(f.ipAddress());
                changes.add("IP " + d.getIpAddress() + " -> " + ip);
                d.setIpAddress(ip);
            }
            if (f.os() != null && !f.os().trim().equals(d.getOs())) {
                String os = text(f.os(), 60, "Unknown");
                changes.add("OS -> " + os);
                d.setOs(os);
            }
        } else if (changed(f.hostname(), d.getHostname()) || changed(f.ipAddress(), d.getIpAddress())) {
            throw ApiException.bad("Name and IP of " + d.getHostname() + " come from its Wazuh agent and update by themselves");
        }
        if (f.category() != null && f.category() != d.getCategory()) { changes.add("type -> " + f.category()); d.setCategory(f.category()); }
        String owner = text(f.owner(), 80, null);
        if (!Objects.equals(owner, d.getOwner())) { changes.add("used by " + show(d.getOwner()) + " -> " + show(owner)); d.setOwner(owner); }
        String dept = text(f.department(), 60, null);
        if (!Objects.equals(dept, d.getDepartment())) { changes.add("department -> " + show(dept)); d.setDepartment(dept); }
        String loc = text(f.location(), 80, null);
        if (!Objects.equals(loc, d.getLocation())) { changes.add("location -> " + show(loc)); d.setLocation(loc); }
        String note = text(f.note(), 200, null);
        if (!Objects.equals(note, d.getNote())) { changes.add("note changed"); d.setNote(note); }
        if (!changes.isEmpty()) audit.record(user, "DEVICE_UPDATE", d.getHostname() + ": " + String.join(", ", changes), true);
        return d;
    }

    /** Only hand-entered devices can be deleted. Agent devices use "Remove access", which keeps the history. */
    @Transactional
    public void delete(String user, Long id, String reason) {
        Device d = devices.findById(id).orElseThrow(() -> ApiException.notFound("Device"));
        if (d.getStatus() != DeviceStatus.UNMONITORED) {
            throw ApiException.conflict(d.getHostname() + " has (or had) a Wazuh agent. Use Remove access instead, which keeps its history.");
        }
        String why = reason == null ? "" : reason.trim();
        if (why.length() < 5) throw ApiException.bad("Write a reason (at least 5 characters)");
        devices.delete(d);
        audit.record(user, "DEVICE_DELETE", d.getHostname() + " " + d.getIpAddress() + ": " + why, true);
    }

    private static String name(String s) {
        String n = s == null ? "" : s.trim();
        if (!n.matches(NAME_RE)) throw ApiException.bad("Device name: 2-64 letters, digits, dot, dash or underscore (use the same name the agent will get)");
        return n;
    }

    private static String ip(String s) {
        String ip = s == null ? "" : s.trim();
        if (!IpRules.isIpLiteral(ip)) throw ApiException.bad("Enter an IP address, for example 192.168.5.40 (no hostnames)");
        return ip;
    }

    private static String text(String s, int max, String fallback) {
        if (s == null || s.isBlank()) return fallback;
        String t = s.trim().replaceAll("\\p{Cntrl}", " ");
        return t.length() > max ? t.substring(0, max) : t;
    }

    private static boolean changed(String incoming, String current) {
        return incoming != null && !incoming.trim().isEmpty() && !incoming.trim().equalsIgnoreCase(current);
    }

    private static String show(String s) { return s == null ? "(none)" : s; }
}
