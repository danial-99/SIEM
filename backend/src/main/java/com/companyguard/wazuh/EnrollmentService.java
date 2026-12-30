package com.companyguard.wazuh;

import com.companyguard.config.CgProperties;
import com.companyguard.domain.Device;
import com.companyguard.domain.DeviceStatus;
import com.companyguard.domain.EnrollmentToken;
import com.companyguard.repo.DeviceRepository;
import com.companyguard.repo.EnrollmentTokenRepository;
import com.companyguard.service.ApiException;
import com.companyguard.service.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * Device onboarding and offboarding: one-time enrollment tokens (create, list, revoke) and removing a device's
 * Wazuh access. Every step is in the audit log; token texts are never stored or logged.
 */
@Service
public class EnrollmentService {
    public static final List<String> PLATFORMS = List.of("WINDOWS", "MACOS", "LINUX_RPM", "LINUX_DEB");
    static final Map<String, String> GROUPS = Map.of("WINDOWS", "windows", "MACOS", "macos", "LINUX_RPM", "linux", "LINUX_DEB", "linux");
    /** Wazuh agent names: letters, digits, dot, dash, underscore. */
    static final String NAME_RE = "[A-Za-z0-9._-]{2,64}";

    private final WazuhClient wazuh;
    private final EnrollmentTokenRepository tokens;
    private final DeviceRepository devices;
    private final AuditService audit;
    private final CgProperties props;

    public EnrollmentService(WazuhClient wazuh, EnrollmentTokenRepository tokens, DeviceRepository devices,
                             AuditService audit, CgProperties props) {
        this.wazuh = wazuh;
        this.tokens = tokens;
        this.devices = devices;
        this.audit = audit;
        this.props = props;
    }

    public record Options(List<String> addresses, Map<String, String> addressLabels, List<String> platforms,
                          Map<String, String> groups, String agentVersion, boolean wazuhConnected) {}

    public record CreateRequest(String deviceName, String platform, String owner, String address, int ttlHours, String note) {}

    /** status: ACTIVE (can still enroll), USED, EXPIRED, REVOKED. managed=false: created outside the portal. */
    public record TokenView(String tokenId, String deviceName, String platform, String group, String owner, String note,
                            String address, String createdBy, Instant createdAt, Instant expiresAt, long maxUses, long uses,
                            String status, boolean managed, String revokedBy, Instant revokedAt, String revokeReason,
                            Long deviceId, String deviceStatus, String agentId) {}

    public record Created(String token, TokenView view) {}

    public record TokenList(List<TokenView> tokens, String warning) {}

    public Options options() {
        return new Options(props.getWazuh().getAgentAddresses(), props.getWazuh().getAgentAddressLabels(), PLATFORMS, GROUPS,
                "5.0.0", wazuh.isEnabled());
    }

    @Transactional
    public Created create(String user, CreateRequest r) {
        String name = r.deviceName() == null ? "" : r.deviceName().trim();
        if (!name.matches(NAME_RE)) throw ApiException.bad("Device name: 2-64 letters, digits, dot, dash or underscore (for example lt-ali)");
        if (!PLATFORMS.contains(r.platform())) throw ApiException.bad("Pick the device's operating system");
        List<String> allowed = props.getWazuh().getAgentAddresses();
        if (allowed.isEmpty()) throw ApiException.bad("No agent address is configured. Set CG_WAZUH_AGENT_ADDRESSES in .env");
        String address = r.address() == null || r.address().isBlank() ? allowed.get(0) : r.address().trim();
        if (!allowed.contains(address)) throw ApiException.bad("Address must be one of: " + String.join(", ", allowed));
        int ttl = r.ttlHours() <= 0 ? 48 : r.ttlHours();
        if (ttl > 168) throw ApiException.bad("A token can live at most 7 days (168 hours)");
        String owner = clean(r.owner(), 80);
        String note = clean(r.note(), 200);
        // A hand-entered (UNMONITORED) or removed device may get an agent; an enrolled one may not get a second.
        devices.findByHostnameIgnoreCase(name).filter(d -> d.getStatus() != DeviceStatus.REMOVED && d.getStatus() != DeviceStatus.UNMONITORED).ifPresent(d -> {
            throw ApiException.conflict(name + " is already an enrolled device. Remove its access first, or pick another name.");
        });

        String description = "CompanyGuard " + name + " " + GROUPS.get(r.platform()) + " by " + user;
        WazuhClient.NewToken t = wazuh.createToken(address, ttl + "h", 1, description);
        if (t.token() == null || t.id() == null) throw new WazuhClient.WazuhException("Wazuh did not return a token");
        EnrollmentToken rec = tokens.save(new EnrollmentToken(t.id(), name, r.platform(), owner, note, address, user, parse(t.expires()), 1));
        audit.record(user, "ENROLL_TOKEN_CREATE", "device=" + name + ", os=" + r.platform() + (owner != null ? ", owner=" + owner : "")
                + ", token id=" + t.id() + ", expires=" + t.expires() + ", single use", true);
        return new Created(t.token(), view(rec, null));
    }

    @Transactional(readOnly = true)
    public TokenList list() {
        Map<String, WazuhClient.Token> live = new LinkedHashMap<>();
        String warning = null;
        try {
            for (WazuhClient.Token t : wazuh.tokens()) live.put(t.id(), t);
        } catch (RuntimeException e) {
            warning = "Could not read tokens from Wazuh (" + e.getMessage() + "). Showing the portal's records only.";
        }
        List<TokenView> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (EnrollmentToken rec : tokens.findAllByOrderByCreatedAtDesc()) {
            out.add(view(rec, live.get(rec.getTokenId())));
            seen.add(rec.getTokenId());
        }
        // Tokens made with the CLI or the Wazuh dashboard: shown so nothing that can enroll a device stays hidden.
        for (WazuhClient.Token t : live.values()) {
            if (seen.contains(t.id())) continue;
            out.add(new TokenView(t.id(), guessName(t.description()), null, null, null, t.description(), t.address(),
                    "outside the portal", parse(t.created()), parse(t.expires()), t.maxUses(), t.uses(), status(t.revoked(), t.uses(), t.maxUses(), parse(t.expires())),
                    false, null, null, null, null, null, null));
        }
        out.sort(Comparator.comparing(TokenView::createdAt, Comparator.nullsLast(Comparator.reverseOrder())));
        return new TokenList(out, warning);
    }

    @Transactional
    public void revoke(String user, String tokenId, String reason) {
        String why = requireReason(reason);
        wazuh.revokeToken(tokenId);
        Optional<EnrollmentToken> rec = tokens.findByTokenId(tokenId);
        rec.ifPresent(t -> t.revoke(user, why));
        audit.record(user, "ENROLL_TOKEN_REVOKE", "token id=" + tokenId + rec.map(t -> ", device=" + t.getDeviceName()).orElse(" (created outside the portal)")
                + ", reason: " + why, true);
    }

    /**
     * Offboarding / lost or reinstalled device: deletes the Wazuh agent and its key, so the device can never send
     * data or reconnect with it. Open tokens for the same name are revoked too. The device stays listed as REMOVED.
     */
    @Transactional
    public Device removeAccess(String user, Long deviceId, String reason, String confirm) {
        String why = requireReason(reason);
        Device d = devices.findById(deviceId).orElseThrow(() -> ApiException.notFound("Device"));
        if (d.isProtectedAsset()) throw ApiException.forbidden(d.getHostname() + " is a protected asset");
        if (d.getStatus() == DeviceStatus.REMOVED) throw ApiException.conflict(d.getHostname() + " already has no access");
        if (d.getWazuhAgentId() == null) throw ApiException.bad(d.getHostname() + " has no Wazuh agent");
        if (confirm == null || !confirm.trim().equalsIgnoreCase(d.getHostname())) {
            throw ApiException.bad("Type the device name (" + d.getHostname() + ") to confirm");
        }
        wazuh.deleteAgent(d.getWazuhAgentId());
        for (EnrollmentToken t : tokens.findByDeviceNameIgnoreCaseAndRevokedAtIsNull(d.getHostname())) {
            if (t.getAgentId() != null) continue; // already used; nothing left to revoke
            try { wazuh.revokeToken(t.getTokenId()); t.revoke(user, "Device access removed: " + why); } catch (RuntimeException ignored) { }
        }
        d.setStatus(DeviceStatus.REMOVED);
        d.setNote(clean("Access removed by " + user + " on " + DateTimeFormatter.ISO_LOCAL_DATE.format(OffsetDateTime.now()) + ": " + why, 200));
        audit.record(user, "DEVICE_ACCESS_REMOVED", d.getHostname() + " (agent " + d.getWazuhAgentId() + "): " + why, true);
        return d;
    }

    /** Called by AgentSync when a device first appears: links it to the token that enrolled it. */
    @Transactional
    public void onEnrolled(Device d) {
        tokens.findFirstByDeviceNameIgnoreCaseAndRevokedAtIsNullOrderByCreatedAtDesc(d.getHostname()).ifPresent(t -> {
            if (t.getAgentId() == null) t.markEnrolled(d.getWazuhAgentId());
            if (d.getOwner() == null && t.getOwner() != null) d.setOwner(t.getOwner());
        });
    }

    private TokenView view(EnrollmentToken r, WazuhClient.Token live) {
        long uses = live != null ? live.uses() : (r.getAgentId() != null ? 1 : 0);
        boolean revoked = r.getRevokedAt() != null || (live != null && live.revoked());
        Device d = devices.findByHostnameIgnoreCase(r.getDeviceName()).orElse(null);
        return new TokenView(r.getTokenId(), r.getDeviceName(), r.getPlatform(), GROUPS.get(r.getPlatform()), r.getOwner(), r.getNote(),
                r.getAddress(), r.getCreatedBy(), r.getCreatedAt(), r.getExpiresAt(), r.getMaxUses(), uses,
                status(revoked, uses, r.getMaxUses(), r.getExpiresAt()), true, r.getRevokedBy(), r.getRevokedAt(), r.getRevokeReason(),
                d == null ? null : d.getId(), d == null ? null : d.getStatus().name(), r.getAgentId());
    }

    static String status(boolean revoked, long uses, long maxUses, Instant expires) {
        if (revoked) return "REVOKED";
        if (maxUses > 0 && uses >= maxUses) return "USED";
        if (expires != null && expires.isBefore(Instant.now())) return "EXPIRED";
        return "ACTIVE";
    }

    private static String guessName(String description) {
        if (description == null) return "(unknown)";
        String[] p = description.split("\\s+");
        return p.length >= 2 && p[0].equals("CompanyGuard") ? p[1] : description;
    }

    private static String requireReason(String reason) {
        String r = reason == null ? "" : reason.trim();
        if (r.length() < 5) throw ApiException.bad("Write a reason (at least 5 characters)");
        return r.length() > 300 ? r.substring(0, 300) : r;
    }

    private static String clean(String s, int max) {
        if (s == null || s.isBlank()) return null;
        String t = s.trim().replaceAll("\\p{Cntrl}", " ");
        return t.length() > max ? t.substring(0, max) : t;
    }

    private static Instant parse(String s) {
        if (s == null) return null;
        try { return OffsetDateTime.parse(s).toInstant(); } catch (Exception e) {
            try { return Instant.parse(s); } catch (Exception e2) { return null; }
        }
    }
}
