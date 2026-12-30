package com.companyguard.web;

import com.companyguard.domain.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.data.domain.Page;

import java.time.Instant;
import java.util.List;
import java.util.function.Function;

/** Request and response shapes. Entities are never serialised directly. */
public final class Dtos {
    private Dtos() {}

    public record PageDto<T>(List<T> items, long total, int page, int size) {
        public static <E, T> PageDto<T> of(Page<E> p, Function<E, T> map) {
            return new PageDto<>(p.getContent().stream().map(map).toList(), p.getTotalElements(), p.getNumber(), p.getSize());
        }
    }

    // ---- auth
    public record LoginRequest(@NotBlank @Size(max = 64) String username, @NotBlank @Size(max = 200) String password) {}
    public record MfaVerifyRequest(@NotBlank String mfaToken, @NotBlank @Size(max = 10) String code) {}
    public record LoginResponse(boolean mfaRequired, String mfaToken, String accessToken, long expiresIn, UserDto user) {}
    public record CodeRequest(@NotBlank @Size(max = 10) String code) {}
    public record MfaDisableRequest(@NotBlank String password, @NotBlank @Size(max = 10) String code) {}
    public record PasswordChangeRequest(@NotBlank String currentPassword, @NotBlank @Size(max = 200) String newPassword) {}

    public record UserDto(Long id, String username, String displayName, Role role, boolean mfaEnabled,
                          boolean active, boolean locked, Instant lastLoginAt, Instant createdAt) {
        public static UserDto of(AppUser u) {
            boolean locked = u.getLockedUntil() != null && u.getLockedUntil().isAfter(Instant.now());
            return new UserDto(u.getId(), u.getUsername(), u.getDisplayName(), u.getRole(), u.isMfaEnabled(),
                    u.isActive(), locked, u.getLastLoginAt(), u.getCreatedAt());
        }
    }

    public record CreateUserRequest(@NotBlank String username, String displayName,
                                    @NotBlank @Size(max = 200) String password, @NotNull Role role) {}
    public record UpdateUserRequest(Role role, Boolean active) {}
    public record ResetPasswordRequest(@NotBlank @Size(max = 200) String password) {}

    // ---- devices
    public record DeviceDto(Long id, String hostname, String ipAddress, String os, DeviceCategory category,
                            DeviceStatus status, String collector, String agentVersion, String wazuhAgentId,
                            String owner, String location, boolean protectedAsset, String note, Instant lastSeen,
                            long openAlerts, String department) {
        public static DeviceDto of(Device d, long openAlerts) {
            return new DeviceDto(d.getId(), d.getHostname(), d.getIpAddress(), d.getOs(), d.getCategory(),
                    d.getStatus(), d.getCollector(), d.getAgentVersion(), d.getWazuhAgentId(), d.getOwner(),
                    d.getLocation(), d.isProtectedAsset(), d.getNote(), d.getLastSeen(), openAlerts, d.getDepartment());
        }
    }

    public record DeviceRef(Long id, String hostname, String ipAddress, String os, DeviceStatus status, boolean protectedAsset) {
        static DeviceRef of(Device d) {
            return d == null ? null : new DeviceRef(d.getId(), d.getHostname(), d.getIpAddress(), d.getOs(), d.getStatus(), d.isProtectedAsset());
        }
    }

    // ---- alerts
    public record AlertDto(Long id, Instant timestamp, Severity severity, String ruleId, int ruleLevel, String title,
                           String description, String source, DeviceRef device, String sourceIp, String destIp,
                           String mitreTactic, String mitreTechnique, AlertStatus status, String assignee,
                           String notes, Instant updatedAt) {
        public static AlertDto of(Alert a) {
            return new AlertDto(a.getId(), a.getTimestamp(), a.getSeverity(), a.getRuleId(), a.getRuleLevel(),
                    a.getTitle(), a.getDescription(), a.getSource(), DeviceRef.of(a.getDevice()), a.getSourceIp(),
                    a.getDestIp(), a.getMitreTactic(), a.getMitreTechnique(), a.getStatus(), a.getAssignee(),
                    a.getNotes(), a.getUpdatedAt());
        }
    }

    public record UpdateAlertRequest(AlertStatus status, @Size(max = 2000) String notes, @Size(max = 64) String assignee) {}

    // ---- response actions
    public record ActionRequest(@NotBlank @Size(max = 300) String reason, Long alertId) {}
    public record BlockIpRequest(@NotBlank @Size(max = 45) String ip, @NotBlank @Size(max = 300) String reason, Long alertId) {}

    public record ActionDto(Long id, ActionType type, String target, Long deviceId, Long alertId, String requestedBy,
                            String reason, ActionStatus status, String mode, String resultMessage,
                            Instant createdAt, Instant completedAt) {
        public static ActionDto of(ResponseAction a) {
            return new ActionDto(a.getId(), a.getType(), a.getTarget(), a.getDeviceId(), a.getAlertId(),
                    a.getRequestedBy(), a.getReason(), a.getStatus(), a.getMode(), a.getResultMessage(),
                    a.getCreatedAt(), a.getCompletedAt());
        }
    }

    public record BlockedIpDto(Long id, String ip, String reason, String blockedBy, String enforcedOn, boolean active,
                               Instant createdAt, Instant removedAt, String removedBy) {
        public static BlockedIpDto of(BlockedIp b) {
            return new BlockedIpDto(b.getId(), b.getIp(), b.getReason(), b.getBlockedBy(), b.getEnforcedOn(),
                    b.isActive(), b.getCreatedAt(), b.getRemovedAt(), b.getRemovedBy());
        }
    }

    public record AuditDto(Long id, Instant timestamp, String username, String action, String details,
                           String clientIp, boolean success) {
        public static AuditDto of(AuditEntry e) {
            return new AuditDto(e.getId(), e.getTimestamp(), e.getUsername(), e.getAction(), e.getDetails(),
                    e.getClientIp(), e.isSuccess());
        }
    }

    public record SystemInfo(String responseMode, boolean demoData, boolean mfaRequired, List<String> protectedIps, String blockEnforcedOn) {}
}
