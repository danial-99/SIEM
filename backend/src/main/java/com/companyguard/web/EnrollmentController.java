package com.companyguard.web;

import com.companyguard.wazuh.EnrollmentService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

/** Device onboarding (enrollment tokens) and offboarding (remove a device's Wazuh access). Admin only. */
@RestController
@RequestMapping("/api/enrollment")
@PreAuthorize("hasRole('ADMIN')")
public class EnrollmentController {
    private final EnrollmentService enrollment;

    public EnrollmentController(EnrollmentService enrollment) {
        this.enrollment = enrollment;
    }

    public record CreateTokenRequest(@NotBlank @Size(max = 64) String deviceName, @NotBlank String platform,
                                     @Size(max = 80) String owner, @Size(max = 253) String address,
                                     Integer ttlHours, @Size(max = 200) String note) {}
    public record ReasonRequest(@NotBlank @Size(max = 300) String reason) {}
    public record RemoveAccessRequest(@NotBlank @Size(max = 300) String reason, @NotBlank @Size(max = 120) String confirm) {}

    @GetMapping("/options")
    public EnrollmentService.Options options() {
        return enrollment.options();
    }

    @GetMapping("/tokens")
    public EnrollmentService.TokenList tokens() {
        return enrollment.list();
    }

    /** The token text is in this response only. It is never stored by the portal. */
    @PostMapping("/tokens")
    public EnrollmentService.Created create(Authentication a, @Valid @RequestBody CreateTokenRequest r) {
        return enrollment.create(a.getName(), new EnrollmentService.CreateRequest(r.deviceName(), r.platform(), r.owner(),
                r.address(), r.ttlHours() == null ? 48 : r.ttlHours(), r.note()));
    }

    @PostMapping("/tokens/{tokenId}/revoke")
    public void revoke(Authentication a, @PathVariable String tokenId, @Valid @RequestBody ReasonRequest r) {
        enrollment.revoke(a.getName(), tokenId, r.reason());
    }

    @PostMapping("/devices/{id}/remove-access")
    public Dtos.DeviceDto removeAccess(Authentication a, @PathVariable Long id, @Valid @RequestBody RemoveAccessRequest r) {
        return Dtos.DeviceDto.of(enrollment.removeAccess(a.getName(), id, r.reason(), r.confirm()), 0);
    }
}
