package com.companyguard.web;

import com.companyguard.domain.AlertStatus;
import com.companyguard.repo.AlertRepository;
import com.companyguard.repo.DeviceRepository;
import com.companyguard.domain.DeviceCategory;
import com.companyguard.service.ApiException;
import com.companyguard.service.DeviceAdminService;
import com.companyguard.service.ResponseService;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import com.companyguard.web.Dtos.*;
import jakarta.validation.Valid;
import org.springframework.data.domain.Sort;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/devices")
public class DeviceController {
    private static final List<AlertStatus> OPEN = List.of(AlertStatus.NEW, AlertStatus.ACKNOWLEDGED);
    private final DeviceRepository devices;
    private final AlertRepository alerts;
    private final ResponseService response;
    private final DeviceAdminService admin;

    public DeviceController(DeviceRepository devices, AlertRepository alerts, ResponseService response, DeviceAdminService admin) {
        this.devices = devices;
        this.alerts = alerts;
        this.response = response;
        this.admin = admin;
    }

    public record DeviceFieldsRequest(@Size(max = 64) String hostname, @Size(max = 45) String ipAddress, @Size(max = 60) String os,
                                      DeviceCategory category, @Size(max = 80) String owner, @Size(max = 60) String department,
                                      @Size(max = 80) String location, @Size(max = 200) String note) {
        DeviceAdminService.Fields fields() {
            return new DeviceAdminService.Fields(hostname, ipAddress, os, category, owner, department, location, note);
        }
    }
    public record DeleteDeviceRequest(@NotBlank @Size(max = 300) String reason) {}

    /** Register a device by hand (no agent yet): asset register. */
    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    public DeviceDto create(Authentication a, @Valid @RequestBody DeviceFieldsRequest r) {
        return DeviceDto.of(admin.create(a.getName(), r.fields()), 0);
    }

    @PatchMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public DeviceDto update(Authentication a, @PathVariable Long id, @Valid @RequestBody DeviceFieldsRequest r) {
        var d = admin.update(a.getName(), id, r.fields());
        return DeviceDto.of(d, alerts.countByDeviceIdAndStatusIn(id, OPEN));
    }

    /** Deletes a hand-entered device. Devices with an agent use Remove access instead. */
    @PostMapping("/{id}/delete")
    @PreAuthorize("hasRole('ADMIN')")
    public void delete(Authentication a, @PathVariable Long id, @Valid @RequestBody DeleteDeviceRequest r) {
        admin.delete(a.getName(), id, r.reason());
    }

    @GetMapping
    public List<DeviceDto> list() {
        return devices.findAll(Sort.by("category", "hostname")).stream()
                .map(d -> DeviceDto.of(d, alerts.countByDeviceIdAndStatusIn(d.getId(), OPEN)))
                .toList();
    }

    @GetMapping("/{id}")
    public DeviceDto get(@PathVariable Long id) {
        var d = devices.findById(id).orElseThrow(() -> ApiException.notFound("Device"));
        return DeviceDto.of(d, alerts.countByDeviceIdAndStatusIn(id, OPEN));
    }

    @PostMapping("/{id}/isolate")
    @PreAuthorize("hasRole('ADMIN')")
    public ActionDto isolate(Authentication a, @PathVariable Long id, @Valid @RequestBody ActionRequest req) {
        return ActionDto.of(response.isolate(a.getName(), id, req.reason(), req.alertId()));
    }

    @PostMapping("/{id}/unisolate")
    @PreAuthorize("hasRole('ADMIN')")
    public ActionDto unisolate(Authentication a, @PathVariable Long id, @Valid @RequestBody ActionRequest req) {
        return ActionDto.of(response.unisolate(a.getName(), id, req.reason()));
    }

    @PostMapping("/{id}/scan")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public ActionDto scan(Authentication a, @PathVariable Long id, @Valid @RequestBody ActionRequest req) {
        return ActionDto.of(response.scan(a.getName(), id, req.reason(), req.alertId()));
    }
}
