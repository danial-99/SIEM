package com.companyguard.web;

import com.companyguard.geo.GeoIpService;
import com.companyguard.service.ApiException;
import com.companyguard.service.IpRules;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

/** Where an IP is (offline GeoLite2). Office / private IPs have no location: look them up under Devices. */
@RestController
@RequestMapping("/api/geoip")
public class GeoController {
    private final GeoIpService geo;

    public GeoController(GeoIpService geo) {
        this.geo = geo;
    }

    public record Lookup(String ip, boolean privateAddress, boolean available, GeoIpService.Geo geo, String label) {}

    @GetMapping("/status")
    @PreAuthorize("hasRole('ADMIN')")
    public GeoIpService.Status status() {
        return geo.status();
    }

    @GetMapping("/lookup")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Lookup lookup(@RequestParam String ip) {
        if (!IpRules.isIpLiteral(ip)) throw ApiException.bad("Not an IP address");
        boolean priv = IpRules.isPrivateOrSpecial(ip);
        var g = geo.lookup(ip).orElse(null);
        String label = priv ? "Private / internal address" : g != null ? g.label() : geo.ready() ? "No location known" : "GeoIP not set up";
        return new Lookup(ip, priv, geo.ready(), g, label);
    }
}
