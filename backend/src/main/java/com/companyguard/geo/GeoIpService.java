package com.companyguard.geo;

import com.companyguard.config.CgProperties;
import com.companyguard.service.IpRules;
import com.maxmind.db.CHMCache;
import com.maxmind.geoip2.DatabaseReader;
import com.maxmind.geoip2.model.AsnResponse;
import com.maxmind.geoip2.model.CityResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Where a public IP is: country, city and network (ASN / ISP), from the free DB-IP Lite databases
 * (CC BY 4.0, commercial use allowed with attribution: "IP data by DB-IP", https://db-ip.com).
 * The databases are kept on this server, so lookups are offline and no IP is ever sent anywhere.
 * Each monthly file is checked against the SHA-1 that db-ip.com publishes next to its download link.
 * Private and special addresses (office LAN, documentation ranges) never get a location.
 */
@Service
public class GeoIpService {
    private static final Logger log = LoggerFactory.getLogger(GeoIpService.class);
    public static final String ATTRIBUTION = "IP data by DB-IP (db-ip.com), CC BY 4.0";
    /** edition -> page that lists the current monthly file and its SHA-1 */
    static final Map<String, String> EDITIONS = new LinkedHashMap<>();
    static {
        EDITIONS.put("dbip-city-lite", "https://db-ip.com/db/download/ip-to-city-lite");
        EDITIONS.put("dbip-asn-lite", "https://db-ip.com/db/download/ip-to-asn-lite");
    }
    static final Duration MAX_AGE = Duration.ofDays(20);
    /** The SHA-1 (of the unpacked .mmdb) shown just before the MMDB download link. */
    static final Pattern LINK = Pattern.compile("([0-9a-f]{40})(?:(?!SHA1SUM).){0,600}?(https://download\\.db-ip\\.com/free/(dbip-[a-z]+-lite-\\d{4}-\\d{2})\\.mmdb\\.gz)",
            Pattern.DOTALL);

    public record Geo(String country, String countryCode, String city, Long asn, String org, Double latitude, Double longitude) {
        public String label() {
            StringBuilder b = new StringBuilder();
            if (city != null) b.append(city).append(", ");
            b.append(country != null ? country : "Unknown country");
            if (org != null) b.append(" · ").append(org);
            if (asn != null) b.append(" (AS").append(asn).append(')');
            return b.toString();
        }
    }

    public record Status(boolean enabled, boolean ready, Map<String, String> databases, String lastError, String attribution) {}

    private final CgProperties.GeoIp cfg;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NORMAL).build();
    private volatile DatabaseReader city;
    private volatile DatabaseReader asn;
    private volatile String lastError;

    public GeoIpService(CgProperties props) {
        this.cfg = props.getGeoip();
    }

    public boolean ready() { return city != null; }

    public Status status() {
        Map<String, String> dbs = new LinkedHashMap<>();
        for (String e : EDITIONS.keySet()) {
            Path p = file(e);
            try {
                dbs.put(e, Files.exists(p) ? Files.getLastModifiedTime(p).toInstant().toString() : "missing");
            } catch (IOException ex) {
                dbs.put(e, "unreadable");
            }
        }
        return new Status(cfg.isEnabled(), ready(), dbs, lastError, ATTRIBUTION);
    }

    /** Location of a public IP, or empty for private / special / unknown addresses. */
    public Optional<Geo> lookup(String ip) {
        DatabaseReader c = city;
        if (c == null || ip == null || !IpRules.isIpLiteral(ip) || IpRules.isPrivateOrSpecial(ip)) return Optional.empty();
        try {
            InetAddress addr = InetAddress.getByName(ip); // an IP literal (checked above): no DNS lookup
            String country = null, code = null, cityName = null;
            Double lat = null, lon = null;
            Optional<CityResponse> cr = c.tryCity(addr);
            if (cr.isPresent()) {
                CityResponse r = cr.get();
                country = r.getCountry().getName();
                code = r.getCountry().getIsoCode();
                cityName = r.getCity().getName();
                lat = r.getLocation().getLatitude();
                lon = r.getLocation().getLongitude();
            }
            Long asnNum = null;
            String org = null;
            DatabaseReader a = asn;
            if (a != null) {
                Optional<AsnResponse> ar = a.tryAsn(addr);
                if (ar.isPresent()) {
                    asnNum = ar.get().getAutonomousSystemNumber();
                    org = ar.get().getAutonomousSystemOrganization();
                }
            }
            if (country == null && org == null) return Optional.empty();
            return Optional.of(new Geo(country, code, cityName, asnNum, org, lat, lon));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onStart() {
        if (!cfg.isEnabled()) return;
        Thread t = new Thread(this::refresh, "geoip-init");
        t.setDaemon(true);
        t.start();
    }

    @Scheduled(initialDelay = 24, fixedDelay = 24, timeUnit = TimeUnit.HOURS)
    public void refresh() {
        if (!cfg.isEnabled()) return;
        try {
            Files.createDirectories(Path.of(cfg.getDir()));
            for (String e : EDITIONS.keySet()) {
                Path p = file(e);
                boolean stale = !Files.exists(p) || Files.getLastModifiedTime(p).toInstant().isBefore(Instant.now().minus(MAX_AGE));
                if (stale) download(e);
            }
            lastError = null;
        } catch (Exception e) {
            lastError = e.getMessage();
            log.warn("GeoIP update failed (keeping the current files): {}", e.getMessage());
        }
        try { load(); } catch (Exception e) { log.warn("GeoIP files could not be opened: {}", e.getMessage()); }
    }

    private void load() throws IOException {
        Path c = file("dbip-city-lite"), a = file("dbip-asn-lite");
        if (Files.exists(c)) city = new DatabaseReader.Builder(c.toFile()).withCache(new CHMCache()).build();
        if (Files.exists(a)) asn = new DatabaseReader.Builder(a.toFile()).withCache(new CHMCache()).build();
        if (city != null) log.info("GeoIP ready (DB-IP Lite city{})", asn != null ? " + ASN" : "");
    }

    private Path file(String edition) {
        return Path.of(cfg.getDir(), edition + ".mmdb");
    }

    void download(String edition) throws Exception {
        String page = new String(get(EDITIONS.get(edition), 2_000_000), StandardCharsets.UTF_8);
        Matcher m = LINK.matcher(page);
        String sha1 = null, url = null;
        while (m.find()) {
            if (m.group(3).startsWith(edition + "-")) { sha1 = m.group(1); url = m.group(2); break; }
        }
        if (url == null) throw new IOException("Could not find the current " + edition + " download on db-ip.com");
        byte[] gz = get(url, 200_000_000);
        byte[] mmdb;
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(gz))) {
            mmdb = in.readNBytes(400_000_000);
        }
        String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(mmdb));
        if (!actual.equals(sha1)) throw new IOException(edition + ": checksum does not match the one db-ip.com publishes; download discarded");
        Path target = file(edition);
        Path tmp = target.resolveSibling(edition + ".mmdb.tmp");
        Files.write(tmp, mmdb);
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        log.info("GeoIP: downloaded {} ({} MB, SHA-1 verified)", url.substring(url.lastIndexOf('/') + 1), mmdb.length / 1_048_576);
    }

    private byte[] get(String url, int maxBytes) throws Exception {
        HttpResponse<byte[]> res = http.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofMinutes(5))
                .header("User-Agent", "CompanyGuard-SIEM").GET().build(), HttpResponse.BodyHandlers.ofByteArray());
        if (res.statusCode() != 200) throw new IOException(url + " returned HTTP " + res.statusCode());
        if (!res.uri().getScheme().equals("https")) throw new IOException("Refusing a non-HTTPS download");
        if (res.body().length > maxBytes) throw new IOException("Download too large");
        return res.body();
    }
}
