package com.companyguard;

import org.junit.jupiter.api.Test;

import java.util.regex.Matcher;

import static org.assertj.core.api.Assertions.assertThat;

class GeoIpTests {
    /** The shape of db-ip.com's download page: SHA1SUM, hash, link; CSV first, MMDB second. */
    static final String PAGE = """
            <div class='card'><dt>SHA1SUM</dt> <dd>34c215775b442c5e292d0fcf30444ba6aa3b9046</dd>
            <a href='https://download.db-ip.com/free/dbip-city-lite-2026-12.csv.gz' class='btn'>Download IP to City Lite CSV</a></div>
            <div class='card'><dt>SHA1SUM</dt> <dd>a7403d07372b8165fa2012ad9fb8ef6aea0b4a1e</dd>
            <a href='https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz' class='btn'>Download IP to City Lite MMDB</a></div>
            """;

    @Test
    void picksTheMmdbLinkAndItsOwnChecksum() throws Exception {
        var f = Class.forName("com.companyguard.geo.GeoIpService").getDeclaredField("LINK");
        f.setAccessible(true);
        Matcher m = ((java.util.regex.Pattern) f.get(null)).matcher(PAGE);
        assertThat(m.find()).isTrue();
        assertThat(m.group(1)).isEqualTo("a7403d07372b8165fa2012ad9fb8ef6aea0b4a1e"); // not the CSV's hash
        assertThat(m.group(2)).isEqualTo("https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz");
        assertThat(m.group(3)).isEqualTo("dbip-city-lite-2026-12");
    }

    /** Runs only with -Dgeoip.dir=<folder with the downloaded .mmdb files>: checks the real DB-IP files load and answer. */
    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(named = "geoip.dir", matches = ".+")
    void realDbIpFilesAnswerLookups() {
        var props = new com.companyguard.config.CgProperties();
        props.getGeoip().setDir(System.getProperty("geoip.dir"));
        props.getGeoip().setEnabled(false); // no download, just load what is there
        var geo = new com.companyguard.geo.GeoIpService(props);
        try {
            var m = com.companyguard.geo.GeoIpService.class.getDeclaredMethod("load");
            m.setAccessible(true);
            m.invoke(geo);
        } catch (Exception e) { throw new RuntimeException(e); }
        var g = geo.lookup("8.8.8.8").orElseThrow();
        System.out.println("8.8.8.8 -> " + g.label());
        assertThat(g.countryCode()).isEqualTo("US");
        assertThat(g.asn()).isEqualTo(15169L);
        assertThat(geo.lookup("192.168.5.93")).isEmpty(); // office IPs never get a location
        assertThat(geo.lookup("203.0.113.10")).isEmpty(); // documentation range
        System.out.println("1.1.1.1 -> " + geo.lookup("1.1.1.1").map(x -> x.label()).orElse("-"));
    }
}
