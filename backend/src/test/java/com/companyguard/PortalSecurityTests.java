package com.companyguard;

import com.companyguard.repo.AppUserRepository;
import com.companyguard.repo.DeviceRepository;
import com.companyguard.security.TotpService;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "cg.demo.user-password=Test-Password-123",
        "spring.datasource.url=jdbc:h2:mem:test-${random.uuid};DB_CLOSE_DELAY=-1",
        "cg.demo.live-alerts=false",
        "cg.jwt.secret=test-secret-test-secret-test-secret-123"
})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class PortalSecurityTests {
    static final String PW = "Test-Password-123";

    @Autowired MockMvc mvc;
    @Autowired TotpService totp;
    @Autowired AppUserRepository users;
    @Autowired DeviceRepository devices;

    ResultActions post(String url, String token, String json) throws Exception {
        var req = org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(url)
                .contentType(MediaType.APPLICATION_JSON).content(json);
        if (token != null) req.header("Authorization", "Bearer " + token);
        return mvc.perform(req);
    }

    String login(String user) throws Exception {
        String body = post("/api/auth/login", null, "{\"username\":\"" + user + "\",\"password\":\"" + PW + "\"}")
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.accessToken");
    }

    long deviceId(String hostname) {
        return devices.findAll().stream().filter(d -> d.getHostname().equals(hostname)).findFirst().orElseThrow().getId();
    }

    @Test
    void apiRequiresToken() throws Exception {
        mvc.perform(get("/api/dashboard")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/dashboard").header("Authorization", "Bearer not-a-token")).andExpect(status().isUnauthorized());
    }

    @Test
    void loginAndSeededDemoData() throws Exception {
        String t = login("admin");
        mvc.perform(get("/api/dashboard").header("Authorization", "Bearer " + t))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.devicesTotal").value(43))
                .andExpect(jsonPath("$.last7Days.length()").value(7));
        String devicesJson = mvc.perform(get("/api/devices").header("Authorization", "Bearer " + t))
                .andReturn().getResponse().getContentAsString();
        java.util.List<String> agents = JsonPath.read(devicesJson, "$[?(@.category in ['LAPTOP','SERVER'] && @.protectedAsset == false)].hostname");
        assertThat(agents).hasSize(35);
    }

    @Test
    void wrongPasswordIsGenericAndLocksAfterFiveTries() throws Exception {
        for (int i = 0; i < 5; i++) {
            post("/api/auth/login", null, "{\"username\":\"analyst\",\"password\":\"wrong-password-1\"}")
                    .andExpect(status().isUnauthorized());
        }
        // Even the right password is refused while locked.
        post("/api/auth/login", null, "{\"username\":\"analyst\",\"password\":\"" + PW + "\"}")
                .andExpect(status().isLocked());
        post("/api/auth/login", null, "{\"username\":\"nobody\",\"password\":\"x\"}")
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Invalid username or password"));
    }

    @Test
    void mfaFlow() throws Exception {
        String t = login("analyst");
        String setup = post("/api/auth/mfa/setup", t, "{}").andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String secret = JsonPath.read(setup, "$.secret");
        post("/api/auth/mfa/enable", t, "{\"code\":\"000000\"}").andExpect(status().isBadRequest());
        post("/api/auth/mfa/enable", t, "{\"code\":\"" + totp.currentCode(secret) + "\"}").andExpect(status().isOk());

        String step1 = post("/api/auth/login", null, "{\"username\":\"analyst\",\"password\":\"" + PW + "\"}")
                .andExpect(jsonPath("$.mfaRequired").value(true))
                .andExpect(jsonPath("$.accessToken").doesNotExist())
                .andReturn().getResponse().getContentAsString();
        String mfaToken = JsonPath.read(step1, "$.mfaToken");

        // The MFA token must not work as an API token.
        mvc.perform(get("/api/dashboard").header("Authorization", "Bearer " + mfaToken)).andExpect(status().isUnauthorized());

        post("/api/auth/mfa/verify", null, "{\"mfaToken\":\"" + mfaToken + "\",\"code\":\"123456\"}")
                .andExpect(status().isUnauthorized());
        String step2 = post("/api/auth/mfa/verify", null,
                "{\"mfaToken\":\"" + mfaToken + "\",\"code\":\"" + totp.currentCode(secret) + "\"}")
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String access = JsonPath.read(step2, "$.accessToken");
        mvc.perform(get("/api/dashboard").header("Authorization", "Bearer " + access)).andExpect(status().isOk());
    }

    @Test
    void rolesAreEnforced() throws Exception {
        String viewer = login("viewer");
        String analyst = login("analyst");
        long laptop = deviceId("lt-win-01");
        String reason = "{\"reason\":\"Test investigation\"}";

        post("/api/devices/" + laptop + "/isolate", viewer, reason).andExpect(status().isForbidden());
        post("/api/devices/" + laptop + "/isolate", analyst, reason).andExpect(status().isForbidden());
        post("/api/devices/" + laptop + "/scan", viewer, reason).andExpect(status().isForbidden());
        post("/api/devices/" + laptop + "/scan", analyst, reason).andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("DEMO"));
        mvc.perform(get("/api/users").header("Authorization", "Bearer " + analyst)).andExpect(status().isForbidden());
        mvc.perform(get("/api/audit").header("Authorization", "Bearer " + viewer)).andExpect(status().isForbidden());
    }

    @Test
    void roleChangeTakesEffectImmediately() throws Exception {
        String admin = login("admin");
        String analyst = login("analyst");
        long analystId = users.findByUsernameIgnoreCase("analyst").orElseThrow().getId();
        mvc.perform(patch("/api/users/" + analystId).header("Authorization", "Bearer " + admin)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"active\":false}"))
                .andExpect(status().isOk());
        mvc.perform(get("/api/dashboard").header("Authorization", "Bearer " + analyst)).andExpect(status().isUnauthorized());
    }

    @Test
    void lastAdminCannotBeRemoved() throws Exception {
        String admin = login("admin");
        long adminId = users.findByUsernameIgnoreCase("admin").orElseThrow().getId();
        mvc.perform(patch("/api/users/" + adminId).header("Authorization", "Bearer " + admin)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"VIEWER\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void isolateAndUndo() throws Exception {
        String admin = login("admin");
        long laptop = deviceId("lt-win-01");
        post("/api/devices/" + laptop + "/isolate", admin, "{\"reason\":\"x\"}").andExpect(status().isBadRequest());
        post("/api/devices/" + laptop + "/isolate", admin, "{\"reason\":\"Mimikatz alert\"}")
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("COMPLETED"));
        post("/api/devices/" + laptop + "/isolate", admin, "{\"reason\":\"Mimikatz alert\"}").andExpect(status().isConflict());
        post("/api/devices/" + laptop + "/unisolate", admin, "{\"reason\":\"Cleaned and verified\"}").andExpect(status().isOk());
        mvc.perform(get("/api/audit").header("Authorization", "Bearer " + admin))
                .andExpect(jsonPath("$.items[?(@.action == 'ACTION_ISOLATE')]").exists());
    }

    @Test
    void protectedAssetsAndIpsCannotBeTouched() throws Exception {
        String admin = login("admin");
        post("/api/devices/" + deviceId("wazuh-manager") + "/isolate", admin, "{\"reason\":\"Should be refused\"}")
                .andExpect(status().isForbidden());
        post("/api/devices/" + deviceId("pve-01") + "/isolate", admin, "{\"reason\":\"Should be refused\"}")
                .andExpect(status().isForbidden());
        for (String ip : new String[]{"10.10.0.1", "10.10.20.5", "8.8.8.8", "127.0.0.1"}) {
            post("/api/blocked-ips", admin, "{\"ip\":\"" + ip + "\",\"reason\":\"Should be refused\"}")
                    .andExpect(status().isForbidden());
        }
        post("/api/blocked-ips", admin, "{\"ip\":\"evil.example.com\",\"reason\":\"Hostnames are rejected\"}")
                .andExpect(status().isBadRequest());
        post("/api/blocked-ips", admin, "{\"ip\":\"203.0.113.10\",\"reason\":\"Brute force source\"}")
                .andExpect(status().isOk());
        post("/api/blocked-ips", admin, "{\"ip\":\"203.0.113.10\",\"reason\":\"Brute force source\"}")
                .andExpect(status().isConflict());
    }
}

