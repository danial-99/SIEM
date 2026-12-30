package com.companyguard;

import com.companyguard.domain.DeviceStatus;
import com.companyguard.repo.AuditEntryRepository;
import com.companyguard.repo.DeviceRepository;
import com.companyguard.wazuh.AgentSync;
import com.companyguard.wazuh.WazuhClient;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "cg.demo.user-password=Test-Password-123",
        "spring.datasource.url=jdbc:h2:mem:enroll-${random.uuid};DB_CLOSE_DELAY=-1",
        "cg.demo.live-alerts=false",
        "cg.jwt.secret=test-secret-test-secret-test-secret-123",
        "cg.wazuh.agent-addresses=192.168.5.93,192.168.12.1"
})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class EnrollmentTests {
    static final String PW = "Test-Password-123";
    static final String SECRET = "eyJTOKEN-TEXT-THAT-MUST-NEVER-BE-STORED";

    @Autowired MockMvc mvc;
    @Autowired DeviceRepository devices;
    @Autowired AuditEntryRepository audit;
    @Autowired AgentSync agentSync;
    @MockitoBean WazuhClient wazuh;
    @Autowired com.companyguard.service.DeviceAdminService deviceAdmin;

    ResultActions post(String url, String token, String json) throws Exception {
        var req = org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(url)
                .contentType(MediaType.APPLICATION_JSON).content(json);
        if (token != null) req.header("Authorization", "Bearer " + token);
        return mvc.perform(req);
    }

    String login(String user) throws Exception {
        String body = post("/api/auth/login", null, "{\"username\":\"" + user + "\",\"password\":\"" + PW + "\"}")
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.accessToken");
    }

    @Test
    void tokenLifecycle() throws Exception {
        when(wazuh.isEnabled()).thenReturn(true);
        when(wazuh.createToken(eq("192.168.5.93"), eq("24h"), eq(1), contains("lt-ali")))
                .thenReturn(new WazuhClient.NewToken(SECRET, "tok_AAAAAAAAAAAA", "192.168.5.93", "2027-01-01T00:00:00+00:00"));
        String admin = login("admin");

        // Only admins.
        post("/api/enrollment/tokens", login("analyst"), "{\"deviceName\":\"lt-ali\",\"platform\":\"WINDOWS\"}").andExpect(status().isForbidden());

        // Validation: unknown address, bad name, a name that is already an enrolled device.
        post("/api/enrollment/tokens", admin, "{\"deviceName\":\"lt-ali\",\"platform\":\"WINDOWS\",\"address\":\"10.9.9.9\"}").andExpect(status().isBadRequest());
        post("/api/enrollment/tokens", admin, "{\"deviceName\":\"bad name!\",\"platform\":\"WINDOWS\"}").andExpect(status().isBadRequest());
        post("/api/enrollment/tokens", admin, "{\"deviceName\":\"lt-win-01\",\"platform\":\"WINDOWS\"}").andExpect(status().isConflict());

        // The token text comes back once...
        post("/api/enrollment/tokens", admin,
                "{\"deviceName\":\"lt-ali\",\"platform\":\"WINDOWS\",\"owner\":\"Ali Khan (ali.khan)\",\"ttlHours\":24}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").value(SECRET))
                .andExpect(jsonPath("$.view.status").value("ACTIVE"))
                .andExpect(jsonPath("$.view.group").value("windows"))
                .andExpect(jsonPath("$.view.createdBy").value("admin"));
        // ...and is never written to the audit log.
        assertThat(audit.findAll()).anyMatch(e -> e.getAction().equals("ENROLL_TOKEN_CREATE"))
                .noneMatch(e -> e.getDetails() != null && e.getDetails().contains(SECRET));

        // The list merges the portal's record with Wazuh's live view, and shows tokens made elsewhere.
        when(wazuh.tokens()).thenReturn(List.of(
                new WazuhClient.Token("tok_AAAAAAAAAAAA", "192.168.5.93", "2026-12-30T08:00:00+00:00", "2027-01-01T00:00:00+00:00", 1, 0, false, "CompanyGuard lt-ali windows by admin"),
                new WazuhClient.Token("tok_OUTSIDE0000", "192.168.5.93", "2026-12-30T07:00:00+00:00", "2027-01-30T00:00:00+00:00", 0, 2, false, "made with the cli")));
        mvc.perform(get("/api/enrollment/tokens").header("Authorization", "Bearer " + admin))
                .andExpect(jsonPath("$.tokens.length()").value(2))
                .andExpect(jsonPath("$.tokens[?(@.tokenId == 'tok_AAAAAAAAAAAA')].owner").value(org.hamcrest.Matchers.contains("Ali Khan (ali.khan)")))
                .andExpect(jsonPath("$.tokens[?(@.tokenId == 'tok_OUTSIDE0000')].managed").value(org.hamcrest.Matchers.contains(false)));

        // Revoke needs a reason, then calls Wazuh.
        post("/api/enrollment/tokens/tok_AAAAAAAAAAAA/revoke", admin, "{\"reason\":\"x\"}").andExpect(status().isBadRequest());
        post("/api/enrollment/tokens/tok_AAAAAAAAAAAA/revoke", admin, "{\"reason\":\"Laptop given to someone else\"}").andExpect(status().isOk());
        verify(wazuh).revokeToken("tok_AAAAAAAAAAAA");
        mvc.perform(get("/api/enrollment/tokens").header("Authorization", "Bearer " + admin))
                .andExpect(jsonPath("$.tokens[?(@.tokenId == 'tok_AAAAAAAAAAAA')].status").value(org.hamcrest.Matchers.contains("REVOKED")));
    }

    @Test
    void removingAccessDeletesTheAgentAndKeepsTheRecord() throws Exception {
        when(wazuh.isEnabled()).thenReturn(true);
        String admin = login("admin");
        long laptop = devices.findAll().stream().filter(d -> d.getHostname().equals("lt-win-01")).findFirst().orElseThrow().getId();
        long manager = devices.findAll().stream().filter(d -> d.getHostname().equals("wazuh-manager")).findFirst().orElseThrow().getId();

        post("/api/enrollment/devices/" + manager + "/remove-access", admin, "{\"reason\":\"Should be refused\",\"confirm\":\"wazuh-manager\"}")
                .andExpect(status().isForbidden());
        post("/api/enrollment/devices/" + laptop + "/remove-access", admin, "{\"reason\":\"Employee left the company\",\"confirm\":\"wrong-name\"}")
                .andExpect(status().isBadRequest());
        verify(wazuh, never()).deleteAgent(anyString());

        post("/api/enrollment/devices/" + laptop + "/remove-access", admin, "{\"reason\":\"Employee left the company\",\"confirm\":\"LT-WIN-01\"}")
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("REMOVED"));
        verify(wazuh).deleteAgent("001");
        assertThat(devices.findById(laptop).orElseThrow().getStatus()).isEqualTo(DeviceStatus.REMOVED);
        assertThat(audit.findAll()).anyMatch(e -> e.getAction().equals("DEVICE_ACCESS_REMOVED") && e.getDetails().contains("Employee left"));

        // A removed device cannot be isolated or scanned any more.
        post("/api/devices/" + laptop + "/isolate", admin, "{\"reason\":\"Should be refused\"}").andExpect(status().isConflict());
    }

    @Test
    void handEnteredDeviceIsLinkedWhenItsAgentEnrolls() throws Exception {
        when(wazuh.isEnabled()).thenReturn(true);
        String admin = login("admin");
        post("/api/devices", login("analyst"), "{\"hostname\":\"lt-hina\",\"ipAddress\":\"192.168.5.41\"}").andExpect(status().isForbidden());
        post("/api/devices", admin, "{\"hostname\":\"lt-hina\",\"ipAddress\":\"not-an-ip\"}").andExpect(status().isBadRequest());
        String body = post("/api/devices", admin, "{\"hostname\":\"lt-hina\",\"ipAddress\":\"192.168.5.41\",\"os\":\"Windows 11\",\"category\":\"LAPTOP\","
                + "\"owner\":\"Hina Raza\",\"department\":\"Finance\"}")
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("UNMONITORED"))
                .andReturn().getResponse().getContentAsString();
        int id = JsonPath.read(body, "$.id");
        post("/api/devices", admin, "{\"hostname\":\"LT-HINA\",\"ipAddress\":\"192.168.5.42\"}").andExpect(status().isConflict());

        var patch = org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch("/api/devices/" + id)
                .header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON)
                .content("{\"ipAddress\":\"192.168.5.45\",\"owner\":\"Hina Raza\",\"department\":\"Finance\",\"location\":\"2nd floor\"}");
        mvc.perform(patch).andExpect(status().isOk()).andExpect(jsonPath("$.ipAddress").value("192.168.5.45"));
        assertThat(audit.findAll()).anyMatch(e -> e.getAction().equals("DEVICE_UPDATE") && e.getDetails().contains("192.168.5.45"));

        // A token may be made for a hand-entered device, and the agent then takes it over.
        when(wazuh.createToken(anyString(), anyString(), anyInt(), anyString()))
                .thenReturn(new WazuhClient.NewToken(SECRET, "tok_CCCCCCCCCCCC", "192.168.5.93", "2027-01-01T00:00:00+00:00"));
        post("/api/enrollment/tokens", admin, "{\"deviceName\":\"lt-hina\",\"platform\":\"WINDOWS\"}").andExpect(status().isOk());
        agentSync.sync(List.of(new WazuhClient.Agent("007", "lt-hina", "192.168.5.77", "Microsoft Windows 11 Pro", "10.0",
                "windows", "active", "v5.0.0", null, List.of("windows"))));
        var d = devices.findAll().stream().filter(x -> x.getHostname().equals("lt-hina")).findFirst().orElseThrow();
        assertThat(d.getStatus()).isEqualTo(DeviceStatus.ACTIVE);
        assertThat(d.getIpAddress()).isEqualTo("192.168.5.77");
        assertThat(d.getOwner()).isEqualTo("Hina Raza");
        assertThat(d.getDepartment()).isEqualTo("Finance");
        assertThat(d.getCollector()).isEqualTo("Wazuh agent");
        // Now it is an agent device: it cannot simply be deleted (the portal is LIVE now, so call the service directly:
        // over HTTP this admin would first be stopped by the MFA rule).
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> deviceAdmin.delete("admin", d.getId(), "Should be refused"))
                .isInstanceOf(com.companyguard.service.ApiException.class).hasMessageContaining("Remove access");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> deviceAdmin.update("admin", d.getId(),
                new com.companyguard.service.DeviceAdminService.Fields(null, "10.0.0.9", null, null, "Hina Raza", "Finance", null, null)))
                .hasMessageContaining("come from its Wazuh agent");
    }

    @Test
    void enrolledDeviceGetsTheOwnerFromItsToken() throws Exception {
        when(wazuh.isEnabled()).thenReturn(true);
        when(wazuh.createToken(anyString(), anyString(), anyInt(), anyString()))
                .thenReturn(new WazuhClient.NewToken(SECRET, "tok_BBBBBBBBBBBB", "192.168.5.93", "2027-01-01T00:00:00+00:00"));
        post("/api/enrollment/tokens", login("admin"), "{\"deviceName\":\"lt-sara\",\"platform\":\"WINDOWS\",\"owner\":\"Sara Ahmed\"}")
                .andExpect(status().isOk());

        agentSync.sync(List.of(new WazuhClient.Agent("002", "lt-sara", "192.168.5.60", "Microsoft Windows 11 Pro", "10.0",
                "windows", "active", "v5.0.0", null, List.of("windows"))));

        assertThat(devices.findAll()).singleElement().satisfies(d -> {
            assertThat(d.getHostname()).isEqualTo("lt-sara");
            assertThat(d.getOwner()).isEqualTo("Sara Ahmed");
        });
    }
}
