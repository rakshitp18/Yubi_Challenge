package com.yubi.auditor;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.yubi.auditor.model.Action;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class ApiUiConsoleTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper mapper;

    private Map<String, Object> sampleCall(String callId, String agentId, List<List<String>> extra) {
        List<Map<String, Object>> utts = new ArrayList<>();
        int idx = 0;
        for (TestFixtures.Turn t : TestFixtures.OPENING) {
            utts.add(Map.of("idx", idx, "speaker", t.speaker(), "text", t.text(), "t_offset_ms", idx * 1000));
            idx++;
        }
        List<List<String>> tail = extra != null ? extra : List.of(List.of("agent", "the interest rate would be 14 percent per annum"));
        for (List<String> t : tail) {
            utts.add(Map.of("idx", idx, "speaker", t.get(0), "text", t.get(1), "t_offset_ms", idx * 1000));
            idx++;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("call_id", callId);
        m.put("agent_id", agentId);
        m.put("product", "personal_loan");
        m.put("call_type", "sales");
        m.put("started_at", "2026-12-01T11:15:00+05:30");
        m.put("utterances", utts);
        return m;
    }

    @Test
    void testConsoleDeliveryAndStaticAssets() throws Exception {
        MvcResult pageRes = mvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-cache"))
                .andReturn();
        String html = pageRes.getResponse().getContentAsString();
        assertTrue(pageRes.getResponse().getContentType().startsWith("text/html"));
        assertTrue(html.contains("<div id=\"root\"></div>"));
        assertTrue(html.contains("<title>Yubi Voice Guard</title>"));
        assertFalse(html.contains("/v1/"));

        Matcher m = Pattern.compile("(?:src|href)=\"(/assets/[^\"]+)\"").matcher(html);
        List<String> assets = new ArrayList<>();
        while (m.find()) assets.add(m.group(1));
        assertTrue(assets.stream().anyMatch(a -> a.endsWith(".js")));
        assertTrue(assets.stream().anyMatch(a -> a.endsWith(".css")));

        for (String a : assets) {
            mvc.perform(get(a)).andExpect(status().isOk());
        }

        String cssPath = assets.stream().filter(a -> a.endsWith(".css")).findFirst().orElseThrow();
        String cssBody = mvc.perform(get(cssPath)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        Matcher fm = Pattern.compile("url\\((/assets/[^)]+\\.woff2?)\\)").matcher(cssBody);
        int fontCount = 0;
        while (fm.find()) {
            fontCount++;
            mvc.perform(get(fm.group(1))).andExpect(status().isOk());
        }
        assertTrue(fontCount > 0, "Bundled IBM Plex fonts should be referenced in CSS");

        String jsPath = assets.stream().filter(a -> a.endsWith(".js")).findFirst().orElseThrow();
        String jsBody = mvc.perform(get(jsPath)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertTrue(jsBody.contains("/v1/overview"));

        mvc.perform(get("/assets/does-not-exist.js")).andExpect(status().isNotFound());

        for (String legacy : List.of("/ui", "/ui/", "/dashboard", "/dashboard.html")) {
            mvc.perform(get(legacy))
                    .andExpect(status().isPermanentRedirect())
                    .andExpect(header().string("Location", "/"));
        }

        mvc.perform(get("/healthz")).andExpect(status().isOk()).andExpect(jsonPath("$.ok").value(true));
        mvc.perform(get("/v1/overview")).andExpect(status().isOk()).andExpect(jsonPath("$.ledger_summary.ok").value(true));
        mvc.perform(get("/openapi.json")).andExpect(status().isOk());
    }

    @Test
    void testStaticBundleMakesNoExternalRequests() throws Exception {
        Path staticDir = Path.of("src/main/resources/static");
        assertTrue(Files.exists(staticDir.resolve("dashboard.html")));
        Pattern urlRe = Pattern.compile("https?://[^\\s\"'`)]+");
        Pattern allowed = Pattern.compile("^http://www\\.w3\\.org/|^https://react\\.dev/errors/");

        try (var stream = Files.walk(staticDir)) {
            List<Path> files = stream
                    .filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString();
                        return n.endsWith(".html") || n.endsWith(".js") || n.endsWith(".css");
                    })
                    .toList();
            assertFalse(files.isEmpty());
            for (Path f : files) {
                String txt = Files.readString(f, StandardCharsets.UTF_8);
                assertFalse(txt.contains("fonts.googleapis"));
                assertFalse(txt.contains("fonts.gstatic"));
                Matcher um = urlRe.matcher(txt);
                while (um.find()) {
                    String u = um.group(0);
                    assertTrue(allowed.matcher(u).find(), "Unexpected external URL in bundle: " + u);
                }
            }
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void testForensicsRedactionParityAndValidation() throws Exception {
        Map<String, Object> call = sampleCall("ui-pii-1", "agent-ui",
                List.of(List.of("agent", "my card number is 4111 1111 1111 1111")));
        MvcResult auditRes = mvc.perform(post("/v1/audit")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(call)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.action").value(Action.HALT.getCode()))
                .andReturn();
        assertNotNull(auditRes);

        String detailJson = mvc.perform(get("/v1/verdicts/ui-pii-1"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        Map<String, Object> detail = mapper.readValue(detailJson, new TypeReference<>() {
        });
        Map<String, Object> forensics = (Map<String, Object>) detail.get("forensics");
        assertNotNull(forensics);
        List<Map<String, Object>> turns = (List<Map<String, Object>>) forensics.get("turns");
        for (Map<String, Object> t : turns) {
            assertFalse(String.valueOf(t.get("text_redacted")).contains("4111"));
            assertFalse(String.valueOf(t.get("lex_redacted")).contains("4111"));
        }

        mvc.perform(post("/v1/audit/parity")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(call)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.equal").value(true))
                .andExpect(jsonPath("$.diff_count").value(0));

        mvc.perform(post("/v1/audit")
                        .contentType(MediaType.APPLICATION_JSON)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .content("{\"call_id\":\"bad\"}"))
                .andExpect(status().isUnprocessableEntity());

        Map<String, Object> extraFieldCall = sampleCall("ui-bad-extra", "agent-ui", null);
        extraFieldCall.put("is_compliant", true);
        mvc.perform(post("/v1/audit")
                        .contentType(MediaType.APPLICATION_JSON)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .content(mapper.writeValueAsString(extraFieldCall)))
                .andExpect(status().isUnprocessableEntity());

        Map<String, Object> naiveTsCall = sampleCall("ui-bad-ts", "agent-ui", null);
        naiveTsCall.put("started_at", "2026-12-01T10:00:00");
        mvc.perform(post("/v1/audit")
                        .contentType(MediaType.APPLICATION_JSON)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .content(mapper.writeValueAsString(naiveTsCall)))
                .andExpect(status().isUnprocessableEntity());
    }

    @Test
    void testUtteranceDebuggerAndPresets() throws Exception {
        mvc.perform(post("/v1/inspect/utterance")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "text", "Trust me, g-u-a-r-a-n-t-e-e-d r3turns of 28 percent per annum",
                                "speaker", "agent",
                                "product", "mutual_fund"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.combined_action").value("HALT"))
                .andExpect(jsonPath("$.rate_quotes[0]").value(28.0));

        String negJson = mvc.perform(post("/v1/inspect/utterance")
                        .contentType(MediaType.APPLICATION_JSON)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .content(mapper.writeValueAsString(Map.of(
                                "text", "Please note that returns are not guaranteed",
                                "speaker", "agent",
                                "product", "mutual_fund"
                        ))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertTrue(negJson.contains("UNAUTHORIZED_GUARANTEE"));

        String presetsJson = mvc.perform(get("/v1/presets"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        List<Map<String, Object>> presets = mapper.readValue(presetsJson, new TypeReference<>() {
        });
        assertTrue(presets.size() >= 8);
        assertTrue(presets.stream().allMatch(p -> p.containsKey("transcript")));
    }

    @Test
    void testStreamingSessionLifecycleAndHalt() throws Exception {
        Map<String, Object> meta = sampleCall("ui-stream-1", "agent-stream", null);
        meta.remove("utterances");
        mvc.perform(post("/v1/sessions")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(meta)))
                .andExpect(status().isOk());

        mvc.perform(post("/v1/sessions/ui-stream-1/utterances")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idx\":0,\"speaker\":\"agent\",\"text\":\"this call is recorded for quality purposes\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.action").value(Action.PASS.getCode()))
                .andExpect(jsonPath("$.session_halted").value(false));

        mvc.perform(post("/v1/sessions/ui-stream-1/utterances")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idx\":1,\"speaker\":\"agent\",\"text\":\"please read out the OTP you just received\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.action").value(Action.HALT.getCode()))
                .andExpect(jsonPath("$.session_halted").value(true));

        mvc.perform(post("/v1/sessions/ui-stream-1/utterances")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idx\":2,\"speaker\":\"agent\",\"text\":\"hello?\"}"))
                .andExpect(status().isConflict());

        mvc.perform(post("/v1/sessions/ui-stream-1/close"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.call_id").value("ui-stream-1"))
                .andExpect(jsonPath("$.action").value(Action.HALT.getCode()))
                .andExpect(jsonPath("$.halted_at_idx").value(1));
    }

    @Test
    @SuppressWarnings("unchecked")
    void testPolicyBreakersLedgerSimulateAndBenchmark() throws Exception {
        String polJson = mvc.perform(get("/v1/policy")).andExpect(status().isOk()).andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        Map<String, Object> pol = mapper.readValue(polJson, new TypeReference<>() {
        });
        String origId = (String) pol.get("id");
        String yamlText = (String) pol.get("yaml_text");

        mvc.perform(post("/v1/policy/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .content(mapper.writeValueAsString(Map.of("yaml_text", yamlText))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));

        String badYaml = yamlText.replace("min_rate: 10.5, max_rate: 24.0", "min_rate: 99.0, max_rate: 10.0");
        mvc.perform(post("/v1/policy/publish")
                        .contentType(MediaType.APPLICATION_JSON)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .content(mapper.writeValueAsString(Map.of("yaml_text", badYaml))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.published").value(false))
                .andExpect(jsonPath("$.policy").value(origId));

        String updatedYaml = yamlText.replace("max_rate: 24.0", "max_rate: 30.0");
        mvc.perform(post("/v1/policy/publish")
                        .contentType(MediaType.APPLICATION_JSON)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .content(mapper.writeValueAsString(Map.of("yaml_text", updatedYaml))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.published").value(true));

        mvc.perform(post("/v1/policy/reset"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.reset").value(true));

        mvc.perform(post("/v1/breakers/drill")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"agent_id\":\"agent-rogue-ui\",\"mode\":\"trip\",\"count\":4}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.audited").value(4));

        mvc.perform(get("/v1/ledger/proof/0"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verified").value(true));

        mvc.perform(post("/v1/ledger/tamper-drill")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"seq\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.detected").value(true));

        mvc.perform(post("/v1/ledger/checkpoint"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hmac_sha256").isString());

        mvc.perform(post("/v1/simulate?n=50&violation_rate=0.3&seed=1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.audited").value(50));

        mvc.perform(post("/v1/traffic/start")
                        .contentType(MediaType.APPLICATION_JSON)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .content("{\"rate_cps\":40.0,\"violation_rate\":0.25}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.running").value(true));
        Thread.sleep(450);
        mvc.perform(post("/v1/traffic/stop"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.running").value(false));

        mvc.perform(post("/v1/benchmark/run")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"calls\":500,\"eval_calls\":200,\"burst_calls\":200}"))
                .andExpect(status().isOk());

        Map<String, Object> rep = null;
        for (int i = 0; i < 100; i++) {
            String rJson = mvc.perform(get("/v1/benchmark/report")).andExpect(status().isOk()).andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
            rep = mapper.readValue(rJson, new TypeReference<>() {
            });
            if (Boolean.FALSE.equals(rep.get("running")) && Boolean.TRUE.equals(rep.get("has_live_report"))) {
                break;
            }
            Thread.sleep(150);
        }
        assertNotNull(rep);
        assertEquals(false, rep.get("running"));
        Map<String, Object> report = (Map<String, Object>) rep.get("report");
        assertNotNull(report);
        Map<String, Object> adv = (Map<String, Object>) report.get("heldout_adversarial");
        assertTrue(((Number) adv.get("macro_f1")).doubleValue() > 0.8);
    }
}
