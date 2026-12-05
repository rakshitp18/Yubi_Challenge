package com.yubi.auditor.engine;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.LedgerEntry;
import com.yubi.auditor.model.Violation;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Tamper-evident, append-only SHA-256 hash-chained audit ledger with Merkle
 * inclusion proofs and HMAC-SHA256 checkpoints.
 */
public final class AuditLedger implements AutoCloseable {

    private static final ObjectMapper DIGEST_MAPPER = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    private static final HexFormat HEX = HexFormat.of();

    public record ProofStep(int level, String side, String siblingHash) {
    }

    public record VerifyResult(boolean ok, Integer firstBadSeq) {
    }

    public record LoadResult(List<LedgerEntry> entries, VerifyResult verifyResult) {
    }

    private final String segmentId;
    private final List<LedgerEntry> entries = new ArrayList<>();
    private final Path path;
    private final boolean fsync;
    private final BufferedWriter writer;
    private final FileChannel channel;
    private String head;

    public AuditLedger() {
        this("main", null, false);
    }

    public AuditLedger(String segmentId) {
        this(segmentId, null, false);
    }

    public AuditLedger(String segmentId, Path path, boolean fsync) {
        this.segmentId = segmentId;
        this.head = genesisHash(segmentId);
        this.path = path;
        this.fsync = fsync;
        if (path != null) {
            try {
                if (path.getParent() != null) {
                    Files.createDirectories(path.getParent());
                }
                this.channel = FileChannel.open(
                        path,
                        StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.APPEND
                );
                this.writer = Files.newBufferedWriter(path, StandardCharsets.US_ASCII,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (IOException e) {
                throw new IllegalStateException("Failed to open ledger file: " + path, e);
            }
        } else {
            this.channel = null;
            this.writer = null;
        }
    }

    public String segmentId() {
        return segmentId;
    }

    public synchronized String head() {
        return head;
    }

    public synchronized int size() {
        return entries.size();
    }

    public synchronized List<LedgerEntry> entriesSnapshot() {
        return List.copyOf(entries);
    }

    public synchronized List<LedgerEntry> tail(int n) {
        if (n <= 0 || entries.isEmpty()) {
            return List.of();
        }
        int from = Math.max(0, entries.size() - n);
        return List.copyOf(entries.subList(from, entries.size()));
    }

    public synchronized LedgerEntry append(Map<String, Object> payload) {
        int seq = entries.size();
        Map<String, Object> body = new LinkedHashMap<>(payload);
        body.put("seq", seq);
        String h = linkHash(head, body);
        LedgerEntry entry = new LedgerEntry(seq, head, body, h);
        if (channel != null) {
            try {
                Map<String, Object> lineMap = new LinkedHashMap<>();
                lineMap.put("seq", entry.seq());
                lineMap.put("prev_hash", entry.prevHash());
                lineMap.put("payload", entry.payload());
                lineMap.put("entry_hash", entry.entryHash());
                byte[] lineBytes = (new String(canonicalJson(lineMap), StandardCharsets.US_ASCII) + "\n")
                        .getBytes(StandardCharsets.US_ASCII);
                ByteBuffer buf = ByteBuffer.wrap(lineBytes);
                while (buf.hasRemaining()) {
                    channel.write(buf);
                }
                if (fsync) {
                    channel.force(false);
                }
            } catch (IOException e) {
                throw new IllegalStateException("Failed to write ledger entry", e);
            }
        }
        entries.add(entry);
        head = h;
        return entry;
    }

    @Override
    public synchronized void close() {
        try {
            if (writer != null) {
                writer.close();
            }
            if (channel != null && channel.isOpen()) {
                channel.close();
            }
        } catch (IOException ignored) {
            // ignore on close
        }
    }

    public synchronized VerifyResult verify() {
        return verifyChain(entries, segmentId);
    }

    public synchronized String merkleRoot() {
        List<String> leaves = new ArrayList<>(entries.size());
        for (LedgerEntry e : entries) {
            leaves.add(e.entryHash());
        }
        return merkleRoot(leaves);
    }

    public synchronized Map<String, Object> checkpoint(byte[] key) {
        String msg = segmentId + "|" + entries.size() + "|" + head;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            String sig = HEX.formatHex(mac.doFinal(msg.getBytes(StandardCharsets.UTF_8)));
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("segment", segmentId);
            out.put("length", entries.size());
            out.put("head", head);
            out.put("hmac_sha256", sig);
            return out;
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HMAC-SHA256 failed", e);
        }
    }

    public static LoadResult load(Path path, String segmentId) throws IOException {
        List<LedgerEntry> loaded = new ArrayList<>();
        List<String> lines = Files.readAllLines(path, StandardCharsets.US_ASCII);
        TypeReference<Map<String, Object>> mapRef = new TypeReference<>() {
        };
        for (String line : lines) {
            if (line.isBlank()) {
                continue;
            }
            Map<String, Object> raw = DIGEST_MAPPER.readValue(line, mapRef);
            int seq = ((Number) raw.get("seq")).intValue();
            String prevHash = (String) raw.get("prev_hash");
            @SuppressWarnings("unchecked")
            Map<String, Object> payload = (Map<String, Object>) raw.get("payload");
            String entryHash = (String) raw.get("entry_hash");
            loaded.add(new LedgerEntry(seq, prevHash, payload, entryHash));
        }
        return new LoadResult(List.copyOf(loaded), verifyChain(loaded, segmentId));
    }

    // --------------------------------------------------------- Static crypto helpers

    public static String genesisHash(String segmentId) {
        return sha256Hex(("YUBI-P4-GENESIS|" + segmentId).getBytes(StandardCharsets.UTF_8));
    }

    public static String linkHash(String prevHashHex, Map<String, Object> payload) {
        byte[] prev = HEX.parseHex(prevHashHex);
        byte[] canon = canonicalJson(payload);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(prev);
            md.update(canon);
            return HEX.formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String transcriptDigest(CallTranscript call) {
        try {
            byte[] json = DIGEST_MAPPER.writeValueAsBytes(call);
            return sha256Hex(json);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static Map<String, Object> verdictPayload(AuditVerdict verdict, String digest) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("call_id", verdict.callId());
        m.put("agent_id", verdict.agentId());
        m.put("action", verdict.action().name());
        m.put("max_severity", verdict.maxSeverity() != null ? verdict.maxSeverity().name() : null);
        m.put("halted_at_idx", verdict.haltedAtIdx());
        m.put("utterances_audited", verdict.utterancesAudited());
        m.put("policy_version", verdict.policyVersion());
        m.put("transcript_sha256", digest);
        List<Map<String, Object>> viols = new ArrayList<>(verdict.violations().size());
        for (Violation v : verdict.violations()) {
            Map<String, Object> vm = new LinkedHashMap<>();
            vm.put("rule_id", v.ruleId());
            vm.put("category", v.category());
            vm.put("severity", v.severity().name());
            vm.put("tier", v.tier().getValue());
            vm.put("idx", v.utteranceIdx());
            vm.put("confidence", Math.round(v.confidence() * 10_000.0) / 10_000.0);
            vm.put("evidence", v.evidence());
            vm.put("detail", v.detail());
            viols.add(vm);
        }
        m.put("violations", viols);
        return m;
    }

    public static VerifyResult verifyChain(List<LedgerEntry> entries, String segmentId) {
        String prev = genesisHash(segmentId);
        for (int i = 0; i < entries.size(); i++) {
            LedgerEntry e = entries.get(i);
            Object payloadSeq = e.payload().get("seq");
            if (e.seq() != i || !prev.equals(e.prevHash())
                    || !(payloadSeq instanceof Number n) || n.intValue() != i) {
                return new VerifyResult(false, i);
            }
            String expected = linkHash(prev, e.payload());
            if (!constantTimeEquals(expected, e.entryHash())) {
                return new VerifyResult(false, i);
            }
            prev = e.entryHash();
        }
        return new VerifyResult(true, null);
    }

    public static String merkleRoot(List<String> leaves) {
        if (leaves == null || leaves.isEmpty()) {
            return sha256Hex(new byte[0]);
        }
        List<String> level = new ArrayList<>(leaves);
        while (level.size() > 1) {
            if ((level.size() & 1) == 1) {
                level.add(level.get(level.size() - 1));
            }
            List<String> next = new ArrayList<>(level.size() / 2);
            for (int i = 0; i < level.size(); i += 2) {
                next.add(pairHash(level.get(i), level.get(i + 1)));
            }
            level = next;
        }
        return level.get(0);
    }

    public static List<ProofStep> merkleProof(List<String> leaves, int index) {
        if (index < 0 || index >= leaves.size()) {
            throw new IndexOutOfBoundsException("seq " + index + " out of range [0, " + leaves.size() + ")");
        }
        List<ProofStep> proof = new ArrayList<>();
        List<String> level = new ArrayList<>(leaves);
        int idx = index;
        int lvl = 0;
        while (level.size() > 1) {
            if ((level.size() & 1) == 1) {
                level.add(level.get(level.size() - 1));
            }
            int sib = idx ^ 1;
            proof.add(new ProofStep(lvl, sib < idx ? "L" : "R", level.get(sib)));
            List<String> next = new ArrayList<>(level.size() / 2);
            for (int k = 0; k < level.size(); k += 2) {
                next.add(pairHash(level.get(k), level.get(k + 1)));
            }
            level = next;
            idx /= 2;
            lvl++;
        }
        return proof;
    }

    public static boolean verifyProof(String leaf, List<ProofStep> proof, String root) {
        String h = leaf;
        for (ProofStep step : proof) {
            h = "L".equals(step.side()) ? pairHash(step.siblingHash(), h) : pairHash(h, step.siblingHash());
        }
        return constantTimeEquals(h, root);
    }

    private static String pairHash(String aHex, String bHex) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(HEX.parseHex(aHex));
            md.update(HEX.parseHex(bHex));
            return HEX.formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256Hex(byte[] data) {
        try {
            return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Deterministic canonical ASCII JSON matching Python
     * {@code json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)}.
     */
    public static byte[] canonicalJson(Object obj) {
        StringBuilder sb = new StringBuilder(256);
        writeCanonical(sb, obj);
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static void writeCanonical(StringBuilder sb, Object obj) {
        if (obj == null) {
            sb.append("null");
        } else if (obj instanceof Boolean b) {
            sb.append(b ? "true" : "false");
        } else if (obj instanceof Integer || obj instanceof Long) {
            sb.append(obj.toString());
        } else if (obj instanceof Float || obj instanceof Double) {
            double d = ((Number) obj).doubleValue();
            if (!Double.isFinite(d)) {
                throw new IllegalArgumentException("Non-finite float in JSON: " + d);
            }
            sb.append(Double.toString(d));
        } else if (obj instanceof Number n) {
            sb.append(n.toString());
        } else if (obj instanceof Enum<?> e) {
            writeJsonString(sb, e.name());
        } else if (obj instanceof String s) {
            writeJsonString(sb, s);
        } else if (obj instanceof Map<?, ?> map) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                sorted.put(String.valueOf(e.getKey()), e.getValue());
            }
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeJsonString(sb, e.getKey());
                sb.append(':');
                writeCanonical(sb, e.getValue());
            }
            sb.append('}');
        } else if (obj instanceof Collection<?> col) {
            sb.append('[');
            boolean first = true;
            for (Object item : col) {
                if (!first) sb.append(',');
                first = false;
                writeCanonical(sb, item);
            }
            sb.append(']');
        } else {
            writeJsonString(sb, obj.toString());
        }
    }

    private static void writeJsonString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || c > 0x7e) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }
}
