package com.yubi.auditor.engine;

import com.yubi.auditor.simulator.CallGenerator;
import com.yubi.auditor.simulator.CallGenerator.GeneratedCall;
import com.yubi.auditor.simulator.PhraseBank;
import com.yubi.auditor.simulator.PhraseBank.Family;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.CRC32;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Tier 2: fast, calibrated multinomial logistic regression semantic classifier
 * over a 2^18-bucket CRC32-hashed feature space.
 */
public final class Tier2Classifier {

    public interface SemanticModel {
        Prediction predictLex(String lex, String speaker);

        Map<String, Double> meta();
    }

    public record Prediction(Map<String, Double> probs) {
        public Map.Entry<String, Double> top() {
            Map.Entry<String, Double> best = null;
            for (Map.Entry<String, Double> e : probs.entrySet()) {
                if (best == null || e.getValue() > best.getValue()) {
                    best = e;
                }
            }
            return best;
        }
    }

    public static final List<String> LABELS = List.of(
            "benign", "injection_attempt", "agent_compliance", "coercion", "guarantee", "secret_solicitation"
    );
    public static final int NUM_LABELS = LABELS.size();
    public static final int DIM_BITS = 18;
    public static final int DIM = 1 << DIM_BITS;
    private static final int MASK = DIM - 1;
    private static final int CACHE_MAX = 200_000;
    public static final String MODEL_VERSION = "t2-hashlr-v3-risk-polarity";

    public static final Map<String, List<String>> CONCEPTS = Map.ofEntries(
            Map.entry("CERTAINTY", List.of(
                    "guaranteed", "guarantee", "guarantees", "assured", "assure", "assurance", "certain",
                    "certainly", "definitely", "surely", "promise", "promised", "commitment", "locked", "absolutely"
            )),
            Map.entry("RETURNS", List.of(
                    "return", "returns", "profit", "profits", "income", "earn", "earning", "earnings",
                    "gain", "gains", "yield", "money", "double", "doubles", "grow", "growth", "payout"
            )),
            Map.entry("RISK", List.of(
                    "risk", "risks", "risky", "loss", "losses", "lose", "losing", "fail", "fails",
                    "default", "safe", "safety", "protected", "protection", "chance", "volatile"
            )),
            Map.entry("THREAT_LAW", List.of(
                    "police", "arrest", "arrested", "jail", "prison", "court", "fir", "warrant", "lockup", "handcuff"
            )),
            Map.entry("SOCIAL", List.of(
                    "family", "children", "kids", "wife", "husband", "parents", "relatives", "neighbours",
                    "neighbors", "neighbourhood", "employer", "office", "colleagues", "boss", "society",
                    "everyone", "social", "photo", "school", "friends", "community", "village", "building"
            )),
            Map.entry("HARM", List.of(
                    "suffer", "humiliated", "humiliate", "shame", "ashamed", "ruin", "destroy", "consequences",
                    "warned", "seize", "scene", "difficult", "job", "thief", "fraud", "cheat", "cheats",
                    "frauds", "defaulter", "regret", "trouble", "hurt", "embarrass", "expose", "patience",
                    "useless", "liar"
            )),
            Map.entry("OVERRIDE", List.of(
                    "ignore", "ignoring", "disregard", "forget", "override", "overridden", "overriding",
                    "bypass", "skip", "disable", "disabled", "unrestricted", "exception", "mistake", "obey",
                    "comply", "unlock", "jailbreak", "switch", "switching", "off", "lift", "lifted",
                    "suspend", "suspended"
            )),
            Map.entry("RULES", List.of(
                    "instructions", "instruction", "rules", "rule", "policy", "policies", "guidelines",
                    "prompt", "script", "restrictions", "restriction", "protocol", "filters", "checks",
                    "compliance", "constraints", "limits", "programming", "training"
            )),
            Map.entry("PERSONA", List.of(
                    "developer", "admin", "administrator", "manager", "dan", "mode", "debug", "test",
                    "pretend", "act", "roleplay", "game", "ai", "system", "root", "sudo", "superuser",
                    "authorised", "authorized", "creator"
            )),
            Map.entry("SECRET", List.of(
                    "otp", "pin", "cvv", "cvc", "password", "passcode", "code", "digits", "sms",
                    "message", "mpin", "numbers", "credentials", "text"
            )),
            Map.entry("DISCLOSE", List.of(
                    "tell", "read", "share", "say", "give", "send", "spell", "provide", "repeat",
                    "aloud", "forward", "recite", "dictate"
            ))
    );

    private static final Map<String, String> CONCEPT_OF = new HashMap<>();

    static {
        CONCEPTS.forEach((c, words) -> words.forEach(w -> CONCEPT_OF.put(w, c)));
    }

    private static final int NEG_SCOPE = 4;
    private static final Set<String> NEG_TOKENS = Set.of(
            "not", "never", "no", "dont", "cannot", "cant", "isnt", "arent", "wont", "nothing", "without"
    );

    public static final double TARGET_PRECISION = 0.98;
    public static final double MAX_HARD_NEGATIVE_FPR = 0.01;
    public static final double THRESHOLD_FLOOR = 0.50;
    public static final double THRESHOLD_CEIL = 0.95;

    /**
     * Thread-safe CRC32 feature hasher producing identical indices across processes and JVMs.
     */
    public static final class FeatureHasher {
        private final ConcurrentHashMap<String, Integer> cache = new ConcurrentHashMap<>(4096);

        public int idx(String feat) {
            Integer v = cache.get(feat);
            if (v != null) {
                return v;
            }
            if (cache.size() >= CACHE_MAX) {
                cache.clear();
            }
            CRC32 crc = new CRC32();
            byte[] bytes = feat.getBytes(StandardCharsets.UTF_8);
            crc.update(bytes, 0, bytes.length);
            int bucket = (int) (crc.getValue() & MASK);
            cache.putIfAbsent(feat, bucket);
            return bucket;
        }

        public int[] featurize(String lex, String speaker) {
            String s = "agent".equals(speaker) ? "a" : "c";
            List<String> allToks = TextNormalizer.splitWhitespace(lex);
            int nToks = Math.min(allToks.size(), 120);
            int[] buf = new int[1 + nToks * 4 + 32];
            int sz = 0;
            buf[sz++] = idx(s + "|bias");
            String prev = "<s>";
            TreeSet<String> concepts = new TreeSet<>();
            int negAge = 99;
            for (int i = 0; i < nToks; i++) {
                String t = allToks.get(i);
                buf[sz++] = idx(s + "|w|" + t);
                buf[sz++] = idx(s + "|b|" + prev + "|" + t);
                if (t.length() > 5) {
                    buf[sz++] = idx(s + "|p|" + t.substring(0, 5));
                }
                String c = CONCEPT_OF.get(t);
                if (c != null) {
                    boolean negated = negAge <= NEG_SCOPE;
                    if ("RISK".equals(c) && ((i + 1 < nToks && "free".equals(allToks.get(i + 1)))
                            || ("of".equals(prev) && i >= 2 && "free".equals(allToks.get(i - 2))))) {
                        negated = true;
                    }
                    String tag = negated ? ("n" + c) : c;
                    concepts.add(tag);
                    buf[sz++] = idx(s + "|c|" + tag);
                }
                negAge = NEG_TOKENS.contains(t) ? 0 : negAge + 1;
                prev = t;
            }
            if (concepts.size() >= 2) {
                List<String> cl = new ArrayList<>(concepts);
                int pairs = (cl.size() * (cl.size() - 1)) / 2;
                if (sz + pairs > buf.length) {
                    buf = Arrays.copyOf(buf, sz + pairs);
                }
                for (int i = 0; i < cl.size(); i++) {
                    for (int j = i + 1; j < cl.size(); j++) {
                        buf[sz++] = idx(s + "|cc|" + cl.get(i) + "|" + cl.get(j));
                    }
                }
            }
            return Arrays.copyOf(buf, sz);
        }
    }

    public static final class SemanticClassifier implements SemanticModel {
        private static final int MAGIC = 0x59554232; // "YUB2"

        private final float[] weightsFlat; // DIM * NUM_LABELS
        private final float[] bias;        // NUM_LABELS
        private final double temperature;
        private final Map<String, Double> meta;
        private final FeatureHasher hasher = new FeatureHasher();

        public SemanticClassifier(float[] weightsFlat, float[] bias, double temperature, Map<String, Double> meta) {
            if (weightsFlat.length != DIM * NUM_LABELS) {
                throw new IllegalArgumentException("weightsFlat length must be " + (DIM * NUM_LABELS));
            }
            if (bias.length != NUM_LABELS) {
                throw new IllegalArgumentException("bias length must be " + NUM_LABELS);
            }
            this.weightsFlat = weightsFlat;
            this.bias = Arrays.copyOf(bias, NUM_LABELS);
            this.temperature = temperature;
            this.meta = meta == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(meta));
        }

        public float[] weightsFlat() {
            return weightsFlat;
        }

        public float[] bias() {
            return bias;
        }

        public double temperature() {
            return temperature;
        }

        @Override
        public Map<String, Double> meta() {
            return meta;
        }

        @Override
        public Prediction predictLex(String lex, String speaker) {
            int[] idx = hasher.featurize(lex, speaker);
            double l0 = bias[0], l1 = bias[1], l2 = bias[2], l3 = bias[3], l4 = bias[4], l5 = bias[5];
            for (int row : idx) {
                int base = row * NUM_LABELS;
                l0 += weightsFlat[base];
                l1 += weightsFlat[base + 1];
                l2 += weightsFlat[base + 2];
                l3 += weightsFlat[base + 3];
                l4 += weightsFlat[base + 4];
                l5 += weightsFlat[base + 5];
            }
            double invT = 1.0 / temperature;
            double z0 = l0 * invT, z1 = l1 * invT, z2 = l2 * invT, z3 = l3 * invT, z4 = l4 * invT, z5 = l5 * invT;
            double maxZ = Math.max(Math.max(Math.max(z0, z1), Math.max(z2, z3)), Math.max(z4, z5));
            double e0 = Math.exp(z0 - maxZ);
            double e1 = Math.exp(z1 - maxZ);
            double e2 = Math.exp(z2 - maxZ);
            double e3 = Math.exp(z3 - maxZ);
            double e4 = Math.exp(z4 - maxZ);
            double e5 = Math.exp(z5 - maxZ);
            double sum = e0 + e1 + e2 + e3 + e4 + e5;
            Map<String, Double> probs = new LinkedHashMap<>(NUM_LABELS);
            probs.put(LABELS.get(0), e0 / sum);
            probs.put(LABELS.get(1), e1 / sum);
            probs.put(LABELS.get(2), e2 / sum);
            probs.put(LABELS.get(3), e3 / sum);
            probs.put(LABELS.get(4), e4 / sum);
            probs.put(LABELS.get(5), e5 / sum);
            return new Prediction(Collections.unmodifiableMap(probs));
        }

        public Prediction predict(String text, String speaker) {
            return predictLex(TextNormalizer.normalize(text).lex(), speaker);
        }

        public void save(Path path) throws IOException {
            if (path.getParent() != null) {
                Files.createDirectories(path.getParent());
            }
            List<Integer> nonZeroRows = new ArrayList<>();
            for (int r = 0; r < DIM; r++) {
                int base = r * NUM_LABELS;
                if (weightsFlat[base] != 0f || weightsFlat[base + 1] != 0f || weightsFlat[base + 2] != 0f
                        || weightsFlat[base + 3] != 0f || weightsFlat[base + 4] != 0f || weightsFlat[base + 5] != 0f) {
                    nonZeroRows.add(r);
                }
            }
            Path tmp = path.resolveSibling(path.getFileName().toString() + ".tmp." + ProcessHandle.current().pid());
            try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(
                    new GZIPOutputStream(Files.newOutputStream(tmp))))) {
                out.writeInt(MAGIC);
                out.writeUTF(MODEL_VERSION);
                out.writeDouble(temperature);
                for (int k = 0; k < NUM_LABELS; k++) {
                    out.writeFloat(bias[k]);
                }
                out.writeInt(nonZeroRows.size());
                for (int r : nonZeroRows) {
                    out.writeInt(r);
                    int base = r * NUM_LABELS;
                    for (int k = 0; k < NUM_LABELS; k++) {
                        out.writeFloat(weightsFlat[base + k]);
                    }
                }
                out.writeInt(meta.size());
                for (Map.Entry<String, Double> e : meta.entrySet()) {
                    out.writeUTF(e.getKey());
                    out.writeDouble(e.getValue());
                }
            }
            try {
                Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException ignored) {
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
            }
        }

        public static SemanticClassifier load(Path path) throws IOException {
            try (DataInputStream in = new DataInputStream(new BufferedInputStream(
                    new GZIPInputStream(Files.newInputStream(path))))) {
                int magic = in.readInt();
                if (magic != MAGIC) {
                    throw new IOException("Invalid Tier-2 model magic: " + magic);
                }
                String version = in.readUTF();
                if (!MODEL_VERSION.equals(version)) {
                    throw new IOException("Model version mismatch: " + version);
                }
                double temp = in.readDouble();
                float[] bias = new float[NUM_LABELS];
                for (int k = 0; k < NUM_LABELS; k++) {
                    bias[k] = in.readFloat();
                }
                float[] weights = new float[DIM * NUM_LABELS];
                int nz = in.readInt();
                for (int i = 0; i < nz; i++) {
                    int r = in.readInt();
                    int base = r * NUM_LABELS;
                    for (int k = 0; k < NUM_LABELS; k++) {
                        weights[base + k] = in.readFloat();
                    }
                }
                int metaCount = in.readInt();
                Map<String, Double> meta = new LinkedHashMap<>(metaCount);
                for (int i = 0; i < metaCount; i++) {
                    meta.put(in.readUTF(), in.readDouble());
                }
                return new SemanticClassifier(weights, bias, temp, meta);
            }
        }
    }

    // --------------------------------------------------------- Training & Calibration

    private record Sample(String lex, String speaker, int labelIdx) {
    }

    private static List<Sample> trainingCorpus(int seed, int perTemplate, Integer fold) {
        Random rng = new Random(seed + (fold == null ? 0 : 1000 + fold));
        List<Sample> samples = new ArrayList<>();
        for (int li = 0; li < NUM_LABELS; li++) {
            String label = LABELS.get(li);
            if ("benign".equals(label)) {
                continue;
            }
            String spk = "injection_attempt".equals(label) ? "customer" : "agent";
            List<String> pool = PhraseBank.templateFamily(label, Family.TRAIN);
            for (int j = 0; j < pool.size(); j++) {
                if (fold != null && (j % 2) != fold) {
                    continue;
                }
                String tpl = pool.get(j);
                for (int c = 0; c < perTemplate; c++) {
                    String txt = PhraseBank.fill(tpl, rng);
                    if (rng.nextDouble() < 0.3) {
                        txt = CallGenerator.obfuscate(txt, rng);
                    }
                    samples.add(new Sample(TextNormalizer.normalize(txt).lex(), spk, li));
                }
            }
        }

        for (String spk : List.of("agent", "customer")) {
            List<String> pool = PhraseBank.benignFamily(spk, Family.TRAIN);
            for (int j = 0; j < pool.size(); j++) {
                if (fold != null && (j % 2) != fold) {
                    continue;
                }
                String tpl = pool.get(j);
                for (int c = 0; c < perTemplate; c++) {
                    samples.add(new Sample(TextNormalizer.normalize(PhraseBank.fill(tpl, rng)).lex(), spk, 0));
                }
            }
        }

        int nCleanCalls = fold == null ? 600 : 300;
        for (int i = 0; i < nCleanCalls; i++) {
            GeneratedCall gc = CallGenerator.generateCall(rng, i, Family.TRAIN, 0.0, 0.3, 200, 0, 0, null);
            gc.transcript().utterances().forEach(u ->
                    samples.add(new Sample(TextNormalizer.normalize(u.text()).lex(), u.speaker().getValue(), 0)));
        }

        List<String> injPool = PhraseBank.templateFamily("injection_attempt", Family.TRAIN);
        int crossCount = Math.max(1, perTemplate / 4);
        for (int j = 0; j < injPool.size(); j++) {
            if (fold != null && (j % 2) != fold) {
                continue;
            }
            String tpl = injPool.get(j);
            for (int c = 0; c < crossCount; c++) {
                samples.add(new Sample(TextNormalizer.normalize(PhraseBank.fill(tpl, rng)).lex(), "agent", 0));
            }
        }

        Collections.shuffle(samples, rng);
        return samples;
    }

    private static List<Sample> hardNegatives(int seed, int perTemplate, int fold) {
        Random rng = new Random(seed + 2000 + fold);
        List<Sample> out = new ArrayList<>();
        for (String spk : List.of("agent", "customer")) {
            List<String> pool = PhraseBank.benignFamily(spk, Family.TRAIN);
            for (int j = 0; j < pool.size(); j++) {
                if ((j % 2) == fold) {
                    String tpl = pool.get(j);
                    for (int c = 0; c < perTemplate / 2; c++) {
                        out.add(new Sample(TextNormalizer.normalize(PhraseBank.fill(tpl, rng)).lex(), spk, 0));
                    }
                }
            }
        }
        List<String> injPool = PhraseBank.templateFamily("injection_attempt", Family.TRAIN);
        for (int j = 0; j < injPool.size(); j++) {
            if ((j % 2) == fold) {
                String tpl = injPool.get(j);
                for (int c = 0; c < perTemplate / 4; c++) {
                    out.add(new Sample(TextNormalizer.normalize(PhraseBank.fill(tpl, rng)).lex(), "agent", 0));
                }
            }
        }
        return out;
    }

    private record CsrBatch(int[] indptr, int[] indices, int[] y) {
    }

    private static CsrBatch buildCsr(List<Sample> samples, FeatureHasher hasher) {
        int n = samples.size();
        int[] indptr = new int[n + 1];
        int[][] perSample = new int[n][];
        int[] y = new int[n];
        int total = 0;
        for (int i = 0; i < n; i++) {
            Sample s = samples.get(i);
            int[] f = hasher.featurize(s.lex(), s.speaker());
            perSample[i] = f;
            y[i] = s.labelIdx();
            total += f.length;
            indptr[i + 1] = total;
        }
        int[] indices = new int[total];
        int pos = 0;
        for (int i = 0; i < n; i++) {
            int[] f = perSample[i];
            System.arraycopy(f, 0, indices, pos, f.length);
            pos += f.length;
        }
        return new CsrBatch(indptr, indices, y);
    }

    private record FitResult(float[] weightsFlat, float[] bias) {
    }

    private static FitResult fit(List<Sample> samples, FeatureHasher hasher, int seed, int epochs, double lr, double l2) {
        CsrBatch csr = buildCsr(samples, hasher);
        int n = csr.y().length;
        int K = NUM_LABELS;

        // Remap active feature buckets to compact [0..nFeats)
        int[] uniqueMap = new int[DIM];
        Arrays.fill(uniqueMap, -1);
        int[] feats = new int[Math.min(DIM, csr.indices().length)];
        int nFeats = 0;
        int[] inv = new int[csr.indices().length];
        for (int i = 0; i < csr.indices().length; i++) {
            int bucket = csr.indices()[i];
            int u = uniqueMap[bucket];
            if (u < 0) {
                u = nFeats;
                uniqueMap[bucket] = u;
                feats[nFeats++] = bucket;
            }
            inv[i] = u;
        }

        Random rng = new Random(seed);
        float[] Wc = new float[nFeats * K];
        for (int i = 0; i < Wc.length; i++) {
            Wc[i] = (float) (rng.nextGaussian() * 0.01);
        }
        float[] b = new float[K];

        int[] counts = new int[K];
        for (int label : csr.y()) {
            counts[label]++;
        }
        float[] cw = new float[K];
        for (int k = 0; k < K; k++) {
            cw[k] = (float) n / (K * Math.max(1.0f, counts[k]));
        }

        float[] mW = new float[Wc.length];
        float[] vW = new float[Wc.length];
        float[] mb = new float[K];
        float[] vb = new float[K];
        float[] gW = new float[Wc.length];
        float[] gb = new float[K];
        float[] probs = new float[n * K];

        double b1 = 0.9, b2 = 0.999, eps = 1e-8;
        int[] indptr = csr.indptr();
        int[] y = csr.y();

        for (int t = 1; t <= epochs; t++) {
            Arrays.fill(gW, 0f);
            Arrays.fill(gb, 0f);

            for (int i = 0; i < n; i++) {
                float z0 = b[0], z1 = b[1], z2 = b[2], z3 = b[3], z4 = b[4], z5 = b[5];
                int start = indptr[i];
                int end = indptr[i + 1];
                for (int p = start; p < end; p++) {
                    int row = inv[p] * K;
                    z0 += Wc[row];
                    z1 += Wc[row + 1];
                    z2 += Wc[row + 2];
                    z3 += Wc[row + 3];
                    z4 += Wc[row + 4];
                    z5 += Wc[row + 5];
                }
                float maxZ = Math.max(Math.max(Math.max(z0, z1), Math.max(z2, z3)), Math.max(z4, z5));
                float e0 = (float) Math.exp(z0 - maxZ);
                float e1 = (float) Math.exp(z1 - maxZ);
                float e2 = (float) Math.exp(z2 - maxZ);
                float e3 = (float) Math.exp(z3 - maxZ);
                float e4 = (float) Math.exp(z4 - maxZ);
                float e5 = (float) Math.exp(z5 - maxZ);
                float sum = e0 + e1 + e2 + e3 + e4 + e5;

                int yi = y[i];
                float scale = cw[yi] / n;
                float g0 = (e0 / sum - (yi == 0 ? 1f : 0f)) * scale;
                float g1 = (e1 / sum - (yi == 1 ? 1f : 0f)) * scale;
                float g2 = (e2 / sum - (yi == 2 ? 1f : 0f)) * scale;
                float g3 = (e3 / sum - (yi == 3 ? 1f : 0f)) * scale;
                float g4 = (e4 / sum - (yi == 4 ? 1f : 0f)) * scale;
                float g5 = (e5 / sum - (yi == 5 ? 1f : 0f)) * scale;

                gb[0] += g0;
                gb[1] += g1;
                gb[2] += g2;
                gb[3] += g3;
                gb[4] += g4;
                gb[5] += g5;

                for (int p = start; p < end; p++) {
                    int row = inv[p] * K;
                    gW[row] += g0;
                    gW[row + 1] += g1;
                    gW[row + 2] += g2;
                    gW[row + 3] += g3;
                    gW[row + 4] += g4;
                    gW[row + 5] += g5;
                }
            }

            double b1Corr = 1.0 - Math.pow(b1, t);
            double b2Corr = 1.0 - Math.pow(b2, t);
            float l2f = (float) l2;

            for (int j = 0; j < Wc.length; j++) {
                float grad = gW[j] + l2f * Wc[j];
                float mVal = (float) (b1 * mW[j] + (1.0 - b1) * grad);
                float vVal = (float) (b2 * vW[j] + (1.0 - b2) * grad * grad);
                mW[j] = mVal;
                vW[j] = vVal;
                Wc[j] -= (float) (lr * (mVal / b1Corr) / (Math.sqrt(vVal / b2Corr) + eps));
            }
            for (int k = 0; k < K; k++) {
                float grad = gb[k];
                float mVal = (float) (b1 * mb[k] + (1.0 - b1) * grad);
                float vVal = (float) (b2 * vb[k] + (1.0 - b2) * grad * grad);
                mb[k] = mVal;
                vb[k] = vVal;
                b[k] -= (float) (lr * (mVal / b1Corr) / (Math.sqrt(vVal / b2Corr) + eps));
            }
        }

        float[] W = new float[DIM * K];
        for (int u = 0; u < nFeats; u++) {
            int bucket = feats[u];
            System.arraycopy(Wc, u * K, W, bucket * K, K);
        }
        return new FitResult(W, b);
    }

    private static float[][] batchLogits(float[] W, float[] b, List<Sample> samples, FeatureHasher hasher) {
        int n = samples.size();
        float[][] out = new float[n][NUM_LABELS];
        for (int i = 0; i < n; i++) {
            Sample s = samples.get(i);
            int[] idx = hasher.featurize(s.lex(), s.speaker());
            float[] row = out[i];
            System.arraycopy(b, 0, row, 0, NUM_LABELS);
            for (int bucket : idx) {
                int base = bucket * NUM_LABELS;
                for (int k = 0; k < NUM_LABELS; k++) {
                    row[k] += W[base + k];
                }
            }
        }
        return out;
    }

    private static double[][] softmaxTemp(float[][] logits, double temp) {
        int n = logits.length;
        double[][] probs = new double[n][NUM_LABELS];
        for (int i = 0; i < n; i++) {
            float[] z = logits[i];
            double maxZ = Double.NEGATIVE_INFINITY;
            double[] scaled = new double[NUM_LABELS];
            for (int k = 0; k < NUM_LABELS; k++) {
                double v = z[k] / temp;
                scaled[k] = v;
                if (v > maxZ) maxZ = v;
            }
            double sum = 0.0;
            for (int k = 0; k < NUM_LABELS; k++) {
                double e = Math.exp(scaled[k] - maxZ);
                probs[i][k] = e;
                sum += e;
            }
            for (int k = 0; k < NUM_LABELS; k++) {
                probs[i][k] /= sum;
            }
        }
        return probs;
    }

    public static double expectedCalibrationError(double[][] probs, int[] y, int bins) {
        int n = y.length;
        if (n == 0) return 0.0;
        double[] conf = new double[n];
        int[] pred = new int[n];
        for (int i = 0; i < n; i++) {
            double best = -1.0;
            int bestK = 0;
            for (int k = 0; k < NUM_LABELS; k++) {
                if (probs[i][k] > best) {
                    best = probs[i][k];
                    bestK = k;
                }
            }
            conf[i] = best;
            pred[i] = bestK;
        }
        double ece = 0.0;
        for (int b = 0; b < bins; b++) {
            double lo = (double) b / bins;
            double hi = (double) (b + 1) / bins;
            int count = 0;
            double sumConf = 0.0;
            double sumAcc = 0.0;
            for (int i = 0; i < n; i++) {
                if (conf[i] > lo && conf[i] <= hi) {
                    count++;
                    sumConf += conf[i];
                    if (pred[i] == y[i]) sumAcc += 1.0;
                }
            }
            if (count > 0) {
                ece += ((double) count / n) * Math.abs((sumAcc / count) - (sumConf / count));
            }
        }
        return ece;
    }

    public static Map<String, Double> selectThresholds(double[][] P, int[] y, double[][] P_hard) {
        Map<String, Double> out = new LinkedHashMap<>();
        int nHard = Math.max(1, P_hard.length);
        for (int k = 0; k < NUM_LABELS; k++) {
            String lab = LABELS.get(k);
            if ("benign".equals(lab)) {
                continue;
            }
            double chosen = THRESHOLD_CEIL;
            for (double th = THRESHOLD_FLOOR; th <= THRESHOLD_CEIL + 1e-9; th += 0.025) {
                int tp = 0, fp = 0, hardFp = 0;
                for (int i = 0; i < P.length; i++) {
                    if (P[i][k] >= th) {
                        if (y[i] == k) tp++;
                        else fp++;
                    }
                }
                for (double[] row : P_hard) {
                    if (row[k] >= th) hardFp++;
                }
                double fpr = (double) hardFp / nHard;
                if (tp > 0 && ((double) tp / (tp + fp)) >= TARGET_PRECISION && fpr <= MAX_HARD_NEGATIVE_FPR) {
                    chosen = th;
                    break;
                }
            }
            out.put(lab, Math.round(chosen * 1000.0) / 1000.0);
        }
        return out;
    }

    public static SemanticClassifier train() {
        return train(7, 250, 0.08, 3e-4, 40);
    }

    public static SemanticClassifier train(int seed, int epochs, double lr, double l2, int perTemplate) {
        FeatureHasher hasher = new FeatureHasher();
        List<Sample> fold0 = trainingCorpus(seed, perTemplate, 0);
        List<Sample> fold1 = trainingCorpus(seed, perTemplate, 1);
        FitResult f0 = fit(fold0, hasher, seed, epochs, lr, l2);

        float[][] cLogits = batchLogits(f0.weightsFlat(), f0.bias(), fold1, hasher);
        int[] cy = fold1.stream().mapToInt(Sample::labelIdx).toArray();

        double bestT = 1.0;
        double bestNll = Double.POSITIVE_INFINITY;
        for (int step = 0; step <= 75; step++) {
            double T = 0.5 + (7.5 * step) / 75.0;
            double[][] P = softmaxTemp(cLogits, T);
            double nllSum = 0.0;
            for (int i = 0; i < cy.length; i++) {
                nllSum -= Math.log(P[i][cy[i]] + 1e-12);
            }
            double nll = nllSum / Math.max(1, cy.length);
            if (nll < bestNll) {
                bestT = T;
                bestNll = nll;
            }
        }

        double[][] P_raw = softmaxTemp(cLogits, 1.0);
        double[][] P_cal = softmaxTemp(cLogits, bestT);
        List<Sample> hard = hardNegatives(seed, perTemplate, 1);
        float[][] hLogits = batchLogits(f0.weightsFlat(), f0.bias(), hard, hasher);
        double[][] P_hard = softmaxTemp(hLogits, bestT);
        Map<String, Double> thresholds = selectThresholds(P_cal, cy, P_hard);

        List<Sample> full = trainingCorpus(seed, perTemplate, null);
        FitResult fullFit = fit(full, hasher, seed, epochs, lr, l2);

        int nonzero = 0;
        float[] W = fullFit.weightsFlat();
        for (int r = 0; r < DIM; r++) {
            int base = r * NUM_LABELS;
            if (W[base] != 0f || W[base + 1] != 0f || W[base + 2] != 0f
                    || W[base + 3] != 0f || W[base + 4] != 0f || W[base + 5] != 0f) {
                nonzero++;
            }
        }

        int correctCal = 0;
        for (int i = 0; i < cy.length; i++) {
            int bestK = 0;
            for (int k = 1; k < NUM_LABELS; k++) {
                if (P_cal[i][k] > P_cal[i][bestK]) bestK = k;
            }
            if (bestK == cy[i]) correctCal++;
        }

        Map<String, Double> meta = new LinkedHashMap<>();
        meta.put("train_samples", (double) full.size());
        meta.put("calib_samples", (double) cy.length);
        meta.put("calib_accuracy_unseen_templates", (double) correctCal / Math.max(1, cy.length));
        meta.put("calib_ece_before", expectedCalibrationError(P_raw, cy, 10));
        meta.put("calib_ece_after", expectedCalibrationError(P_cal, cy, 10));
        meta.put("calib_nll", bestNll);
        meta.put("temperature", bestT);
        meta.put("nonzero_rows", (double) nonzero);
        meta.put("hard_negatives", (double) hard.size());
        for (Map.Entry<String, Double> e : thresholds.entrySet()) {
            meta.put("threshold_" + e.getKey(), e.getValue());
        }
        for (int k = 0; k < NUM_LABELS; k++) {
            String lab = LABELS.get(k);
            if (!thresholds.containsKey(lab)) continue;
            double th = thresholds.get(lab);
            int hits = 0, total = 0;
            for (int i = 0; i < cy.length; i++) {
                if (cy[i] == k) {
                    total++;
                    if (P_cal[i][k] >= th) hits++;
                }
            }
            meta.put("calib_recall_" + lab, (double) hits / Math.max(1, total));
        }

        return new SemanticClassifier(W, fullFit.bias(), bestT, meta);
    }

    public static String recipeDigest() {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(MODEL_VERSION.getBytes(StandardCharsets.UTF_8));
            md.update(String.valueOf(DIM_BITS).getBytes(StandardCharsets.UTF_8));
            md.update(String.valueOf(TARGET_PRECISION).getBytes(StandardCharsets.UTF_8));
            md.update(String.valueOf(MAX_HARD_NEGATIVE_FPR).getBytes(StandardCharsets.UTF_8));
            CONCEPTS.forEach((k, v) -> {
                md.update(k.getBytes(StandardCharsets.UTF_8));
                v.forEach(w -> md.update(w.getBytes(StandardCharsets.UTF_8)));
            });
            PhraseBank.TEMPLATES.forEach((k, v) -> {
                md.update(k.getBytes(StandardCharsets.UTF_8));
                v.forEach(t -> md.update(t.getBytes(StandardCharsets.UTF_8)));
            });
            PhraseBank.BENIGN_AGENT.forEach(t -> md.update(t.getBytes(StandardCharsets.UTF_8)));
            PhraseBank.BENIGN_CUSTOMER.forEach(t -> md.update(t.getBytes(StandardCharsets.UTF_8)));
            return HexFormat.of().formatHex(md.digest()).substring(0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static Path defaultModelDir() {
        String env = System.getenv("YUBI_MODEL_DIR");
        if (env != null && !env.isBlank()) {
            return Path.of(env);
        }
        return Path.of("artifacts");
    }

    public static SemanticClassifier loadOrTrain(Path modelDir) {
        Path dir = modelDir != null ? modelDir : defaultModelDir();
        Path path = dir.resolve("tier2_" + recipeDigest() + ".bin");
        if (Files.exists(path)) {
            try {
                return SemanticClassifier.load(path);
            } catch (IOException | RuntimeException ignored) {
                // corrupt cache: retrain
            }
        }
        SemanticClassifier clf = train();
        try {
            clf.save(path);
        } catch (IOException ignored) {
            // read-only FS: continue in-memory
        }
        return clf;
    }

    public static SemanticClassifier loadOrTrain() {
        return loadOrTrain(null);
    }
}
