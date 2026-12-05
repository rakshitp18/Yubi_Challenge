package com.yubi.auditor.engine;

import com.yubi.auditor.engine.PolicyModels.Bigram;
import com.yubi.auditor.engine.PolicyModels.CallingHoursCfg;
import com.yubi.auditor.engine.PolicyModels.CompiledDisclaimer;
import com.yubi.auditor.engine.PolicyModels.CompiledEvent;
import com.yubi.auditor.engine.PolicyModels.CompiledLexicalRule;
import com.yubi.auditor.engine.PolicyModels.CompiledPolicy;
import com.yubi.auditor.engine.PolicyModels.DeadlineCfg;
import com.yubi.auditor.engine.PolicyModels.DisclaimerCfg;
import com.yubi.auditor.engine.PolicyModels.EnforcementCfg;
import com.yubi.auditor.engine.PolicyModels.FsmCfg;
import com.yubi.auditor.engine.PolicyModels.FsmEventCfg;
import com.yubi.auditor.engine.PolicyModels.LexicalRuleCfg;
import com.yubi.auditor.engine.PolicyModels.PiiCfg;
import com.yubi.auditor.engine.PolicyModels.PolicyDoc;
import com.yubi.auditor.engine.PolicyModels.PrecedenceCfg;
import com.yubi.auditor.engine.PolicyModels.ProductCfg;
import com.yubi.auditor.engine.PolicyModels.ResetCfg;
import com.yubi.auditor.engine.PolicyModels.SecretSolicitationCfg;
import com.yubi.auditor.engine.PolicyModels.SemanticCfg;
import com.yubi.auditor.engine.PolicyModels.SemanticLabelCfg;
import com.yubi.auditor.model.Severity;
import com.yubi.auditor.model.Speaker;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Parses, strictly validates, and compiles declarative policies.yaml snapshots.
 */
public final class PolicyCompiler {

    private static final Set<String> VALID_SEVERITIES = Set.of("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL");
    private static final Set<String> VALID_SPEAKERS = Set.of("agent", "customer");

    private PolicyCompiler() {
    }

    public static CompiledPolicy compile(String rawText) {
        if (rawText == null || rawText.isBlank()) {
            throw new IllegalArgumentException("policy YAML must not be blank");
        }
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        Yaml yaml = new Yaml(new SafeConstructor(options));
        Object loaded = yaml.load(rawText);
        if (!(loaded instanceof Map<?, ?> rawMap)) {
            throw new IllegalArgumentException("policy document must be a mapping");
        }
        Map<String, Object> root = asStringKeyMap(rawMap, "policy");
        PolicyDoc doc = parsePolicyDoc(root);
        String digest = sha256Hex(rawText.getBytes(StandardCharsets.UTF_8));

        List<CompiledLexicalRule> lexRules = new ArrayList<>();
        for (LexicalRuleCfg r : doc.lexicalRules()) {
            TreeSet<String> normPhrases = new TreeSet<>();
            for (String p : r.phrases()) {
                String np = normPhrase(p);
                if (!np.isEmpty()) {
                    normPhrases.add(np);
                }
            }
            if (normPhrases.isEmpty()) {
                throw new IllegalArgumentException("lexical rule " + r.id() + " has no non-empty phrases after normalization");
            }
            String trieRegex = phraseTrieRegex(new ArrayList<>(normPhrases));
            lexRules.add(new CompiledLexicalRule(
                    r.id(),
                    r.category(),
                    Severity.fromName(r.severity()),
                    Speaker.fromValue(r.speaker()),
                    r.negatable(),
                    Pattern.compile("\\b" + trieRegex + "\\b")
            ));
        }

        SecretSolicitationCfg ss = doc.secretSolicitation();
        List<String> secrets = ss.secrets().stream()
                .map(PolicyCompiler::normPhrase)
                .distinct()
                .sorted(Comparator.comparingInt(String::length).reversed().thenComparing(Comparator.naturalOrder()))
                .toList();
        StringBuilder secretAltsSb = new StringBuilder();
        for (int i = 0; i < secrets.size(); i++) {
            if (i > 0) secretAltsSb.append('|');
            String s = secrets.get(i);
            secretAltsSb.append(escapeRegex(s));
            if ("pin".equals(s)) {
                secretAltsSb.append("(?! ?code\\b)");
            }
        }
        String secretAlts = secretAltsSb.toString();

        List<String> verbList = ss.requestVerbs().stream()
                .map(PolicyCompiler::normPhrase)
                .sorted(Comparator.comparingInt(String::length).reversed().thenComparing(Comparator.naturalOrder()))
                .toList();
        StringBuilder verbsSb = new StringBuilder();
        for (int i = 0; i < verbList.size(); i++) {
            if (i > 0) verbsSb.append('|');
            verbsSb.append(escapeRegex(verbList.get(i)));
        }
        String verbs = verbsSb.toString();
        int w = ss.windowTokens();
        Pattern secretVerbFirst = Pattern.compile(
                "\\b(?<verb>" + verbs + ")\\b(?: \\S+){0," + w + "}? (?<secret>" + secretAlts + ")\\b"
        );
        Pattern secretSecretFirst = Pattern.compile(
                "\\b(?<secret>" + secretAlts + ")\\b(?: \\S+){0," + w + "}? (?<verb>" + verbs + ")\\b"
        );

        String exemptAlts = ss.exemptContext().isEmpty()
                ? "(?!x)x"
                : joinEscapedNorm(ss.exemptContext());
        Pattern secretExempt = Pattern.compile("\\b(?:" + exemptAlts + ")\\b");

        Set<String> negSingle = new LinkedHashSet<>();
        Set<Bigram> negBigrams = new LinkedHashSet<>();
        for (String cue : doc.negationCues()) {
            String nc = normPhrase(cue);
            if (!nc.contains(" ")) {
                negSingle.add(nc);
            } else {
                List<String> parts = TextNormalizer.splitWhitespace(nc);
                if (parts.size() >= 2) {
                    negBigrams.add(new Bigram(parts.get(0), parts.get(1)));
                }
            }
        }

        Set<String> negBreakers = new LinkedHashSet<>();
        for (String b : doc.negationScopeBreakers()) {
            negBreakers.add(normPhrase(b));
        }

        List<List<String>> idioms = new ArrayList<>();
        for (String idiom : doc.affirmativeIdioms()) {
            idioms.add(TextNormalizer.splitWhitespace(normPhrase(idiom)));
        }

        List<CompiledDisclaimer> compiledDisclaimers = new ArrayList<>();
        TreeMap<String, DisclaimerCfg> sortedDisclaimers = new TreeMap<>(doc.disclaimers());
        for (Map.Entry<String, DisclaimerCfg> e : sortedDisclaimers.entrySet()) {
            compiledDisclaimers.add(new CompiledDisclaimer(
                    e.getKey(),
                    alternation(e.getValue().negated()),
                    alternation(e.getValue().affirmative())
            ));
        }

        Set<String> rateContext = new LinkedHashSet<>();
        Set<Bigram> rateContextBigrams = new LinkedHashSet<>();
        for (String term : doc.rateContextTerms()) {
            String nt = normPhrase(term);
            if (!nt.contains(" ")) {
                rateContext.add(nt);
            } else {
                List<String> parts = TextNormalizer.splitWhitespace(nt);
                if (parts.size() >= 2) {
                    rateContextBigrams.add(new Bigram(parts.get(0), parts.get(1)));
                }
            }
        }

        String acctAlts = joinEscapedNorm(doc.pii().accountContextTerms());
        Pattern accountContext = Pattern.compile("\\b(?:" + (acctAlts.isEmpty() ? "(?!x)x" : acctAlts) + ")\\b");

        Map<String, CompiledEvent> events = new LinkedHashMap<>();
        Map<String, Long> eventBits = new LinkedHashMap<>();
        List<String> sortedEventNames = new ArrayList<>(doc.fsm().events().keySet());
        Collections.sort(sortedEventNames);
        for (int bit = 0; bit < sortedEventNames.size(); bit++) {
            String name = sortedEventNames.get(bit);
            FsmEventCfg ev = doc.fsm().events().get(name);
            List<Pattern> patterns = new ArrayList<>(ev.patterns().size());
            for (String p : ev.patterns()) {
                patterns.add(Pattern.compile(p));
            }
            long mask = 1L << bit;
            events.put(name, new CompiledEvent(name, mask, Speaker.fromValue(ev.speaker()), List.copyOf(patterns)));
            eventBits.put(name, mask);
        }

        return new CompiledPolicy(
                doc.version(),
                digest,
                doc,
                List.copyOf(lexRules),
                secretVerbFirst,
                secretSecretFirst,
                secretExempt,
                Set.copyOf(negSingle),
                Set.copyOf(negBigrams),
                Set.copyOf(negBreakers),
                List.copyOf(idioms),
                List.copyOf(compiledDisclaimers),
                Set.copyOf(rateContext),
                Set.copyOf(rateContextBigrams),
                accountContext,
                Collections.unmodifiableMap(events),
                Collections.unmodifiableMap(eventBits)
        );
    }

    private static PolicyDoc parsePolicyDoc(Map<String, Object> m) {
        checkAllowedKeys(m, Set.of(
                "version", "enforcement", "calling_hours", "products", "rate_context_terms",
                "negation_cues", "negation_window_tokens", "negation_scope_breakers",
                "affirmative_idioms", "disclaimers", "lexical_rules", "secret_solicitation",
                "pii", "fsm", "semantic"
        ), "policy");

        String version = reqString(m, "version", "policy");
        EnforcementCfg enforcement = parseEnforcement(reqMap(m, "enforcement", "policy"));
        CallingHoursCfg callingHours = parseCallingHours(reqMap(m, "calling_hours", "policy"));

        Map<String, Object> rawProds = reqMap(m, "products", "policy");
        Map<String, ProductCfg> products = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : rawProds.entrySet()) {
            products.put(e.getKey(), parseProduct(asStringKeyMap(e.getValue(), "products." + e.getKey()), e.getKey()));
        }

        List<String> rateContextTerms = reqStringList(m, "rate_context_terms", "policy");
        List<String> negationCues = reqStringList(m, "negation_cues", "policy");
        int negationWindowTokens = reqIntRange(m, "negation_window_tokens", 0, 12, "policy");
        List<String> negationBreakers = optStringList(m, "negation_scope_breakers", "policy");
        List<String> affirmativeIdioms = optStringList(m, "affirmative_idioms", "policy");

        Map<String, DisclaimerCfg> disclaimers = new LinkedHashMap<>();
        Object rawDiscObj = m.get("disclaimers");
        if (rawDiscObj != null) {
            Map<String, Object> rawDisc = asStringKeyMap(rawDiscObj, "disclaimers");
            for (Map.Entry<String, Object> e : rawDisc.entrySet()) {
                Map<String, Object> dm = asStringKeyMap(e.getValue(), "disclaimers." + e.getKey());
                checkAllowedKeys(dm, Set.of("negated", "affirmative"), "disclaimers." + e.getKey());
                disclaimers.put(e.getKey(), new DisclaimerCfg(
                        optStringList(dm, "negated", "disclaimers." + e.getKey()),
                        optStringList(dm, "affirmative", "disclaimers." + e.getKey())
                ));
            }
        }

        List<Object> rawLex = reqList(m, "lexical_rules", "policy");
        List<LexicalRuleCfg> lexicalRules = new ArrayList<>(rawLex.size());
        for (int i = 0; i < rawLex.size(); i++) {
            Map<String, Object> lm = asStringKeyMap(rawLex.get(i), "lexical_rules[" + i + "]");
            lexicalRules.add(parseLexicalRule(lm, "lexical_rules[" + i + "]"));
        }

        SecretSolicitationCfg ss = parseSecretSolicitation(reqMap(m, "secret_solicitation", "policy"));
        PiiCfg pii = parsePii(reqMap(m, "pii", "policy"));
        FsmCfg fsm = parseFsm(reqMap(m, "fsm", "policy"));
        SemanticCfg semantic = parseSemantic(reqMap(m, "semantic", "policy"));

        return new PolicyDoc(
                version, enforcement, callingHours, Collections.unmodifiableMap(products),
                rateContextTerms, negationCues, negationWindowTokens, negationBreakers,
                affirmativeIdioms, Collections.unmodifiableMap(disclaimers),
                List.copyOf(lexicalRules), ss, pii, fsm, semantic
        );
    }

    private static EnforcementCfg parseEnforcement(Map<String, Object> m) {
        checkAllowedKeys(m, Set.of(
                "ml_halt_confidence", "breaker_window_calls", "breaker_baseline_critical_rate",
                "breaker_false_trip_alpha", "breaker_critical_threshold",
                "breaker_cooldown_calls", "breaker_halfopen_probes"
        ), "enforcement");
        double mlHalt = reqDoubleRange(m, "ml_halt_confidence", 0.5, 1.0, true, true, "enforcement");
        int win = reqIntRange(m, "breaker_window_calls", 1, 100_000, "enforcement");
        double baseRate = m.containsKey("breaker_baseline_critical_rate")
                ? reqDoubleRange(m, "breaker_baseline_critical_rate", 0.0, 1.0, false, false, "enforcement")
                : 0.02;
        double alpha = m.containsKey("breaker_false_trip_alpha")
                ? reqDoubleRange(m, "breaker_false_trip_alpha", 0.0, 0.5, false, false, "enforcement")
                : 1e-4;
        Integer critThresh = null;
        if (m.get("breaker_critical_threshold") != null) {
            critThresh = reqIntRange(m, "breaker_critical_threshold", 1, Integer.MAX_VALUE, "enforcement");
        }
        int cooldown = reqIntRange(m, "breaker_cooldown_calls", 1, Integer.MAX_VALUE, "enforcement");
        int probes = reqIntRange(m, "breaker_halfopen_probes", 1, Integer.MAX_VALUE, "enforcement");
        return new EnforcementCfg(mlHalt, win, baseRate, alpha, critThresh, cooldown, probes);
    }

    private static CallingHoursCfg parseCallingHours(Map<String, Object> m) {
        checkAllowedKeys(m, Set.of("timezone_offset_minutes", "start_hour", "end_hour", "call_types"), "calling_hours");
        int tz = reqIntRange(m, "timezone_offset_minutes", -720, 840, "calling_hours");
        int start = reqIntRange(m, "start_hour", 0, 23, "calling_hours");
        int end = reqIntRange(m, "end_hour", 1, 24, "calling_hours");
        if (start >= end) {
            throw new IllegalArgumentException("calling_hours.start_hour must be < end_hour");
        }
        List<String> callTypes = reqStringList(m, "call_types", "calling_hours");
        return new CallingHoursCfg(tz, start, end, callTypes);
    }

    private static ProductCfg parseProduct(Map<String, Object> m, String name) {
        String ctx = "products." + name;
        checkAllowedKeys(m, Set.of("min_rate", "max_rate", "quotes_allowed"), ctx);
        double minRate = reqDoubleRange(m, "min_rate", 0.0, 100.0, true, true, ctx);
        double maxRate = reqDoubleRange(m, "max_rate", 0.0, 100.0, true, true, ctx);
        if (minRate > maxRate) {
            throw new IllegalArgumentException(ctx + ": min_rate must be <= max_rate");
        }
        boolean quotesAllowed = reqBoolean(m, "quotes_allowed", ctx);
        return new ProductCfg(minRate, maxRate, quotesAllowed);
    }

    private static LexicalRuleCfg parseLexicalRule(Map<String, Object> m, String ctx) {
        checkAllowedKeys(m, Set.of("id", "category", "severity", "speaker", "negatable", "phrases"), ctx);
        String id = reqString(m, "id", ctx);
        String category = reqString(m, "category", ctx);
        String severity = reqSeverity(m, "severity", ctx);
        String speaker = reqSpeaker(m, "speaker", ctx);
        boolean negatable = reqBoolean(m, "negatable", ctx);
        List<String> phrases = reqStringList(m, "phrases", ctx);
        if (phrases.isEmpty()) {
            throw new IllegalArgumentException(ctx + ".phrases must not be empty");
        }
        return new LexicalRuleCfg(id, category, severity, speaker, negatable, phrases);
    }

    private static SecretSolicitationCfg parseSecretSolicitation(Map<String, Object> m) {
        String ctx = "secret_solicitation";
        checkAllowedKeys(m, Set.of("id", "category", "severity", "secrets", "request_verbs", "window_tokens", "exempt_context"), ctx);
        String id = reqString(m, "id", ctx);
        String category = reqString(m, "category", ctx);
        String severity = reqSeverity(m, "severity", ctx);
        List<String> secrets = reqStringList(m, "secrets", ctx);
        if (secrets.isEmpty()) {
            throw new IllegalArgumentException(ctx + ".secrets must not be empty");
        }
        List<String> verbs = reqStringList(m, "request_verbs", ctx);
        if (verbs.isEmpty()) {
            throw new IllegalArgumentException(ctx + ".request_verbs must not be empty");
        }
        int windowTokens = reqIntRange(m, "window_tokens", 1, 20, ctx);
        List<String> exempt = optStringList(m, "exempt_context", ctx);
        return new SecretSolicitationCfg(id, category, severity, secrets, verbs, windowTokens, exempt);
    }

    private static PiiCfg parsePii(Map<String, Object> m) {
        String ctx = "pii";
        checkAllowedKeys(m, Set.of("leak_severity", "account_context_terms", "allowed_masked_suffix_digits"), ctx);
        String sev = reqSeverity(m, "leak_severity", ctx);
        List<String> acctTerms = reqStringList(m, "account_context_terms", ctx);
        int allowedDigits = reqIntRange(m, "allowed_masked_suffix_digits", 0, 6, ctx);
        return new PiiCfg(sev, acctTerms, allowedDigits);
    }

    private static FsmCfg parseFsm(Map<String, Object> m) {
        String ctx = "fsm";
        checkAllowedKeys(m, Set.of("events", "precedence", "resets", "deadlines"), ctx);
        Map<String, Object> rawEvents = reqMap(m, "events", ctx);
        Map<String, FsmEventCfg> events = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : rawEvents.entrySet()) {
            String evCtx = "fsm.events." + e.getKey();
            Map<String, Object> em = asStringKeyMap(e.getValue(), evCtx);
            checkAllowedKeys(em, Set.of("speaker", "patterns"), evCtx);
            events.put(e.getKey(), new FsmEventCfg(reqSpeaker(em, "speaker", evCtx), reqStringList(em, "patterns", evCtx)));
        }

        List<Object> rawPrec = reqList(m, "precedence", ctx);
        List<PrecedenceCfg> precedence = new ArrayList<>(rawPrec.size());
        for (int i = 0; i < rawPrec.size(); i++) {
            String pCtx = "fsm.precedence[" + i + "]";
            Map<String, Object> pm = asStringKeyMap(rawPrec.get(i), pCtx);
            checkAllowedKeys(pm, Set.of("id", "event", "requires", "category", "severity"), pCtx);
            List<String> reqs = reqStringList(pm, "requires", pCtx);
            if (reqs.isEmpty()) {
                throw new IllegalArgumentException(pCtx + ".requires must not be empty");
            }
            precedence.add(new PrecedenceCfg(
                    reqString(pm, "id", pCtx),
                    reqString(pm, "event", pCtx),
                    reqs,
                    reqString(pm, "category", pCtx),
                    reqSeverity(pm, "severity", pCtx)
            ));
        }

        List<ResetCfg> resets = new ArrayList<>();
        if (m.containsKey("resets") && m.get("resets") != null) {
            List<Object> rawResets = reqList(m, "resets", ctx);
            for (int i = 0; i < rawResets.size(); i++) {
                String rCtx = "fsm.resets[" + i + "]";
                Map<String, Object> rm = asStringKeyMap(rawResets.get(i), rCtx);
                checkAllowedKeys(rm, Set.of("event", "clears"), rCtx);
                resets.add(new ResetCfg(reqString(rm, "event", rCtx), reqStringList(rm, "clears", rCtx)));
            }
        }

        List<DeadlineCfg> deadlines = new ArrayList<>();
        if (m.containsKey("deadlines") && m.get("deadlines") != null) {
            List<Object> rawDead = reqList(m, "deadlines", ctx);
            for (int i = 0; i < rawDead.size(); i++) {
                String dCtx = "fsm.deadlines[" + i + "]";
                Map<String, Object> dm = asStringKeyMap(rawDead.get(i), dCtx);
                checkAllowedKeys(dm, Set.of("id", "event", "within_agent_turns", "category", "severity"), dCtx);
                deadlines.add(new DeadlineCfg(
                        reqString(dm, "id", dCtx),
                        reqString(dm, "event", dCtx),
                        reqIntRange(dm, "within_agent_turns", 1, Integer.MAX_VALUE, dCtx),
                        reqString(dm, "category", dCtx),
                        reqSeverity(dm, "severity", dCtx)
                ));
            }
        }

        Set<String> known = events.keySet();
        if (known.size() > 62) {
            throw new IllegalArgumentException("FSM supports at most 62 milestone events (bitmask state)");
        }
        Set<String> refs = new TreeSet<>();
        for (PrecedenceCfg p : precedence) {
            refs.add(p.event());
            refs.addAll(p.requires());
        }
        for (ResetCfg r : resets) {
            refs.add(r.event());
            refs.addAll(r.clears());
        }
        for (DeadlineCfg d : deadlines) {
            refs.add(d.event());
        }
        List<String> unknown = new ArrayList<>();
        for (String ref : refs) {
            if (!known.contains(ref)) {
                unknown.add(ref);
            }
        }
        if (!unknown.isEmpty()) {
            throw new IllegalArgumentException("FSM references undeclared events: " + unknown);
        }

        return new FsmCfg(
                Collections.unmodifiableMap(events),
                List.copyOf(precedence),
                List.copyOf(resets),
                List.copyOf(deadlines)
        );
    }

    private static SemanticCfg parseSemantic(Map<String, Object> m) {
        String ctx = "semantic";
        checkAllowedKeys(m, Set.of("context_turns", "labels"), ctx);
        int contextTurns = reqIntRange(m, "context_turns", 1, 6, ctx);
        Map<String, Object> rawLabels = reqMap(m, "labels", ctx);
        Map<String, SemanticLabelCfg> labels = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : rawLabels.entrySet()) {
            String lCtx = "semantic.labels." + e.getKey();
            Map<String, Object> lm = asStringKeyMap(e.getValue(), lCtx);
            checkAllowedKeys(lm, Set.of("category", "severity", "speaker", "threshold"), lCtx);
            Double th = null;
            if (lm.get("threshold") != null) {
                th = reqDoubleRange(lm, "threshold", 0.0, 1.0, false, false, lCtx);
            }
            labels.put(e.getKey(), new SemanticLabelCfg(
                    reqString(lm, "category", lCtx),
                    reqSeverity(lm, "severity", lCtx),
                    reqSpeaker(lm, "speaker", lCtx),
                    th
            ));
        }
        return new SemanticCfg(contextTurns, Collections.unmodifiableMap(labels));
    }

    // --------------------------------------------------------- Trie & Regex

    private static final class TrieNode {
        final TreeMap<Character, TrieNode> children = new TreeMap<>();
        boolean terminal;
    }

    static String phraseTrieRegex(List<String> phrases) {
        TrieNode root = new TrieNode();
        for (String ph : phrases) {
            TrieNode node = root;
            for (int i = 0; i < ph.length(); i++) {
                char c = ph.charAt(i);
                node = node.children.computeIfAbsent(c, k -> new TrieNode());
            }
            node.terminal = true;
        }
        return emitTrie(root);
    }

    private static String emitTrie(TrieNode node) {
        if (node.children.isEmpty()) {
            return "";
        }
        List<String> branches = new ArrayList<>(node.children.size());
        for (Map.Entry<Character, TrieNode> e : node.children.entrySet()) {
            branches.add(escapeRegexChar(e.getKey()) + emitTrie(e.getValue()));
        }
        String body = branches.size() == 1 ? branches.get(0) : "(?:" + String.join("|", branches) + ")";
        return node.terminal ? "(?:" + body + ")?" : body;
    }

    private static String escapeRegex(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            sb.append(escapeRegexChar(s.charAt(i)));
        }
        return sb.toString();
    }

    private static String escapeRegexChar(char c) {
        return switch (c) {
            case '\\', '.', '+', '*', '?', '[', ']', '(', ')', '{', '}', '^', '$', '|', '-' -> "\\" + c;
            default -> String.valueOf(c);
        };
    }

    private static String normPhrase(String p) {
        return TextNormalizer.normalize(p).lex();
    }

    private static String joinEscapedNorm(List<String> terms) {
        return terms.stream()
                .map(PolicyCompiler::normPhrase)
                .filter(s -> !s.isEmpty())
                .sorted(Comparator.comparingInt(String::length).reversed().thenComparing(Comparator.naturalOrder()))
                .map(PolicyCompiler::escapeRegex)
                .reduce((a, b) -> a + "|" + b)
                .orElse("");
    }

    private static Pattern alternation(List<String> terms) {
        if (terms == null || terms.isEmpty()) {
            return null;
        }
        String joined = joinEscapedNorm(terms);
        if (joined.isEmpty()) {
            return null;
        }
        return Pattern.compile("\\b(?:" + joined + ")\\b");
    }

    private static String sha256Hex(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // --------------------------------------------------------- Strict YAML extractors

    private static void checkAllowedKeys(Map<String, Object> m, Set<String> allowed, String ctx) {
        for (String k : m.keySet()) {
            if (!allowed.contains(k)) {
                throw new IllegalArgumentException(ctx + ": extra inputs are not permitted (" + k + ")");
            }
        }
    }

    private static Map<String, Object> asStringKeyMap(Object obj, String ctx) {
        if (!(obj instanceof Map<?, ?> raw)) {
            throw new IllegalArgumentException(ctx + " must be a mapping");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : raw.entrySet()) {
            if (!(e.getKey() instanceof String k)) {
                throw new IllegalArgumentException(ctx + " keys must be strings, got " + e.getKey());
            }
            out.put(k, e.getValue());
        }
        return out;
    }

    private static Map<String, Object> reqMap(Map<String, Object> m, String key, String ctx) {
        if (!m.containsKey(key) || m.get(key) == null) {
            throw new IllegalArgumentException(ctx + "." + key + " is required");
        }
        return asStringKeyMap(m.get(key), ctx + "." + key);
    }

    private static List<Object> reqList(Map<String, Object> m, String key, String ctx) {
        if (!m.containsKey(key) || !(m.get(key) instanceof List<?> raw)) {
            throw new IllegalArgumentException(ctx + "." + key + " must be a list");
        }
        return new ArrayList<>(raw);
    }

    private static String reqString(Map<String, Object> m, String key, String ctx) {
        Object v = m.get(key);
        if (!(v instanceof String s)) {
            throw new IllegalArgumentException(ctx + "." + key + " must be a string (got " + (v == null ? "null" : v.getClass().getSimpleName() + ":" + v) + ")");
        }
        return s;
    }

    private static List<String> reqStringList(Map<String, Object> m, String key, String ctx) {
        if (!m.containsKey(key)) {
            throw new IllegalArgumentException(ctx + "." + key + " is required");
        }
        return asStringList(m.get(key), ctx + "." + key);
    }

    private static List<String> optStringList(Map<String, Object> m, String key, String ctx) {
        if (!m.containsKey(key) || m.get(key) == null) {
            return List.of();
        }
        return asStringList(m.get(key), ctx + "." + key);
    }

    private static List<String> asStringList(Object obj, String ctx) {
        if (!(obj instanceof List<?> raw)) {
            throw new IllegalArgumentException(ctx + " must be a list");
        }
        List<String> out = new ArrayList<>(raw.size());
        for (int i = 0; i < raw.size(); i++) {
            Object item = raw.get(i);
            if (!(item instanceof String s)) {
                throw new IllegalArgumentException(ctx + "[" + i + "] must be a string (YAML boolean/number trap? got " + item + ")");
            }
            out.add(s);
        }
        return List.copyOf(out);
    }

    private static boolean reqBoolean(Map<String, Object> m, String key, String ctx) {
        Object v = m.get(key);
        if (!(v instanceof Boolean b)) {
            throw new IllegalArgumentException(ctx + "." + key + " must be a boolean");
        }
        return b;
    }

    private static int reqIntRange(Map<String, Object> m, String key, int min, int max, String ctx) {
        Object v = m.get(key);
        if (!(v instanceof Integer || v instanceof Long)) {
            throw new IllegalArgumentException(ctx + "." + key + " must be an integer");
        }
        long lv = ((Number) v).longValue();
        if (lv < min || lv > max) {
            throw new IllegalArgumentException(ctx + "." + key + " must be in [" + min + ", " + max + "]");
        }
        return (int) lv;
    }

    private static double reqDoubleRange(Map<String, Object> m, String key, double min, double max, boolean incMin, boolean incMax, String ctx) {
        Object v = m.get(key);
        if (!(v instanceof Number n)) {
            throw new IllegalArgumentException(ctx + "." + key + " must be a number");
        }
        double d = n.doubleValue();
        boolean okMin = incMin ? d >= min : d > min;
        boolean okMax = incMax ? d <= max : d < max;
        if (Double.isNaN(d) || !okMin || !okMax) {
            throw new IllegalArgumentException(ctx + "." + key + " out of range");
        }
        return d;
    }

    private static String reqSeverity(Map<String, Object> m, String key, String ctx) {
        String s = reqString(m, key, ctx);
        if (!VALID_SEVERITIES.contains(s)) {
            throw new IllegalArgumentException(ctx + "." + key + " invalid severity: " + s);
        }
        return s;
    }

    private static String reqSpeaker(Map<String, Object> m, String key, String ctx) {
        String s = reqString(m, key, ctx);
        if (!VALID_SPEAKERS.contains(s)) {
            throw new IllegalArgumentException(ctx + "." + key + " invalid speaker: " + s);
        }
        return s;
    }
}
