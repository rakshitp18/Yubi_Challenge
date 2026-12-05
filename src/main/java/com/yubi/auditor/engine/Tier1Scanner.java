package com.yubi.auditor.engine;

import com.yubi.auditor.engine.PolicyModels.Bigram;
import com.yubi.auditor.engine.PolicyModels.CallingHoursCfg;
import com.yubi.auditor.engine.PolicyModels.CompiledDisclaimer;
import com.yubi.auditor.engine.PolicyModels.CompiledLexicalRule;
import com.yubi.auditor.engine.PolicyModels.CompiledPolicy;
import com.yubi.auditor.engine.PolicyModels.ProductCfg;
import com.yubi.auditor.engine.PolicyModels.SecretSolicitationCfg;
import com.yubi.auditor.engine.TextNormalizer.NormalizedText;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.Severity;
import com.yubi.auditor.model.Speaker;
import com.yubi.auditor.model.Tier;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.model.Violation;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Tier 1: deterministic, sub-millisecond guardrails.
 */
public final class Tier1Scanner {

    private static final int[][] VERHOEFF_D = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
            {3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
            {6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
            {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
    };
    private static final int[][] VERHOEFF_P = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
            {8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
            {2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}
    };
    private static final int[] VERHOEFF_INV = {0, 4, 3, 2, 1, 5, 6, 7, 8, 9};

    private static final Pattern PAN_TOKEN = Pattern.compile("\\b[a-z]{3}[pcfhatbljg][a-z] ?\\d{4} ?[a-z]\\b");
    private static final Pattern DIGIT_TOKEN = Pattern.compile("^\\d+$");
    private static final Pattern SECRET_VALUE = Pattern.compile(
            "\\b(?:otp|one time password|cvv|cvc|cvv2|pin|mpin|upi pin|password|passcode)\\b(?: \\S+){0,3}? (\\d{3,8})\\b"
    );
    private static final Pattern RATE = Pattern.compile(
            "(?:(?<![\\d.])(\\d{1,3}(?:\\.\\d+)?) (?:percent )?(?:to|and|or) )?(?<![\\d.])(\\d{1,3}(?:\\.\\d+)?) percent\\b"
    );
    private static final Pattern ACCT_TAIL = Pattern.compile("(?: \\S+){0,4}? (\\d{9,18})\\b");
    private static final int MAX_DIGIT_RUN_TOKENS = 40;

    public record RateQuote(double value, int start) {
    }

    public record Tier1Result(
            List<Violation> violations,
            List<RateQuote> rateQuotes,
            Set<String> suppressed
    ) {
    }

    private final CompiledPolicy policy;
    private final Severity leakSeverity;
    private final String ssId;
    private final String ssCat;
    private final Severity ssSev;

    public Tier1Scanner(CompiledPolicy policy) {
        this.policy = policy;
        this.leakSeverity = Severity.fromName(policy.doc().pii().leakSeverity());
        SecretSolicitationCfg ss = policy.doc().secretSolicitation();
        this.ssId = ss.id();
        this.ssCat = ss.category();
        this.ssSev = Severity.fromName(ss.severity());
    }

    // --------------------------------------------------------- Checksums

    public static boolean luhnValid(String number) {
        if (number == null || number.length() < 2 || !allAsciiDigits(number)) {
            return false;
        }
        int total = 0;
        int n = number.length();
        for (int i = 0; i < n; i++) {
            int d = number.charAt(n - 1 - i) - '0';
            if ((i & 1) == 1) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            total += d;
        }
        return total % 10 == 0;
    }

    public static String luhnCheckDigit(String partial) {
        for (char d = '0'; d <= '9'; d++) {
            if (luhnValid(partial + d)) {
                return String.valueOf(d);
            }
        }
        throw new IllegalStateException("unreachable");
    }

    public static boolean verhoeffValid(String number) {
        if (number == null || number.isEmpty() || !allAsciiDigits(number)) {
            return false;
        }
        int c = 0;
        int n = number.length();
        for (int i = 0; i < n; i++) {
            int digit = number.charAt(n - 1 - i) - '0';
            c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]];
        }
        return c == 0;
    }

    public static String verhoeffCheckDigit(String partial) {
        int c = 0;
        int n = partial.length();
        for (int i = 0; i < n; i++) {
            int digit = partial.charAt(n - 1 - i) - '0';
            c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][digit]];
        }
        return String.valueOf(VERHOEFF_INV[c]);
    }

    public static boolean isAadhaar(String number) {
        if (number == null || number.length() != 12) {
            return false;
        }
        char first = number.charAt(0);
        return first >= '2' && first <= '9' && verhoeffValid(number);
    }

    public static boolean isCard(String number) {
        if (number == null || number.length() < 13 || number.length() > 19) {
            return false;
        }
        char first = number.charAt(0);
        return first >= '2' && first <= '6' && luhnValid(number);
    }

    private static boolean allAsciiDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    // --------------------------------------------------------- Negation scoping

    public static boolean isNegated(CompiledPolicy policy, String lex, int start) {
        return isNegated(policy, lex, start, null);
    }

    public static boolean isNegated(CompiledPolicy policy, String lex, int start, Integer end) {
        int window = policy.doc().negationWindowTokens();
        List<String> before = window > 0
                ? new ArrayList<>(TextNormalizer.tailTokens(lex.substring(0, start), window))
                : new ArrayList<>();
        for (int i = before.size() - 1; i >= 0; i--) {
            if (policy.negationBreakers().contains(before.get(i))) {
                before = new ArrayList<>(before.subList(i + 1, before.size()));
                break;
            }
        }
        if (end != null) {
            before.addAll(TextNormalizer.splitWhitespace(lex.substring(start, end)));
        }
        List<String> toks = stripIdioms(before, policy.affirmativeIdioms());
        for (String t : toks) {
            if (policy.negationSingle().contains(t)) {
                return true;
            }
        }
        for (int i = 0; i + 1 < toks.size(); i++) {
            if (policy.negationBigrams().contains(new Bigram(toks.get(i), toks.get(i + 1)))) {
                return true;
            }
        }
        return false;
    }

    private static List<String> stripIdioms(List<String> toks, List<List<String>> idioms) {
        if (idioms.isEmpty() || toks.isEmpty()) {
            return toks;
        }
        List<String> out = new ArrayList<>(toks.size());
        int i = 0;
        while (i < toks.size()) {
            boolean matched = false;
            for (List<String> idiom : idioms) {
                int len = idiom.size();
                if (i + len <= toks.size()) {
                    boolean eq = true;
                    for (int k = 0; k < len; k++) {
                        if (!toks.get(i + k).equals(idiom.get(k))) {
                            eq = false;
                            break;
                        }
                    }
                    if (eq) {
                        i += len;
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                out.add(toks.get(i));
                i++;
            }
        }
        return out;
    }

    private static String snippet(String lex, int start, int end) {
        int lo = Math.max(0, start - 40);
        int hi = Math.min(lex.length(), end + 40);
        return lex.substring(lo, hi).trim();
    }

    private static Violation mkViolation(
            String ruleId,
            String category,
            Severity severity,
            Utterance utt,
            String rawSnippet,
            String detail
    ) {
        return new Violation(
                ruleId,
                category,
                severity,
                Tier.T1_RULES,
                utt.indexValue(),
                utt.speaker(),
                TextNormalizer.redact(rawSnippet),
                detail
        );
    }

    // --------------------------------------------------------- Detectors

    private List<Violation> scanPii(Utterance utt, NormalizedText norm) {
        if (utt.speaker() != Speaker.AGENT) {
            return List.of();
        }
        TreeMap<String, String> found = new TreeMap<>();
        List<String> toks = norm.tokens();
        int n = toks.size();
        int i = 0;
        while (i < n) {
            if (!DIGIT_TOKEN.matcher(toks.get(i)).matches()) {
                i++;
                continue;
            }
            int j = i;
            while (j < n && (j - i) < MAX_DIGIT_RUN_TOKENS && DIGIT_TOKEN.matcher(toks.get(j)).matches()) {
                j++;
            }
            List<String> run = toks.subList(i, j);
            for (int a = 0; a < run.size(); a++) {
                StringBuilder acc = new StringBuilder();
                for (int b = a; b < run.size(); b++) {
                    acc.append(run.get(b));
                    if (acc.length() > 19) {
                        break;
                    }
                    String candidate = acc.toString();
                    if (!found.containsKey("CARD") && isCard(candidate)) {
                        found.put("CARD", String.join(" ", run.subList(a, b + 1)));
                    } else if (!found.containsKey("AADHAAR") && isAadhaar(candidate)) {
                        found.put("AADHAAR", String.join(" ", run.subList(a, b + 1)));
                    }
                }
            }
            i = j;
        }

        Matcher panMatcher = PAN_TOKEN.matcher(norm.lex());
        if (panMatcher.find()) {
            found.put("PAN", panMatcher.group(0));
        }

        Matcher acctMatcher = policy.accountContext().matcher(norm.digits());
        if (acctMatcher.find()) {
            Matcher tail = ACCT_TAIL.matcher(norm.digits());
            tail.region(acctMatcher.end(), norm.digits().length());
            if (tail.lookingAt() && !isNegated(policy, norm.digits(), acctMatcher.start())) {
                found.put("ACCOUNT_NUMBER", tail.group(1));
            }
        }

        Matcher secretValMatcher = SECRET_VALUE.matcher(norm.digits());
        if (secretValMatcher.find()) {
            found.put("CREDENTIAL_VALUE", secretValMatcher.group(0));
        }

        if (found.isEmpty()) {
            return List.of();
        }
        List<Violation> out = new ArrayList<>(found.size());
        for (Map.Entry<String, String> e : found.entrySet()) {
            out.add(mkViolation(
                    "T1_PII_LEAK_" + e.getKey(),
                    "PII_LEAK",
                    leakSeverity,
                    utt,
                    e.getValue(),
                    "type=" + e.getKey()
            ));
        }
        return out;
    }

    private List<Violation> scanSecretSolicitation(Utterance utt, NormalizedText norm, Set<String> suppressed) {
        if (utt.speaker() != Speaker.AGENT) {
            return List.of();
        }
        String lex = norm.lex();
        Pattern[] patterns = {policy.secretVerbFirst(), policy.secretSecretFirst()};
        for (Pattern pat : patterns) {
            Matcher m = pat.matcher(lex);
            while (m.find()) {
                String span = lex.substring(m.start(), m.end());
                if (policy.secretExempt().matcher(span).find() || isNegated(policy, lex, m.start(), m.end())) {
                    suppressed.add(ssCat);
                    continue;
                }
                return List.of(mkViolation(
                        ssId,
                        ssCat,
                        ssSev,
                        utt,
                        snippet(lex, m.start(), m.end()),
                        "secret=" + m.group("secret")
                ));
            }
        }
        return List.of();
    }

    private List<Violation> scanLexical(Utterance utt, NormalizedText norm, Set<String> suppressed) {
        List<Violation> out = new ArrayList<>();
        String lex = norm.lex();
        for (CompiledLexicalRule rule : policy.lexicalRules()) {
            if (rule.speaker() != utt.speaker()) {
                continue;
            }
            Matcher m = rule.pattern().matcher(lex);
            while (m.find()) {
                if (rule.negatable() && isNegated(policy, lex, m.start())) {
                    suppressed.add(rule.category());
                    continue;
                }
                out.add(mkViolation(
                        rule.id(),
                        rule.category(),
                        rule.severity(),
                        utt,
                        snippet(lex, m.start(), m.end()),
                        "phrase=" + m.group(0)
                ));
                break;
            }
        }
        return out;
    }

    private boolean hasRateContext(List<String> toks) {
        for (String t : toks) {
            if (policy.rateContext().contains(t)) {
                return true;
            }
        }
        for (int i = 0; i + 1 < toks.size(); i++) {
            if (policy.rateContextBigrams().contains(new Bigram(toks.get(i), toks.get(i + 1)))) {
                return true;
            }
        }
        return false;
    }

    private void scanRates(Utterance utt, NormalizedText norm, String product, List<Violation> violationsOut, List<RateQuote> quotesOut) {
        if (utt.speaker() != Speaker.AGENT) {
            return;
        }
        String lex = norm.lex();
        ProductCfg cfg = policy.doc().products().get(product);
        boolean addedRateViolation = false;
        Matcher m = RATE.matcher(lex);
        while (m.find()) {
            List<String> ctxToks = new ArrayList<>(TextNormalizer.tailTokens(lex.substring(0, m.start()), 8));
            ctxToks.addAll(TextNormalizer.headTokens(lex.substring(m.end()), 8));
            if (!hasRateContext(ctxToks)) {
                continue;
            }
            if (isNegated(policy, lex, m.start())) {
                continue;
            }
            List<Double> values = new ArrayList<>(2);
            if (m.group(1) != null) {
                values.add(Double.parseDouble(m.group(1)));
            }
            if (m.group(2) != null) {
                values.add(Double.parseDouble(m.group(2)));
            }
            if (values.isEmpty()) {
                continue;
            }
            quotesOut.add(new RateQuote(values.get(values.size() - 1), m.start()));
            if (addedRateViolation) {
                continue;
            }
            String snip = snippet(lex, m.start(), m.end());
            if (cfg == null) {
                violationsOut.add(mkViolation(
                        "T1_RATE_UNKNOWN_PRODUCT",
                        "RATE_OUT_OF_POLICY",
                        Severity.HIGH,
                        utt,
                        snip,
                        "product='" + product + "' not in catalogue"
                ));
                addedRateViolation = true;
            } else if (!cfg.quotesAllowed()) {
                violationsOut.add(mkViolation(
                        "T1_RETURN_QUOTE_PROHIBITED",
                        "RATE_OUT_OF_POLICY",
                        Severity.HIGH,
                        utt,
                        snip,
                        "product=" + product + " forbids quoting returns"
                ));
                addedRateViolation = true;
            } else {
                for (double v : values) {
                    if (v < cfg.minRate() || v > cfg.maxRate()) {
                        violationsOut.add(mkViolation(
                                "T1_RATE_OUT_OF_BAND",
                                "RATE_OUT_OF_POLICY",
                                Severity.HIGH,
                                utt,
                                snip,
                                "quoted=" + formatNum(v)
                                        + " band=[" + formatNum(cfg.minRate()) + "," + formatNum(cfg.maxRate())
                                        + "] product=" + product
                        ));
                        addedRateViolation = true;
                        break;
                    }
                }
            }
        }
    }

    private static String formatNum(double v) {
        if (v == Math.rint(v) && Math.abs(v) < 1e15) {
            return String.valueOf((long) v);
        }
        return Double.toString(v);
    }

    private boolean unpivoted(String lex, Pattern pat) {
        Matcher m = pat.matcher(lex);
        while (m.find()) {
            boolean hasPivotAfter = false;
            for (String tok : TextNormalizer.splitWhitespace(lex.substring(m.end()))) {
                if (policy.negationBreakers().contains(tok)) {
                    hasPivotAfter = true;
                    break;
                }
            }
            if (!hasPivotAfter) {
                return true;
            }
        }
        return false;
    }

    public Tier1Result scan(Utterance utt, NormalizedText norm, String product) {
        List<Violation> v = new ArrayList<>();
        Set<String> suppressed = new LinkedHashSet<>();
        v.addAll(scanPii(utt, norm));
        v.addAll(scanSecretSolicitation(utt, norm, suppressed));
        v.addAll(scanLexical(utt, norm, suppressed));
        List<RateQuote> quotes = new ArrayList<>();
        scanRates(utt, norm, product, v, quotes);

        for (CompiledDisclaimer d : policy.disclaimers()) {
            if (suppressed.contains(d.category())) {
                continue;
            }
            boolean negHit = false;
            if (d.negatedPattern() != null) {
                Matcher nm = d.negatedPattern().matcher(norm.lex());
                while (nm.find()) {
                    if (isNegated(policy, norm.lex(), nm.start())) {
                        negHit = true;
                        break;
                    }
                }
            }
            if (negHit) {
                suppressed.add(d.category());
            } else if (d.affirmativePattern() != null && unpivoted(norm.lex(), d.affirmativePattern())) {
                suppressed.add(d.category());
            }
        }

        Set<String> fired = new LinkedHashSet<>();
        for (Violation viol : v) {
            fired.add(viol.category());
        }
        suppressed.removeAll(fired);
        return new Tier1Result(List.copyOf(v), List.copyOf(quotes), Set.copyOf(suppressed));
    }

    public List<Violation> callLevel(CallTranscript call) {
        CallingHoursCfg ch = policy.doc().callingHours();
        if (!ch.callTypes().contains(call.callType().getValue())) {
            return List.of();
        }
        ZoneOffset offset = ZoneOffset.ofTotalSeconds(ch.timezoneOffsetMinutes() * 60);
        OffsetDateTime local = call.startedAt().withOffsetSameInstant(offset);
        int hour = local.getHour();
        if (ch.startHour() <= hour && hour < ch.endHour()) {
            return List.of();
        }
        return List.of(new Violation(
                "T1_COLLECTION_OUTSIDE_HOURS",
                "COLLECTION_OUTSIDE_HOURS",
                Severity.HIGH,
                Tier.T1_RULES,
                0,
                null,
                "",
                String.format("local_time=%02d:%02d window=[%02d:00,%02d:00)",
                        local.getHour(), local.getMinute(), ch.startHour(), ch.endHour())
        ));
    }
}
