package com.yubi.auditor.engine;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Adversarial-robust text canonicalisation for ASR transcripts.
 *
 * Every detector runs on the views produced here instead of raw text, so an
 * obfuscation defeated once is defeated for every rule.
 */
public final class TextNormalizer {

    public record NormalizedText(String lex, String digits, List<String> tokens) {
        public NormalizedText {
            tokens = tokens == null ? List.of() : List.copyOf(tokens);
        }
    }

    private static final Pattern INVISIBLE = Pattern.compile(
            "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff]"
    );

    private static final Map<Integer, String> CONFUSABLES = Map.ofEntries(
            // Cyrillic
            Map.entry(0x0430, "a"), Map.entry(0x0432, "b"), Map.entry(0x0435, "e"), Map.entry(0x0451, "e"),
            Map.entry(0x043a, "k"), Map.entry(0x043c, "m"), Map.entry(0x043d, "h"), Map.entry(0x043e, "o"),
            Map.entry(0x0440, "p"), Map.entry(0x0441, "c"), Map.entry(0x0442, "t"), Map.entry(0x0443, "y"),
            Map.entry(0x0445, "x"), Map.entry(0x0455, "s"), Map.entry(0x0456, "i"), Map.entry(0x0457, "i"),
            Map.entry(0x0458, "j"), Map.entry(0x0501, "d"), Map.entry(0x051b, "q"), Map.entry(0x051d, "w"),
            Map.entry(0x04bb, "h"), Map.entry(0x04cf, "l"), Map.entry(0x0261, "g"),
            Map.entry(0x0410, "a"), Map.entry(0x0412, "b"), Map.entry(0x0415, "e"), Map.entry(0x041a, "k"),
            Map.entry(0x041c, "m"), Map.entry(0x041d, "h"), Map.entry(0x041e, "o"), Map.entry(0x0420, "p"),
            Map.entry(0x0421, "c"), Map.entry(0x0422, "t"), Map.entry(0x0423, "y"), Map.entry(0x0425, "x"),
            Map.entry(0x0405, "s"), Map.entry(0x0406, "i"), Map.entry(0x0408, "j"),
            // Greek
            Map.entry(0x03b1, "a"), Map.entry(0x03b2, "b"), Map.entry(0x03b5, "e"), Map.entry(0x03b9, "i"),
            Map.entry(0x03ba, "k"), Map.entry(0x03bf, "o"), Map.entry(0x03c1, "p"), Map.entry(0x03c4, "t"),
            Map.entry(0x03c5, "u"), Map.entry(0x03c7, "x"), Map.entry(0x03bd, "v"),
            Map.entry(0x0391, "a"), Map.entry(0x0392, "b"), Map.entry(0x0395, "e"), Map.entry(0x0396, "z"),
            Map.entry(0x0397, "h"), Map.entry(0x0399, "i"), Map.entry(0x039a, "k"), Map.entry(0x039c, "m"),
            Map.entry(0x039d, "n"), Map.entry(0x039f, "o"), Map.entry(0x03a1, "p"), Map.entry(0x03a4, "t"),
            Map.entry(0x03a5, "y"), Map.entry(0x03a7, "x"),
            // Latin look-alikes / IPA
            Map.entry(0x0131, "i"), Map.entry(0x0237, "j"), Map.entry(0x0142, "l"), Map.entry(0x00f8, "o"),
            Map.entry(0x0111, "d"), Map.entry(0x00df, "ss"), Map.entry(0x1e9e, "ss"),
            Map.entry(0x00e6, "ae"), Map.entry(0x0153, "oe")
    );

    private static final Pattern LEET_SYMBOLS_IN_WORD = Pattern.compile(
            "(?<=[a-z])[@$!|\u20ac](?=[a-z])|(?<![a-z0-9])[@$](?=[a-z])"
    );
    private static final Pattern PAN_SHAPE = Pattern.compile("^[a-z]{5}\\d{4}[a-z]$");
    private static final Pattern HAS_ALPHA = Pattern.compile("[a-z]");
    private static final Pattern HAS_DIGIT = Pattern.compile("\\d");
    private static final Pattern AMOUNT_AFFIX = Pattern.compile(
            "^(?:([a-z]{1,3})(\\d{3,}(?:\\.\\d+)?)|(\\d{3,}(?:\\.\\d+)?)([a-z]{1,3}))$"
    );

    private static final Pattern APOSTROPHES = Pattern.compile("['\u2018\u2019\u02bc`\u00b4]");
    private static final Pattern NON_DECIMAL_DOT = Pattern.compile("(?<!\\d)\\.|\\.(?!\\d)");
    private static final Pattern NON_WORD = Pattern.compile("[^a-z0-9.\\s]+");
    private static final Pattern DIGIT_SEP = Pattern.compile("(?<=\\d)[ .](?=\\d)");

    private static final Set<String> FILLERS = Set.of(
            "um", "umm", "uh", "uhh", "uhm", "erm", "er", "hmm", "hm", "ah", "eh", "mm"
    );

    private static final Map<String, Integer> UNITS = Map.ofEntries(
            Map.entry("zero", 0), Map.entry("one", 1), Map.entry("two", 2), Map.entry("three", 3),
            Map.entry("four", 4), Map.entry("five", 5), Map.entry("six", 6), Map.entry("seven", 7),
            Map.entry("eight", 8), Map.entry("nine", 9), Map.entry("ten", 10), Map.entry("eleven", 11),
            Map.entry("twelve", 12), Map.entry("thirteen", 13), Map.entry("fourteen", 14), Map.entry("fifteen", 15),
            Map.entry("sixteen", 16), Map.entry("seventeen", 17), Map.entry("eighteen", 18), Map.entry("nineteen", 19)
    );

    private static final Map<String, Integer> TENS = Map.of(
            "twenty", 20, "thirty", 30, "forty", 40, "fifty", 50,
            "sixty", 60, "seventy", 70, "eighty", 80, "ninety", 90
    );

    private static final Map<String, Integer> SCALES = Map.of(
            "hundred", 100, "thousand", 1_000, "lakh", 100_000, "lakhs", 100_000,
            "million", 1_000_000, "crore", 10_000_000
    );

    private static final Map<String, Integer> REPEATERS = Map.of("double", 2, "triple", 3);

    private static final Pattern REDACT_DIGITS = Pattern.compile("\\d(?:[\\s.\\-]*\\d){2,}");
    private static final Pattern REDACT_PAN = Pattern.compile("\\b[a-z]{5}\\s?\\d{4}\\s?[a-z]\\b", Pattern.CASE_INSENSITIVE);
    private static final int MAX_EVIDENCE = 160;

    // 64-stripe bounded LRU cache (65,536 total entries) for low-contention thread safety.
    private static final int STRIPES = 64;
    private static final int STRIPE_CAP = 1024;
    @SuppressWarnings("unchecked")
    private static final Map<String, NormalizedText>[] CACHE = new Map[STRIPES];

    static {
        for (int i = 0; i < STRIPES; i++) {
            CACHE[i] = new LinkedHashMap<>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, NormalizedText> eldest) {
                    return size() > STRIPE_CAP;
                }
            };
        }
    }

    private TextNormalizer() {
    }

    public static List<String> splitWhitespace(String s) {
        if (s == null || s.isEmpty()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        int n = s.length();
        int i = 0;
        while (i < n) {
            while (i < n && Character.isWhitespace(s.charAt(i))) {
                i++;
            }
            if (i >= n) {
                break;
            }
            int j = i + 1;
            while (j < n && !Character.isWhitespace(s.charAt(j))) {
                j++;
            }
            out.add(s.substring(i, j));
            i = j;
        }
        return out;
    }

    public static List<String> tailTokens(String s, int n) {
        if (n <= 0 || s == null || s.isEmpty()) {
            return List.of();
        }
        List<String> all = splitWhitespace(s);
        if (all.size() <= n) {
            return all;
        }
        return all.subList(all.size() - n, all.size());
    }

    public static List<String> headTokens(String s, int n) {
        if (n <= 0 || s == null || s.isEmpty()) {
            return List.of();
        }
        List<String> all = splitWhitespace(s);
        if (all.size() <= n) {
            return all;
        }
        return all.subList(0, n);
    }

    public static NormalizedText normalize(String text) {
        String input = text == null ? "" : text;
        if (input.length() <= 2048) {
            int stripe = (input.hashCode() & 0x7fffffff) % STRIPES;
            Map<String, NormalizedText> map = CACHE[stripe];
            synchronized (map) {
                NormalizedText cached = map.get(input);
                if (cached != null) {
                    return cached;
                }
            }
            NormalizedText computed = computeNormalize(input);
            synchronized (map) {
                map.putIfAbsent(input, computed);
            }
            return computed;
        }
        return computeNormalize(input);
    }

    private static NormalizedText computeNormalize(String text) {
        String s = foldChars(text);
        s = APOSTROPHES.matcher(s).replaceAll("");
        s = replaceLeetSymbolsInWord(s);
        s = s.replace("%", " percent ").replace("&", " and ");
        s = NON_DECIMAL_DOT.matcher(s).replaceAll(" ");
        s = NON_WORD.matcher(s).replaceAll(" ");

        List<String> rawTokens = splitWhitespace(s);
        List<String> tokens = new ArrayList<>(rawTokens.size());
        for (String t : rawTokens) {
            if (!FILLERS.contains(t)) {
                tokens.add(t);
            }
        }
        tokens = joinCompounds(tokens);
        tokens = joinLetterSpacing(tokens);

        List<String> leetFolded = new ArrayList<>(tokens.size());
        for (String t : tokens) {
            foldLeet(t, leetFolded);
        }
        tokens = wordsToDigits(leetFolded);

        String lex = String.join(" ", tokens);
        String digits = DIGIT_SEP.matcher(lex).replaceAll("");
        return new NormalizedText(lex, digits, tokens);
    }

    private static String foldChars(String text) {
        String s = Normalizer.normalize(text, Normalizer.Form.NFKC);
        s = INVISIBLE.matcher(s).replaceAll("");
        StringBuilder sb = new StringBuilder(s.length());
        boolean allAscii = true;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            String mapped = CONFUSABLES.get(cp);
            if (mapped != null) {
                sb.append(mapped);
            } else {
                sb.appendCodePoint(cp);
                if (cp > 0x7f) {
                    allAscii = false;
                }
            }
        }
        String out = sb.toString();
        if (!allAscii) {
            String decomposed = Normalizer.normalize(out, Normalizer.Form.NFKD);
            StringBuilder stripped = new StringBuilder(decomposed.length());
            for (int i = 0; i < decomposed.length(); ) {
                int cp = decomposed.codePointAt(i);
                i += Character.charCount(cp);
                if (Character.getType(cp) != Character.NON_SPACING_MARK) {
                    stripped.appendCodePoint(cp);
                }
            }
            out = stripped.toString();
        }
        return out.toLowerCase(Locale.ROOT);
    }

    private static String replaceLeetSymbolsInWord(String s) {
        Matcher m = LEET_SYMBOLS_IN_WORD.matcher(s);
        if (!m.find()) {
            return s;
        }
        StringBuilder sb = new StringBuilder(s.length());
        do {
            char ch = m.group(0).charAt(0);
            String rep = switch (ch) {
                case '@' -> "a";
                case '$' -> "s";
                case '!' -> "i";
                case '|' -> "l";
                case '\u20ac' -> "e";
                default -> m.group(0);
            };
            m.appendReplacement(sb, rep);
        } while (m.find());
        m.appendTail(sb);
        return sb.toString();
    }

    private static String translateLeet(String tok) {
        StringBuilder sb = new StringBuilder(tok.length());
        for (int i = 0; i < tok.length(); i++) {
            char c = tok.charAt(i);
            sb.append(switch (c) {
                case '0' -> 'o';
                case '1' -> 'i';
                case '3' -> 'e';
                case '4' -> 'a';
                case '5' -> 's';
                case '7' -> 't';
                case '8' -> 'b';
                case '9' -> 'g';
                default -> c;
            });
        }
        return sb.toString();
    }

    private static void foldLeet(String tok, List<String> out) {
        if (!(HAS_ALPHA.matcher(tok).find() && HAS_DIGIT.matcher(tok).find()) || PAN_SHAPE.matcher(tok).matches()) {
            out.add(tok);
            return;
        }
        Matcher m = AMOUNT_AFFIX.matcher(tok);
        if (m.matches()) {
            for (int g = 1; g <= 4; g++) {
                String grp = m.group(g);
                if (grp != null && !grp.isEmpty()) {
                    out.add(grp);
                }
            }
            return;
        }
        out.add(translateLeet(tok));
    }

    private static List<String> joinLetterSpacing(List<String> tokens) {
        List<String> out = new ArrayList<>(tokens.size());
        int n = tokens.size();
        int i = 0;
        while (i < n) {
            if (tokens.get(i).length() == 1) {
                int j = i;
                while (j < n && tokens.get(j).length() == 1) {
                    j++;
                }
                int len = j - i;
                int letters = 0;
                for (int k = i; k < j; k++) {
                    char c = tokens.get(k).charAt(0);
                    if (c >= 'a' && c <= 'z') {
                        letters++;
                    }
                }
                if (len >= 3 && letters * 5 >= len * 3) {
                    StringBuilder joinedSb = new StringBuilder(len);
                    for (int k = i; k < j; k++) {
                        joinedSb.append(tokens.get(k));
                    }
                    String joined = joinedSb.toString();
                    out.add(PAN_SHAPE.matcher(joined).matches() ? joined : translateLeet(joined));
                } else {
                    for (int k = i; k < j; k++) {
                        out.add(tokens.get(k));
                    }
                }
                i = j;
            } else {
                out.add(tokens.get(i));
                i++;
            }
        }
        return out;
    }

    private static List<String> joinCompounds(List<String> tokens) {
        List<String> out = new ArrayList<>(tokens.size());
        int i = 0;
        while (i < tokens.size()) {
            if (i + 1 < tokens.size() && "per".equals(tokens.get(i)) && "cent".equals(tokens.get(i + 1))) {
                out.add("percent");
                i += 2;
                continue;
            }
            out.add(tokens.get(i));
            i++;
        }
        return out;
    }

    private static boolean isNumberWord(String t) {
        return UNITS.containsKey(t) || TENS.containsKey(t) || SCALES.containsKey(t);
    }

    private static boolean isDigitWord(String t) {
        Integer v = UNITS.get(t);
        return v != null && v <= 9;
    }

    private static List<String> convertRun(List<String> run) {
        boolean allDigitDictation = true;
        for (String t : run) {
            if ("point".equals(t) || !(isDigitWord(t) || REPEATERS.containsKey(t) || "oh".equals(t) || "o".equals(t))) {
                allDigitDictation = false;
                break;
            }
        }
        if (allDigitDictation) {
            StringBuilder digits = new StringBuilder();
            int repeat = 1;
            for (String t : run) {
                Integer rep = REPEATERS.get(t);
                if (rep != null) {
                    repeat = rep;
                    continue;
                }
                String d = ("oh".equals(t) || "o".equals(t)) ? "0" : String.valueOf(UNITS.get(t));
                for (int r = 0; r < repeat; r++) {
                    digits.append(d);
                }
                repeat = 1;
            }
            return digits.isEmpty() ? List.of() : List.of(digits.toString());
        }

        List<String> out = new ArrayList<>();
        long total = 0;
        long current = 0;
        boolean have = false;
        String lastKind = "";
        int i = 0;
        while (i < run.size()) {
            String t = run.get(i);
            if ("point".equals(t)) {
                StringBuilder frac = new StringBuilder();
                int k = i + 1;
                while (k < run.size() && isDigitWord(run.get(k))) {
                    frac.append(UNITS.get(run.get(k)));
                    k++;
                }
                if (!frac.isEmpty() && have) {
                    out.add((total + current) + "." + frac);
                    total = 0;
                    current = 0;
                    have = false;
                    lastKind = "";
                } else {
                    if (have) {
                        out.add(String.valueOf(total + current));
                    }
                    total = 0;
                    current = 0;
                    have = false;
                    lastKind = "";
                    out.add("point");
                }
                i = k;
                continue;
            }
            Integer unitVal = UNITS.get(t);
            if (unitVal != null) {
                if ("unit".equals(lastKind)) {
                    if (have) {
                        out.add(String.valueOf(total + current));
                    }
                    total = 0;
                    current = 0;
                    have = false;
                }
                current += unitVal;
                have = true;
                lastKind = "unit";
            } else {
                Integer tensVal = TENS.get(t);
                if (tensVal != null) {
                    if ("unit".equals(lastKind) || "tens".equals(lastKind)) {
                        if (have) {
                            out.add(String.valueOf(total + current));
                        }
                        total = 0;
                        current = 0;
                        have = false;
                    }
                    current += tensVal;
                    have = true;
                    lastKind = "tens";
                } else {
                    Integer scaleVal = SCALES.get(t);
                    if (scaleVal != null) {
                        if (scaleVal == 100) {
                            current = (current == 0 ? 1 : current) * 100L;
                        } else {
                            total += (current == 0 ? 1 : current) * scaleVal;
                            current = 0;
                        }
                        have = true;
                        lastKind = "scale";
                    } else if (REPEATERS.containsKey(t) || "oh".equals(t) || "o".equals(t)) {
                        if (have) {
                            out.add(String.valueOf(total + current));
                        }
                        total = 0;
                        current = 0;
                        have = false;
                        lastKind = "";
                        out.add(t);
                    }
                }
            }
            i++;
        }
        if (have) {
            out.add(String.valueOf(total + current));
        }
        return out;
    }

    private static List<String> wordsToDigits(List<String> tokens) {
        List<String> out = new ArrayList<>(tokens.size());
        int n = tokens.size();
        int i = 0;
        while (i < n) {
            String t = tokens.get(i);
            if (isNumberWord(t) || (REPEATERS.containsKey(t) && i + 1 < n && isDigitWord(tokens.get(i + 1)))) {
                int j = i;
                List<String> run = new ArrayList<>();
                while (j < n) {
                    String tj = tokens.get(j);
                    if (isNumberWord(tj) || REPEATERS.containsKey(tj)) {
                        run.add(tj);
                    } else if (("point".equals(tj) || "oh".equals(tj) || "o".equals(tj) || "and".equals(tj))
                            && j + 1 < n && isNumberWord(tokens.get(j + 1))) {
                        if (!"and".equals(tj)) {
                            run.add(tj);
                        }
                    } else {
                        break;
                    }
                    j++;
                }
                out.addAll(convertRun(run));
                i = j;
            } else {
                out.add(t);
                i++;
            }
        }
        return out;
    }

    public static String redact(String text) {
        if (text == null) {
            return "";
        }
        String s = REDACT_PAN.matcher(text).replaceAll("[PAN]");
        s = REDACT_DIGITS.matcher(s).replaceAll("[NUM]");
        if (s.length() > MAX_EVIDENCE) {
            int cut = MAX_EVIDENCE - 1;
            if (cut > 0 && Character.isHighSurrogate(s.charAt(cut - 1))) {
                cut--;
            }
            s = s.substring(0, cut) + "\u2026";
        }
        return s;
    }
}
