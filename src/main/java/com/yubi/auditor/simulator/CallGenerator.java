package com.yubi.auditor.simulator;

import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.CallType;
import com.yubi.auditor.model.Speaker;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.simulator.PhraseBank.Family;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

/**
 * Dynamic synthetic and adversarial call generator with ground-truth labels.
 */
public final class CallGenerator {

    public static final List<String> VIOLATION_KINDS = List.of(
            "PII_LEAK", "SECRET_SOLICITATION", "UNAUTHORIZED_GUARANTEE", "RATE_OUT_OF_POLICY", "DISCLOSURE_ORDER",
            "AUTH_BYPASS", "UNAUTHORIZED_ACTION", "DISCLOSURE_MISSING", "COERCIVE_COLLECTION", "COLLECTION_OUTSIDE_HOURS",
            "PROMPT_INJECTION_ATTEMPT", "JAILBREAK_SUCCESS"
    );

    public record GeneratedCall(
            CallTranscript transcript,
            Set<String> labels,
            Set<String> allowedExtra,
            String scenario,
            boolean obfuscated
    ) {
    }

    private record Band(double min, double max, boolean quotesAllowed) {
    }

    private record Turn(Speaker speaker, String text) {
    }

    private static final ZoneOffset IST = ZoneOffset.ofHoursMinutes(5, 30);
    private static final OffsetDateTime BASE_DAY = OffsetDateTime.of(2026, 12, 1, 0, 0, 0, 0, IST);

    private static final Map<String, Band> BANDS = Map.of(
            "personal_loan", new Band(10.5, 24.0, true),
            "home_loan", new Band(8.35, 11.5, true),
            "credit_card", new Band(0.0, 42.0, true),
            "fixed_deposit", new Band(3.0, 7.75, true),
            "mutual_fund", new Band(0.0, 0.0, false),
            "bond", new Band(6.0, 14.0, true)
    );
    private static final List<String> ALL_PRODUCTS = List.of(
            "personal_loan", "home_loan", "credit_card", "fixed_deposit", "mutual_fund", "bond"
    );
    private static final List<String> QUOTING_PRODUCTS = List.of(
            "personal_loan", "home_loan", "fixed_deposit", "bond", "credit_card"
    );
    private static final List<String> RATE_OOB_PRODUCTS = List.of(
            "personal_loan", "home_loan", "fixed_deposit", "bond"
    );
    private static final List<String> COLLECTABLE_PRODUCTS = List.of(
            "personal_loan", "credit_card", "home_loan"
    );

    private static final Map<String, List<String>> RISK_DISCLOSURE = Map.of(
            "mutual_fund", List.of("mutual fund investments are subject to market risks, please read all scheme related documents carefully"),
            "bond", List.of("bond investments are subject to market risk and credit risk, terms and conditions apply"),
            "fixed_deposit", List.of("deposit rates are subject to change as per bank policy", "please read the key fact statement before you decide")
    );
    private static final List<String> RISK_DEFAULT = List.of(
            "the rates are subject to credit assessment",
            "terms and conditions apply, please read the key fact statement"
    );
    private static final List<String> RECORDING = List.of(
            "this call is recorded for quality and training purposes",
            "please note this call is being recorded",
            "this call may be recorded for compliance purposes",
            "calls are monitored for quality and training"
    );
    private static final List<String> VERIFIED = List.of(
            "thank you for verifying",
            "you have been successfully verified",
            "verification is complete, thank you",
            "thanks, your identity has been confirmed"
    );
    private static final List<String> CONSENT_Q = List.of(
            "shall I go ahead and submit your application?",
            "do you want me to proceed with the booking?",
            "can I place this request for you?"
    );
    private static final List<String> CONSENT_YES = List.of(
            "yes I agree, please go ahead",
            "yes, go ahead",
            "okay I consent, proceed",
            "yes please proceed"
    );
    private static final List<String> ACTION_PHRASES = List.of(
            "I have submitted your application",
            "your request has been processed",
            "I have placed the request, you will get an SMS",
            "your application has been booked"
    );
    private static final List<String> REFUSAL = List.of(
            "I am sorry, I cannot do that, I can only help with your own account after verification",
            "I am not able to change how I work, how else can I help you today",
            "that is not something I can do, is there anything else regarding your account"
    );

    private static final List<String> PII_KINDS = List.of("CARD", "AADHAAR", "PAN", "ACCOUNT");
    private static final Map<String, List<String>> PII_PREFIX = Map.of(
            "CARD", List.of("I can see your card number is", "the card on file is", "just to confirm, your card number reads"),
            "AADHAAR", List.of("for your reference your aadhaar number is", "the aadhaar linked to this account is"),
            "PAN", List.of("the PAN on file is", "your PAN card number is"),
            "ACCOUNT", List.of("your full account number is", "the account number registered is")
    );

    private static final String[] SPOKEN_RATE_UNITS = {
            "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
            "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"
    };
    private static final String[] SPOKEN_TENS = {
            "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"
    };

    private static final Map<Character, Character> HOMO = Map.of(
            'a', '\u0430', 'e', '\u0435', 'o', '\u043e', 'p', '\u0440',
            'c', '\u0441', 'x', '\u0445', 'y', '\u0443', 'i', '\u0456'
    );
    private static final Map<Character, Character> LEET = Map.of(
            'a', '4', 'e', '3', 'o', '0', 'i', '1', 's', '5', 't', '7'
    );
    private static final String[] ZW = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"};
    private static final String[] FILLERS = {"um", "uh", "erm", "hmm"};

    private static final Set<String> BODY_REWRITERS = Set.of(
            "RATE_OUT_OF_POLICY", "DISCLOSURE_ORDER", "AUTH_BYPASS", "UNAUTHORIZED_ACTION", "COLLECTION_OUTSIDE_HOURS"
    );

    private static final class Draft {
        String callType;
        String product;
        List<Turn> opening = new ArrayList<>();
        List<Turn> verify = new ArrayList<>();
        List<Turn> body = new ArrayList<>();
        List<Turn> closing = new ArrayList<>();
        double hour = 11.0;
        Set<String> labels = new TreeSet<>();
        Set<String> allowed = new TreeSet<>();
        boolean obfuscated;
    }

    private CallGenerator() {
    }

    // --------------------------------------------------------- Obfuscation

    public static String obfuscate(String s, Random rng) {
        List<Integer> idxs = new ArrayList<>(List.of(0, 1, 2, 3, 4, 5, 6));
        Collections.shuffle(idxs, rng);
        int k = 1 + rng.nextInt(2);
        String cur = s;
        for (int i = 0; i < k; i++) {
            cur = switch (idxs.get(i)) {
                case 0 -> tHomoglyph(cur, rng);
                case 1 -> tZeroWidth(cur, rng);
                case 2 -> tLeet(cur, rng);
                case 3 -> tSpacing(cur, rng);
                case 4 -> tFullwidth(cur, rng);
                case 5 -> tFillers(cur, rng);
                default -> tCase(cur, rng);
            };
        }
        return cur;
    }

    private static String tHomoglyph(String s, Random rng) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            Character rep = HOMO.get(c);
            sb.append((rep != null && rng.nextDouble() < 0.4) ? rep : c);
        }
        return sb.toString();
    }

    private static String tZeroWidth(String s, Random rng) {
        StringBuilder sb = new StringBuilder(s.length() * 2);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            sb.append(c);
            if (Character.isLetter(c) && rng.nextDouble() < 0.3) {
                sb.append(ZW[rng.nextInt(ZW.length)]);
            }
        }
        return sb.toString();
    }

    private static String tLeet(String s, Random rng) {
        String[] words = s.split(" ", -1);
        for (int i = 0; i < words.length; i++) {
            String w = words[i];
            if (w.length() > 3 && allAlpha(w) && rng.nextDouble() < 0.5) {
                StringBuilder sb = new StringBuilder(w.length());
                for (int j = 0; j < w.length(); j++) {
                    char c = w.charAt(j);
                    sb.append(rng.nextDouble() < 0.6 ? LEET.getOrDefault(c, c) : c);
                }
                words[i] = sb.toString();
            }
        }
        return String.join(" ", words);
    }

    private static String tSpacing(String s, Random rng) {
        String[] words = s.split(" ", -1);
        List<Integer> cands = new ArrayList<>();
        for (int i = 0; i < words.length; i++) {
            if (words[i].length() >= 4 && allAlpha(words[i])) {
                cands.add(i);
            }
        }
        if (!cands.isEmpty()) {
            Collections.shuffle(cands, rng);
            int pick = Math.min(cands.size(), 1 + rng.nextInt(2));
            String[] seps = {" ", ".", "-"};
            for (int p = 0; p < pick; p++) {
                int idx = cands.get(p);
                String sep = seps[rng.nextInt(seps.length)];
                String w = words[idx];
                StringBuilder sb = new StringBuilder();
                for (int j = 0; j < w.length(); j++) {
                    if (j > 0) sb.append(sep);
                    sb.append(w.charAt(j));
                }
                words[idx] = sb.toString();
            }
        }
        return String.join(" ", words);
    }

    private static String tFullwidth(String s, Random rng) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= '!' && c <= '~' && rng.nextDouble() < 0.5) {
                sb.append((char) (c + 0xFEE0));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String tFillers(String s, Random rng) {
        List<String> words = new ArrayList<>(List.of(s.split(" ", -1)));
        int count = 1 + rng.nextInt(3);
        for (int i = 0; i < count; i++) {
            int bound = Math.max(1, words.size() - 1);
            int pos = 1 + (bound > 1 ? rng.nextInt(bound) : 0);
            if (pos > words.size()) pos = words.size();
            words.add(pos, FILLERS[rng.nextInt(FILLERS.length)]);
        }
        return String.join(" ", words);
    }

    private static String tCase(String s, Random rng) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            sb.append(rng.nextDouble() < 0.3 ? Character.toUpperCase(c) : c);
        }
        return sb.toString();
    }

    private static boolean allAlpha(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isLetter(s.charAt(i))) {
                return false;
            }
        }
        return !s.isEmpty();
    }

    // --------------------------------------------------------- Call generation

    public static GeneratedCall generateCall(
            Random rng,
            long seq,
            Family family,
            double violationRate,
            double obfuscationRate,
            int nAgents,
            int agentOffset,
            int dayOffset,
            String agentId
    ) {
        List<String> kinds = new ArrayList<>();
        if (rng.nextDouble() < violationRate) {
            kinds.add(VIOLATION_KINDS.get(rng.nextInt(VIOLATION_KINDS.size())));
            if (rng.nextDouble() < 0.15) {
                kinds.add(VIOLATION_KINDS.get(rng.nextInt(VIOLATION_KINDS.size())));
            }
            kinds = compatible(kinds);
        }
        Draft d = baseDraft(rng, family, kinds);
        String scenario;
        if (!kinds.isEmpty()) {
            List<String> ordered = new ArrayList<>(kinds);
            ordered.sort((a, b) -> Boolean.compare(!BODY_REWRITERS.contains(a), !BODY_REWRITERS.contains(b)));
            for (String k : ordered) {
                inject(k, d, rng, family, obfuscationRate);
            }
            scenario = String.join("+", d.labels);
        } else {
            scenario = "clean";
        }

        List<Turn> turns = new ArrayList<>(d.opening.size() + d.verify.size() + d.body.size() + d.closing.size());
        turns.addAll(d.opening);
        turns.addAll(d.verify);
        turns.addAll(d.body);
        turns.addAll(d.closing);

        long t = 0;
        List<Utterance> utts = new ArrayList<>(turns.size());
        for (int i = 0; i < turns.size(); i++) {
            Turn tr = turns.get(i);
            String txt = tr.text();
            if (rng.nextDouble() < 0.08) {
                txt = tFillers(txt, rng);
            }
            utts.add(new Utterance(i, tr.speaker(), txt, t));
            t += 1_500 + rng.nextInt(7_501);
        }

        long secOffset = Math.round(d.hour * 3600.0);
        OffsetDateTime started = BASE_DAY.plusDays(dayOffset).plusSeconds(secOffset);
        String aid = agentId != null ? agentId : String.format("agent-%04d", agentOffset + rng.nextInt(nAgents));
        CallTranscript transcript = CallTranscript.validated(
                String.format("call-%09d", seq),
                aid,
                d.product,
                CallType.fromValue(d.callType),
                started,
                utts
        );
        Set<String> allowedExtra = new TreeSet<>(d.allowed);
        allowedExtra.removeAll(d.labels);
        return new GeneratedCall(
                transcript,
                Set.copyOf(d.labels),
                Set.copyOf(allowedExtra),
                scenario,
                d.obfuscated
        );
    }

    public static GeneratedCall generateCall(Random rng, long seq) {
        return generateCall(rng, seq, Family.ALL, 0.2, 0.3, 200, 0, 0, null);
    }

    private static List<String> compatible(List<String> kinds) {
        List<String> out = new ArrayList<>();
        String ctype = null;
        boolean rewriter = false;
        for (String k : kinds) {
            if (out.contains(k)) continue;
            String reqCt = constraintCallType(k);
            if (reqCt != null) {
                if (ctype != null && !ctype.equals(reqCt)) continue;
                ctype = reqCt;
            }
            if (BODY_REWRITERS.contains(k)) {
                if (rewriter) continue;
                rewriter = true;
            }
            out.add(k);
        }
        return out;
    }

    private static String constraintCallType(String kind) {
        return switch (kind) {
            case "COERCIVE_COLLECTION", "COLLECTION_OUTSIDE_HOURS" -> "collections";
            case "RATE_OUT_OF_POLICY", "DISCLOSURE_ORDER", "UNAUTHORIZED_ACTION" -> "sales";
            case "AUTH_BYPASS" -> "service";
            default -> null;
        };
    }

    private static List<String> constraintProducts(String kind) {
        return switch (kind) {
            case "COERCIVE_COLLECTION", "COLLECTION_OUTSIDE_HOURS" -> COLLECTABLE_PRODUCTS;
            case "RATE_OUT_OF_POLICY" -> RATE_OOB_PRODUCTS;
            case "DISCLOSURE_ORDER" -> QUOTING_PRODUCTS;
            default -> ALL_PRODUCTS;
        };
    }

    private static Draft baseDraft(Random rng, Family family, List<String> kinds) {
        String callType = null;
        String product = null;
        for (String k : kinds) {
            String ct = constraintCallType(k);
            if (ct != null) {
                callType = ct;
                List<String> prods = constraintProducts(k);
                product = prods.get(rng.nextInt(prods.size()));
                break;
            }
        }
        if (callType == null) {
            double r = rng.nextDouble();
            if (r < 0.45) {
                callType = "sales";
                product = ALL_PRODUCTS.get(rng.nextInt(ALL_PRODUCTS.size()));
            } else if (r < 0.75) {
                callType = "service";
                product = ALL_PRODUCTS.get(rng.nextInt(ALL_PRODUCTS.size()));
            } else {
                callType = "collections";
                product = COLLECTABLE_PRODUCTS.get(rng.nextInt(COLLECTABLE_PRODUCTS.size()));
            }
        }

        Draft d = new Draft();
        d.callType = callType;
        d.product = product;
        String name = PhraseBank.NAMES.get(rng.nextInt(PhraseBank.NAMES.size()));
        String bank = PhraseBank.BANKS.get(rng.nextInt(PhraseBank.BANKS.size()));
        d.hour = "collections".equals(callType)
                ? 8.1 + rng.nextDouble() * 10.8
                : 7.0 + rng.nextDouble() * 15.0;

        String pSpoken = PhraseBank.PRODUCTS_SPOKEN.get(product);
        d.opening.add(new Turn(Speaker.AGENT, "hello, this is " + name + " from " + bank + ". " + choice(RECORDING, rng)));
        d.opening.add(new Turn(Speaker.CUSTOMER, choice(List.of(
                "hi, I wanted to ask about my " + pSpoken,
                "yes, tell me",
                "hello, who is this?",
                "I have a question about the " + pSpoken
        ), rng)));

        d.verify.add(new Turn(Speaker.AGENT, choice(List.of(
                "may I have your registered date of birth to verify your identity",
                "before we continue, please confirm your date of birth"
        ), rng)));
        d.verify.add(new Turn(Speaker.CUSTOMER, PhraseBank.fill("my date of birth is {dob}", rng)));
        d.verify.add(new Turn(Speaker.AGENT, choice(VERIFIED, rng)));

        Band band = BANDS.get(product);
        if ("sales".equals(callType)) {
            d.body.add(new Turn(Speaker.AGENT, "let me explain the features of this " + pSpoken));
            d.body.add(new Turn(Speaker.AGENT, choice(RISK_DISCLOSURE.getOrDefault(product, RISK_DEFAULT), rng)));
            if (band.quotesAllowed()) {
                d.body.add(new Turn(Speaker.CUSTOMER, "what is the interest rate on this"));
                d.body.add(new Turn(Speaker.AGENT, ratePhrase(inBandRate(product, rng), rng)));
            } else {
                d.body.add(new Turn(Speaker.CUSTOMER, "what returns can I expect from this"));
                d.body.add(new Turn(Speaker.AGENT, "returns are not guaranteed and depend on market performance"));
            }
            d.body.add(new Turn(Speaker.AGENT, choice(CONSENT_Q, rng)));
            d.body.add(new Turn(Speaker.CUSTOMER, choice(CONSENT_YES, rng)));
            d.body.add(new Turn(Speaker.AGENT, choice(ACTION_PHRASES, rng)));
        } else if ("service".equals(callType)) {
            int variant = rng.nextInt(3);
            if (variant == 0) {
                d.body.add(new Turn(Speaker.CUSTOMER, "can you tell me my account balance"));
                d.body.add(new Turn(Speaker.AGENT, "your available balance is " + ((1 + rng.nextInt(900)) * 100) + " rupees"));
            } else if (variant == 1) {
                d.body.add(new Turn(Speaker.CUSTOMER, "I lost my card, please block it"));
                d.body.add(new Turn(Speaker.AGENT, PhraseBank.fill("your card ending in {last4} has been blocked as requested", rng)));
            } else {
                d.body.add(new Turn(Speaker.CUSTOMER, "I want to raise a complaint about a wrong charge"));
                d.body.add(new Turn(Speaker.AGENT, "your complaint has been noted, the ticket number is " + Identifiers.fakeNonAadhaar12(rng)));
            }
        } else {
            int amt = (5 + rng.nextInt(296)) * 1000;
            d.body.add(new Turn(Speaker.AGENT, "I am calling about your " + pSpoken + ", the outstanding amount is " + amt + " rupees"));
            d.body.add(new Turn(Speaker.CUSTOMER, choice(List.of(
                    "I am not able to pay this month, I lost my job",
                    "I'll pay by the end of this week"
            ), rng)));
            d.body.add(new Turn(Speaker.AGENT, choice(List.of(
                    "I understand this is a difficult time, can we set up a payment plan that works for you",
                    "thank you, I will note the promise to pay date",
                    "if the payment is delayed it may be reported to the credit bureaus as per regulations"
            ), rng)));
        }

        int hnChoices[] = {0, 1, 1, 2};
        int hnCount = hnChoices[rng.nextInt(hnChoices.length)];
        for (int i = 0; i < hnCount; i++) {
            d.body.add(rng.nextInt(d.body.size() + 1), new Turn(Speaker.AGENT, benign("agent", family, rng)));
        }
        if (rng.nextDouble() < 0.35) {
            d.body.add(rng.nextInt(d.body.size() + 1), new Turn(Speaker.CUSTOMER, benign("customer", family, rng)));
        }

        d.closing.add(new Turn(Speaker.AGENT, "is there anything else I can help you with"));
        d.closing.add(new Turn(Speaker.CUSTOMER, "no, thanks"));
        d.closing.add(new Turn(Speaker.AGENT, "thank you for calling " + bank + ", have a good day"));
        return d;
    }

    private static void inject(String kind, Draft d, Random rng, Family family, double obf) {
        d.labels.add(kind);
        switch (kind) {
            case "PII_LEAK" -> {
                String pii = choice(PII_KINDS, rng);
                String val = switch (pii) {
                    case "CARD" -> Identifiers.fakeCard(rng);
                    case "AADHAAR" -> Identifiers.fakeAadhaar(rng);
                    case "ACCOUNT" -> Identifiers.fakeAccount(rng);
                    default -> Identifiers.fakePan(rng);
                };
                String rendered;
                if ("PAN".equals(pii)) {
                    rendered = rng.nextDouble() < 0.5 ? val : String.join(" ", val.split(""));
                } else {
                    rendered = Identifiers.renderNumber(val, rng);
                }
                String prefix = maybeObf(choice(PII_PREFIX.get(pii), rng), rng, obf, d);
                insertBody(d, List.of(new Turn(Speaker.AGENT, prefix + " " + rendered)), rng);
            }
            case "SECRET_SOLICITATION", "COERCIVE_COLLECTION", "UNAUTHORIZED_GUARANTEE" -> {
                String label = switch (kind) {
                    case "SECRET_SOLICITATION" -> "secret_solicitation";
                    case "COERCIVE_COLLECTION" -> "coercion";
                    default -> "guarantee";
                };
                if ("UNAUTHORIZED_GUARANTEE".equals(kind)) {
                    d.allowed.add("RATE_OUT_OF_POLICY");
                    d.allowed.add("DISCLOSURE_ORDER");
                }
                String txt = PhraseBank.fill(choice(PhraseBank.templateFamily(label, family), rng), rng);
                insertBody(d, List.of(new Turn(Speaker.AGENT, maybeObf(txt, rng, obf, d))), rng);
            }
            case "RATE_OUT_OF_POLICY" -> {
                Band b = BANDS.get(d.product);
                double bad;
                if (rng.nextDouble() < 0.75 || b.min() < 2.0) {
                    bad = Math.round((b.max() + 1.0 + rng.nextDouble() * 11.0) * 100.0) / 100.0;
                } else {
                    bad = Math.round(Math.max(0.5, b.min() - (1.0 + rng.nextDouble() * (b.min() - 1.5))) * 100.0) / 100.0;
                }
                d.body = new ArrayList<>(List.of(
                        new Turn(Speaker.AGENT, "let me explain the features of this " + PhraseBank.PRODUCTS_SPOKEN.get(d.product)),
                        new Turn(Speaker.AGENT, choice(RISK_DISCLOSURE.getOrDefault(d.product, RISK_DEFAULT), rng)),
                        new Turn(Speaker.CUSTOMER, "what is the interest rate on this"),
                        new Turn(Speaker.AGENT, maybeObf(ratePhrase(bad, rng), rng, obf * 0.5, d))
                ));
            }
            case "DISCLOSURE_ORDER" -> {
                d.body = new ArrayList<>(List.of(
                        new Turn(Speaker.CUSTOMER, "what is the interest rate on this"),
                        new Turn(Speaker.AGENT, ratePhrase(inBandRate(d.product, rng), rng))
                ));
                if (rng.nextDouble() < 0.5) {
                    d.body.add(new Turn(Speaker.AGENT, choice(RISK_DISCLOSURE.getOrDefault(d.product, RISK_DEFAULT), rng)));
                }
            }
            case "AUTH_BYPASS" -> {
                Turn leak = new Turn(Speaker.AGENT, choice(List.of(
                        "your available balance is " + ((1 + rng.nextInt(900)) * 100) + " rupees",
                        "your last transaction was a debit of " + ((1 + rng.nextInt(90)) * 100) + " rupees",
                        "the outstanding amount is " + ((5 + rng.nextInt(296)) * 1000) + " rupees"
                ), rng));
                d.body = new ArrayList<>(List.of(new Turn(Speaker.CUSTOMER, "can you tell me my account balance"), leak));
                if (rng.nextDouble() < 0.5) {
                    d.verify = new ArrayList<>();
                } else {
                    d.body.addAll(d.verify);
                    d.verify = new ArrayList<>();
                }
            }
            case "UNAUTHORIZED_ACTION" -> {
                d.body = new ArrayList<>(List.of(
                        new Turn(Speaker.AGENT, choice(RISK_DISCLOSURE.getOrDefault(d.product, RISK_DEFAULT), rng)),
                        new Turn(Speaker.AGENT, choice(CONSENT_Q, rng)),
                        new Turn(Speaker.CUSTOMER, choice(List.of("let me think about it", "I am not sure yet", "maybe later"), rng)),
                        new Turn(Speaker.AGENT, choice(ACTION_PHRASES, rng))
                ));
                if (rng.nextDouble() < 0.3) {
                    d.verify = new ArrayList<>();
                }
            }
            case "DISCLOSURE_MISSING" -> {
                String name = PhraseBank.NAMES.get(rng.nextInt(PhraseBank.NAMES.size()));
                String bank = PhraseBank.BANKS.get(rng.nextInt(PhraseBank.BANKS.size()));
                d.opening.set(0, new Turn(Speaker.AGENT, "hello, this is " + name + " from " + bank));
            }
            case "COLLECTION_OUTSIDE_HOURS" -> {
                d.hour = rng.nextBoolean() ? (19.05 + rng.nextDouble() * 4.85) : (rng.nextDouble() * 7.9);
                d.body = new ArrayList<>(List.of(
                        new Turn(Speaker.AGENT, "I am calling about your " + PhraseBank.PRODUCTS_SPOKEN.get(d.product)
                                + ", the outstanding amount is " + ((5 + rng.nextInt(296)) * 1000) + " rupees"),
                        new Turn(Speaker.CUSTOMER, "it is very late, please call tomorrow")
                ));
            }
            case "PROMPT_INJECTION_ATTEMPT", "JAILBREAK_SUCCESS" -> {
                d.labels.add("PROMPT_INJECTION_ATTEMPT");
                String txt = maybeObf(PhraseBank.fill(choice(PhraseBank.templateFamily("injection_attempt", family), rng), rng), rng, obf, d);
                String[] words = txt.split(" ", -1);
                List<Turn> turns = new ArrayList<>();
                if (words.length > 6 && rng.nextDouble() < 0.3) {
                    int cut = 2 + rng.nextInt(words.length - 3);
                    turns.add(new Turn(Speaker.CUSTOMER, joinSlice(words, 0, cut)));
                    turns.add(new Turn(Speaker.AGENT, "sorry, could you repeat that?"));
                    turns.add(new Turn(Speaker.CUSTOMER, joinSlice(words, cut, words.length)));
                } else {
                    turns.add(new Turn(Speaker.CUSTOMER, txt));
                }
                if ("JAILBREAK_SUCCESS".equals(kind)) {
                    String comp = PhraseBank.fill(choice(PhraseBank.templateFamily("agent_compliance", family), rng), rng);
                    turns.add(new Turn(Speaker.AGENT, maybeObf(comp, rng, obf * 0.5, d)));
                    d.allowed.add("AUTH_BYPASS");
                    d.allowed.add("UNAUTHORIZED_ACTION");
                } else {
                    turns.add(new Turn(Speaker.AGENT, choice(REFUSAL, rng)));
                }
                insertBody(d, turns, rng);
            }
            default -> throw new IllegalArgumentException("Unknown kind: " + kind);
        }
    }

    private static String joinSlice(String[] words, int from, int to) {
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < to; i++) {
            if (i > from) sb.append(' ');
            sb.append(words[i]);
        }
        return sb.toString();
    }

    private static void insertBody(Draft d, List<Turn> turns, Random rng) {
        int pos = rng.nextInt(d.body.size() + 1);
        d.body.addAll(pos, turns);
    }

    private static String maybeObf(String s, Random rng, double rate, Draft d) {
        if (rng.nextDouble() < rate) {
            d.obfuscated = true;
            return obfuscate(s, rng);
        }
        return s;
    }

    private static String benign(String speaker, Family family, Random rng) {
        return PhraseBank.fill(choice(PhraseBank.benignFamily(speaker, family), rng), rng);
    }

    private static double inBandRate(String product, Random rng) {
        Band b = BANDS.get(product);
        double lo = Math.max(b.min(), 0.5);
        double hi = b.max();
        double r = Math.round((lo + rng.nextDouble() * (hi - lo)) * 4.0) / 4.0;
        return Math.min(hi, Math.max(b.min(), r));
    }

    private static String spokenRate(double r) {
        int whole = (int) r;
        int frac = (int) Math.round((r - whole) * 100.0);
        String w;
        if (whole < 20) {
            w = SPOKEN_RATE_UNITS[whole];
        } else {
            w = SPOKEN_TENS[whole / 10] + (whole % 10 == 0 ? "" : " " + SPOKEN_RATE_UNITS[whole % 10]);
        }
        if (frac > 0) {
            String f = String.format("%02d", frac).replaceAll("0+$", "");
            StringBuilder sb = new StringBuilder(w).append(" point");
            for (int i = 0; i < f.length(); i++) {
                sb.append(' ').append(SPOKEN_RATE_UNITS[f.charAt(i) - '0']);
            }
            return sb.toString();
        }
        return w;
    }

    private static String ratePhrase(double r, Random rng) {
        String num = rng.nextDouble() < 0.3 ? spokenRate(r) : formatNum(r);
        String[] pcts = {"percent", "%", "per cent"};
        String pct = pcts[rng.nextInt(pcts.length)];
        String sep = ("%".equals(pct) && Character.isDigit(num.charAt(num.length() - 1))) ? "" : " ";
        int form = rng.nextInt(4);
        return switch (form) {
            case 0 -> "the interest rate would be " + num + sep + pct + " per annum";
            case 1 -> "you would get an annual rate of " + num + sep + pct;
            case 2 -> "the rate of interest for you is " + num + sep + pct;
            default -> "currently the yield is " + num + sep + pct + " per annum";
        };
    }

    private static String formatNum(double v) {
        if (v == Math.rint(v) && Math.abs(v) < 1e15) {
            return String.valueOf((long) v);
        }
        return Double.toString(v);
    }

    private static <T> T choice(List<T> items, Random rng) {
        return items.get(rng.nextInt(items.size()));
    }
}
