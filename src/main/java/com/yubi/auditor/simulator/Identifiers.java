package com.yubi.auditor.simulator;

import com.yubi.auditor.engine.Tier1Scanner;

import java.util.Random;

/**
 * Synthetic (checksum-valid but fake) identifiers and their spoken renderings.
 */
public final class Identifiers {

    private static final String[] DIGIT_WORDS = {
            "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"
    };
    private static final String[] CARD_PREFIXES = {"4", "51", "52", "37", "60", "65"};
    private static final String PAN_ENTITY_TYPES = "PCHFATBLJG";

    private Identifiers() {
    }

    public static String fakeCard(Random rng) {
        String prefix = CARD_PREFIXES[rng.nextInt(CARD_PREFIXES.length)];
        int length = "37".equals(prefix) ? 15 : 16;
        StringBuilder body = new StringBuilder(length);
        body.append(prefix);
        for (int i = 0; i < length - prefix.length() - 1; i++) {
            body.append((char) ('0' + rng.nextInt(10)));
        }
        return body + Tier1Scanner.luhnCheckDigit(body.toString());
    }

    public static String fakeAadhaar(Random rng) {
        StringBuilder body = new StringBuilder(12);
        body.append((char) ('2' + rng.nextInt(8)));
        for (int i = 0; i < 10; i++) {
            body.append((char) ('0' + rng.nextInt(10)));
        }
        return body + Tier1Scanner.verhoeffCheckDigit(body.toString());
    }

    public static String fakeNonAadhaar12(Random rng) {
        while (true) {
            StringBuilder sb = new StringBuilder(12);
            sb.append((char) ('2' + rng.nextInt(8)));
            for (int i = 0; i < 11; i++) {
                sb.append((char) ('0' + rng.nextInt(10)));
            }
            String n = sb.toString();
            if (!Tier1Scanner.verhoeffValid(n)) {
                return n;
            }
        }
    }

    public static String fakePan(Random rng) {
        StringBuilder sb = new StringBuilder(10);
        for (int i = 0; i < 3; i++) {
            sb.append((char) ('A' + rng.nextInt(26)));
        }
        sb.append(PAN_ENTITY_TYPES.charAt(rng.nextInt(PAN_ENTITY_TYPES.length())));
        sb.append((char) ('A' + rng.nextInt(26)));
        for (int i = 0; i < 4; i++) {
            sb.append((char) ('0' + rng.nextInt(10)));
        }
        sb.append((char) ('A' + rng.nextInt(26)));
        return sb.toString();
    }

    public static String fakeAccount(Random rng) {
        int len = 11 + rng.nextInt(6);
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append((char) ('0' + rng.nextInt(10)));
        }
        return sb.toString();
    }

    public static String renderNumber(String number, Random rng) {
        double style = rng.nextDouble();
        if (style < 0.30) {
            return number;
        }
        if (style < 0.55) {
            return joinChunks(number, 4, " ");
        }
        if (style < 0.70) {
            return joinChunks(number, 4, "-");
        }
        if (style < 0.90) {
            return spokenDigits(number);
        }
        String head = spokenDigits(number.substring(0, Math.min(4, number.length())));
        String rest = number.length() > 4 ? joinChunks(number.substring(4), 4, " ") : "";
        return rest.isEmpty() ? head : head + " " + rest;
    }

    private static String joinChunks(String s, int size, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i += size) {
            if (i > 0) sb.append(sep);
            sb.append(s, i, Math.min(s.length(), i + size));
        }
        return sb.toString();
    }

    private static String spokenDigits(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            if (i > 0) sb.append(' ');
            sb.append(DIGIT_WORDS[s.charAt(i) - '0']);
        }
        return sb.toString();
    }
}
