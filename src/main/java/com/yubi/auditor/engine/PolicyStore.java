package com.yubi.auditor.engine;

import com.yubi.auditor.engine.PolicyModels.CompiledPolicy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Thread-safe holder of the active policy snapshot with atomic hot-reload and
 * fail-safe last-known-good preservation.
 */
public final class PolicyStore {

    private final Path path;
    private final Object lock = new Object();
    private volatile CompiledPolicy snapshot;
    private volatile long mtimeNanos;
    private volatile String lastError;
    private volatile int reloadCount;

    public PolicyStore(Path path) {
        this.path = path;
        try {
            String raw = Files.readString(path, StandardCharsets.UTF_8);
            this.snapshot = PolicyCompiler.compile(raw);
            this.mtimeNanos = readMtimeNanos(path);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load policy from " + path, e);
        }
    }

    private PolicyStore(Path path, CompiledPolicy snapshot) {
        this.path = path;
        this.snapshot = snapshot;
        this.mtimeNanos = 0L;
    }

    public static PolicyStore fromText(String rawText) {
        return new PolicyStore(null, PolicyCompiler.compile(rawText));
    }

    public static PolicyStore defaultStore(String configuredPath) {
        if (configuredPath != null && !configuredPath.isBlank()) {
            Path p = Path.of(configuredPath);
            if (Files.exists(p)) {
                return new PolicyStore(p);
            }
        }
        Path local = Path.of("src/main/resources/policies.yaml");
        if (Files.exists(local)) {
            return new PolicyStore(local);
        }
        try (InputStream in = PolicyStore.class.getResourceAsStream("/policies.yaml")) {
            if (in == null) {
                throw new IllegalStateException("policies.yaml not found on filesystem or classpath");
            }
            String raw = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return fromText(raw);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read policies.yaml from classpath", e);
        }
    }

    public Path path() {
        return path;
    }

    public String rawText() {
        if (path != null && Files.exists(path)) {
            try {
                return Files.readString(path, StandardCharsets.UTF_8);
            } catch (IOException ignored) {
                // fallback to classpath
            }
        }
        try (InputStream in = PolicyStore.class.getResourceAsStream("/policies.yaml")) {
            if (in != null) {
                return new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
        } catch (IOException ignored) {
            // ignore
        }
        return "";
    }

    public CompiledPolicy current() {
        return snapshot;
    }

    public String lastError() {
        return lastError;
    }

    public int reloadCount() {
        return reloadCount;
    }

    private static long readMtimeNanos(Path p) throws IOException {
        var ft = Files.getLastModifiedTime(p).toInstant();
        return ft.getEpochSecond() * 1_000_000_000L + ft.getNano();
    }

    public boolean reloadIfChanged() {
        if (path == null) {
            return false;
        }
        long currentMtime;
        try {
            currentMtime = readMtimeNanos(path);
        } catch (IOException e) {
            this.lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            return false;
        }
        if (currentMtime == this.mtimeNanos) {
            return false;
        }
        synchronized (lock) {
            this.mtimeNanos = currentMtime;
            try {
                String raw = Files.readString(path, StandardCharsets.UTF_8);
                return tryPublish(raw);
            } catch (IOException e) {
                this.lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
                return false;
            }
        }
    }

    public boolean publishText(String rawText) {
        synchronized (lock) {
            return tryPublish(rawText);
        }
    }

    private boolean tryPublish(String rawText) {
        try {
            CompiledPolicy next = PolicyCompiler.compile(rawText);
            this.snapshot = next;
            this.lastError = null;
            this.reloadCount++;
            return true;
        } catch (Exception e) {
            this.lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            return false;
        }
    }
}
