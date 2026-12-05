package com.yubi.auditor.engine;

import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bounded-queue worker pool providing explicit backpressure when producers
 * outpace consumers.
 */
public final class AsyncAuditPipeline implements AutoCloseable {

    private record Job(CallTranscript call, CompletableFuture<AuditVerdict> future) {
    }

    private final AuditEngine engine;
    private final ArrayBlockingQueue<Job> queue;
    private final int queueCapacity;
    private final int nWorkers;
    private final List<Thread> workerThreads = new ArrayList<>();
    private final AtomicLong submitted = new AtomicLong();
    private final AtomicLong completed = new AtomicLong();
    private final AtomicInteger maxDepth = new AtomicInteger();
    private final AtomicInteger inFlight = new AtomicInteger();
    private volatile boolean running;

    public AsyncAuditPipeline(AuditEngine engine, int workers, int queueSize) {
        if (workers < 1 || queueSize < 1) {
            throw new IllegalArgumentException("workers and queueSize must be >= 1");
        }
        this.engine = engine;
        this.nWorkers = workers;
        this.queueCapacity = queueSize;
        this.queue = new ArrayBlockingQueue<>(queueSize);
    }

    public AuditEngine engine() {
        return engine;
    }

    public long submitted() {
        return submitted.get();
    }

    public long completed() {
        return completed.get();
    }

    public int maxDepth() {
        return maxDepth.get();
    }

    public int depth() {
        return queue.size();
    }

    public int capacity() {
        return queueCapacity;
    }

    public synchronized void start() {
        if (running) {
            return;
        }
        running = true;
        for (int i = 0; i < nWorkers; i++) {
            Thread t = new Thread(this::workerLoop, "audit-worker-" + i);
            t.setDaemon(true);
            t.start();
            workerThreads.add(t);
        }
    }

    private void workerLoop() {
        while (running || !queue.isEmpty()) {
            try {
                Job job = queue.poll(50, TimeUnit.MILLISECONDS);
                if (job == null) {
                    continue;
                }
                inFlight.incrementAndGet();
                try {
                    AuditVerdict v = engine.audit(job.call());
                    job.future().complete(v);
                } catch (Throwable t) {
                    job.future().completeExceptionally(t);
                } finally {
                    completed.incrementAndGet();
                    if (inFlight.decrementAndGet() == 0 && queue.isEmpty()) {
                        synchronized (inFlight) {
                            inFlight.notifyAll();
                        }
                    }
                }
            } catch (InterruptedException e) {
                if (!running && queue.isEmpty()) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    public CompletableFuture<AuditVerdict> submit(CallTranscript call) throws InterruptedException {
        CompletableFuture<AuditVerdict> fut = new CompletableFuture<>();
        queue.put(new Job(call, fut)); // blocks under backpressure when queue is full
        submitted.incrementAndGet();
        int curSize = queue.size();
        maxDepth.accumulateAndGet(curSize, Math::max);
        return fut;
    }

    public AuditVerdict audit(CallTranscript call) throws Exception {
        return submit(call).get();
    }

    public void drain() throws InterruptedException {
        synchronized (inFlight) {
            while (!queue.isEmpty() || inFlight.get() > 0) {
                inFlight.wait(50);
            }
        }
    }

    public synchronized void stop() throws InterruptedException {
        drain();
        running = false;
        for (Thread t : workerThreads) {
            t.interrupt();
        }
        for (Thread t : workerThreads) {
            t.join(5_000);
        }
        workerThreads.clear();
    }

    @Override
    public void close() {
        try {
            stop();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
