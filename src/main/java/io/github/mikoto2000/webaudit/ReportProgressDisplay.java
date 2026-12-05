package io.github.mikoto2000.webaudit;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.util.concurrent.*;
import java.util.function.Consumer;

/** Reports elapsed time even when a stage makes no intermediate progress callbacks. */
final class ReportProgressDisplay implements Consumer<String>, AutoCloseable {
  private final Writer out;
  private final ScheduledExecutorService ticker;
  private String stage;
  private long started, displayed;

  ReportProgressDisplay(Writer out) {
    this.out = out;
    ticker = Executors.newSingleThreadScheduledExecutor(Thread.ofVirtual().factory());
    ticker.scheduleAtFixedRate(this::tick, 1, 1, TimeUnit.SECONDS);
  }

  @Override
  public synchronized void accept(String name) {
    if (name.equals(stage)) return;
    finish();
    stage = name;
    started = System.nanoTime();
    displayed = -1;
    render();
  }

  private synchronized void tick() {
    if (stage != null) render();
  }

  private void render() {
    long seconds = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - started);
    if (seconds != displayed) {
      write("\r" + stage + " (" + seconds + "s elapsed)");
      displayed = seconds;
    }
  }

  private void write(String text) {
    try {
      out.write(text);
      out.flush();
    } catch (IOException ex) {
      throw new UncheckedIOException(ex);
    }
  }

  private void finish() {
    if (stage == null) return;
    render();
    write("\n");
    stage = null;
  }

  @Override
  public synchronized void close() {
    ticker.shutdown();
    finish();
  }
}
