package io.github.mikoto2000.webaudit;

import java.io.*;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.function.Consumer;
import org.apache.commons.csv.*;

/** Exclusive artifact creation with one shared byte budget, including manifest. */
final class BundleWriter {
  private static final CSVFormat CSV = CSVFormat.DEFAULT.builder().setRecordSeparator("\n").get();

  final Path dir;
  final long limit;
  private final Consumer<String> progress;
  long used;
  boolean maskSecrets = true;
  final List<String> files = new ArrayList<>();

  final List<CsvFile> csvFiles = new ArrayList<>();
  final List<Map<String, Object>> measured = new ArrayList<>();

  BundleWriter(Path dir, long limit, Consumer<String> progress) {
    this.progress = progress;
    this.dir = dir;
    this.limit = limit;
  }

  void stage(String name) {
    if (progress != null) progress.accept(name);
  }

  @FunctionalInterface
  interface Write {
    void accept(OutputStream out) throws IOException;
  }

  @FunctionalInterface
  interface Record {
    void accept(String... cells) throws IOException;
  }

  @FunctionalInterface
  interface Rows {
    void accept(Record record) throws IOException;
  }

  void write(String name, Write fn) throws IOException {
    if (dir == null) {
      long start = used;
      fn.accept(
          new OutputStream() {
            public void write(int b) {
              used++;
            }

            public void write(byte[] data, int offset, int size) {
              used += size;
            }
          });
      measured.add(sizedArtifact(name, used - start));
      return;
    }
    Path relative = Path.of(name);
    if (relative.isAbsolute() || relative.normalize().startsWith(".."))
      throw new IOException("Invalid artifact path");
    Path path = dir.resolve(relative);
    Files.createDirectories(path.getParent());
    try (var target = Bundle.privateOutput(path);
        var out =
            new OutputStream() {
              @Override
              public void write(int b) throws IOException {
                write(new byte[] {(byte) b}, 0, 1);
              }

              @Override
              public void write(byte[] b, int offset, int size) throws IOException {
                if (limit > 0 && size > limit - used)
                  throw new IOException("Report output byte limit reached");
                target.write(b, offset, size);
                used += size;
              }

              @Override
              public void flush() throws IOException {
                target.flush();
              }
            }) {
      files.add(name.replace('\\', '/'));
      fn.accept(out);
    }
  }

  void text(String name, String text) throws IOException {
    write(name, out -> out.write(text.getBytes(StandardCharsets.UTF_8)));
  }

  void json(String name, Object value) throws IOException {
    write(
        name,
        out -> {
          try {
            out.write(Json.MAPPER.writerWithDefaultPrettyPrinter().writeValueAsBytes(value));
            out.write('\n');
          } catch (RuntimeException ex) {
            throw new IOException("JSON report failed", ex);
          }
        });
  }

  private record Boundary(long bytes, long rows, String file, String line) {}

  static final class CsvFile {
    final String path;
    final List<Boundary> boundaries = new ArrayList<>();
    Boundary end;
    long total;

    CsvFile(String path, int headerBytes) {
      this.path = path;
      end = new Boundary(headerBytes, 0, "", "");
      boundaries.add(end);
    }

    long headerBytes() {
      return boundaries.getFirst().bytes;
    }

    long size() {
      return end.bytes;
    }

    boolean truncated() {
      return end.rows < total;
    }

    Map<String, Object> coverage() {
      var result =
          Json.map(
              "path",
              path,
              "rows_written",
              end.rows,
              "rows_total",
              total,
              "bytes",
              end.bytes,
              "truncated",
              truncated());
      if (!end.line.isEmpty()) {
        result.put("last_source_file", end.file);
        result.put("last_source_line", end.line);
      }
      return result;
    }
  }

  static Map<String, Object> sizedArtifact(String name, long bytes) {
    return Json.map("path", name, "sha256", "0".repeat(64), "bytes", bytes);
  }

  void makeRoom(long needed) throws IOException {
    while (needed > limit - used) {
      var file =
          csvFiles.stream()
              .max(Comparator.comparingLong(f -> f.size() - f.headerBytes()))
              .orElse(null);
      if (file == null || file.size() == file.headerBytes())
        throw new IOException(
            "Report output byte limit too small for CSV headers, HTML and manifest");
      long target = Math.max(file.headerBytes(), file.size() - (needed - (limit - used)));
      while (file.boundaries.getLast().bytes > target) file.boundaries.removeLast();
      var end = file.boundaries.getLast();
      try (var channel = FileChannel.open(dir.resolve(file.path), StandardOpenOption.WRITE)) {
        channel.truncate(end.bytes);
      }
      used -= file.size() - end.bytes;
      file.end = end;
    }
  }

  private void maskRow(List<String> header, String[] cells, String[] safe) {
    for (int i = 0; i < safe.length; i++)
      safe[i] = Reports.csvSafe(BundleMask.csv(cells[i], header.get(i), maskSecrets));
  }

  void csv(String name, List<String> header, Rows rows) throws IOException {
    if (limit == 0) {
      write(
          name,
          out -> {
            var buffer = new BufferedWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8));
            var csv = new CSVPrinter(buffer, CSV);
            var safe = new String[header.size()];
            csv.printRecord(header);
            rows.accept(
                cells -> {
                  if (cells.length != header.size())
                    throw new IOException("Incorrect CSV field count in " + name);
                  maskRow(header, cells, safe);
                  csv.printRecord((Object[]) safe);
                });
            csv.flush();
          });
      return;
    }
    var buffer = new StringBuilder();
    var encoder = new CSVPrinter(buffer, CSV);
    encoder.printRecord(header);
    byte[] headerBytes = buffer.toString().getBytes(StandardCharsets.UTF_8);
    makeRoom(headerBytes.length);
    long capacity = limit - used;
    long interval = Math.clamp(limit / 1024, 1, 65536);
    int source = header.indexOf("source_file"), line = header.indexOf("source_line");
    var file = new CsvFile(name, headerBytes.length);
    write(
        name,
        out -> {
          var stream = new BufferedOutputStream(out);
          stream.write(headerBytes);
          var safe = new String[header.size()];
          rows.accept(
              cells -> {
                file.total++;
                if (cells.length != header.size())
                  throw new IOException("Incorrect CSV field count in " + name);
                if (file.end.rows + 1 != file.total) return;
                maskRow(header, cells, safe);
                buffer.setLength(0);
                encoder.printRecord((Object[]) safe);
                byte[] data = buffer.toString().getBytes(StandardCharsets.UTF_8);
                if (data.length > capacity - file.size()) return;
                stream.write(data);
                file.end =
                    new Boundary(
                        file.size() + data.length,
                        file.total,
                        source < 0 ? "" : safe[source],
                        line < 0 ? "" : safe[line]);
                if (file.size() - file.boundaries.getLast().bytes >= interval)
                  file.boundaries.add(file.end);
              });
          stream.flush();
        });
    csvFiles.add(file);
  }

  List<Map<String, Object>> artifacts() throws IOException {
    var result = new ArrayList<Map<String, Object>>();
    for (String name : files) {
      Path path = dir.resolve(name);
      result.add(
          Json.map(
              "path",
              name,
              "sha256",
              Bundle.hash(path, limit == 0 ? Long.MAX_VALUE : limit),
              "bytes",
              Files.size(path)));
    }
    return result;
  }
}
