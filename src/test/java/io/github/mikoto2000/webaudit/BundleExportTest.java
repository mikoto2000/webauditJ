package io.github.mikoto2000.webaudit;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.*;
import java.util.*;
import org.apache.commons.csv.CSVFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BundleExportTest {
  @TempDir Path dir;

  @Test
  void sessionsOrderContextAndSplitOnlyAfterThirtyMinutes() throws Exception {
    Path log = dir.resolve("access.log");
    String hit = BundleTest.LINE;
    String context = hit.replace("/.env", "/home");
    Files.writeString(
        log,
        String.join(
                "\n",
                context.replace("00:00:00", "00:30:00"),
                hit.replace("/.env", "/.env?token=SECRET"),
                context,
                hit.replace("00:00:00", "01:00:01"),
                context.replace("Browser", "Other"),
                hit.replace("Browser", "-"))
            + "\n");
    var report =
        Bundle.generate(List.of(log), dir.resolve("report"), new Options(), new BundleOptions());
    var scope = Json.obj(report.get("session_evidence"));
    assertEquals(1, Json.number(scope.get("missing_identity_or_time")));
    var sessions = Json.rows(scope.get("sessions"));
    var first =
        sessions.stream().filter(s -> Json.number(s.get("rows")) == 3).findFirst().orElseThrow();
    assertEquals(1, Json.number(first.get("direct")));
    var records = csv(dir.resolve("report").resolve(Bundle.cell(first, "csv")));
    assertEquals(List.of("2", "3", "1"), records.stream().map(r -> r.get("source_line")).toList());
    assertEquals(
        List.of("direct", "context", "context"),
        records.stream().map(r -> r.get("relation")).toList());
    assertFalse(records.getFirst().get("request_uri").contains("SECRET"));
    assertTrue(
        sessions.stream()
            .anyMatch(s -> Json.number(s.get("rows")) == 1 && Json.number(s.get("direct")) == 1));
    assertTrue(
        Files.readString(dir.resolve("report/technical-report.html"))
            .contains(Bundle.cell(first, "csv")));
  }

  private static List<org.apache.commons.csv.CSVRecord> csv(Path path) throws Exception {
    try (var reader = Files.newBufferedReader(path);
        var parser =
            CSVFormat.DEFAULT.builder().setHeader().setSkipHeaderRecord(true).get().parse(reader)) {
      return parser.getRecords();
    }
  }

  @Test
  void standardAndCompactReportsDescribeTheExactCsvPrefix() throws Exception {
    Path log = dir.resolve("access.log");
    Files.writeString(
        log, (BundleTest.LINE.replace("\"-\"", "\"" + "r".repeat(1024) + "\"") + "\n").repeat(128));
    Path full = dir.resolve("full");
    var options = new BundleOptions();
    options.language = "en";
    var normal = Bundle.generate(List.of(log), full, new Options(), options);
    var manifest = Json.object(Files.readString(full.resolve("manifest.json")));
    long size =
        Files.size(full.resolve("manifest.json"))
            + Json.rows(manifest.get("artifacts")).stream()
                .mapToLong(a -> Json.number(a.get("bytes")))
                .sum();
    for (boolean compact : List.of(false, true)) {
      Path output = dir.resolve(compact ? "compact" : "standard");
      options.maxOutputBytes =
          compact ? 128L << 10 : size - Files.size(full.resolve("suspicious-requests.csv")) / 2;
      var report = Bundle.generate(List.of(log), output, new Options(), options);
      assertEquals(normal.get("summary"), report.get("summary"));
      assertEquals(false, report.get("complete"));
      var m = Json.object(Files.readString(output.resolve("manifest.json")));
      assertTrue(Json.bool(m.get("output_limited")));
      assertEquals(compact, Json.bool(m.get("compact_html")));
      assertFalse(Files.exists(output.resolve("INCOMPLETE")));
      long actual = Files.size(output.resolve("manifest.json"));
      for (var a : Json.rows(m.get("artifacts"))) {
        Path p = output.resolve(Bundle.cell(a, "path"));
        actual += Files.size(p);
        assertEquals(Files.size(p), Json.number(a.get("bytes")));
        assertEquals(Bundle.hash(p, Long.MAX_VALUE), a.get("sha256"));
      }
      assertTrue(actual <= options.maxOutputBytes);
      var exports = Json.rows(m.get("csv_exports"));
      assertTrue(exports.stream().anyMatch(row -> Json.bool(row.get("truncated"))));
      for (var e : exports) {
        String path = Bundle.cell(e, "path");
        var written = csv(output.resolve(path));
        var baseline = csv(full.resolve(path));
        assertEquals(baseline.size(), Json.number(e.get("rows_total")), path);
        assertEquals(written.size(), Json.number(e.get("rows_written")), path);
        assertEquals(Files.size(output.resolve(path)), Json.number(e.get("bytes")), path);
        assertEquals(
            baseline.subList(0, written.size()).stream().map(r -> r.toList()).toList(),
            written.stream().map(r -> r.toList()).toList(),
            path);
        if (e.containsKey("last_source_line"))
          assertEquals(written.getLast().get("source_line"), e.get("last_source_line"));
      }
      for (String page : List.of("executive-summary.html", "technical-report.html"))
        assertTrue(
            Files.readString(output.resolve(page)).contains("Output limit and CSV coverage"));
    }
  }
}
