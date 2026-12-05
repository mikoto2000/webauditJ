package io.github.mikoto2000.webaudit;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.*;

/** Bounded chronological context from the same spool pass as direct-detection evidence. */
final class BundleSessions {
  static final int MAX_ROWS = 65536, MAX_BYTES = 32 << 20, MAX_SESSIONS = 1024, SAMPLE_ROWS = 7;

  private record Row(
      String ip,
      String ua,
      OffsetDateTime time,
      String method,
      String uri,
      Integer status,
      String file,
      long line,
      String request,
      boolean direct,
      List<String> directTargets,
      List<String> relatedTargets) {
    Map<String, Object> observation() {
      return Json.map(
          "timestamp",
          Times.text(time),
          "method",
          method,
          "request_uri",
          uri,
          "status_code",
          status,
          "source_file",
          file,
          "source_line",
          line,
          "direct",
          direct);
    }
  }

  private final List<Row> rows = new ArrayList<>();
  private int bytes, missing, overBudget, omittedSessions;

  private static List<String> targets(List<BundleRequests.Association> matches) {
    var ids = new LinkedHashSet<String>();
    for (var match : matches) {
      var row = match.row();
      if ("webaudit".equals(row.get("engine")))
        ids.addAll(BundleRequests.strings(row.get("finding_ids")));
      else if (!"geoip".equals(row.get("engine"))) ids.add(Json.string(row.get("id")));
    }
    return List.copyOf(ids);
  }

  private static int bytes(String text) {
    return text.getBytes(StandardCharsets.UTF_8).length;
  }

  void observe(Event e, String request, BundleRequests.Matches matches) {
    if (!"http_access-log".equals(e.logType)) return;
    String ua = SourceMatcher.sourceUA(e);
    if (e.ip.isEmpty() || ua.isEmpty() || ua.equals("-") || e.timezoneUnknown || e.time == null) {
      missing++;
      return;
    }
    if (overBudget > 0 || rows.size() == MAX_ROWS) {
      overBudget++;
      return;
    }
    String method = Json.string(e.method);
    var direct = targets(matches.direct());
    var related = targets(matches.related());
    long size =
        256L
            + bytes(e.ip)
            + bytes(ua)
            + bytes(request)
            + bytes(method)
            + bytes(e.target)
            + bytes(e.file);
    for (var ids : List.of(direct, related)) for (String id : ids) size += 16 + bytes(id);
    if (size > MAX_BYTES - bytes) {
      overBudget++;
      return;
    }
    bytes += (int) size;
    rows.add(
        new Row(
            e.ip,
            ua,
            e.time,
            method,
            e.target,
            e.status,
            e.file,
            e.line,
            request,
            !matches.direct().isEmpty(),
            direct,
            related));
  }

  Map<String, Object> export(BundleWriter writer, boolean spoolTruncated) throws IOException {
    rows.sort(
        Comparator.comparing(Row::ip)
            .thenComparing(Row::ua)
            .thenComparing(r -> r.time.toInstant())
            .thenComparing(Row::file)
            .thenComparingLong(Row::line));
    var sessions = new ArrayList<Map<String, Object>>();
    int start = 0;
    while (start < rows.size()) {
      int end = start + 1;
      var first = rows.get(start);
      while (end < rows.size()) {
        var next = rows.get(end);
        if (!first.ip.equals(next.ip)
            || !first.ua.equals(next.ua)
            || Duration.between(rows.get(end - 1).time, next.time).compareTo(Duration.ofMinutes(30))
                > 0) break;
        end++;
      }
      exportSession(writer, rows.subList(start, end), sessions);
      start = end;
    }
    rows.clear();
    writer.csv(
        "sessions/index.csv",
        List.of("session_id", "session_csv", "target_id", "retained_requests", "direct_requests"),
        write -> {
          for (var session : sessions) {
            var ids = BundleRequests.strings(session.get("target_ids"));
            for (var id : ids.isEmpty() ? List.of("") : ids)
              write.accept(
                  Bundle.cell(session, "id"),
                  Bundle.cell(session, "csv"),
                  id,
                  Bundle.cell(session, "rows"),
                  Bundle.cell(session, "direct"));
          }
        });
    var result =
        Json.map(
            "missing_identity_or_time",
            missing,
            "omitted_rows_over_budget",
            overBudget,
            "omitted_sessions_over_file_limit",
            omittedSessions,
            "source_spool_truncated",
            spoolTruncated);
    if (!sessions.isEmpty()) result.put("sessions", sessions);
    return result;
  }

  private void exportSession(
      BundleWriter writer, List<Row> group, List<Map<String, Object>> sessions) throws IOException {
    int firstDirect = -1, direct = 0;
    var targets = new TreeSet<String>();
    for (int i = 0; i < group.size(); i++) {
      var row = group.get(i);
      if (row.direct) {
        direct++;
        if (firstDirect < 0) firstDirect = i;
      }
      targets.addAll(row.directTargets);
      targets.addAll(row.relatedTargets);
    }
    if (firstDirect < 0) return;
    if (sessions.size() == MAX_SESSIONS) {
      omittedSessions++;
      return;
    }
    String id = Bundle.id("SESSION-", group.getFirst().request);
    String csv = "sessions/" + id + ".csv";
    int start = Math.max(0, Math.min(firstDirect - SAMPLE_ROWS / 2, group.size() - SAMPLE_ROWS));
    var samples = group.stream().skip(start).limit(SAMPLE_ROWS).map(Row::observation).toList();
    writer.csv(
        csv,
        List.of(
            "timestamp",
            "relation",
            "method",
            "request_uri",
            "status_code",
            "source_file",
            "source_line",
            "request_id",
            "source_ip",
            "user_agent",
            "direct_target_ids",
            "related_target_ids"),
        write -> {
          for (var row : group)
            write.accept(
                Times.text(row.time),
                row.direct ? "direct" : "context",
                row.method,
                row.uri,
                Json.string(row.status),
                row.file,
                Long.toString(row.line),
                row.request,
                row.ip,
                row.ua,
                String.join(";", row.directTargets),
                String.join(";", row.relatedTargets));
        });
    sessions.add(
        Json.map(
            "id",
            id,
            "csv",
            csv,
            "target_ids",
            List.copyOf(targets),
            "rows",
            group.size(),
            "direct",
            direct,
            "representative_rows",
            samples));
  }
}
