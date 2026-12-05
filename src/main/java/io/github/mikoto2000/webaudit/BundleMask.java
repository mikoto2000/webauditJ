package io.github.mikoto2000.webaudit;

import com.google.re2j.Pattern;
import java.util.*;

/** Post-detection presentation transform; source evidence and identifiers remain unchanged. */
final class BundleMask {
  private static final Pattern QUERY =
      Pattern.compile(
          "(?i)((?:[?&;]|%3f|%26)(?:access_token|api[_-]?key|token|password|passwd|secret|session(?:id|_id)?|authorization|cookie)(?:=|%3d))([^&\\s\"'<>]+)");
  private static final Pattern PAIR =
      Pattern.compile(
          "(?i)(\\b(?:access_token|api[_-]?key|token|password|passwd|secret|session(?:id|_id)?)=)([^&\\s\"'<>]+)");
  private static final Pattern HEADER =
      Pattern.compile(
          "(?i)((?:cookie|set-cookie|authorization|proxy-authorization)\\s*:\\s*)([^\"\\r\\n]*)");
  private static final Pattern SECRET_JSON =
      Pattern.compile(
          "(?i)(\"(?:http_)?(?:authorization|cookie|set_cookie|access_token|api_key|password|token|session_id)\"\\s*:\\s*)(\"(?:[^\"\\\\]|\\\\.)*\"|[^,}\\s]+)");
  private static final Pattern BEARER =
      Pattern.compile("(?i)\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]+");

  static String controls(String value) {
    int asciiEnd = 0;
    while (asciiEnd < value.length()
        && value.charAt(asciiEnd) >= ' '
        && value.charAt(asciiEnd) <= '~') asciiEnd++;
    if (asciiEnd == value.length()) return value;

    var out = new StringBuilder(value.length()).append(value, 0, asciiEnd);
    for (int i = asciiEnd; i < value.length(); ) {
      int cp = value.codePointAt(i);
      if (Character.getType(cp) == Character.CONTROL
          || cp == 0x061c
          || cp == 0x200e
          || cp == 0x200f
          || cp >= 0x202a && cp <= 0x202e
          || cp >= 0x2066 && cp <= 0x2069) out.append(String.format(Locale.ROOT, "\\u%04X", cp));
      else out.appendCodePoint(cp);
      i += Character.charCount(cp);
    }
    return out.toString();
  }

  static String text(String value, boolean redact) {
    String s = controls(value);
    if (!redact) return s;
    if (s.indexOf(':') >= 0 && s.indexOf('"') >= 0)
      s = SECRET_JSON.matcher(s).replaceAll("$1\"[REDACTED]\"");
    if (s.indexOf('=') >= 0 || s.contains("%3")) s = QUERY.matcher(s).replaceAll("$1[REDACTED]");
    if (s.indexOf('=') >= 0) s = PAIR.matcher(s).replaceAll("$1[REDACTED]");

    // All control whitespace is escaped above. Leave Unicode case folding to RE2.
    boolean header = s.indexOf(':') >= 0;
    boolean bearer = s.indexOf(' ') >= 0 && (s.indexOf('B') >= 0 || s.indexOf('b') >= 0);
    if (!header && !bearer) return s;
    String folded = SourcePattern.input(s);
    if (header && (folded == null || folded.contains("cookie") || folded.contains("authorization")))
      s = HEADER.matcher(s).replaceAll("$1[REDACTED]");
    if (bearer && (folded == null || folded.contains("bearer") || folded.contains("basic")))
      s = BEARER.matcher(s).replaceAll("$1 [REDACTED]");
    return s;
  }

  static boolean trusted(String key) {
    return Set.of("pattern", "filter", "condition", "conditions").contains(key);
  }

  static Object tree(Object value, boolean redact) {
    if (value instanceof String s) return text(s, redact);
    if (value instanceof Map<?, ?> map) {
      var out = new LinkedHashMap<String, Object>();
      for (var entry : map.entrySet()) {
        String key = entry.getKey().toString();
        out.put(key, trusted(key) ? entry.getValue() : tree(entry.getValue(), redact));
      }
      return out;
    }
    if (value instanceof Collection<?> values) {
      var out = new ArrayList<Object>();
      for (Object item : values) out.add(tree(item, redact));
      return out;
    }
    return value;
  }

  static String csv(String value, String header, boolean redact) {
    if (trusted(header)) return value;
    if (header.endsWith("_json"))
      try {
        return Json.MAPPER.writeValueAsString(tree(Json.object(value), redact));
      } catch (RuntimeException ignored) {
      }
    return text(value, redact);
  }
}
