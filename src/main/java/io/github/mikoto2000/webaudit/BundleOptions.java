package io.github.mikoto2000.webaudit;

import java.util.*;

/** Explicit investigator metadata. Values unavailable from logs remain unspecified. */
public final class BundleOptions {
  public String title = "",
      system = "",
      background = "",
      purpose = "",
      investigator = "",
      language = "ja";
  static final long DEFAULT_STANDALONE_LIMIT = 1L << 30;
  public long maxSpoolBytes = 1L << 30;

  /** Zero allows directory reports to use as much space as their artifacts require. */
  public long maxOutputBytes;

  public boolean includeSensitiveEvidence;
  public final List<String> warnings = new ArrayList<>();

  Map<String, Object> map(long outputLimit) {
    return Json.map(
        "title",
        title,
        "system",
        system,
        "background",
        background,
        "purpose",
        purpose,
        "investigator",
        investigator,
        "language",
        language,
        "max_spool_bytes",
        maxSpoolBytes,
        "max_output_bytes",
        outputLimit,
        "include_sensitive_evidence",
        includeSensitiveEvidence);
  }
}
