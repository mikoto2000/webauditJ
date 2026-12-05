package io.github.mikoto2000.webaudit;

import static java.lang.foreign.ValueLayout.*;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;

/** Detect the destination of stderr independently of stdin and stdout. */
final class Terminal {
  private Terminal() {}

  static boolean stderrIsTerminal() {
    if (!Terminal.class.getModule().isNativeAccessEnabled()) return false;
    try {
      var linker = Linker.nativeLinker();
      if (!Main.os().equals("windows")) {
        var isatty = function(linker, linker.defaultLookup(), "isatty", JAVA_INT, JAVA_INT);
        return (int) isatty.invokeExact(2) == 1;
      }
      var kernel = SymbolLookup.libraryLookup("kernel32", Arena.global());
      var getStdHandle = function(linker, kernel, "GetStdHandle", ADDRESS, JAVA_INT);
      var getConsoleMode = function(linker, kernel, "GetConsoleMode", JAVA_INT, ADDRESS, ADDRESS);
      var stderr = (MemorySegment) getStdHandle.invokeExact(-12); // STD_ERROR_HANDLE
      try (var arena = Arena.ofConfined()) {
        return (int) getConsoleMode.invokeExact(stderr, arena.allocate(JAVA_INT)) != 0;
      }
    } catch (Error error) {
      throw error;
    } catch (Throwable unavailable) {
      return false;
    }
  }

  private static MethodHandle function(
      Linker linker,
      SymbolLookup library,
      String name,
      MemoryLayout result,
      MemoryLayout... params) {
    return linker.downcallHandle(
        library.find(name).orElseThrow(), FunctionDescriptor.of(result, params));
  }
}
